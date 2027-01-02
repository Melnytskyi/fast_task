// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <atomic>
#include <chrono>
#include <mutex>
#include <thread>
#include <vector>

#include <tasks/io/io_platform.hpp>
#if FT_OS_POSIX
    #include <cerrno>
    #if FT_OS_LINUX
        #include <sys/eventfd.h>
    #endif
    #include <tasks/io/linux/linux_state.hpp>
    #if FT_HAS_IO_URING
        #include <liburing.h>
        #undef BLOCK_SIZE
    #endif
#else
    #include <tasks/io/win_io.hpp>
#endif

#include <fast_task/native/spin_lock.hpp>
#include <fast_task/native/thread.hpp>
#include <tasks/core/notify/driver.hpp>
#include <tasks/core/pool/pool.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/io/io_config.hpp>
#include <tasks/io/io_reactor.hpp>
#include <tasks/io/io_reactor_ops.hpp>
#include <tasks/io/worker_io.hpp>

namespace fast_task::io {
    namespace detail {
        namespace {
            // Immortal singleton avoids cross-TU static destruction ordering hazards vs
            // ~scheduler_runtime() -> io_reactor::shutdown() -> stop_dedicated_pollers() (A-05 / F-02).
            struct io_config_state {
                // Serializes configure() callers; NEVER acquired by snapshot_io_config() (A-01).
                // Lock order: cfg_mtx -> ctx.init_mtx -> cfg_snap_lock.
                std::mutex cfg_mtx;
                // Leaf lock guarding only the POD copy of cfg; no external calls while held.
                fast_task::native::spin_lock cfg_snap_lock;
                io_runtime_config cfg{};

                std::mutex poller_mtx;
                std::atomic<bool> poller_stop{false};
                std::vector<fast_task::native::thread> poller_threads;
            };

            io_config_state& cfg_state() noexcept {
                static io_config_state* state = new io_config_state();
                return *state;
            }

            scheduler::io::active_backend to_public_backend(active_backend_kind k) noexcept {
                switch (k) {
                case active_backend_kind::io_uring:
                    return scheduler::io::active_backend::io_uring;
                case active_backend_kind::epoll:
                    return scheduler::io::active_backend::epoll;
                case active_backend_kind::iocp:
                    return scheduler::io::active_backend::iocp;
                case active_backend_kind::disabled:
                    return scheduler::io::active_backend::disabled;
                case active_backend_kind::posix_poll:
                    return scheduler::io::active_backend::posix_poll;
                case active_backend_kind::kqueue:
                    return scheduler::io::active_backend::kqueue;
                case active_backend_kind::thread_pool:
                    return scheduler::io::active_backend::thread_pool;
                case active_backend_kind::custom:
                    return scheduler::io::active_backend::custom;
                default:
                    return scheduler::io::active_backend::automatic;
                }
            }

            // Ownership of one ctx.lifecycle lease ref is transferred from start_pollers_locked()
            // into this thread and adopted into a backend_lease so target stays pinned for the
            // poller's entire lifetime and on_dedicated_poller_stop() always runs on the poller thread.
            void dedicated_poller_loop(io_reactor_context& ctx, io_backend* target) noexcept {
                backend_lease lease(&ctx, target);
                target->on_dedicated_poller_start();
                auto& st = cfg_state();
                while (!st.poller_stop.load(std::memory_order_acquire) &&
                       !ctx.stopped.load(std::memory_order_acquire)) {
                    try {
                        (void)target->poll(-1);
                    } catch (...) {
                    }
                    if (!io_reactor::has_active_or_pending_io() && !io_reactor::has_active_callbacks())
                        notify_quiescence_waiters(true, true);
                }
                target->on_dedicated_poller_stop();
            }

            void stop_pollers_unlocked() noexcept {
                auto& st = cfg_state();
                st.poller_stop.store(true, std::memory_order_seq_cst);
                std::vector<fast_task::native::thread> threads;
                {
                    std::lock_guard<std::mutex> lk(st.poller_mtx);
                    threads.swap(st.poller_threads);
                }
                const size_t n = threads.size();
                if (n > 0) {
                    if (io_backend* b = reactor_context().backend.load(std::memory_order_acquire)) {
                        for (size_t i = 0; i < n; ++i)
                            b->wake();
                    }
                }
                for (auto& t : threads) {
                    if (t.joinable())
                        t.join();
                }
            }

            void start_pollers_locked(uint16_t count, io_backend* target) {
                auto& st = cfg_state();
                auto& ctx = reactor_context();
                st.poller_stop.store(false, std::memory_order_release);
                std::lock_guard<std::mutex> lk(st.poller_mtx);
                st.poller_threads.reserve(count);
                try {
                    for (uint16_t i = 0; i < count; ++i) {
                        ctx.lifecycle.fetch_add(1, std::memory_order_acq_rel);
                        try {
                            st.poller_threads.emplace_back([&ctx, target] {
                                dedicated_poller_loop(ctx, target);
                            });
                        } catch (...) {
                            ctx.lifecycle.fetch_sub(1, std::memory_order_acq_rel);
                            fast_task::native_futex_wake(&ctx.lifecycle, UINT32_MAX);
                            throw;
                        }
                    }
                } catch (...) {
                    st.poller_stop.store(true, std::memory_order_seq_cst);
                    const size_t spawned = st.poller_threads.size();
                    if (target) {
                        for (size_t i = 0; i < spawned; ++i)
                            target->wake();
                    }
                    for (auto& t : st.poller_threads) {
                        if (t.joinable())
                            t.join();
                    }
                    st.poller_threads.clear();
                    throw;
                }
            }

            bool is_runtime_io_idle(const io_reactor_context& ctx) noexcept {
                return ctx.active_ops.load(std::memory_order_acquire) == 0 &&
                       ctx.active_callbacks.load(std::memory_order_acquire) == 0 &&
                       ctx.active_worker_rings.load(std::memory_order_acquire) == 0 &&
                       ctx.pending_tl_batches.load(std::memory_order_acquire) == 0 &&
                       ctx.pending_remote_cancels.load(std::memory_order_acquire) == 0 &&
                       !worker_io::has_any_in_flight();
            }

            bool ops_poll_false(int) { return false; }
            bool ops_cancel_false() noexcept { return false; }
            bool ops_ready_false() noexcept { return false; }
            void ops_wake_noop() noexcept {}

            bool ops_poll_worker(int timeout_ms) {
                if (auto lease = acquire_backend(reactor_context(), true))
                    return lease->poll(timeout_ms);
                return false;
            }

            bool ops_cancel_worker() noexcept {
                auto& ctx = reactor_context();
                if (ctx.drain_state.load(std::memory_order_acquire) != 0)
                    return false;
                if (auto lease = acquire_backend(ctx, false)) {
                    try {
                        return lease->poll(1);
                    } catch (...) {
                        return false;
                    }
                }
                return false;
            }

            bool ops_ready_any() noexcept {
                if (auto lease = acquire_backend(reactor_context(), false))
                    return lease->has_ready_work();
                return false;
            }

            void ops_wake_any() noexcept {
                if (auto lease = acquire_backend(reactor_context(), false))
                    lease->wake();
            }

            void publish_config_atomics(
                const io_runtime_config& next,
                bool dedicated,
                bool worker_uring_on,
                uint8_t submit_batch,
                bool mark_initialized
            ) noexcept {
                auto& st = cfg_state();
                {
                    fast_task::lock_guard snap_lk(st.cfg_snap_lock);
                    st.cfg = next;
                    if (next.kind == active_backend_kind::custom && next.custom.vtable) {
                        st.cfg.custom_vtable_copy = *next.custom.vtable;
                        st.cfg.custom.vtable = &st.cfg.custom_vtable_copy;
                    }
                }
                auto& cfg_g = reactor_context().config;
                cfg_g.active_backend.store(static_cast<uint8_t>(to_public_backend(next.kind)), std::memory_order_release);
                cfg_g.disabled.store(next.kind == active_backend_kind::disabled, std::memory_order_release);
                cfg_g.worker_uring_enabled.store(worker_uring_on, std::memory_order_release);
                cfg_g.dedicated_polling.store(dedicated, std::memory_order_release);
                cfg_g.submit_batch_size.store(submit_batch, std::memory_order_release);
                cfg_g.park_spin_iters.store(
                    (next.kind == active_backend_kind::io_uring) ? next.uring.park_spin_iters : 64u,
                    std::memory_order_release
                );
                using ops_t = io_reactor_context::io_dispatch_ops;
                static const ops_t disabled_ops{ops_t::cap_disabled, &ops_poll_false, &ops_cancel_false, &ops_ready_false, &ops_wake_noop};
                static const ops_t dedicated_ops{ops_t::cap_dedicated_poll, &ops_poll_false, nullptr, &ops_ready_any, &ops_wake_any};
                static const ops_t dedicated_pipes_ops{ops_t::cap_dedicated_poll | ops_t::cap_sendfile_pipes, &ops_poll_false, nullptr, &ops_ready_any, &ops_wake_any};
                static const ops_t worker_pipes_ops{ops_t::cap_sendfile_pipes, &ops_poll_worker, &ops_cancel_worker, &ops_ready_any, &ops_wake_any};
                static const ops_t worker_no_pipes_ops{0u, &ops_poll_worker, &ops_cancel_worker, &ops_ready_any, &ops_wake_any};

                bool need_pipes = false;
#if FT_HAS_IO_URING
                if (next.kind == active_backend_kind::auto_default || next.kind == active_backend_kind::io_uring)
                    need_pipes = true;
#endif
                if (next.kind == active_backend_kind::custom && next.custom.vtable)
                    need_pipes = (next.custom.vtable->capabilities & static_cast<uint32_t>(scheduler::io::capability::sendfile_pipes)) != 0;

                const ops_t* chosen = &worker_no_pipes_ops;
                if (next.kind == active_backend_kind::disabled)
                    chosen = &disabled_ops;
                else if (dedicated && need_pipes)
                    chosen = &dedicated_pipes_ops;
                else if (dedicated)
                    chosen = &dedicated_ops;
                else if (need_pipes)
                    chosen = &worker_pipes_ops;
                reactor_context().ops.store(chosen, std::memory_order_release);
                if (mark_initialized)
                    mark_io_initialized();
            }

            // Configure-before-first-I/O: once initialized (or I/O is active), returns already_in_use.
            template <class CreateFn>
            scheduler::io::configure_result apply_config(
                const io_runtime_config& next,
                bool dedicated,
                uint16_t poller_count,
                bool worker_uring_on,
                uint8_t submit_batch,
                CreateFn&& create_fn
            ) noexcept {
                using scheduler::io::configure_result;

                if (io_reactor::is_in_io_callback_or_lease())
                    return configure_result::reentrant;

                auto& st = cfg_state();
                std::unique_lock<std::mutex> cfg_lk(st.cfg_mtx, std::defer_lock);
                try {
                    cfg_lk.lock();
                } catch (...) {
                    return configure_result::already_in_use;
                }

                auto& ctx = reactor_context();
                std::lock_guard<std::mutex> init_lk(ctx.init_mtx);
                if (ctx.stopped.load(std::memory_order_acquire))
                    return configure_result::already_stopped;

                if (io_is_initialized() ||
                    ctx.backend.load(std::memory_order_acquire) != nullptr ||
                    !is_runtime_io_idle(ctx)) {
                    return configure_result::already_in_use;
                }

                if (next.kind == active_backend_kind::auto_default) {
                    publish_config_atomics(next, dedicated, worker_uring_on, submit_batch, /*mark_initialized=*/false);
                    return configure_result::ok;
                }

                io_backend* new_backend = nullptr;
                try {
                    new_backend = create_fn(next);
                } catch (...) {
                    return configure_result::unsupported_backend;
                }

                if (ctx.stopped.load(std::memory_order_acquire)) {
                    if (new_backend) {
                        new_backend->shutdown_drain();
                        delete new_backend;
                    }
                    return configure_result::already_stopped;
                }

                ctx.backend.store(new_backend, std::memory_order_release);
                if (dedicated && new_backend) {
                    try {
                        start_pollers_locked(poller_count ? poller_count : uint16_t(1), new_backend);
                    } catch (...) {
                        (void)ctx.backend.exchange(nullptr, std::memory_order_acq_rel);
                        new_backend->shutdown_drain();
                        delete new_backend;
                        return configure_result::invalid_config;
                    }
                }

                publish_config_atomics(next, dedicated, worker_uring_on, submit_batch, /*mark_initialized=*/true);
                return configure_result::ok;
            }
        }

        io_runtime_config snapshot_io_config() noexcept {
            auto& st = cfg_state();
            fast_task::lock_guard lk(st.cfg_snap_lock);
            return st.cfg;
        }

        void notify_auto_fallback_backend(active_backend_kind actual_kind) noexcept {
            auto& st = cfg_state();
            io_runtime_config next{};
            bool dedicated = false;
            uint8_t submit_batch = 32;
            {
                fast_task::lock_guard lk(st.cfg_snap_lock);
                next = st.cfg;
                next.kind = actual_kind;
                dedicated = reactor_context().config.dedicated_polling.load(std::memory_order_acquire);
                submit_batch = reactor_context().config.submit_batch_size.load(std::memory_order_relaxed);
            }
            const bool worker_uring_on = (actual_kind == active_backend_kind::io_uring);
            publish_config_atomics(next, dedicated, worker_uring_on, submit_batch, /*mark_initialized=*/true);
        }

        void stop_dedicated_pollers() noexcept {
            stop_pollers_unlocked();
        }
    }

    namespace testing {
        // Test-only hook allowing multi-backend unit test binaries to reset the reactor cleanly
        // between independent test fixtures while public scheduler::io::configure() remains
        // strictly configure-before-first-I/O.
        FT_API void reset_backend() noexcept {
            auto& st = detail::cfg_state();
            std::lock_guard<std::mutex> cfg_lk(st.cfg_mtx);
            auto& ctx = detail::reactor_context();
            if (ctx.stopped.load(std::memory_order_acquire))
                return;
            detail::stop_pollers_unlocked();
            while ((ctx.lifecycle.load(std::memory_order_acquire) & ~io_reactor_context::stopping_bit) != 0 ||
                   ctx.active_worker_rings.load(std::memory_order_acquire) != 0) {
                if (io_backend* b = ctx.backend.load(std::memory_order_acquire))
                    b->wake();
                std::this_thread::yield();
            }
            std::lock_guard<std::mutex> init_lk(ctx.init_mtx);
            if (io_backend* old = ctx.backend.exchange(nullptr, std::memory_order_acq_rel)) {
                old->shutdown_drain();
                delete old;
            }
            ctx.config.initialized.store(false, std::memory_order_release);
            glob.driver.wake();
            detail::publish_config_atomics(
                io_runtime_config{},
                /*dedicated=*/false,
                /*worker_uring_on=*/FT_HAS_IO_URING != 0,
                /*submit_batch=*/32,
                /*mark_initialized=*/false
            );
        }
    }
}

namespace fast_task::scheduler::io {
    active_backend current_backend() noexcept {
        return static_cast<active_backend>(fast_task::io::detail::reactor_context().config.active_backend.load(std::memory_order_acquire));
    }

    configure_result configure(const backend::io_uring& config) noexcept {
#if !FT_OS_LINUX
        (void)config;
        return configure_result::invalid_os;
#else
        auto is_valid_entries = [](uint32_t e) noexcept {
            return e >= 32u && e <= 32768u && (e & (e - 1)) == 0;
        };
        if (!is_valid_entries(config.worker_entries) ||
            !is_valid_entries(config.shared_entries) ||
            config.fixed_file_slots > 32768u ||
            config.submit_batch_size == 0 ||
            config.submit_batch_size > 64u) {
            return configure_result::invalid_config;
        }
        if (config.mode != backend::uring_mode::per_worker_with_shared_fallback &&
            config.mode != backend::uring_mode::shared_only) {
            return configure_result::invalid_config;
        }
        if (config.polling != polling_mode::workers &&
            config.polling != polling_mode::dedicated_threads) {
            return configure_result::invalid_config;
        }
    #if !FT_HAS_IO_URING
        return configure_result::unsupported_backend;
    #else
        fast_task::io::io_runtime_config next{};
        next.kind = fast_task::io::active_backend_kind::io_uring;
        next.uring = config;
        const bool dedicated = (config.polling == polling_mode::dedicated_threads);
        const bool worker_on = (config.mode == backend::uring_mode::per_worker_with_shared_fallback);

        return fast_task::io::detail::apply_config(
            next,
            dedicated,
            /*poller_count=*/1,
            worker_on,
            config.submit_batch_size,
            [](const fast_task::io::io_runtime_config& cfg) -> fast_task::io::io_backend* {
                fast_task::io::detail::unique_fd wfd(::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC));
                if (!wfd)
                    throw std::runtime_error("eventfd init failed");
                int err = 0;
                const auto uopts = fast_task::io::detail::to_uring_options(cfg);
                if (auto* b = fast_task::io::detail::try_create_uring_reactor(wfd.get(), err, uopts)) {
                    (void)wfd.release();
                    return b;
                }
                throw std::runtime_error("io_uring init failed");
            }
        );
    #endif
#endif
    }

    configure_result configure(const backend::epoll& config) noexcept {
#if !FT_OS_LINUX
        (void)config;
        return configure_result::invalid_os;
#else
        if (config.polling != polling_mode::workers &&
            config.polling != polling_mode::dedicated_threads) {
            return configure_result::invalid_config;
        }
        if (config.polling == polling_mode::dedicated_threads && config.poller_threads != 1)
            return configure_result::invalid_config;
        if (config.file_mode != backend::epoll_file_mode::dedicated_pool &&
            config.file_mode != backend::epoll_file_mode::inline_on_worker) {
            return configure_result::invalid_config;
        }
        if (config.fast_fd_table_limit < 64u || config.fast_fd_table_limit > 1048576u ||
            config.file_pool_threads > 1024u ||
            config.submit_batch_size == 0 || config.submit_batch_size > 64u ||
            config.max_events_per_wait < 8u || config.max_events_per_wait > 512u) {
            return configure_result::invalid_config;
        }

        fast_task::io::io_runtime_config next{};
        next.kind = fast_task::io::active_backend_kind::epoll;
        next.epoll = config;
        const bool dedicated = (config.polling == polling_mode::dedicated_threads);

        return fast_task::io::detail::apply_config(
            next,
            dedicated,
            config.poller_threads,
            /*worker_uring_on=*/false,
            config.submit_batch_size,
            [](const fast_task::io::io_runtime_config& cfg) -> fast_task::io::io_backend* {
                fast_task::io::detail::unique_fd wfd(::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC));
                if (!wfd)
                    throw std::runtime_error("eventfd init failed");
                int err = 0;
                const auto eopts = fast_task::io::detail::to_epoll_options(cfg);
                if (auto* b = fast_task::io::detail::create_epoll_reactor(wfd.get(), err, eopts)) {
                    (void)wfd.release();
                    return b;
                }
                throw std::runtime_error("epoll init failed");
            }
        );
#endif
    }

    configure_result configure(const backend::iocp& config) noexcept {
#if !FT_OS_WINDOWS
        (void)config;
        return configure_result::invalid_os;
#else
        if (config.polling != polling_mode::workers &&
            config.polling != polling_mode::dedicated_threads) {
            return configure_result::invalid_config;
        }
        if (config.polling == polling_mode::dedicated_threads &&
            (config.poller_threads == 0 || config.poller_threads > 256u)) {
            return configure_result::invalid_config;
        }
        if (config.dequeue_batch_size == 0 || config.dequeue_batch_size > 256u)
            return configure_result::invalid_config;

        fast_task::io::io_runtime_config next{};
        next.kind = fast_task::io::active_backend_kind::iocp;
        next.iocp = config;
        const bool dedicated = (config.polling == polling_mode::dedicated_threads);

        return fast_task::io::detail::apply_config(
            next,
            dedicated,
            config.poller_threads,
            /*worker_uring_on=*/false,
            /*submit_batch=*/32,
            [](const fast_task::io::io_runtime_config& cfg) -> fast_task::io::io_backend* {
                const auto opts = fast_task::io::detail::to_iocp_options(cfg);
                return fast_task::io::detail::create_iocp_reactor(opts);
            }
        );
#endif
    }

    configure_result configure(const backend::kqueue& config) noexcept {
#if !FT_HAS_KQUEUE
        (void)config;
        return configure_result::unsupported_backend;
#else
        if (config.polling != polling_mode::workers &&
            config.polling != polling_mode::dedicated_threads)
            return configure_result::invalid_config;
        if (config.polling == polling_mode::dedicated_threads && config.poller_threads != 1)
            return configure_result::invalid_config;
        if (config.fast_fd_table_limit < 64u || config.fast_fd_table_limit > 1048576u ||
            config.submit_batch_size == 0 || config.submit_batch_size > 64u ||
            config.max_events_per_wait < 8u || config.max_events_per_wait > 512u)
            return configure_result::invalid_config;
        fast_task::io::io_runtime_config next{};
        next.kind = fast_task::io::active_backend_kind::kqueue;
        next.kqueue = config;
        const bool dedicated = (config.polling == polling_mode::dedicated_threads);
        return fast_task::io::detail::apply_config(
            next, dedicated, config.poller_threads, false, config.submit_batch_size,
            [](const fast_task::io::io_runtime_config& cfg) -> fast_task::io::io_backend* {
                int err = 0;
                const auto opts = fast_task::io::detail::to_kqueue_options(cfg);
                if (auto* b = fast_task::io::detail::create_kqueue_reactor(-1, err, opts))
                    return b;
                throw std::runtime_error("kqueue init failed");
            }
        );
#endif
    }

    configure_result configure(const backend::posix_poll& config) noexcept {
#if FT_OS_WINDOWS
        (void)config;
        return configure_result::invalid_os;
#else
        if (config.polling != polling_mode::workers &&
            config.polling != polling_mode::dedicated_threads)
            return configure_result::invalid_config;
        if (config.polling == polling_mode::dedicated_threads && config.poller_threads != 1)
            return configure_result::invalid_config;
        if (config.submit_batch_size == 0 || config.submit_batch_size > 64u)
            return configure_result::invalid_config;
        fast_task::io::io_runtime_config next{};
        next.kind = fast_task::io::active_backend_kind::posix_poll;
        next.posix_poll = config;
        const bool dedicated = (config.polling == polling_mode::dedicated_threads);
        return fast_task::io::detail::apply_config(
            next, dedicated, config.poller_threads, false, config.submit_batch_size,
            [](const fast_task::io::io_runtime_config& cfg) -> fast_task::io::io_backend* {
                int err = 0;
                const auto opts = fast_task::io::detail::to_posix_poll_options(cfg);
                int wfd_write = -1;
                const int wfd_read = fast_task::io::detail::create_wakeup_fd(wfd_write);
                if (wfd_read < 0)
                    throw std::runtime_error("wakeup fd init failed");
                if (auto* b = fast_task::io::detail::create_posix_poll_reactor(wfd_read, err, opts)) {
                    b->wakeup_write_fd = (wfd_write != wfd_read) ? wfd_write : -1;
                    return b;
                }
                ::close(wfd_read);
                if (wfd_write >= 0 && wfd_write != wfd_read)
                    ::close(wfd_write);
                throw std::runtime_error("posix_poll init failed");
            }
        );
#endif
    }

    configure_result configure(const backend::thread_pool& config) noexcept {
#if FT_OS_WINDOWS
        (void)config;
        return configure_result::invalid_os;
#else
        if (config.submit_batch_size == 0 || config.submit_batch_size > 64u)
            return configure_result::invalid_config;
        fast_task::io::io_runtime_config next{};
        next.kind = fast_task::io::active_backend_kind::thread_pool;
        next.thread_pool = config;
        return fast_task::io::detail::apply_config(
            next, false, 0, false, config.submit_batch_size,
            [](const fast_task::io::io_runtime_config& cfg) -> fast_task::io::io_backend* {
                int err = 0;
                const auto opts = fast_task::io::detail::to_thread_pool_options(cfg);
                int wfd_write = -1;
                const int wfd_read = fast_task::io::detail::create_wakeup_fd(wfd_write);
                if (wfd_read < 0)
                    throw std::runtime_error("wakeup fd init failed");
                if (auto* b = fast_task::io::detail::create_thread_pool_reactor(wfd_read, err, opts)) {
                    b->wakeup_write_fd = (wfd_write != wfd_read) ? wfd_write : -1;
                    return b;
                }
                ::close(wfd_read);
                if (wfd_write >= 0 && wfd_write != wfd_read)
                    ::close(wfd_write);
                throw std::runtime_error("thread_pool init failed");
            }
        );
#endif
    }

    configure_result configure(const backend::custom& config) noexcept {
#if FT_OS_WINDOWS
        (void)config;
        return configure_result::unsupported_backend;
#else
        if (!config.vtable ||
            config.vtable->struct_size < sizeof(custom_backend_vtable) ||
            config.vtable->abi_version != fast_task::abi_version() ||
            !config.vtable->submit) {
            return configure_result::invalid_config;
        }
        if (config.polling != polling_mode::workers &&
            config.polling != polling_mode::dedicated_threads)
            return configure_result::invalid_config;
        if (config.polling == polling_mode::dedicated_threads &&
            (config.poller_threads == 0 || config.poller_threads > 256u))
            return configure_result::invalid_config;
        fast_task::io::io_runtime_config next{};
        next.kind = fast_task::io::active_backend_kind::custom;
        next.custom = config;
        const bool dedicated = (config.polling == polling_mode::dedicated_threads);
        return fast_task::io::detail::apply_config(
            next, dedicated, config.poller_threads, false, 32,
            [](const fast_task::io::io_runtime_config& cfg) -> fast_task::io::io_backend* {
                int err = 0;
                int wfd_write = -1;
                const int wfd_read = fast_task::io::detail::create_wakeup_fd(wfd_write);
                if (wfd_read < 0)
                    throw std::runtime_error("wakeup fd init failed");
                const fast_task::io::detail::blocking_pool_lane_config fast{
                    cfg.custom.blocking_pool.fast_threads, cfg.custom.blocking_pool.max_fast_queue};
                const fast_task::io::detail::blocking_pool_lane_config slow{
                    cfg.custom.blocking_pool.slow_threads, cfg.custom.blocking_pool.max_slow_queue};
                if (auto* b = fast_task::io::detail::create_custom_reactor(wfd_read, cfg.custom.vtable, fast, slow, err)) {
                    b->wakeup_write_fd = (wfd_write != wfd_read) ? wfd_write : -1;
                    return b;
                }
                ::close(wfd_read);
                if (wfd_write >= 0 && wfd_write != wfd_read)
                    ::close(wfd_write);
                throw std::runtime_error("custom backend init failed");
            }
        );
#endif
    }

    configure_result configure(const backend::automatic&) noexcept {
        fast_task::io::io_runtime_config next{};
        next.kind = fast_task::io::active_backend_kind::auto_default;
        return fast_task::io::detail::apply_config(
            next,
            /*dedicated=*/false,
            /*poller_count=*/0,
            /*worker_uring_on=*/FT_HAS_IO_URING != 0,
            /*submit_batch=*/32,
            [](const fast_task::io::io_runtime_config&) -> fast_task::io::io_backend* {
                return nullptr; // Lazily recreated on next I/O using platform auto-default.
            }
        );
    }

    configure_result configure(const backend::disabled&) noexcept {
        fast_task::io::io_runtime_config next{};
        next.kind = fast_task::io::active_backend_kind::disabled;
        return fast_task::io::detail::apply_config(
            next,
            /*dedicated=*/false,
            /*poller_count=*/0,
            /*worker_uring_on=*/false,
            /*submit_batch=*/32,
            [](const fast_task::io::io_runtime_config&) -> fast_task::io::io_backend* {
                return nullptr;
            }
        );
    }
}
