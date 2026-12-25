// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <atomic>
#include <chrono>
#include <mutex>
#include <vector>

#include <tasks/io/io_platform.hpp>
#if FT_OS_LINUX
    #include <cerrno>
    #include <sys/eventfd.h>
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

namespace fast_task {
    bool native_futex_wait_until(std::atomic<uint32_t>* address, uint32_t expected_value, fast_task::time_point time_point);

    void io_park_list::push(io_park_waiter* w) noexcept {
        if (!w)
            return;
        fast_task::lock_guard lk(lock);
        if (w->linked)
            return;
        w->prev = nullptr;
        w->next = head;
        if (head)
            head->prev = w;
        head = w;
        w->linked = true;
        w->wake_sent.store(false, std::memory_order_release);
        count.fetch_add(1, std::memory_order_release);
    }

    void io_park_list::remove(io_park_waiter* w) noexcept {
        if (!w)
            return;
        fast_task::lock_guard lk(lock);
        if (!w->linked)
            return;
        if (w->prev)
            w->prev->next = w->next;
        else
            head = w->next;
        if (w->next)
            w->next->prev = w->prev;
        w->prev = nullptr;
        w->next = nullptr;
        w->linked = false;
        count.fetch_sub(1, std::memory_order_release);
    }

    bool io_park_list::wake_one() noexcept {
        if (!has_waiters())
            return false;
        // Write to the non-blocking eventfd while holding io_park_list::lock so the
        // owning worker cannot remove(&waiter) and close/reuse its wakeup_fd (A-03).
        fast_task::lock_guard lk(lock);
        for (io_park_waiter* w = head; w; w = w->next) {
            if (!w->wake_sent.exchange(true, std::memory_order_acq_rel) && w->wakeup_fd >= 0) {
                io::io_reactor::wake_fd(w->wakeup_fd);
                return true;
            }
        }
        return false;
    }

    void io_park_list::wake_all() noexcept {
        if (!has_waiters())
            return;
        fast_task::lock_guard lk(lock);
        for (io_park_waiter* w = head; w; w = w->next) {
            if (!w->wake_sent.exchange(true, std::memory_order_acq_rel) && w->wakeup_fd >= 0)
                io::io_reactor::wake_fd(w->wakeup_fd);
        }
    }
}

namespace fast_task::io {
    namespace detail {
        std::atomic<bool> g_io_disabled{false};
        std::atomic<bool> g_worker_uring_enabled{FT_HAS_IO_URING != 0};
        std::atomic<bool> g_dedicated_polling{false};
        std::atomic<uint8_t> g_submit_batch_size{32};
        std::atomic<uint8_t> g_active_backend{static_cast<uint8_t>(scheduler::io::active_backend::automatic)};

        namespace {
            // Serializes configure() callers; NEVER acquired by snapshot_io_config() (A-01).
            std::mutex g_cfg_mtx;
            // Leaf lock guarding only the POD copy of g_cfg; no external calls while held.
            fast_task::native::spin_lock g_cfg_snap_lock;
            io_runtime_config g_cfg{};

            std::mutex g_poller_mtx;
            std::atomic<bool> g_poller_stop{false};
            std::vector<fast_task::native::thread> g_poller_threads;

            uint16_t previous_poller_count(const io_runtime_config& cfg) noexcept {
                if (cfg.kind == active_backend_kind::epoll)
                    return cfg.epoll.poller_threads ? cfg.epoll.poller_threads : uint16_t(1);
                if (cfg.kind == active_backend_kind::iocp)
                    return cfg.iocp.poller_threads ? cfg.iocp.poller_threads : uint16_t(1);
                return uint16_t(1);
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
                default:
                    return scheduler::io::active_backend::automatic;
                }
            }

            void dedicated_poller_loop() noexcept {
                while (!g_poller_stop.load(std::memory_order_acquire) &&
                       !reactor_context().stopped.load(std::memory_order_acquire)) {
                    auto lease = acquire_backend(reactor_context(), false);
                    if (!lease)
                        break;
                    if (g_poller_stop.load(std::memory_order_acquire) ||
                        reactor_context().stopped.load(std::memory_order_acquire))
                        break;
                    try {
                        (void)lease->poll(-1);
                    } catch (...) {
                    }
                    if (!io_reactor::has_active_or_pending_io() && !io_reactor::has_active_callbacks())
                        notify_quiescence_waiters(true, true);
                }
            }

            void stop_pollers_unlocked() noexcept {
                g_poller_stop.store(true, std::memory_order_seq_cst);
                if (io_backend* b = reactor_context().backend.load(std::memory_order_acquire))
                    b->wake();
                std::vector<fast_task::native::thread> threads;
                {
                    std::lock_guard<std::mutex> lk(g_poller_mtx);
                    threads.swap(g_poller_threads);
                }
                for (auto& t : threads) {
                    if (t.joinable())
                        t.join();
                }
            }

            void start_pollers_locked(uint16_t count) {
                g_poller_stop.store(false, std::memory_order_release);
                std::lock_guard<std::mutex> lk(g_poller_mtx);
                g_poller_threads.reserve(count);
                try {
                    for (uint16_t i = 0; i < count; ++i) {
                        g_poller_threads.emplace_back([] {
                            dedicated_poller_loop();
                        });
                    }
                } catch (...) {
                    g_poller_stop.store(true, std::memory_order_seq_cst);
                    if (io_backend* b = reactor_context().backend.load(std::memory_order_acquire))
                        b->wake();
                    for (auto& t : g_poller_threads) {
                        if (t.joinable())
                            t.join();
                    }
                    g_poller_threads.clear();
                    throw;
                }
            }

            void restore_previous_pollers_noexcept() noexcept {
                if (!g_dedicated_polling.load(std::memory_order_acquire))
                    return;
                const io_runtime_config snap = snapshot_io_config();
                try {
                    start_pollers_locked(previous_poller_count(snap));
                } catch (...) {
                    g_dedicated_polling.store(false, std::memory_order_release);
                }
            }

            // Wait until no caller holds a backend lease (reconfig_bit must already be set).
            void wait_leases_drained(io_reactor_context& ctx) noexcept {
                for (;;) {
                    const uint32_t cur = ctx.lifecycle.load(std::memory_order_acquire);
                    if ((cur & ~(io_reactor_context::stopping_bit | io_reactor_context::reconfig_bit)) == 0)
                        break;
                    if (io_backend* b = ctx.backend.load(std::memory_order_acquire))
                        b->wake();
                    fast_task::native_futex_wait_until(
                        &ctx.lifecycle,
                        cur,
                        fast_task::clock::now() + std::chrono::milliseconds(5)
                    );
                }
            }

            struct reconfig_gate_guard {
                io_reactor_context& ctx;
                bool active = false;

                explicit reconfig_gate_guard(io_reactor_context& c) noexcept : ctx(c) {
                    const uint32_t prev = ctx.lifecycle.fetch_or(io_reactor_context::reconfig_bit, std::memory_order_seq_cst);
                    active = (prev & io_reactor_context::reconfig_bit) == 0;
                }

                ~reconfig_gate_guard() noexcept {
                    if (active) {
                        ctx.lifecycle.fetch_and(~io_reactor_context::reconfig_bit, std::memory_order_seq_cst);
                        fast_task::native_futex_wake(&ctx.lifecycle, UINT32_MAX);
                    }
                }
            };

            bool is_runtime_io_idle(const io_reactor_context& ctx) noexcept {
                return ctx.active_ops.load(std::memory_order_acquire) == 0 &&
                       ctx.active_callbacks.load(std::memory_order_acquire) == 0 &&
                       ctx.active_worker_rings.load(std::memory_order_acquire) == 0 &&
                       ctx.pending_tl_batches.load(std::memory_order_acquire) == 0 &&
                       !worker_io::has_any_in_flight();
            }

            template <class CreateFn>
            scheduler::io::c_result apply_config(
                const io_runtime_config& next,
                bool dedicated,
                uint16_t poller_count,
                bool worker_uring_on,
                uint8_t submit_batch,
                CreateFn&& create_fn
            ) noexcept {
                using scheduler::io::c_result;

                // Reject reentrant configure() from inside a lease or completion callback (A-02).
                if (io_reactor::is_in_io_callback_or_lease())
                    return c_result::reentrant;

                std::unique_lock<std::mutex> cfg_lk(g_cfg_mtx, std::defer_lock);
                try {
                    cfg_lk.lock();
                } catch (...) {
                    return c_result::already_in_use;
                }

                auto& ctx = reactor_context();
                if (ctx.stopped.load(std::memory_order_acquire))
                    return c_result::already_stopped;

                if (!is_runtime_io_idle(ctx))
                    return c_result::already_in_use;

                // Stop existing pollers first so they release their leases before gating.
                stop_pollers_unlocked();
                glob.driver.wake();

                // Set reconfig gate before draining leases and creating the new backend (A-01).
                reconfig_gate_guard gate(ctx);
                wait_leases_drained(ctx);

                if (ctx.stopped.load(std::memory_order_acquire)) {
                    restore_previous_pollers_noexcept();
                    return c_result::already_stopped;
                }
                if (!is_runtime_io_idle(ctx)) {
                    restore_previous_pollers_noexcept();
                    return c_result::already_in_use;
                }

                io_backend* new_backend = nullptr;
                try {
                    new_backend = create_fn(next);
                } catch (...) {
                    restore_previous_pollers_noexcept();
                    return c_result::unsupported_backend;
                }

                // Swap new backend in temporarily so dedicated poller threads can bind to it;
                // if poller startup fails, roll back cleanly before destroying old_backend (A-07).
                io_backend* old_backend = ctx.backend.exchange(new_backend, std::memory_order_acq_rel);
                if (dedicated && new_backend) {
                    try {
                        start_pollers_locked(poller_count ? poller_count : uint16_t(1));
                    } catch (...) {
                        (void)ctx.backend.exchange(old_backend, std::memory_order_acq_rel);
                        if (new_backend) {
                            new_backend->shutdown_drain();
                            delete new_backend;
                        }
                        restore_previous_pollers_noexcept();
                        return c_result::invalid_config;
                    }
                }

                worker_io::bump_config_epoch();

                {
                    fast_task::lock_guard snap_lk(g_cfg_snap_lock);
                    g_cfg = next;
                }
                g_active_backend.store(static_cast<uint8_t>(to_public_backend(next.kind)), std::memory_order_release);
                g_io_disabled.store(next.kind == active_backend_kind::disabled, std::memory_order_release);
                g_worker_uring_enabled.store(worker_uring_on, std::memory_order_release);
                g_dedicated_polling.store(dedicated, std::memory_order_release);
                g_submit_batch_size.store(submit_batch, std::memory_order_release);

                if (old_backend) {
                    old_backend->shutdown_drain();
                    delete old_backend;
                }
                return c_result::ok;
            }

#if FT_HAS_IO_URING
            bool probe_io_uring(const scheduler::io::backend::io_uring& cfg) noexcept {
                struct io_uring ring{};
                struct io_uring_params params{};
                unsigned int sqpoll_flag = 0;
    #ifdef IORING_SETUP_SQPOLL
                if (cfg.enable_sqpoll) {
                    sqpoll_flag = IORING_SETUP_SQPOLL;
                    params.sq_thread_idle = cfg.sqpoll_idle_ms;
                }
    #endif
                params.flags = sqpoll_flag;
                const uint32_t entries = cfg.adaptive_ring_sizing ? 32u : cfg.shared_entries;
                const int ret = io_uring_queue_init_params(entries, &ring, &params);
                if (ret < 0)
                    return false;
                io_uring_queue_exit(&ring);
                return true;
            }
#endif
        }

        io_runtime_config snapshot_io_config() noexcept {
            fast_task::lock_guard lk(g_cfg_snap_lock);
            return g_cfg;
        }

        void stop_dedicated_pollers() noexcept {
            stop_pollers_unlocked();
        }
    }
}

namespace fast_task::scheduler::io {
    active_backend current_backend() noexcept {
        return static_cast<active_backend>(fast_task::io::detail::g_active_backend.load(std::memory_order_acquire));
    }

    c_result configure(const backend::io_uring& config) noexcept {
#if FT_OS_WINDOWS
        (void)config;
        return c_result::invalid_os;
#else
        auto is_valid_entries = [](uint32_t e) noexcept {
            return e >= 32u && e <= 32768u && (e & (e - 1)) == 0;
        };
        if (!is_valid_entries(config.worker_entries) ||
            !is_valid_entries(config.shared_entries) ||
            config.fixed_file_slots > 32768u ||
            config.submit_batch_size == 0 ||
            config.submit_batch_size > 64u) {
            return c_result::invalid_config;
        }
        if (config.mode != backend::uring_mode::per_worker_with_shared_fallback &&
            config.mode != backend::uring_mode::shared_only) {
            return c_result::invalid_config;
        }
        if (config.polling != polling_mode::workers &&
            config.polling != polling_mode::dedicated_threads) {
            return c_result::invalid_config;
        }
    #if !FT_HAS_IO_URING
        return c_result::unsupported_backend;
    #else
        if (!fast_task::io::detail::probe_io_uring(config))
            return c_result::unsupported_backend;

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

    c_result configure(const backend::epoll& config) noexcept {
#if FT_OS_WINDOWS
        (void)config;
        return c_result::invalid_os;
#else
        if (config.polling != polling_mode::workers &&
            config.polling != polling_mode::dedicated_threads) {
            return c_result::invalid_config;
        }
        if (config.polling == polling_mode::dedicated_threads && config.poller_threads != 1)
            return c_result::invalid_config;
        if (config.file_mode != backend::epoll_file_mode::dedicated_pool &&
            config.file_mode != backend::epoll_file_mode::inline_on_worker) {
            return c_result::invalid_config;
        }
        if (config.fast_fd_table_limit < 64u ||
            config.submit_batch_size == 0 || config.submit_batch_size > 64u ||
            config.max_events_per_wait < 8u || config.max_events_per_wait > 512u) {
            return c_result::invalid_config;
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

    c_result configure(const backend::iocp& config) noexcept {
#if !FT_OS_WINDOWS
        (void)config;
        return c_result::invalid_os;
#else
        if (config.polling != polling_mode::workers &&
            config.polling != polling_mode::dedicated_threads) {
            return c_result::invalid_config;
        }
        if (config.polling == polling_mode::dedicated_threads &&
            (config.poller_threads == 0 || config.poller_threads > 256u)) {
            return c_result::invalid_config;
        }
        if (config.dequeue_batch_size == 0 || config.dequeue_batch_size > 256u)
            return c_result::invalid_config;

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

    c_result configure(const backend::automatic&) noexcept {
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

    c_result configure(const backend::disabled&) noexcept {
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
