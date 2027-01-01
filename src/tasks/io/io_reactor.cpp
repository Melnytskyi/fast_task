// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <chrono>

#include <thread>

#include <fast_task/interrupt.hpp>
#include <tasks/core/notify/driver.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/io/io_config.hpp>
#include <tasks/io/io_reactor.hpp>
#include <tasks/io/io_reactor_ops.hpp>
#ifndef _WIN32
    #include <tasks/io/linux/linux_state.hpp>
#endif

namespace fast_task {
    void native_futex_wait(std::atomic_uint32_t* address, uint32_t expected_value);
    bool native_futex_wait_until(std::atomic<uint32_t>* address, uint32_t expected_value, fast_task::time_point time_point);
    void native_futex_wake(std::atomic_uint32_t* address, uint32_t count);
}

namespace fast_task::io {
    namespace {
        thread_local int tl_io_lease_depth = 0;
        thread_local bool tl_io_shutdown_drain_active = false;
        thread_local io_backend* tl_shutdown_drain_backend = nullptr;
        thread_local const void* tl_completing_request = nullptr;

        void finalize_shutdown(io_reactor_context& ctx) noexcept {
            if (ctx.finalize_claimed.exchange(true, std::memory_order_acq_rel))
                return;
            if (io_backend* b = ctx.backend.exchange(nullptr, std::memory_order_acq_rel)) {
                struct drain_active_guard {
                    bool prev = tl_io_shutdown_drain_active;
                    io_backend* prev_backend = tl_shutdown_drain_backend;
                    drain_active_guard(io_backend* active) noexcept {
                        tl_io_shutdown_drain_active = true;
                        tl_shutdown_drain_backend = active;
                    }
                    ~drain_active_guard() noexcept {
                        tl_io_shutdown_drain_active = prev;
                        tl_shutdown_drain_backend = prev_backend;
                    }
                } drain_guard(b);
                b->shutdown_drain();
                delete b;
            }
            if (void* reg = ctx.fixed_files_registry.exchange(nullptr, std::memory_order_acq_rel)) {
                if (ctx.destroy_fixed_files_registry)
                    ctx.destroy_fixed_files_registry(reg);
            }
            if (void* bp = ctx.blocking_pool.exchange(nullptr, std::memory_order_acq_rel)) {
                if (ctx.destroy_blocking_pool)
                    ctx.destroy_blocking_pool(bp);
            }
            ctx.active_ops.store(0, std::memory_order_release);
            ctx.active_worker_rings.store(0, std::memory_order_release);
            ctx.pending_tl_batches.store(0, std::memory_order_release);
            ctx.pending_remote_cancels.store(0, std::memory_order_release);
            ctx.drain_state.store(1, std::memory_order_release);
            fast_task::native_futex_wake(&ctx.drain_state, UINT32_MAX);
        }
    }

    namespace detail {
        completing_request_guard::completing_request_guard(const void* req) noexcept
            : prev(tl_completing_request) {
            glob.io.active_callbacks.fetch_add(1, std::memory_order_acq_rel);
            tl_completing_request = req;
        }

        completing_request_guard::~completing_request_guard() noexcept {
            tl_completing_request = prev;
            if (glob.io.active_callbacks.fetch_sub(1, std::memory_order_acq_rel) == 1) {
                std::atomic_thread_fence(std::memory_order_seq_cst);
                if (!io_reactor::has_active_or_pending_io() && !io_reactor::has_active_callbacks())
                    notify_quiescence_waiters();
            }
        }

        completing_batch_guard::completing_batch_guard(bool is_tier1_local) noexcept
            : prev(tl_completing_request), tier1_local(is_tier1_local) {
            if (!tier1_local)
                glob.io.active_callbacks.fetch_add(1, std::memory_order_acq_rel);
        }

        completing_batch_guard::~completing_batch_guard() noexcept {
            tl_completing_request = prev;
            if (!tier1_local && glob.io.active_callbacks.fetch_sub(1, std::memory_order_acq_rel) == 1) {
                std::atomic_thread_fence(std::memory_order_seq_cst);
                if (!io_reactor::has_active_or_pending_io() && !io_reactor::has_active_callbacks())
                    notify_quiescence_waiters();
            }
        }

        void completing_batch_guard::set_request(const void* req) noexcept {
            tl_completing_request = req;
        }
        backend_lease::backend_lease(io_reactor_context* c, io_backend* b) noexcept
            : ctx(c), ptr(b) {
            if (ctx) {
                interrupt_unsafe_region::lock();
                ++tl_io_lease_depth;
            }
        }

        backend_lease::backend_lease(backend_lease&& other) noexcept
            : ctx(other.ctx), ptr(other.ptr) {
            other.ctx = nullptr;
            other.ptr = nullptr;
        }

        backend_lease& backend_lease::operator=(backend_lease&& other) noexcept {
            if (this != &other) {
                release();
                ctx = other.ctx;
                ptr = other.ptr;
                other.ctx = nullptr;
                other.ptr = nullptr;
            }
            return *this;
        }

        backend_lease::~backend_lease() {
            release();
        }

        void backend_lease::release() noexcept {
            if (ctx) {
                io_reactor_context* c = ctx;
                ctx = nullptr;
                ptr = nullptr;
                --tl_io_lease_depth;
                const uint32_t prev = c->lifecycle.fetch_sub(1, std::memory_order_acq_rel);
                const uint32_t remaining = (prev - 1u) & ~io_reactor_context::stopping_bit;
                if ((prev & io_reactor_context::stopping_bit) != 0 && remaining == 0) {
                    fast_task::native_futex_wake(&c->lifecycle, UINT32_MAX);
                    if (tl_io_lease_depth == 0 &&
                        c->finalize_on_last_lease.load(std::memory_order_acquire)) {
                        finalize_shutdown(*c);
                    }
                }
                interrupt_unsafe_region::unlock();
            }
        }

        io_reactor_context& reactor_context() noexcept {
            return glob.io;
        }

        backend_lease acquire_backend(io_reactor_context& ctx, bool create_if_missing) {
            if (tl_io_lease_depth > 0 && &ctx == &glob.io) {
                if (ctx.stopped.load(std::memory_order_acquire))
                    return backend_lease{};
                io_backend* b = ctx.backend.load(std::memory_order_acquire);
                if (b) {
                    backend_lease non_owning;
                    non_owning.ptr = b;
                    return non_owning;
                }
                if (!create_if_missing)
                    return backend_lease{};
            }

            uint32_t cur = ctx.lifecycle.load(std::memory_order_acquire);
            for (;;) {
                if ((cur & io_reactor_context::stopping_bit) != 0)
                    return backend_lease{};
                if (ctx.lifecycle.compare_exchange_weak(
                        cur, cur + 1, std::memory_order_acquire, std::memory_order_relaxed)) {
                    break;
                }
            }

            backend_lease lease(&ctx, nullptr);
            if (ctx.stopped.load(std::memory_order_acquire))
                return backend_lease{};

            io_backend* b = ctx.backend.load(std::memory_order_acquire);
            if (!b && create_if_missing && !io_is_disabled()) {
                std::lock_guard<std::mutex> init_lk(ctx.init_mtx);
                if (ctx.stopped.load(std::memory_order_acquire) || io_is_disabled())
                    return backend_lease{};
                b = ctx.backend.load(std::memory_order_acquire);
                if (!b) {
                    if (io_backend* created = create_platform_reactor()) {
                        ctx.backend.store(created, std::memory_order_release);
                        mark_io_initialized();
                        b = created;
                    }
                }
            }

            if (!b || ctx.stopped.load(std::memory_order_acquire))
                return backend_lease{};

            lease.ptr = b;
            return lease;
        }

        void on_io_op_started() noexcept {
            glob.io.active_ops.fetch_add(1, std::memory_order_acq_rel);
        }

        void on_io_op_started_batch(uint64_t count) noexcept {
            if (count != 0)
                glob.io.active_ops.fetch_add(count, std::memory_order_acq_rel);
        }

        void on_io_op_finished() noexcept {
            if (glob.io.active_ops.fetch_sub(1, std::memory_order_acq_rel) == 1) {
                std::atomic_thread_fence(std::memory_order_seq_cst);
                if (!io_reactor::has_active_or_pending_io() && !io_reactor::has_active_callbacks())
                    notify_quiescence_waiters();
            }
        }

        void on_io_op_finished_batch(uint64_t count) noexcept {
            if (count == 0)
                return;
            if (glob.io.active_ops.fetch_sub(count, std::memory_order_acq_rel) == count) {
                std::atomic_thread_fence(std::memory_order_seq_cst);
                if (!io_reactor::has_active_or_pending_io() && !io_reactor::has_active_callbacks())
                    notify_quiescence_waiters();
            }
        }

        void on_worker_ring_activated() noexcept {
            glob.io.active_worker_rings.fetch_add(1, std::memory_order_acq_rel);
        }

        void on_worker_ring_deactivated() noexcept {
            if (glob.io.active_worker_rings.fetch_sub(1, std::memory_order_acq_rel) == 1) {
                std::atomic_thread_fence(std::memory_order_seq_cst);
                if (!io_reactor::has_active_or_pending_io() && !io_reactor::has_active_callbacks())
                    notify_quiescence_waiters();
            }
        }

        void on_tl_batch_queued() noexcept {
            glob.io.pending_tl_batches.fetch_add(1, std::memory_order_acq_rel);
        }

        void on_tl_batch_flushed(uint64_t count) noexcept {
            if (count == 0)
                return;
            if (glob.io.pending_tl_batches.fetch_sub(count, std::memory_order_acq_rel) == count) {
                std::atomic_thread_fence(std::memory_order_seq_cst);
                if (!io_reactor::has_active_or_pending_io() && !io_reactor::has_active_callbacks())
                    notify_quiescence_waiters();
            }
        }
    }

    bool io_reactor::is_stopped() noexcept {
        return glob.io.stopped.load(std::memory_order_acquire) ||
               ((glob.io.lifecycle.load(std::memory_order_acquire) & io_reactor_context::stopping_bit) != 0);
    }

    bool io_reactor::is_shutdown_drained() noexcept {
        return glob.io.drain_state.load(std::memory_order_acquire) != 0;
    }

    bool io_reactor::is_disabled() noexcept {
        if (const auto* ops = glob.io.ops.load(std::memory_order_acquire))
            return (ops->caps & io_reactor_context::io_dispatch_ops::cap_disabled) != 0;
        return detail::io_is_disabled();
    }

    bool io_reactor::is_dedicated_polling() noexcept {
        if (const auto* ops = glob.io.ops.load(std::memory_order_acquire))
            return (ops->caps & io_reactor_context::io_dispatch_ops::cap_dedicated_poll) != 0;
        return detail::io_is_dedicated_polling();
    }

    bool io_reactor::is_in_io_callback_or_lease() noexcept {
        return tl_io_lease_depth > 0 || tl_completing_request != nullptr;
    }

    bool io_reactor::needs_sendfile_pipes() noexcept {
        if (const auto* ops = glob.io.ops.load(std::memory_order_acquire))
            return (ops->caps & io_reactor_context::io_dispatch_ops::cap_sendfile_pipes) != 0;
#if FT_HAS_IO_URING
        if (detail::io_is_disabled())
            return false;
        const auto cur = scheduler::io::current_backend();
        if (cur == scheduler::io::active_backend::epoll ||
            cur == scheduler::io::active_backend::posix_poll ||
            cur == scheduler::io::active_backend::kqueue ||
            cur == scheduler::io::active_backend::thread_pool ||
            cur == scheduler::io::active_backend::disabled) {
            return false;
        }
        return true;
#else
        return false;
#endif
    }

    bool io_reactor::ensure_initialized() noexcept {
        if (detail::io_is_disabled())
            return false;
        return static_cast<bool>(detail::acquire_backend(glob.io, true));
    }

    bool io_reactor::wait_for_shutdown_drain(const void* handle) noexcept {
        if (tl_io_shutdown_drain_active || (handle && tl_completing_request == handle))
            return false;
        auto& ctx = glob.io;
        if (!is_stopped())
            return false;
        while (ctx.drain_state.load(std::memory_order_acquire) == 0) {
            if (tl_io_lease_depth > 0)
                return false;
            fast_task::native_futex_wait(&ctx.drain_state, 0);
        }
        return true;
    }

    bool io_reactor::has_active_or_pending_io() noexcept {
        if (glob.io.stopped.load(std::memory_order_acquire))
            return false;
        return glob.io.active_ops.load(std::memory_order_acquire) != 0 ||
               glob.io.active_worker_rings.load(std::memory_order_acquire) != 0 ||
               glob.io.pending_tl_batches.load(std::memory_order_acquire) != 0 ||
               glob.io.pending_remote_cancels.load(std::memory_order_acquire) != 0;
    }

    bool io_reactor::has_shared_active_io() noexcept {
        if (glob.io.stopped.load(std::memory_order_acquire))
            return false;
        return glob.io.active_ops.load(std::memory_order_acquire) != 0;
    }

    bool io_reactor::has_active_callbacks() noexcept {
        return glob.io.active_callbacks.load(std::memory_order_acquire) != 0;
    }

    bool io_reactor::has_ready_work() noexcept {
        if (const auto* ops = glob.io.ops.load(std::memory_order_acquire); ops && ops->has_ready_work)
            return ops->has_ready_work();
        if (auto lease = detail::acquire_backend(glob.io, false))
            return lease->has_ready_work();
        return false;
    }

    bool io_reactor::poll_all(int timeout_ms) {
        if (const auto* ops = glob.io.ops.load(std::memory_order_acquire); ops && ops->poll_all)
            return ops->poll_all(timeout_ms);
        if (detail::io_is_dedicated_polling())
            return false;
        if (auto lease = detail::acquire_backend(glob.io, true))
            return lease->poll(timeout_ms);
        return false;
    }

    bool io_reactor::poll_for_cancel() noexcept {
        if (const auto* ops = glob.io.ops.load(std::memory_order_acquire); ops && ops->poll_for_cancel)
            return ops->poll_for_cancel();
        if (detail::io_is_dedicated_polling() && !tl_io_shutdown_drain_active) {
            wake_all();
            return false;
        }
        auto& ctx = glob.io;
        if (ctx.drain_state.load(std::memory_order_acquire) != 0)
            return false;
        if (auto lease = detail::acquire_backend(ctx, false)) {
            try {
                return lease->poll(1);
            } catch (...) {
                return false;
            }
        }
        if (tl_io_shutdown_drain_active && tl_shutdown_drain_backend)
            return tl_shutdown_drain_backend->poll_one_for_cancel();
        if (tl_io_lease_depth > 0) {
            if (io_backend* b = ctx.backend.load(std::memory_order_acquire))
                return b->poll_one_for_cancel();
        }
        return false;
    }

    bool io_reactor::drive_step(bool for_cancel, bool wake_driver_after) noexcept {
        if (detail::io_is_dedicated_polling()) {
            wake_all();
            std::this_thread::yield();
            return false;
        }
        if (for_cancel) {
            if (glob.driver.owns_driver_lock()) {
                interrupt_unsafe_region ir;
                (void)poll_for_cancel();
                return true;
            }
            if (glob.driver.try_claim()) {
                driver_context::lock_guard dguard(glob.driver, std::adopt_lock);
                interrupt_unsafe_region ir;
                (void)poll_for_cancel();
                return true;
            }
            std::this_thread::yield();
            return false;
        }
        if (glob.driver.owns_driver_lock()) {
            interrupt_unsafe_region ir;
            try {
                (void)poll_all(1);
            } catch (...) {
            }
            return true;
        }
        if (glob.driver.try_claim()) {
            {
                driver_context::lock_guard dguard(glob.driver, std::adopt_lock);
                interrupt_unsafe_region ir;
                try {
                    (void)poll_all(1);
                } catch (...) {
                }
            }
            if (wake_driver_after && glob.driver.driver_needed())
                glob.driver.wake_existing_driver_no_spawn();
            return true;
        }
        return false;
    }

    void io_reactor::wake_all() noexcept {
        if (auto lease = detail::acquire_backend(glob.io, false))
            lease->wake();
    }

    void io_reactor::wake_fd(int fd) noexcept {
#ifndef _WIN32
        detail::wake_eventfd(fd);
#else
        (void)fd;
#endif
    }

    void io_reactor::shutdown(io_reactor_context& ctx) noexcept {
        ctx.stopped.store(true, std::memory_order_seq_cst);
        const uint32_t prev = ctx.lifecycle.fetch_or(io_reactor_context::stopping_bit, std::memory_order_seq_cst);
        if ((prev & io_reactor_context::stopping_bit) != 0) {
            wait_for_shutdown_drain();
            return;
        }
        detail::stop_dedicated_pollers();
        if (tl_io_lease_depth > 0) {
            ctx.finalize_on_last_lease.store(true, std::memory_order_release);
            if ((ctx.lifecycle.load(std::memory_order_acquire) & ~io_reactor_context::stopping_bit) == 0)
                finalize_shutdown(ctx);
            return;
        }

        while ((ctx.lifecycle.load(std::memory_order_acquire) & ~io_reactor_context::stopping_bit) != 0) {
            const uint32_t cur = ctx.lifecycle.load(std::memory_order_acquire);
            if ((cur & ~io_reactor_context::stopping_bit) == 0)
                break;
            if (io_backend* b = ctx.backend.load(std::memory_order_acquire))
                b->wake();
            fast_task::native_futex_wait_until(
                &ctx.lifecycle,
                cur,
                fast_task::clock::now() + std::chrono::milliseconds(5)
            );
        }

        finalize_shutdown(ctx);
    }
}
