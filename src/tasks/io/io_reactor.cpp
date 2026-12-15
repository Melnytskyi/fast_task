// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <chrono>

#include <tasks/core/notify/driver.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/io/io_reactor.hpp>
#include <tasks/io/io_reactor_ops.hpp>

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
            ctx.active_ops.store(0, std::memory_order_release);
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
        backend_lease::backend_lease(io_reactor_context* c, io_backend* b) noexcept
            : ctx(c), ptr(b) {
            if (ctx)
                ++tl_io_lease_depth;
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
                if (prev == (io_reactor_context::stopping_bit | 1u)) {
                    fast_task::native_futex_wake(&c->lifecycle, UINT32_MAX);
                    if (tl_io_lease_depth == 0 && c->finalize_on_last_lease.load(std::memory_order_acquire))
                        finalize_shutdown(*c);
                }
            }
        }

        io_reactor_context& reactor_context() noexcept {
            return glob.io;
        }

        backend_lease acquire_backend(io_reactor_context& ctx, bool create_if_missing) {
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
            if (!b && create_if_missing) {
                std::call_once(ctx.init_once, [&]() {
                    if (ctx.stopped.load(std::memory_order_acquire))
                        return;
                    if (io_backend* created = create_platform_reactor())
                        ctx.backend.store(created, std::memory_order_release);
                });
                b = ctx.backend.load(std::memory_order_acquire);
            }

            if (!b || ctx.stopped.load(std::memory_order_acquire))
                return backend_lease{};

            lease.ptr = b;
            return lease;
        }

        void on_io_op_started() noexcept {
            glob.io.active_ops.fetch_add(1, std::memory_order_acq_rel);
        }

        void on_io_op_finished() noexcept {
            if (glob.io.active_ops.fetch_sub(1, std::memory_order_acq_rel) == 1) {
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

    bool io_reactor::ensure_initialized() noexcept {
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
        return glob.io.active_ops.load(std::memory_order_acquire) != 0;
    }

    bool io_reactor::has_active_callbacks() noexcept {
        return glob.io.active_callbacks.load(std::memory_order_acquire) != 0;
    }

    bool io_reactor::has_ready_work() noexcept {
        if (auto lease = detail::acquire_backend(glob.io, false))
            return lease->has_ready_work();
        return false;
    }

    bool io_reactor::poll_all(int timeout_ms) {
        if (auto lease = detail::acquire_backend(glob.io, true))
            return lease->poll(timeout_ms);
        return false;
    }

    bool io_reactor::poll_for_cancel() noexcept {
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

    void io_reactor::wake_all() noexcept {
        if (auto lease = detail::acquire_backend(glob.io, false))
            lease->wake();
    }

    void io_reactor::shutdown(io_reactor_context& ctx) noexcept {
        ctx.stopped.store(true, std::memory_order_seq_cst);
        const uint32_t prev = ctx.lifecycle.fetch_or(io_reactor_context::stopping_bit, std::memory_order_seq_cst);
        if ((prev & io_reactor_context::stopping_bit) != 0) {
            wait_for_shutdown_drain();
            return;
        }
        if (tl_io_lease_depth > 0) {
            ctx.finalize_on_last_lease.store(true, std::memory_order_release);
            if ((ctx.lifecycle.load(std::memory_order_acquire) & ~io_reactor_context::stopping_bit) == 0)
                finalize_shutdown(ctx);
            return;
        }

        while ((ctx.lifecycle.load(std::memory_order_acquire) & ~io_reactor_context::stopping_bit) != 0) {
            if (io_backend* b = ctx.backend.load(std::memory_order_acquire))
                b->wake();
            const uint32_t cur = ctx.lifecycle.load(std::memory_order_acquire);
            if ((cur & ~io_reactor_context::stopping_bit) == 0)
                break;
            fast_task::native_futex_wait_until(
                &ctx.lifecycle,
                cur,
                fast_task::clock::now() + std::chrono::milliseconds(5)
            );
        }

        finalize_shutdown(ctx);
    }
}
