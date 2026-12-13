// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <tasks/core/runtime/runtime.hpp>
#include <tasks/io/io_reactor.hpp>
#include <tasks/io/io_reactor_ops.hpp>

namespace fast_task::io {
    namespace detail {
        io_reactor_context& reactor_context() noexcept {
            return glob.io;
        }

        io_backend* ensure_reactor(io_reactor_context& ctx) {
            if (ctx.stopped.load(std::memory_order_acquire))
                return nullptr;

            if (io_backend* b = ctx.backend.load(std::memory_order_acquire))
                return b;

            std::call_once(ctx.init_once, [&]() {
                if (ctx.stopped.load(std::memory_order_acquire))
                    return;
                if (io_backend* created = create_platform_reactor())
                    ctx.backend.store(created, std::memory_order_release);
            });

            if (ctx.stopped.load(std::memory_order_acquire))
                return nullptr;
            return ctx.backend.load(std::memory_order_acquire);
        }

        void on_io_op_started() noexcept {
            glob.io.active_ops.fetch_add(1, std::memory_order_acq_rel);
        }

        void on_io_op_finished() noexcept {
            glob.io.active_ops.fetch_sub(1, std::memory_order_release);
        }
    }

    bool io_reactor::has_active_or_pending_io() noexcept {
        if (glob.io.stopped.load(std::memory_order_acquire))
            return false;
        return glob.io.active_ops.load(std::memory_order_acquire) != 0;
    }

    bool io_reactor::has_ready_work() noexcept {
        auto& ctx = glob.io;
        if (ctx.stopped.load(std::memory_order_acquire))
            return false;
        io_backend* b = ctx.backend.load(std::memory_order_acquire);
        return b ? b->has_ready_work() : false;
    }

    bool io_reactor::poll_all(int timeout_ms) {
        io_backend* b = detail::ensure_reactor(glob.io);
        return b ? b->poll(timeout_ms) : false;
    }

    void io_reactor::wake_all() noexcept {
        auto& ctx = glob.io;
        if (ctx.stopped.load(std::memory_order_acquire))
            return;
        if (io_backend* b = ctx.backend.load(std::memory_order_acquire))
            b->wake();
    }

    void io_reactor::shutdown(io_reactor_context& ctx) noexcept {
        ctx.stopped.store(true, std::memory_order_seq_cst);
        io_backend* b = ctx.backend.exchange(nullptr, std::memory_order_acq_rel);
        delete b;
    }
}
