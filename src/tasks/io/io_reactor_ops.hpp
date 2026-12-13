// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_TASKS_IO_IO_REACTOR_OPS
#define SRC_TASKS_IO_IO_REACTOR_OPS

#include <tasks/io/io_reactor.hpp>

namespace fast_task::io {
    struct FT_API_LOCAL io_backend {
        virtual ~io_backend() = default;
        virtual bool has_ready_work() noexcept = 0;
        virtual bool poll(int timeout_ms) = 0;
        virtual void wake() noexcept = 0;
    };

    namespace detail {
        io_backend* create_platform_reactor();
        io_backend* ensure_reactor(io_reactor_context& ctx);
        io_reactor_context& reactor_context() noexcept;
    }
}

#endif /* SRC_TASKS_IO_IO_REACTOR_OPS */
