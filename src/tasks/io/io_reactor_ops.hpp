// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_TASKS_IO_IO_REACTOR_OPS
#define SRC_TASKS_IO_IO_REACTOR_OPS

#include <fast_task/interrupt.hpp>
#include <tasks/io/io_reactor.hpp>

namespace fast_task::io {
    struct FT_API_LOCAL io_backend {
        virtual ~io_backend() = default;
        virtual bool has_ready_work() noexcept = 0;
        virtual bool poll(int timeout_ms) = 0;
        virtual bool poll_one_for_cancel() noexcept { return false; }
        virtual int pollable_fd() const noexcept { return -1; }
        virtual void wake() noexcept = 0;
        virtual void on_dedicated_poller_start() noexcept {}
        virtual void on_dedicated_poller_stop() noexcept {}
        virtual void shutdown_drain() noexcept {}
    };

    namespace detail {
        struct FT_API_LOCAL backend_lease {
            io_reactor_context* ctx = nullptr;
            io_backend* ptr = nullptr;

            backend_lease() noexcept = default;
            backend_lease(io_reactor_context* c, io_backend* b) noexcept;
            backend_lease(const backend_lease&) = delete;
            backend_lease& operator=(const backend_lease&) = delete;
            backend_lease(backend_lease&& other) noexcept;
            backend_lease& operator=(backend_lease&& other) noexcept;
            ~backend_lease();

            void release() noexcept;

            explicit operator bool() const noexcept {
                return ptr != nullptr;
            }

            io_backend* get() const noexcept {
                return ptr;
            }

            io_backend* operator->() const noexcept {
                return ptr;
            }
        };

        struct FT_API_LOCAL op_finish_guard {
            bool active = true;

            op_finish_guard() noexcept = default;
            op_finish_guard(const op_finish_guard&) = delete;
            op_finish_guard& operator=(const op_finish_guard&) = delete;

            ~op_finish_guard() noexcept {
                if (active)
                    on_io_op_finished();
            }

            void release() noexcept {
                active = false;
            }
        };

        struct FT_API_LOCAL completing_request_guard {
            interrupt_unsafe_region ir;
            const void* prev = nullptr;

            explicit completing_request_guard(const void* req) noexcept;
            completing_request_guard(const completing_request_guard&) = delete;
            completing_request_guard& operator=(const completing_request_guard&) = delete;
            ~completing_request_guard() noexcept;
        };

        struct FT_API_LOCAL completing_batch_guard {
            interrupt_unsafe_region ir;
            const void* prev = nullptr;
            bool tier1_local = false;

            explicit completing_batch_guard(bool is_tier1_local = false) noexcept;
            completing_batch_guard(const completing_batch_guard&) = delete;
            completing_batch_guard& operator=(const completing_batch_guard&) = delete;
            ~completing_batch_guard() noexcept;

            void set_request(const void* req) noexcept;
        };

        io_backend* create_platform_reactor();
        backend_lease acquire_backend(io_reactor_context& ctx, bool create_if_missing);
        io_reactor_context& reactor_context() noexcept;
    }
}

#endif /* SRC_TASKS_IO_IO_REACTOR_OPS */
