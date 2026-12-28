// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_TASKS_IO_WIN_IO
#define SRC_TASKS_IO_WIN_IO

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <type_traits>
#ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
    #define NOMINMAX
#endif
#include <Windows.h>

#include <fast_task/shared.hpp>
#include <tasks/io/io_reactor.hpp>

namespace fast_task::io {
    class io_request;
    using io_callback = void (*)(void* data, io_request* overlapped, unsigned long dwBytesTransferred);

    class FT_API_LOCAL io_request {
    public:
        OVERLAPPED overlapped;
        io_callback callback;

        explicit io_request(io_callback callback) noexcept
            : callback(callback) {
            SecureZeroMemory(&overlapped, sizeof(OVERLAPPED));
        }

        ~io_request() = default;

        io_request() = delete;
        io_request(const io_request&) = delete;
        io_request(io_request&&) = delete;
        io_request& operator=(const io_request&) = delete;
        io_request& operator=(io_request&&) = delete;
    };

    static_assert(std::is_standard_layout_v<io_request>, "io_request must be standard-layout");
    static_assert(offsetof(io_request, overlapped) == 0, "OVERLAPPED must be at offset 0 of io_request");
    static_assert(sizeof(io_request) == sizeof(OVERLAPPED) + sizeof(io_callback), "io_request must contain only OVERLAPPED and io_callback");

    void on_win_op_started() noexcept;

    inline void on_win_op_finished() noexcept {
        detail::on_io_op_finished();
    }

    struct iocp_options {
        uint32_t concurrency_hint = 0;
        uint16_t dequeue_batch_size = 64;
        bool skip_completion_port_on_sync_success = true;
        uint32_t shutdown_drain_timeout_ms = 2000;
    };

    namespace detail {
        io_backend* create_iocp_reactor(const iocp_options& opts);
    }

    bool iocp_skip_completion_on_sync_success() noexcept;
    bool register_handle(HANDLE hFile, void* data);
    bool ensure_handle_registered(HANDLE hFile, void* data, uint64_t& handle_epoch) noexcept;
    void unregister_handle(HANDLE hFile) noexcept;
    bool post_work(io_request* overlapped, size_t completion_key, DWORD dwBytesTransferred = 0);
}

#endif /* SRC_TASKS_IO_WIN_IO */
