// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_TASKS_IO_LINUX_IO
#define SRC_TASKS_IO_LINUX_IO

#include <atomic>
#include <cstdint>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>

#include <fast_task/shared.hpp>

namespace fast_task::io {
    class io_request;
    using io_callback = void (*)(io_request* req, int32_t res, uint32_t flags);

    namespace detail {
        struct linux_io_access;
    }

    class FT_API_LOCAL io_request {
        friend struct detail::linux_io_access;

        struct payload_storage {
            alignas(void*) alignas(uint64_t) unsigned char bytes[80];
        };

        io_callback callback;
        payload_storage payload_{};
        std::atomic<bool> io_in_flight{false};
        std::atomic<bool> cancel_requested{false};
        uint32_t fd_epoch = 0;

    public:
        explicit io_request(io_callback callback) noexcept;
        io_request() = delete;
        io_request(const io_request&) = delete;
        io_request(io_request&&) = delete;
        io_request& operator=(const io_request&) = delete;
        io_request& operator=(io_request&&) = delete;

        bool is_cancel_requested() const noexcept {
            return cancel_requested.load(std::memory_order_acquire);
        }

        void request_cancel() noexcept {
            cancel_requested.store(true, std::memory_order_release);
        }

        bool is_in_flight() const noexcept {
            return io_in_flight.load(std::memory_order_acquire);
        }

        bool is_accept() const noexcept;

        void mark_completed() noexcept {
            io_in_flight.store(false, std::memory_order_release);
        }
    };

    static_assert(alignof(io_request) >= 4, "io_request alignment too small for user_data tagging");
    static_assert(sizeof(io_request) == 96, "io_request size must remain 96 bytes");

    void post_connect(io_request* handle, int hSocket, const sockaddr* pAddr, socklen_t addrLen);
    void post_fast_connect(io_request* handle, int hSocket, const sockaddr* pAddr, socklen_t addrLen, void* buffer, uint32_t buffer_len);
    void post_recv(io_request* handle, int hSocket, void* pBuffer, uint32_t nBuffer, int32_t flags);
    void post_send(io_request* handle, int hSocket, const void* pBuffer, uint32_t nBuffer, int32_t flags);
    void post_close(io_request* handle, int hFile);
    void post_close_no_spawn(io_request* handle, int hFile);
    void post_accept(io_request* handle, int hSocket, sockaddr* pAddr, socklen_t* pAddrLen, int32_t flags);
    void post_recvmsg(io_request* handle, int hSocket, msghdr* pMsg, int32_t flags);
    void post_sendmsg(io_request* handle, int hSocket, const msghdr* pMsg, int32_t flags);
    void post_sendfile(io_request* handle, int hSocket, int file_fd, int pipe_rfd, int pipe_wfd, uint32_t data_len, uint64_t offset);
    void post_sendv_file(io_request* handle, int hSocket, int file_fd, int pipe_rfd, int pipe_wfd, uint32_t data_len, uint64_t offset, const void* prefix, uint32_t prefix_len, const void* postfix, uint32_t postfix_len);
    void post_read(io_request* handle, int hFile, void* pBuffer, uint32_t nBuffer, uint64_t offset);
    void post_read_resubmit(io_request* handle, int hFile, void* pBuffer, uint32_t nBuffer, uint64_t offset);
    void post_write(io_request* handle, int hFile, const void* pBuffer, uint32_t nBuffer, uint64_t offset);
    void post_write_resubmit(io_request* handle, int hFile, const void* pBuffer, uint32_t nBuffer, uint64_t offset);
    void post_readv(io_request* handle, int hSocket, struct iovec* iovs, uint32_t iovcnt, int32_t flags);
    void post_writev(io_request* handle, int hSocket, struct iovec* iovs, uint32_t iovcnt, int32_t flags);
    void post_poll_add(io_request* handle, int fd, short events);
    void post_cancel_handle(io_request* cancel_req, io_request* target);
    void post_cancel_handle_no_spawn(io_request* cancel_req, io_request* target);
    bool await_cancel_fd(int fd);
    bool await_cancel_fd_all(int fd);
    void cleanup_fd(int fd);
}

#endif /* SRC_TASKS_IO_LINUX_IO */
