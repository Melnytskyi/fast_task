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

#include <fast_task/clock.hpp>
#include <fast_task/shared.hpp>

namespace fast_task::io {
    class io_request;
    using io_callback = void (*)(io_request* req, int32_t res, uint32_t flags);

    namespace detail {
        struct linux_io_access;
        struct linux_io_engine;
    }

    class FT_API_LOCAL io_request {
        friend struct detail::linux_io_access;

        static constexpr uint16_t in_flight_bit = 1u;
        static constexpr uint16_t waiter_bit = 2u;

        struct payload_storage {
            alignas(void*) alignas(uint64_t) unsigned char bytes[80];
        };

        io_callback callback;
        payload_storage payload_{};
        std::atomic<uint16_t> flight_state{0};
        std::atomic<bool> cancel_requested{false};
        uint8_t uring_flags_{0};
        uint32_t fd_epoch = 0;
        io_request* ring_prev_{nullptr};
        io_request* ring_next_{nullptr};
        std::atomic<detail::linux_io_engine*> owner_engine_{nullptr};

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
            return (flight_state.load(std::memory_order_acquire) & in_flight_bit) != 0;
        }

        bool is_accept() const noexcept;

        void mark_in_flight() noexcept {
            flight_state.fetch_or(in_flight_bit, std::memory_order_acq_rel);
        }

        void clear_in_flight() noexcept {
            mark_completed();
        }

        detail::linux_io_engine* owner_engine() const noexcept {
            return owner_engine_.load(std::memory_order_acquire);
        }

        void mark_completed() noexcept;
        void wait_completed() noexcept;
        bool wait_completed_until(fast_task::time_point deadline) noexcept;
    };

    // Fixed 120-byte internal layout budget (zero-allocation ABI contract):
    //   callback(8) + payload_(80) + flight_state(2) + cancel_requested(1) + uring_flags_(1)
    //   + fd_epoch(4, bit31 = valid epoll epoch) + ring_prev_/next_(16) + owner_engine_(8, bit0 = worker_uring tag).
    static_assert(alignof(io_request) >= 4, "io_request alignment too small for user_data tagging");
    static_assert(sizeof(io_request) == 120, "io_request size must remain 120 bytes");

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
    void post_read_batched(io_request* handle, int hFile, void* pBuffer, uint32_t nBuffer, uint64_t offset);
    void post_read_resubmit(io_request* handle, int hFile, void* pBuffer, uint32_t nBuffer, uint64_t offset);
    void post_write(io_request* handle, int hFile, const void* pBuffer, uint32_t nBuffer, uint64_t offset);
    void post_write_batched(io_request* handle, int hFile, const void* pBuffer, uint32_t nBuffer, uint64_t offset);
    void post_write_resubmit(io_request* handle, int hFile, const void* pBuffer, uint32_t nBuffer, uint64_t offset);
    void post_fsync(io_request* handle, int hFile, bool datasync = false);
    void post_readv(io_request* handle, int hSocket, struct iovec* iovs, uint32_t iovcnt, int32_t flags);
    void post_writev(io_request* handle, int hSocket, struct iovec* iovs, uint32_t iovcnt, int32_t flags);
    void post_poll_add(io_request* handle, int fd, short events);
    void post_cancel_handle(io_request* cancel_req, io_request* target);
    void post_cancel_handle_no_spawn(io_request* cancel_req, io_request* target);
    void cleanup_fd(int fd);
    void unregister_fixed_fd(int fd) noexcept;
}

#endif /* SRC_TASKS_IO_LINUX_IO */
