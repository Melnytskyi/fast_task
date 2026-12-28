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
        bool wait_completed_until(fast_task::time_point deadline) noexcept;
    };

    // Fixed 120-byte internal layout budget (zero-allocation ABI contract):
    //   callback(8) + payload_(80) + flight_state(2) + cancel_requested(1) + uring_flags_(1)
    //   + fd_epoch(4, bit31 = valid epoll epoch) + ring_prev_/next_(16) + owner_engine_(8, bit0 = worker_uring tag).
    static_assert(alignof(io_request) >= 4, "io_request alignment too small for user_data tagging");
    static_assert(sizeof(io_request) == 120, "io_request size must remain 120 bytes");

    enum class io_op : uint8_t {
        connect,
        fast_connect,
        accept,
        recv,
        send,
        readv,
        recvmsg,
        sendmsg,
        read,
        write,
        fsync,
        close,
        poll_add,
        sendfile,
        sendv_file,
    };

    enum class post_mode : uint8_t {
        normal,
        no_spawn,
        batched,
        resubmit,
    };

    struct FT_API_LOCAL io_op_desc {
        io_op op = io_op::read;
        post_mode mode = post_mode::normal;
        int fd = -1;
        void* buf = nullptr;
        const void* cbuf = nullptr;
        uint32_t len = 0;
        uint64_t offset = 0;
        int32_t flags = 0;
        const sockaddr* target_addr = nullptr;
        socklen_t target_len = 0;
        sockaddr* peer_addr = nullptr;
        socklen_t* peer_len = nullptr;
        msghdr* msg = nullptr;
        struct iovec* iovs = nullptr;
        int file_fd = -1;
        int pipe_rfd = -1;
        int pipe_wfd = -1;
        const void* postfix = nullptr;
        uint32_t postfix_len = 0;
        short events = 0;
    };

    void post_op(io_request* handle, const io_op_desc& desc);
    void post_cancel_handle(io_request* cancel_req, io_request* target, bool allow_spawn = true);
    void cleanup_fd(int fd);
    void unregister_fixed_fd(int fd) noexcept;
}

#endif /* SRC_TASKS_IO_LINUX_IO */
