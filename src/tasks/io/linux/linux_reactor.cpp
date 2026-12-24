// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include <cerrno>
#include <mutex>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>

#include <fast_task/internal/futex.hpp>
#include <tasks/io/linux/linux_state.hpp>

namespace fast_task::io {
    io_request::io_request(io_callback callback) noexcept
        : callback(callback) {
        new (payload_.bytes) detail::linux_request_data{};
    }

    bool io_request::is_accept() const noexcept {
        return detail::linux_io_access::data(this).opcode == detail::operations::accept;
    }

    namespace {
        void release_flight_waiter_bit(void* addr, size_t, bool has_remaining) noexcept {
            auto& st = *reinterpret_cast<std::atomic<uint16_t>*>(addr);
            if (has_remaining)
                st.fetch_or(2u, std::memory_order_release);
            else
                st.fetch_and(static_cast<uint16_t>(~2u), std::memory_order_release);
        }

        bool check_not_in_flight(void* addr, void*) noexcept {
            auto& st = *reinterpret_cast<std::atomic<uint16_t>*>(addr);
            uint16_t cur = st.load(std::memory_order_acquire);
            for (;;) {
                if ((cur & 1u) == 0)
                    return true;
                if ((cur & 2u) != 0)
                    return false;
                if (st.compare_exchange_weak(
                        cur,
                        static_cast<uint16_t>(cur | 2u),
                        std::memory_order_acq_rel,
                        std::memory_order_acquire
                    ))
                    return false;
            }
        }
    }

    void io_request::mark_completed() noexcept {
        const uint16_t prev = flight_state.fetch_and(static_cast<uint16_t>(~in_flight_bit), std::memory_order_acq_rel);
        if ((prev & waiter_bit) != 0)
            fast_task::futex::wake_on_address(&flight_state, &release_flight_waiter_bit, SIZE_MAX);
    }

    void io_request::wait_completed() noexcept {
        while (is_in_flight())
            fast_task::futex::wait_on_address(&flight_state, &check_not_in_flight, nullptr);
    }

    bool io_request::wait_completed_until(fast_task::time_point deadline) noexcept {
        if (!is_in_flight())
            return true;
        fast_task::futex::wait_on_address_until(&flight_state, &check_not_in_flight, deadline, nullptr);
        return !is_in_flight();
    }

    namespace detail {
        namespace {
            struct failed_reactor_state final : linux_io_backend {
                explicit failed_reactor_state(int err) noexcept {
                    init_error = err ? err : ENOSYS;
                }

                bool has_ready_work() noexcept override {
                    return false;
                }

                bool poll(int) override {
                    return false;
                }

                void wake() noexcept override {}

                [[noreturn]] void submit(io_request*, bool, bool) override {
                    throw std::system_error(init_error, std::generic_category(), "native IO backend is not initialized");
                }
            };

            void submit_request(io_request* handle, bool allow_spawn = true, bool is_resubmit = false) {
                auto lease = acquire_backend(reactor_context(), true);
                if (!lease) {
                    throw std::system_error(ECANCELED, std::generic_category(), "native IO backend is shut down");
                }
                static_cast<linux_io_backend*>(lease.get())->submit(handle, allow_spawn, is_resubmit);
            }
        }

        void wake_eventfd(int fd) noexcept {
            if (fd < 0)
                return;
            uint64_t val = 1;
            ssize_t r = ::write(fd, &val, sizeof(val));
            (void)r;
        }

        void drain_eventfd(int fd) noexcept {
            if (fd < 0)
                return;
            uint64_t val = 0;
            ssize_t r = ::read(fd, &val, sizeof(val));
            (void)r;
        }

        int32_t fallback_append_write(linux_io_backend& st, int fd, const void* buf, uint32_t len) noexcept {
            std::lock_guard<std::mutex> alk(st.file_append_mtx);
            struct stat sbuf{};
            ssize_t n;
            if (::fstat(fd, &sbuf) == 0 && S_ISREG(sbuf.st_mode)) {
                do {
                    n = ::pwrite(fd, buf, len, sbuf.st_size);
                } while (n < 0 && errno == EINTR);
            } else {
                do {
                    n = ::write(fd, buf, len);
                } while (n < 0 && errno == EINTR);
            }
            return (n >= 0) ? static_cast<int32_t>(n) : -errno;
        }

        io_backend* create_platform_reactor() {
            const int wakeup_fd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
            int uring_err = 0;
            int epoll_err = 0;

#if FT_ENABLE_IO_URING
            if (linux_io_backend* uring_st = try_create_uring_reactor(wakeup_fd, uring_err))
                return uring_st;
#endif
            if (linux_io_backend* epoll_st = create_epoll_reactor(wakeup_fd, epoll_err))
                return epoll_st;

            if (wakeup_fd >= 0)
                ::close(wakeup_fd);
            return new failed_reactor_state(epoll_err ? epoll_err : uring_err);
        }
    }

    void post_connect(io_request* handle, int hSocket, const sockaddr* pAddr, socklen_t addrLen) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::connect;
        req.fd = hSocket;
        req.addr_target.addr = pAddr;
        req.addr_target.len = addrLen;
        detail::submit_request(handle);
    }

    void post_fast_connect(io_request* handle, int hSocket, const sockaddr* pAddr, socklen_t addrLen, void* buffer, uint32_t buffer_len) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::fast_connect;
        req.fd = hSocket;
        req.addr_target.addr = pAddr;
        req.addr_target.len = addrLen;
        req.b.buf = buffer;
        req.b.len = buffer_len;
        detail::submit_request(handle);
    }

    void post_recv(io_request* handle, int hSocket, void* pBuffer, uint32_t nBuffer, int32_t flags) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::recv;
        req.fd = hSocket;
        req.b.buf = pBuffer;
        req.b.len = nBuffer;
        req.flags = flags;
        req.addr_recv.addr = nullptr;
        req.addr_recv.len = nullptr;
        detail::submit_request(handle);
    }

    void post_send(io_request* handle, int hSocket, const void* pBuffer, uint32_t nBuffer, int32_t flags) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::send;
        req.fd = hSocket;
        req.b.buf = pBuffer;
        req.b.len = nBuffer;
        req.flags = flags;
        detail::submit_request(handle);
    }

    void post_close(io_request* handle, int hFile) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::close;
        req.fd = hFile;
        detail::submit_request(handle);
    }

    void post_close_no_spawn(io_request* handle, int hFile) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::close;
        req.fd = hFile;
        detail::submit_request(handle, /*allow_spawn=*/false);
    }

    void post_accept(io_request* handle, int hSocket, sockaddr* pAddr, socklen_t* pAddrLen, int32_t flags) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::accept;
        req.fd = hSocket;
        req.addr_recv.addr = pAddr;
        req.addr_recv.len = pAddrLen;
        req.flags = flags;
        detail::submit_request(handle);
    }

    void post_recvmsg(io_request* handle, int hSocket, msghdr* pMsg, int32_t flags) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::recvmsg;
        req.fd = hSocket;
        req.pMsg = pMsg;
        req.flags = flags;
        detail::submit_request(handle);
    }

    void post_sendmsg(io_request* handle, int hSocket, const msghdr* pMsg, int32_t flags) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::sendmsg;
        req.fd = hSocket;
        req.pMsg = const_cast<msghdr*>(pMsg);
        req.flags = flags;
        detail::submit_request(handle);
    }

    void post_sendfile(io_request* handle, int hSocket, int file_fd, int pipe_rfd, int pipe_wfd, uint32_t data_len, uint64_t offset) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::sendfile;
        req.fd = hSocket;
        req.offset = offset;
        req.splice_fds.file_fd = file_fd;
        req.splice_fds.pipe_rfd = pipe_rfd;
        req.splice_fds.pipe_wfd = pipe_wfd;
        req.splice_fds.len = data_len;
        req.send_file_v.prefix = nullptr;
        req.send_file_v.prefix_len = 0;
        req.send_file_v.pipe_buffered = 0;
        req.send_file_v.postfix = nullptr;
        req.send_file_v.postfix_len = 0;
        req.send_file_v.splice_stage = static_cast<uint8_t>(detail::splice_stage_t::file_to_pipe);
        req.splice_total = 0;
        req.splice_last_chunk = 0;
        req.linked_error = 0;
        detail::submit_request(handle);
    }

    void post_sendv_file(io_request* handle, int hSocket, int file_fd, int pipe_rfd, int pipe_wfd, uint32_t data_len, uint64_t offset, const void* prefix, uint32_t prefix_len, const void* postfix, uint32_t postfix_len) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::sendv_file;
        req.fd = hSocket;
        req.offset = offset;
        req.splice_fds.file_fd = file_fd;
        req.splice_fds.pipe_rfd = pipe_rfd;
        req.splice_fds.pipe_wfd = pipe_wfd;
        req.splice_fds.len = data_len;
        req.send_file_v.prefix = prefix;
        req.send_file_v.prefix_len = prefix_len;
        req.send_file_v.pipe_buffered = 0;
        req.send_file_v.postfix = postfix;
        req.send_file_v.postfix_len = postfix_len;
        if (prefix_len > 0)
            req.send_file_v.splice_stage = static_cast<uint8_t>(detail::splice_stage_t::prefix);
        else if (data_len > 0)
            req.send_file_v.splice_stage = static_cast<uint8_t>(detail::splice_stage_t::file_to_pipe);
        else if (postfix_len > 0)
            req.send_file_v.splice_stage = static_cast<uint8_t>(detail::splice_stage_t::postfix);
        else
            req.send_file_v.splice_stage = static_cast<uint8_t>(detail::splice_stage_t::file_to_pipe);
        req.splice_total = 0;
        req.splice_last_chunk = 0;
        req.linked_error = 0;
        detail::submit_request(handle);
    }

    void post_read(io_request* handle, int hFile, void* pBuffer, uint32_t nBuffer, uint64_t offset) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::read;
        req.fd = hFile;
        req.b.buf = pBuffer;
        req.b.len = nBuffer;
        req.offset = offset;
        detail::submit_request(handle);
    }

    void post_read_resubmit(io_request* handle, int hFile, void* pBuffer, uint32_t nBuffer, uint64_t offset) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::read;
        req.fd = hFile;
        req.b.buf = pBuffer;
        req.b.len = nBuffer;
        req.offset = offset;
        detail::submit_request(handle, /*allow_spawn=*/true, /*is_resubmit=*/true);
    }

    void post_write(io_request* handle, int hFile, const void* pBuffer, uint32_t nBuffer, uint64_t offset) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::write;
        req.fd = hFile;
        req.b.buf = pBuffer;
        req.b.len = nBuffer;
        req.offset = offset;
        detail::submit_request(handle);
    }

    void post_write_resubmit(io_request* handle, int hFile, const void* pBuffer, uint32_t nBuffer, uint64_t offset) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::write;
        req.fd = hFile;
        req.b.buf = pBuffer;
        req.b.len = nBuffer;
        req.offset = offset;
        detail::submit_request(handle, /*allow_spawn=*/true, /*is_resubmit=*/true);
    }

    void post_fsync(io_request* handle, int hFile, bool datasync) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::fsync;
        req.fd = hFile;
        req.flags = datasync ? 1 : 0;
        detail::submit_request(handle);
    }

    void post_readv(io_request* handle, int hSocket, struct iovec* iovs, uint32_t iovcnt, int32_t flags) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::readv;
        req.fd = hSocket;
        req.offset = 0;
        req.vector.iovs = iovs;
        req.vector.iovcnt = iovcnt;
        req.flags = flags;
        detail::submit_request(handle);
    }

    void post_writev(io_request* handle, int hSocket, struct iovec* iovs, uint32_t iovcnt, int32_t flags) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::writev;
        req.fd = hSocket;
        req.offset = 0;
        req.vector.iovs = iovs;
        req.vector.iovcnt = iovcnt;
        req.flags = flags;
        detail::submit_request(handle);
    }

    void post_poll_add(io_request* handle, int fd, short events) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::poll_add;
        req.fd = fd;
        req.mask = events;
        detail::submit_request(handle);
    }

    void post_cancel_handle(io_request* cancel_req, io_request* target) {
        if (target)
            detail::linux_io_access::cancel_requested(target).store(true, std::memory_order_release);
        auto& req = detail::linux_io_access::data(cancel_req);
        req.opcode = detail::operations::async_cancel;
        req.cancel_target = target;
        detail::submit_request(cancel_req);
    }

    void post_cancel_handle_no_spawn(io_request* cancel_req, io_request* target) {
        if (target)
            detail::linux_io_access::cancel_requested(target).store(true, std::memory_order_release);
        auto& req = detail::linux_io_access::data(cancel_req);
        req.opcode = detail::operations::async_cancel;
        req.cancel_target = target;
        detail::submit_request(cancel_req, /*allow_spawn=*/false);
    }

    void cleanup_fd(int fd) {
        if (fd < 0)
            return;
        if (auto lease = detail::acquire_backend(detail::reactor_context(), false))
            static_cast<detail::linux_io_backend*>(lease.get())->cleanup_fd(fd);
    }
}

#endif /* !_WIN32 */
