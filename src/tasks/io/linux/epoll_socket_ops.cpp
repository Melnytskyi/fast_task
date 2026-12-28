// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include <algorithm>
#include <cerrno>
#include <climits>
#include <csignal>
#include <fcntl.h>
#include <poll.h>
#include <sys/epoll.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <tasks/io/linux/linux_state.hpp>

namespace fast_task::io::detail {
    namespace {
        constexpr uint32_t MAX_SPLICE_CHUNK = 65536u;

        inline int32_t saturate_splice_total(uint64_t total) noexcept {
            return total > static_cast<uint64_t>(INT32_MAX) ? INT32_MAX : static_cast<int32_t>(total);
        }

        struct sigpipe_guard {
            sigset_t old_mask{};
            sigset_t pipe_mask{};
            bool blocked_here = false;
            bool saw_epipe = false;

            sigpipe_guard() noexcept {
                sigemptyset(&pipe_mask);
                sigaddset(&pipe_mask, SIGPIPE);
                if (::pthread_sigmask(SIG_BLOCK, &pipe_mask, &old_mask) == 0)
                    blocked_here = (sigismember(&old_mask, SIGPIPE) == 0);
            }

            void mark_epipe() noexcept {
                saw_epipe = true;
            }

            ~sigpipe_guard() noexcept {
                if (!blocked_here)
                    return;
                const int saved_errno = errno;
                if (saw_epipe) {
                    struct timespec ts{0, 0};
                    int rc;
                    do {
                        rc = ::sigtimedwait(&pipe_mask, nullptr, &ts);
                    } while (rc < 0 && errno == EINTR);
                }
                ::pthread_sigmask(SIG_SETMASK, &old_mask, nullptr);
                errno = saved_errno;
            }

            sigpipe_guard(const sigpipe_guard&) = delete;
            sigpipe_guard& operator=(const sigpipe_guard&) = delete;
        };
    }

    uint32_t poll_mask_to_epoll(short mask) noexcept {
        uint32_t ev = 0;
        if (mask & POLLIN)
            ev |= EPOLLIN;
        if (mask & POLLOUT)
            ev |= EPOLLOUT;
        if (mask & POLLPRI)
            ev |= EPOLLPRI;
        if (mask & POLLRDHUP)
            ev |= EPOLLRDHUP;
        return ev;
    }

    int32_t epoll_to_poll_mask(uint32_t ev) noexcept {
        int32_t res = 0;
        if (ev & EPOLLIN)
            res |= POLLIN;
        if (ev & EPOLLOUT)
            res |= POLLOUT;
        if (ev & EPOLLPRI)
            res |= POLLPRI;
        if (ev & EPOLLRDHUP)
            res |= POLLRDHUP;
        if (ev & EPOLLERR)
            res |= POLLERR;
        if (ev & EPOLLHUP)
            res |= POLLHUP;
        return res;
    }

    namespace {
        template <typename Fn>
        op_status exec_nonblock_io(int fd, op_status wait_status, int32_t& out_res, Fn&& fn) {
            if (fd < 0) {
                out_res = -EBADF;
                return op_status::done;
            }
            for (;;) {
                const ssize_t n = fn();
                if (n >= 0) {
                    out_res = static_cast<int32_t>(n);
                    return op_status::done;
                }
                const int err = errno;
                if (err == EINTR)
                    continue;
                if (err == EAGAIN || err == EWOULDBLOCK)
                    return wait_status;
                out_res = -err;
                return op_status::done;
            }
        }

        op_status finish_connect_so_error(int fd, int32_t& out_res) noexcept {
            int err = 0;
            socklen_t len = sizeof(err);
            if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) < 0)
                err = errno;
            out_res = (err == 0) ? 0 : -err;
            return op_status::done;
        }

        op_status exec_connect_op(linux_request_data& req, int32_t& out_res) noexcept {
            if (req.fd < 0) {
                out_res = -EBADF;
                return op_status::done;
            }
            if (req.linked_error != 0)
                return finish_connect_so_error(req.fd, out_res);
            if (::connect(req.fd, req.addr_target.addr, req.addr_target.len) == 0) {
                out_res = 0;
                return op_status::done;
            }
            const int err = errno;
            if (err == EINPROGRESS || err == EALREADY || err == EINTR) {
                req.linked_error = 1;
                return op_status::wait_write;
            }
            out_res = -err;
            return op_status::done;
        }

        op_status exec_fast_connect_op(linux_request_data& req, int32_t& out_res) {
            if (req.fd < 0) {
                out_res = -EBADF;
                return op_status::done;
            }
            if (req.linked_error == 0) {
                const op_status st = exec_connect_op(req, out_res);
                if (st != op_status::done || out_res != 0)
                    return st;
                req.linked_error = 2;
            } else if (req.linked_error == 1) {
                (void)finish_connect_so_error(req.fd, out_res);
                if (out_res != 0)
                    return op_status::done;
                req.linked_error = 2;
            }
            if (!req.b.buf || req.b.len == 0) {
                out_res = 0;
                return op_status::done;
            }
            for (;;) {
                const ssize_t n = ::send(req.fd, req.b.buf, req.b.len, req.flags | MSG_NOSIGNAL | MSG_DONTWAIT);
                if (n >= 0) {
                    out_res = static_cast<int32_t>(n);
                    return op_status::done;
                }
                const int err = errno;
                if (err == EINTR)
                    continue;
                if (err == EINPROGRESS || err == EALREADY) {
                    // TCP_FASTOPEN_CONNECT defers the SYN to the first send(); without a cached
                    // TFO cookie the kernel starts the 3-way handshake and returns EINPROGRESS.
                    req.linked_error = 1;
                    return op_status::wait_write;
                }
                if (err == EAGAIN || err == EWOULDBLOCK)
                    return op_status::wait_write;
                out_res = -err;
                return op_status::done;
            }
        }

        op_status send_all_nonblock(int fd, const void*& ptr, uint32_t& len, uint64_t& total, int32_t& out_res) noexcept {
            while (len > 0) {
                const ssize_t n = ::send(fd, ptr, len, MSG_NOSIGNAL | MSG_DONTWAIT);
                if (n > 0) {
                    ptr = static_cast<const uint8_t*>(ptr) + n;
                    len -= static_cast<uint32_t>(n);
                    total += static_cast<uint64_t>(n);
                } else if (n == 0) {
                    break;
                } else {
                    const int err = errno;
                    if (err == EINTR)
                        continue;
                    if (err == EAGAIN || err == EWOULDBLOCK)
                        return op_status::wait_write;
                    out_res = -err;
                    return op_status::done;
                }
            }
            return op_status::wait_poll; // sentinel: buffer fully drained
        }

        op_status sendfile_pread_fallback(linux_request_data& req, size_t chunk, int32_t& out_res) noexcept {
            char tmp_buf[16384];
            const size_t to_read = std::min<size_t>(chunk, sizeof(tmp_buf));
            ssize_t r;
            do {
                r = ::pread(req.splice_fds.file_fd, tmp_buf, to_read, static_cast<off_t>(req.offset));
            } while (r < 0 && errno == EINTR);
            if (r == 0) {
                req.splice_fds.len = 0;
                return op_status::wait_poll;
            }
            if (r < 0) {
                out_res = -errno;
                return op_status::done;
            }
            size_t off_in_buf = 0;
            while (off_in_buf < static_cast<size_t>(r)) {
                const ssize_t sn = ::send(req.fd, tmp_buf + off_in_buf, static_cast<size_t>(r) - off_in_buf, MSG_NOSIGNAL | MSG_DONTWAIT);
                if (sn > 0) {
                    off_in_buf += static_cast<size_t>(sn);
                    req.offset += static_cast<uint64_t>(sn);
                    req.splice_total += static_cast<uint32_t>(sn);
                    if (req.splice_fds.len != UINT32_MAX) {
                        req.splice_fds.len = (req.splice_fds.len > static_cast<uint32_t>(sn))
                                                 ? (req.splice_fds.len - static_cast<uint32_t>(sn))
                                                 : 0;
                    }
                } else if (sn < 0 && errno == EINTR) {
                    continue;
                } else if (sn < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    return op_status::wait_write;
                } else {
                    out_res = sn < 0 ? -errno : -EPIPE;
                    return op_status::done;
                }
            }
            return op_status::wait_poll;
        }

        op_status exec_sendfile_op(linux_request_data& req, int32_t& out_res) noexcept {
            const int fd = req.fd;
            if (fd < 0) {
                out_res = -EBADF;
                return op_status::done;
            }
            if (req.opcode == operations::sendv_file && req.send_file_v.prefix_len > 0) {
                const op_status ps = send_all_nonblock(fd, req.send_file_v.prefix, req.send_file_v.prefix_len, req.splice_total, out_res);
                if (ps != op_status::wait_poll)
                    return ps;
            }
            // If this request migrated from io_uring mid-splice with bytes buffered in the pipe,
            // drain the pipe into the socket before reading further from file_fd (A-03).
            if (req.send_file_v.pipe_buffered > 0 && req.splice_fds.pipe_rfd >= 0) {
                sigpipe_guard sp_guard;
                while (req.send_file_v.pipe_buffered > 0) {
                    const ssize_t n = ::splice(req.splice_fds.pipe_rfd, nullptr, fd, nullptr, req.send_file_v.pipe_buffered, SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
                    if (n > 0) {
                        const uint32_t drained = std::min(static_cast<uint32_t>(n), req.send_file_v.pipe_buffered);
                        req.send_file_v.pipe_buffered -= drained;
                        req.splice_total += drained;
                    } else if (n == 0) {
                        out_res = -EPIPE;
                        return op_status::done;
                    } else {
                        const int err = errno;
                        if (err == EPIPE)
                            sp_guard.mark_epipe();
                        if (err == EINTR)
                            continue;
                        if (err == EAGAIN || err == EWOULDBLOCK)
                            return op_status::wait_write;
                        out_res = -err;
                        return op_status::done;
                    }
                }
            }
            if (req.opcode != operations::sendv_file_postfix) {
                int chunks = 0;
                sigpipe_guard sp_guard;
                while (req.splice_fds.len > 0 && chunks < 4) {
                    ++chunks;
                    off_t off = static_cast<off_t>(req.offset);
                    const size_t chunk = (req.splice_fds.len == UINT32_MAX)
                                             ? MAX_SPLICE_CHUNK
                                             : std::min<size_t>(req.splice_fds.len, MAX_SPLICE_CHUNK);
                    const ssize_t n = ::sendfile(fd, req.splice_fds.file_fd, &off, chunk);
                    if (n > 0) {
                        req.offset = static_cast<uint64_t>(off);
                        req.splice_total += static_cast<uint64_t>(n);
                        if (req.splice_fds.len != UINT32_MAX) {
                            req.splice_fds.len = (req.splice_fds.len > static_cast<uint32_t>(n))
                                                     ? (req.splice_fds.len - static_cast<uint32_t>(n))
                                                     : 0;
                        }
                    } else if (n == 0) {
                        req.splice_fds.len = 0;
                        break;
                    } else {
                        const int err = errno;
                        if (err == EPIPE)
                            sp_guard.mark_epipe();
                        if (err == EINTR) {
                            --chunks;
                            continue;
                        }
                        if (err == EAGAIN || err == EWOULDBLOCK)
                            return op_status::wait_write;
                        if (err == EINVAL || err == ENOSYS) {
                            const op_status fb = sendfile_pread_fallback(req, chunk, out_res);
                            if (fb != op_status::wait_poll)
                                return fb;
                        } else {
                            out_res = -err;
                            return op_status::done;
                        }
                    }
                }
                if (req.splice_fds.len > 0)
                    return op_status::wait_write;
            }
            if ((req.opcode == operations::sendv_file || req.opcode == operations::sendv_file_postfix) &&
                req.send_file_v.postfix_len > 0) {
                req.opcode = operations::sendv_file_postfix;
                const op_status ps = send_all_nonblock(fd, req.send_file_v.postfix, req.send_file_v.postfix_len, req.splice_total, out_res);
                if (ps != op_status::wait_poll)
                    return ps;
            }
            out_res = saturate_splice_total(req.splice_total);
            return op_status::done;
        }
    }

    op_status try_execute_socket_op(io_request* h, int32_t& out_res, uint32_t& out_poll_mask) {
        out_res = 0;
        out_poll_mask = 0;
        if (linux_io_access::cancel_requested(h).load(std::memory_order_acquire)) {
            out_res = -ECANCELED;
            return op_status::done;
        }

        auto& req = linux_io_access::data(h);
        const int fd = req.fd;
        switch (req.opcode) {
        case operations::nop:
            return op_status::done;

        case operations::connect:
            return exec_connect_op(req, out_res);

        case operations::fast_connect:
            return exec_fast_connect_op(req, out_res);

        case operations::recv:
            return exec_nonblock_io(fd, op_status::wait_read, out_res, [&] {
                return ::recv(fd, const_cast<void*>(req.b.buf), req.b.len, req.flags | MSG_DONTWAIT);
            });

        case operations::send:
            return exec_nonblock_io(fd, op_status::wait_write, out_res, [&] {
                return ::send(fd, req.b.buf, req.b.len, req.flags | MSG_NOSIGNAL | MSG_DONTWAIT);
            });

        case operations::readv: {
            struct msghdr msg{};
            msg.msg_iov = req.vector.iovs;
            msg.msg_iovlen = req.vector.iovcnt;
            return exec_nonblock_io(fd, op_status::wait_read, out_res, [&] {
                return ::recvmsg(fd, &msg, req.flags | MSG_DONTWAIT);
            });
        }

        case operations::accept:
            return exec_nonblock_io(fd, op_status::wait_read, out_res, [&] {
                return static_cast<ssize_t>(::accept4(fd, req.addr_recv.addr, req.addr_recv.len, req.flags | SOCK_CLOEXEC | SOCK_NONBLOCK));
            });

        case operations::recvmsg:
            return exec_nonblock_io(fd, op_status::wait_read, out_res, [&] {
                return ::recvmsg(fd, req.pMsg, req.flags | MSG_DONTWAIT);
            });

        case operations::sendmsg:
            return exec_nonblock_io(fd, op_status::wait_write, out_res, [&] {
                return ::sendmsg(fd, req.pMsg, req.flags | MSG_NOSIGNAL | MSG_DONTWAIT);
            });

        case operations::sendfile:
        case operations::sendv_file:
        case operations::sendv_file_postfix:
            return exec_sendfile_op(req, out_res);

        case operations::poll_add:
            if (fd < 0) {
                out_res = -EBADF;
                return op_status::done;
            }
            out_poll_mask = poll_mask_to_epoll(req.mask);
            return (out_poll_mask == 0) ? op_status::done : op_status::wait_poll;

        default:
            out_res = -ENOTSUP;
            return op_status::done;
        }
    }
}

#endif /* !_WIN32 */
