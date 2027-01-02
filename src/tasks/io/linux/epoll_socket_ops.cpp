// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include <tasks/io/io_platform.hpp>
#include <algorithm>
#include <cerrno>
#include <climits>
#include <fcntl.h>
#include <poll.h>
#if FT_OS_LINUX
    #include <sys/epoll.h>
    #include <sys/sendfile.h>
#endif
#include <sys/socket.h>
#include <unistd.h>

#include <tasks/io/linux/splice_common.hpp>
#include <tasks/io/linux/linux_state.hpp>

#ifndef MSG_NOSIGNAL
    #define MSG_NOSIGNAL 0
#endif

namespace fast_task::io::detail {

#if FT_OS_LINUX
    uint32_t poll_mask_to_epoll(short mask) noexcept {
        uint32_t ev = 0;
        if (mask & POLLIN)
            ev |= EPOLLIN;
        if (mask & POLLOUT)
            ev |= EPOLLOUT;
        if (mask & POLLPRI)
            ev |= EPOLLPRI;
    #ifdef POLLRDHUP
        if (mask & POLLRDHUP)
            ev |= EPOLLRDHUP;
    #endif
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
    #ifdef POLLRDHUP
        if (ev & EPOLLRDHUP)
            res |= POLLRDHUP;
    #endif
        if (ev & EPOLLERR)
            res |= POLLERR;
        if (ev & EPOLLHUP)
            res |= POLLHUP;
        return res;
    }
#else
    uint32_t poll_mask_to_epoll(short mask) noexcept {
        return static_cast<uint32_t>(static_cast<unsigned short>(mask));
    }

    int32_t epoll_to_poll_mask(uint32_t ev) noexcept {
        return static_cast<int32_t>(ev);
    }
#endif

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
                    out_res = -EPIPE;
                    return op_status::done;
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
            auto& sf = *req.send_file_v;
            const uint8_t postfix_stage = static_cast<uint8_t>(splice_stage_t::postfix);
            if (req.opcode == operations::sendv_file && sf.splice_stage != postfix_stage && sf.prefix_len > 0) {
                const op_status ps = send_all_nonblock(fd, sf.prefix, sf.prefix_len, req.splice_total, out_res);
                if (ps != op_status::wait_poll)
                    return ps;
            }
            // If this request migrated from io_uring mid-splice with bytes buffered in the pipe,
            // drain the pipe into the socket before reading further from file_fd (A-03).
#if FT_OS_LINUX
            if (sf.pipe_buffered > 0 && req.splice_fds.pipe_rfd >= 0) {
                sigpipe_guard sp_guard(/*active=*/true, /*drain_unconditionally=*/false);
                while (sf.pipe_buffered > 0) {
                    const ssize_t n = ::splice(req.splice_fds.pipe_rfd, nullptr, fd, nullptr, sf.pipe_buffered, SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
                    if (n > 0) {
                        const uint32_t drained = std::min(static_cast<uint32_t>(n), sf.pipe_buffered);
                        sf.pipe_buffered -= drained;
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
#endif
            if (sf.splice_stage != postfix_stage) {
                int chunks = 0;
                sigpipe_guard sp_guard(/*active=*/true, /*drain_unconditionally=*/false);
                while (req.splice_fds.len > 0 && chunks < 4) {
                    ++chunks;
                    const size_t chunk = (req.splice_fds.len == UINT32_MAX)
                                             ? MAX_SPLICE_CHUNK
                                             : std::min<size_t>(req.splice_fds.len, MAX_SPLICE_CHUNK);
#if FT_OS_LINUX
                    off_t off = static_cast<off_t>(req.offset);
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
#else
                    const op_status fb = sendfile_pread_fallback(req, chunk, out_res);
                    if (fb != op_status::wait_poll)
                        return fb;
#endif
                }
                if (req.splice_fds.len > 0)
                    return op_status::wait_write;
            }
            if (req.opcode == operations::sendv_file && sf.postfix_len > 0) {
                sf.splice_stage = postfix_stage;
                const op_status ps = send_all_nonblock(fd, sf.postfix, sf.postfix_len, req.splice_total, out_res);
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
                ssize_t n = ::recvmsg(fd, &msg, req.flags | MSG_DONTWAIT);
                if (n < 0 && errno == ENOTSOCK)
                    n = ::readv(fd, req.vector.iovs, static_cast<int>(req.vector.iovcnt));
                return n;
            });
        }

        case operations::accept:
            return exec_nonblock_io(fd, op_status::wait_read, out_res, [&] {
#if defined(SOCK_NONBLOCK) && defined(SOCK_CLOEXEC) && !defined(__APPLE__)
                return static_cast<ssize_t>(::accept4(fd, req.addr_recv.addr, req.addr_recv.len, req.flags | SOCK_CLOEXEC | SOCK_NONBLOCK));
#else
                const int cfd = ::accept(fd, req.addr_recv.addr, req.addr_recv.len);
                if (cfd >= 0) {
                    const int fl = ::fcntl(cfd, F_GETFL, 0);
                    if (fl >= 0)
                        (void)::fcntl(cfd, F_SETFL, fl | O_NONBLOCK);
                    const int fdfl = ::fcntl(cfd, F_GETFD, 0);
                    if (fdfl >= 0)
                        (void)::fcntl(cfd, F_SETFD, fdfl | FD_CLOEXEC);
    #if defined(SO_NOSIGPIPE)
                    int one = 1;
                    (void)::setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    #endif
                }
                return static_cast<ssize_t>(cfd);
#endif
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
