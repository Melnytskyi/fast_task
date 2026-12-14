// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <poll.h>
#include <sys/epoll.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

#include <tasks/io/linux/linux_state.hpp>

namespace fast_task::io::detail {
    namespace {
        constexpr uint32_t MAX_SPLICE_CHUNK = 65536u;
        constexpr uint64_t EPOLL_WAKEUP_TAG = UINT64_MAX;
        constexpr size_t FD_VEC_FAST_LIMIT = 4096;

        struct fd_epoll_slot {
            io_request* read_handle = nullptr;
            io_request* write_handle = nullptr;
            io_request* poll_handle = nullptr;
            std::vector<io_request*> extra_reads;
            std::vector<io_request*> extra_writes;
            std::vector<io_request*> extra_polls;
            uint32_t armed_mask = 0;
            uint32_t poll_events = 0;
            uint32_t epoch = 0;
            bool in_epfd = false;

            bool empty() const noexcept {
                return !in_epfd && !read_handle && !write_handle && !poll_handle &&
                       extra_reads.empty() && extra_writes.empty() && extra_polls.empty();
            }
        };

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

        struct epoll_reactor_state final : linux_io_backend {
            int epfd = -1;
            std::mutex epoll_fd_mtx;
            std::vector<fd_epoll_slot> fd_vec;
            std::unordered_map<int, fd_epoll_slot> fd_map;
            file_pool_state file_pool;

            ~epoll_reactor_state() override {
                shutdown_drain();
                if (epfd >= 0) {
                    ::close(epfd);
                    epfd = -1;
                }
                fd_vec.clear();
                fd_map.clear();
            }

            bool has_ready_work() noexcept override;
            bool poll(int timeout_ms) override;
            void shutdown_drain() noexcept override;
            void submit(io_request* handle, bool allow_spawn, bool is_resubmit) override;
            void cleanup_fd(int fd) noexcept override;
            bool is_fd_epoch_current(int fd, uint32_t epoch) noexcept override;
        };

        void complete_epoll_handle(io_request* h, int32_t res, uint32_t flags) noexcept {
            if (!h)
                return;
            op_finish_guard finish_guard;
            const auto& req = linux_io_access::data(h);
            auto cb = linux_io_access::callback(h);
            if (req.opcode == operations::async_cancel || !cb) {
                h->mark_completed();
                return;
            }
            try {
                completing_request_guard comp_guard(h);
                cb(h, res, flags);
            } catch (...) {
                h->mark_completed();
            }
        }

        fd_epoll_slot* get_fd_slot(epoll_reactor_state& st, int fd, bool create) {
            if (fd < 0)
                return nullptr;
            if (static_cast<size_t>(fd) < FD_VEC_FAST_LIMIT) {
                if (!create) {
                    if (static_cast<size_t>(fd) >= st.fd_vec.size())
                        return nullptr;
                    return st.fd_vec[fd].empty() ? nullptr : &st.fd_vec[fd];
                }
                if (static_cast<size_t>(fd) >= st.fd_vec.size())
                    st.fd_vec.resize(static_cast<size_t>(fd) + 1);
                return &st.fd_vec[fd];
            }
            if (!create) {
                auto it = st.fd_map.find(fd);
                return it != st.fd_map.end() ? &it->second : nullptr;
            }
            return &st.fd_map[fd];
        }

        void erase_fd_slot_if_empty(epoll_reactor_state& st, int fd, fd_epoll_slot& slot) {
            if (fd >= 0 && static_cast<size_t>(fd) >= FD_VEC_FAST_LIMIT && slot.empty() && slot.epoch == 0)
                st.fd_map.erase(fd);
        }

        uint32_t get_fd_epoch_locked(const epoll_reactor_state& st, int fd) noexcept {
            if (fd < 0)
                return 0;
            if (static_cast<size_t>(fd) < FD_VEC_FAST_LIMIT)
                return static_cast<size_t>(fd) < st.fd_vec.size() ? st.fd_vec[fd].epoch : 0;
            auto it = st.fd_map.find(fd);
            return it != st.fd_map.end() ? it->second.epoch : 0;
        }

        void detach_fd_locked(epoll_reactor_state& st, int fd, std::vector<io_request*>& dangling) {
            if (fd < 0)
                return;
            fd_epoll_slot* slot = get_fd_slot(st, fd, true);
            if (!slot)
                return;
            ++slot->epoch;
            if (slot->in_epfd && st.epfd >= 0) {
                ::epoll_ctl(st.epfd, EPOLL_CTL_DEL, fd, nullptr);
                slot->in_epfd = false;
                slot->armed_mask = 0;
            }
            if (slot->read_handle) {
                dangling.push_back(slot->read_handle);
                slot->read_handle = nullptr;
            }
            if (slot->write_handle) {
                dangling.push_back(slot->write_handle);
                slot->write_handle = nullptr;
            }
            if (slot->poll_handle) {
                dangling.push_back(slot->poll_handle);
                slot->poll_handle = nullptr;
                slot->poll_events = 0;
            }
            dangling.insert(dangling.end(), slot->extra_reads.begin(), slot->extra_reads.end());
            slot->extra_reads.clear();
            dangling.insert(dangling.end(), slot->extra_writes.begin(), slot->extra_writes.end());
            slot->extra_writes.clear();
            dangling.insert(dangling.end(), slot->extra_polls.begin(), slot->extra_polls.end());
            slot->extra_polls.clear();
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

        int sync_fd_epoll(epoll_reactor_state& st, int fd, fd_epoll_slot& slot) {
            const uint32_t want = (slot.read_handle ? EPOLLIN : 0u) |
                                  (slot.write_handle ? EPOLLOUT : 0u) |
                                  (slot.poll_handle ? slot.poll_events : 0u);
            if (want == 0) {
                if (slot.in_epfd) {
                    ::epoll_ctl(st.epfd, EPOLL_CTL_DEL, fd, nullptr);
                    slot.in_epfd = false;
                    slot.armed_mask = 0;
                }
                erase_fd_slot_if_empty(st, fd, slot);
                return 0;
            }

            const uint32_t target = want | EPOLLONESHOT;
            epoll_event ev{};
            ev.events = target;
            ev.data.u64 = static_cast<uint64_t>(fd);

            if (!slot.in_epfd) {
                if (::epoll_ctl(st.epfd, EPOLL_CTL_ADD, fd, &ev) == 0) {
                    slot.in_epfd = true;
                    slot.armed_mask = target;
                    return 0;
                }
                int err = errno;
                if (err == EEXIST) {
                    if (::epoll_ctl(st.epfd, EPOLL_CTL_MOD, fd, &ev) == 0) {
                        slot.in_epfd = true;
                        slot.armed_mask = target;
                        return 0;
                    }
                    err = errno;
                }
                return err;
            }

            if (slot.armed_mask != target) {
                if (::epoll_ctl(st.epfd, EPOLL_CTL_MOD, fd, &ev) == 0) {
                    slot.armed_mask = target;
                    return 0;
                }
                int err = errno;
                if (err == ENOENT) {
                    if (::epoll_ctl(st.epfd, EPOLL_CTL_ADD, fd, &ev) == 0) {
                        slot.armed_mask = target;
                        return 0;
                    }
                    err = errno;
                }
                slot.in_epfd = false;
                slot.armed_mask = 0;
                return err;
            }
            return 0;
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
                out_res = 0;
                return op_status::done;

            case operations::connect: {
                if (fd < 0) {
                    out_res = -EBADF;
                    return op_status::done;
                }
                if (req.linked_error == 0) {
                    const int rc = ::connect(fd, req.addr_target.addr, req.addr_target.len);
                    if (rc == 0) {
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
                } else {
                    int err = 0;
                    socklen_t len = sizeof(err);
                    if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) < 0)
                        err = errno;
                    out_res = (err == 0) ? 0 : -err;
                    return op_status::done;
                }
            }

            case operations::fast_connect: {
                if (fd < 0) {
                    out_res = -EBADF;
                    return op_status::done;
                }
                if (req.linked_error == 0) {
                    const int rc = ::connect(fd, req.addr_target.addr, req.addr_target.len);
                    if (rc == 0) {
                        req.linked_error = 2;
                    } else {
                        const int err = errno;
                        if (err == EINPROGRESS || err == EALREADY || err == EINTR) {
                            req.linked_error = 1;
                            return op_status::wait_write;
                        }
                        out_res = -err;
                        return op_status::done;
                    }
                } else if (req.linked_error == 1) {
                    int err = 0;
                    socklen_t len = sizeof(err);
                    if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) < 0)
                        err = errno;
                    if (err != 0) {
                        out_res = -err;
                        return op_status::done;
                    }
                    req.linked_error = 2;
                }

                if (!req.b.buf || req.b.len == 0) {
                    out_res = 0;
                    return op_status::done;
                }
                for (;;) {
                    const ssize_t n = ::send(fd, req.b.buf, req.b.len, req.flags | MSG_NOSIGNAL | MSG_DONTWAIT);
                    if (n >= 0) {
                        out_res = static_cast<int32_t>(n);
                        return op_status::done;
                    }
                    const int err = errno;
                    if (err == EINTR)
                        continue;
                    if (err == EAGAIN || err == EWOULDBLOCK)
                        return op_status::wait_write;
                    out_res = -err;
                    return op_status::done;
                }
            }

            case operations::recv: {
                if (fd < 0) {
                    out_res = -EBADF;
                    return op_status::done;
                }
                for (;;) {
                    const ssize_t n = ::recv(fd, const_cast<void*>(req.b.buf), req.b.len, req.flags | MSG_DONTWAIT);
                    if (n >= 0) {
                        out_res = static_cast<int32_t>(n);
                        return op_status::done;
                    }
                    const int err = errno;
                    if (err == EINTR)
                        continue;
                    if (err == EAGAIN || err == EWOULDBLOCK)
                        return op_status::wait_read;
                    out_res = -err;
                    return op_status::done;
                }
            }

            case operations::send: {
                if (fd < 0) {
                    out_res = -EBADF;
                    return op_status::done;
                }
                for (;;) {
                    const ssize_t n = ::send(fd, req.b.buf, req.b.len, req.flags | MSG_NOSIGNAL | MSG_DONTWAIT);
                    if (n >= 0) {
                        out_res = static_cast<int32_t>(n);
                        return op_status::done;
                    }
                    const int err = errno;
                    if (err == EINTR)
                        continue;
                    if (err == EAGAIN || err == EWOULDBLOCK)
                        return op_status::wait_write;
                    out_res = -err;
                    return op_status::done;
                }
            }

            case operations::readv: {
                if (fd < 0) {
                    out_res = -EBADF;
                    return op_status::done;
                }
                struct msghdr msg{};
                msg.msg_iov = req.vector.iovs;
                msg.msg_iovlen = req.vector.iovcnt;
                for (;;) {
                    const ssize_t n = ::recvmsg(fd, &msg, req.flags | MSG_DONTWAIT);
                    if (n >= 0) {
                        out_res = static_cast<int32_t>(n);
                        return op_status::done;
                    }
                    const int err = errno;
                    if (err == EINTR)
                        continue;
                    if (err == EAGAIN || err == EWOULDBLOCK)
                        return op_status::wait_read;
                    out_res = -err;
                    return op_status::done;
                }
            }

            case operations::writev: {
                if (fd < 0) {
                    out_res = -EBADF;
                    return op_status::done;
                }
                struct msghdr msg{};
                msg.msg_iov = req.vector.iovs;
                msg.msg_iovlen = req.vector.iovcnt;
                for (;;) {
                    const ssize_t n = ::sendmsg(fd, &msg, req.flags | MSG_NOSIGNAL | MSG_DONTWAIT);
                    if (n >= 0) {
                        out_res = static_cast<int32_t>(n);
                        return op_status::done;
                    }
                    const int err = errno;
                    if (err == EINTR)
                        continue;
                    if (err == EAGAIN || err == EWOULDBLOCK)
                        return op_status::wait_write;
                    out_res = -err;
                    return op_status::done;
                }
            }

            case operations::accept: {
                if (fd < 0) {
                    out_res = -EBADF;
                    return op_status::done;
                }
                for (;;) {
                    const int nfd = ::accept4(fd, req.addr_recv.addr, req.addr_recv.len, req.flags | SOCK_CLOEXEC | SOCK_NONBLOCK);
                    if (nfd >= 0) {
                        out_res = nfd;
                        return op_status::done;
                    }
                    const int err = errno;
                    if (err == EINTR)
                        continue;
                    if (err == EAGAIN || err == EWOULDBLOCK)
                        return op_status::wait_read;
                    out_res = -err;
                    return op_status::done;
                }
            }

            case operations::recvmsg: {
                if (fd < 0) {
                    out_res = -EBADF;
                    return op_status::done;
                }
                for (;;) {
                    const ssize_t n = ::recvmsg(fd, req.pMsg, req.flags | MSG_DONTWAIT);
                    if (n >= 0) {
                        out_res = static_cast<int32_t>(n);
                        return op_status::done;
                    }
                    const int err = errno;
                    if (err == EINTR)
                        continue;
                    if (err == EAGAIN || err == EWOULDBLOCK)
                        return op_status::wait_read;
                    out_res = -err;
                    return op_status::done;
                }
            }

            case operations::sendmsg: {
                if (fd < 0) {
                    out_res = -EBADF;
                    return op_status::done;
                }
                for (;;) {
                    const ssize_t n = ::sendmsg(fd, req.pMsg, req.flags | MSG_NOSIGNAL | MSG_DONTWAIT);
                    if (n >= 0) {
                        out_res = static_cast<int32_t>(n);
                        return op_status::done;
                    }
                    const int err = errno;
                    if (err == EINTR)
                        continue;
                    if (err == EAGAIN || err == EWOULDBLOCK)
                        return op_status::wait_write;
                    out_res = -err;
                    return op_status::done;
                }
            }

            case operations::sendfile:
            case operations::sendv_file:
            case operations::sendv_file_postfix: {
                if (fd < 0) {
                    out_res = -EBADF;
                    return op_status::done;
                }
                if (req.opcode == operations::sendv_file && req.send_file_v.prefix_len > 0) {
                    while (req.send_file_v.prefix_len > 0) {
                        const ssize_t n = ::send(fd, req.send_file_v.prefix, req.send_file_v.prefix_len, MSG_NOSIGNAL | MSG_DONTWAIT);
                        if (n > 0) {
                            req.send_file_v.prefix = static_cast<const uint8_t*>(req.send_file_v.prefix) + n;
                            req.send_file_v.prefix_len -= static_cast<uint32_t>(n);
                            req.splice_total += static_cast<uint32_t>(n);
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
                }

                if (req.opcode != operations::sendv_file_postfix) {
                    int chunks = 0;
                    sigpipe_guard sp_guard;
                    while (req.splice_fds.len > 0 && chunks < 16) {
                        ++chunks;
                        off_t off = static_cast<off_t>(req.offset);
                        const size_t chunk = (req.splice_fds.len == UINT32_MAX)
                                                 ? MAX_SPLICE_CHUNK
                                                 : std::min<size_t>(req.splice_fds.len, MAX_SPLICE_CHUNK);
                        const ssize_t n = ::sendfile(fd, req.splice_fds.file_fd, &off, chunk);
                        if (n > 0) {
                            req.offset = static_cast<uint64_t>(off);
                            req.splice_total += static_cast<uint32_t>(n);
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
                                char tmp_buf[16384];
                                const size_t to_read = std::min<size_t>(chunk, sizeof(tmp_buf));
                                ssize_t r;
                                do {
                                    r = ::pread(req.splice_fds.file_fd, tmp_buf, to_read, static_cast<off_t>(req.offset));
                                } while (r < 0 && errno == EINTR);
                                if (r == 0) {
                                    req.splice_fds.len = 0;
                                    break;
                                }
                                if (r < 0) {
                                    out_res = -errno;
                                    return op_status::done;
                                }
                                size_t off_in_buf = 0;
                                while (off_in_buf < static_cast<size_t>(r)) {
                                    const ssize_t sn = ::send(fd, tmp_buf + off_in_buf, static_cast<size_t>(r) - off_in_buf, MSG_NOSIGNAL | MSG_DONTWAIT);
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
                    while (req.send_file_v.postfix_len > 0) {
                        const ssize_t n = ::send(fd, req.send_file_v.postfix, req.send_file_v.postfix_len, MSG_NOSIGNAL | MSG_DONTWAIT);
                        if (n > 0) {
                            req.send_file_v.postfix = static_cast<const uint8_t*>(req.send_file_v.postfix) + n;
                            req.send_file_v.postfix_len -= static_cast<uint32_t>(n);
                            req.splice_total += static_cast<uint32_t>(n);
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
                }

                out_res = static_cast<int32_t>(req.splice_total);
                return op_status::done;
            }

            case operations::poll_add: {
                if (fd < 0) {
                    out_res = -EBADF;
                    return op_status::done;
                }
                out_poll_mask = poll_mask_to_epoll(req.mask);
                if (out_poll_mask == 0) {
                    out_res = 0;
                    return op_status::done;
                }
                return op_status::wait_poll;
            }

            default:
                out_res = -ENOTSUP;
                return op_status::done;
            }
        }

        struct pending_done {
            io_request* h;
            int32_t res;
        };

        void handle_close_epoll(epoll_reactor_state& st, io_request* h) {
            const int fd = linux_io_access::data(h).fd;
            std::vector<io_request*> dangling;
            int32_t res = 0;
            {
                std::lock_guard<std::mutex> lk(st.epoll_fd_mtx);
                if (fd >= 0)
                    detach_fd_locked(st, fd, dangling);
                const int rc = (fd >= 0) ? ::close(fd) : -1;
                res = (rc == 0) ? 0 : -(fd >= 0 ? errno : EBADF);
            }
            for (auto* dh : dangling)
                complete_epoll_handle(dh, -ECANCELED, 0);
            complete_epoll_handle(h, res, 0);
        }

        void handle_async_cancel_epoll(epoll_reactor_state& st, io_request* cancel_req) {
            auto* target = static_cast<io_request*>(linux_io_access::data(cancel_req).cancel_target);
            bool cancelled_target = false;
            if (target && target->is_in_flight()) {
                const auto& treq = linux_io_access::data(target);
                const auto op = treq.opcode;
                if (op == operations::read || op == operations::write) {
                    cancelled_target = file_pool_try_cancel(st.file_pool, target);
                } else {
                    const int fd = treq.fd;
                    if (fd >= 0) {
                        std::lock_guard<std::mutex> lk(st.epoll_fd_mtx);
                        if (fd_epoll_slot* slot = get_fd_slot(st, fd, false)) {
                            if (slot->read_handle == target) {
                                slot->read_handle = nullptr;
                                if (!slot->extra_reads.empty()) {
                                    slot->read_handle = slot->extra_reads.front();
                                    slot->extra_reads.erase(slot->extra_reads.begin());
                                }
                                cancelled_target = true;
                            } else {
                                auto it = std::find(slot->extra_reads.begin(), slot->extra_reads.end(), target);
                                if (it != slot->extra_reads.end()) {
                                    slot->extra_reads.erase(it);
                                    cancelled_target = true;
                                }
                            }

                            if (!cancelled_target) {
                                if (slot->write_handle == target) {
                                    slot->write_handle = nullptr;
                                    if (!slot->extra_writes.empty()) {
                                        slot->write_handle = slot->extra_writes.front();
                                        slot->extra_writes.erase(slot->extra_writes.begin());
                                    }
                                    cancelled_target = true;
                                } else {
                                    auto it = std::find(slot->extra_writes.begin(), slot->extra_writes.end(), target);
                                    if (it != slot->extra_writes.end()) {
                                        slot->extra_writes.erase(it);
                                        cancelled_target = true;
                                    }
                                }
                            }

                            if (!cancelled_target) {
                                if (slot->poll_handle == target) {
                                    slot->poll_handle = nullptr;
                                    slot->poll_events = 0;
                                    if (!slot->extra_polls.empty()) {
                                        slot->poll_handle = slot->extra_polls.front();
                                        slot->poll_events = poll_mask_to_epoll(linux_io_access::data(slot->poll_handle).mask);
                                        slot->extra_polls.erase(slot->extra_polls.begin());
                                    }
                                    cancelled_target = true;
                                } else {
                                    auto it = std::find(slot->extra_polls.begin(), slot->extra_polls.end(), target);
                                    if (it != slot->extra_polls.end()) {
                                        slot->extra_polls.erase(it);
                                        cancelled_target = true;
                                    }
                                }
                            }

                            if (cancelled_target)
                                sync_fd_epoll(st, fd, *slot);
                        }
                    }
                }
            }
            if (cancelled_target)
                complete_epoll_handle(target, -ECANCELED, 0);
            complete_epoll_handle(cancel_req, 0, 0);
        }

        void fail_slot_on_epoll_error_locked(epoll_reactor_state& st, int fd, fd_epoll_slot& slot, int err, std::vector<pending_done>& completed) {
            const size_t needed =
                (slot.read_handle ? 1u : 0u) +
                (slot.write_handle ? 1u : 0u) +
                (slot.poll_handle ? 1u : 0u) +
                slot.extra_reads.size() +
                slot.extra_writes.size() +
                slot.extra_polls.size();
            completed.reserve(completed.size() + needed);

            if (slot.read_handle) {
                completed.push_back({slot.read_handle, -err});
                slot.read_handle = nullptr;
            }
            if (slot.write_handle) {
                completed.push_back({slot.write_handle, -err});
                slot.write_handle = nullptr;
            }
            if (slot.poll_handle) {
                completed.push_back({slot.poll_handle, -err});
                slot.poll_handle = nullptr;
                slot.poll_events = 0;
            }
            for (auto* fh : slot.extra_reads)
                completed.push_back({fh, -err});
            slot.extra_reads.clear();
            for (auto* fh : slot.extra_writes)
                completed.push_back({fh, -err});
            slot.extra_writes.clear();
            for (auto* fh : slot.extra_polls)
                completed.push_back({fh, -err});
            slot.extra_polls.clear();
            slot.in_epfd = false;
            slot.armed_mask = 0;
            erase_fd_slot_if_empty(st, fd, slot);
        }

        bool build_submissions_epoll(epoll_reactor_state& st) {
            io_request* handles[256];
            size_t count;
            bool any = false;
            std::vector<pending_done> completed;
            while ((count = st.queue.try_dequeue_bulk(handles, 256)) > 0) {
                any = true;
                st.pending_submissions.fetch_sub(static_cast<uint32_t>(count), std::memory_order_acq_rel);
                size_t idx = 0;
                while (idx < count) {
                    io_request* h0 = handles[idx];
                    const auto op0 = linux_io_access::data(h0).opcode;
                    if (op0 == operations::async_cancel) {
                        handle_async_cancel_epoll(st, h0);
                        ++idx;
                        continue;
                    }
                    if (op0 == operations::close) {
                        handle_close_epoll(st, h0);
                        ++idx;
                        continue;
                    }
                    completed.clear();
                    std::size_t failed_at = count;
                    bool failed_oom = false;
                    {
                        std::lock_guard<std::mutex> lk(st.epoll_fd_mtx);
                        while (idx < count) {
                            io_request* h = handles[idx];
                            auto& req = linux_io_access::data(h);
                            if (req.opcode == operations::async_cancel || req.opcode == operations::close)
                                break;
                            fd_epoll_slot* active_slot = nullptr;
                            enum class inserted_kind { none, read_head, read_extra, write_head, write_extra, poll_head, poll_extra };
                            inserted_kind inserted = inserted_kind::none;
                            try {
                                ++idx;
                                if (req.opcode == operations::connect || req.opcode == operations::fast_connect)
                                    req.linked_error = 0;

                                const int fd = req.fd;
                                if (req.opcode != operations::nop &&
                                    linux_io_access::cancel_requested(h).load(std::memory_order_acquire)) {
                                    completed.reserve(completed.size() + 1);
                                    completed.push_back({h, -ECANCELED});
                                    continue;
                                }
                                if (req.opcode != operations::nop && fd >= 0 &&
                                    get_fd_epoch_locked(st, fd) != linux_io_access::fd_epoch(h)) {
                                    completed.reserve(completed.size() + 1);
                                    completed.push_back({h, -ECANCELED});
                                    continue;
                                }

                                int32_t res = 0;
                                uint32_t poll_mask = 0;
                                const op_status status = try_execute_socket_op(h, res, poll_mask);
                                if (status == op_status::done) {
                                    completed.reserve(completed.size() + 1);
                                    completed.push_back({h, res});
                                    continue;
                                }

                                fd_epoll_slot* slot = get_fd_slot(st, fd, true);
                                if (!slot) {
                                    completed.reserve(completed.size() + 1);
                                    completed.push_back({h, -EBADF});
                                    continue;
                                }
                                active_slot = slot;
                                if (status == op_status::wait_read) {
                                    if (!slot->read_handle) {
                                        slot->read_handle = h;
                                        inserted = inserted_kind::read_head;
                                    } else {
                                        slot->extra_reads.push_back(h);
                                        inserted = inserted_kind::read_extra;
                                    }
                                } else if (status == op_status::wait_write) {
                                    if (!slot->write_handle) {
                                        slot->write_handle = h;
                                        inserted = inserted_kind::write_head;
                                    } else {
                                        slot->extra_writes.push_back(h);
                                        inserted = inserted_kind::write_extra;
                                    }
                                } else {
                                    if (!slot->poll_handle) {
                                        slot->poll_handle = h;
                                        slot->poll_events = poll_mask;
                                        inserted = inserted_kind::poll_head;
                                    } else {
                                        slot->extra_polls.push_back(h);
                                        inserted = inserted_kind::poll_extra;
                                    }
                                }
                                if (const int err = sync_fd_epoll(st, fd, *slot); err != 0)
                                    fail_slot_on_epoll_error_locked(st, fd, *slot, err, completed);
                            } catch (...) {
                                if (active_slot) {
                                    switch (inserted) {
                                    case inserted_kind::read_head:
                                        if (active_slot->read_handle == h)
                                            active_slot->read_handle = nullptr;
                                        break;
                                    case inserted_kind::read_extra:
                                        if (!active_slot->extra_reads.empty() && active_slot->extra_reads.back() == h)
                                            active_slot->extra_reads.pop_back();
                                        break;
                                    case inserted_kind::write_head:
                                        if (active_slot->write_handle == h)
                                            active_slot->write_handle = nullptr;
                                        break;
                                    case inserted_kind::write_extra:
                                        if (!active_slot->extra_writes.empty() && active_slot->extra_writes.back() == h)
                                            active_slot->extra_writes.pop_back();
                                        break;
                                    case inserted_kind::poll_head:
                                        if (active_slot->poll_handle == h) {
                                            active_slot->poll_handle = nullptr;
                                            active_slot->poll_events = 0;
                                        }
                                        break;
                                    case inserted_kind::poll_extra:
                                        if (!active_slot->extra_polls.empty() && active_slot->extra_polls.back() == h)
                                            active_slot->extra_polls.pop_back();
                                        break;
                                    case inserted_kind::none:
                                        break;
                                    }
                                }
                                failed_oom = true;
                                failed_at = idx - 1;
                                break;
                            }
                        }
                    }
                    for (const auto& item : completed)
                        complete_epoll_handle(item.h, item.res, 0);
                    if (failed_oom) {
                        for (std::size_t rem = failed_at; rem < count; ++rem)
                            complete_epoll_handle(handles[rem], -ENOMEM, 0);
                        break;
                    }
                }
            }
            return any;
        }

        void dispatch_epoll_event(epoll_reactor_state& st, const epoll_event& ev) {
            const int fd = static_cast<int>(ev.data.u64);
            std::vector<pending_done> completed;
            {
                std::lock_guard<std::mutex> lk(st.epoll_fd_mtx);
                fd_epoll_slot* slot = get_fd_slot(st, fd, false);
                if (!slot)
                    return;

                slot->armed_mask = 0;

                if (slot->read_handle && (ev.events & (EPOLLIN | EPOLLERR | EPOLLHUP | EPOLLRDHUP))) {
                    io_request* rh = slot->read_handle;
                    int32_t res = 0;
                    uint32_t unused = 0;
                    if (try_execute_socket_op(rh, res, unused) == op_status::done) {
                        slot->read_handle = nullptr;
                        if (!slot->extra_reads.empty()) {
                            slot->read_handle = slot->extra_reads.front();
                            slot->extra_reads.erase(slot->extra_reads.begin());
                        }
                        completed.push_back({rh, res});
                    }
                }

                if (slot->write_handle && (ev.events & (EPOLLOUT | EPOLLERR | EPOLLHUP))) {
                    io_request* wh = slot->write_handle;
                    int32_t res = 0;
                    uint32_t unused = 0;
                    if (try_execute_socket_op(wh, res, unused) == op_status::done) {
                        slot->write_handle = nullptr;
                        if (!slot->extra_writes.empty()) {
                            slot->write_handle = slot->extra_writes.front();
                            slot->extra_writes.erase(slot->extra_writes.begin());
                        }
                        completed.push_back({wh, res});
                    }
                }

                if (slot->poll_handle && (ev.events & (slot->poll_events | EPOLLERR | EPOLLHUP))) {
                    io_request* ph = slot->poll_handle;
                    slot->poll_handle = nullptr;
                    slot->poll_events = 0;
                    if (!slot->extra_polls.empty()) {
                        slot->poll_handle = slot->extra_polls.front();
                        slot->poll_events = poll_mask_to_epoll(linux_io_access::data(slot->poll_handle).mask);
                        slot->extra_polls.erase(slot->extra_polls.begin());
                    }
                    const int32_t poll_res = linux_io_access::cancel_requested(ph).load(std::memory_order_acquire)
                                                 ? -ECANCELED
                                                 : epoll_to_poll_mask(ev.events);
                    completed.push_back({ph, poll_res});
                }

                if (const int err = sync_fd_epoll(st, fd, *slot); err != 0)
                    fail_slot_on_epoll_error_locked(st, fd, *slot, err, completed);
            }

            for (const auto& item : completed)
                complete_epoll_handle(item.h, item.res, 0);
        }

        bool epoll_reactor_state::has_ready_work() noexcept {
            if (pending_submissions.load(std::memory_order_acquire) != 0)
                return true;
            return file_pool.ready_completions.load(std::memory_order_acquire) != 0;
        }

        bool epoll_reactor_state::poll(int timeout_ms) {
            if (epfd < 0 || reactor_context().stopped.load(std::memory_order_acquire))
                return false;
            bool progressed = false;
            while (build_submissions_epoll(*this) || file_pool_drain_completions(file_pool, &complete_epoll_handle))
                progressed = true;

            int wait_ms = progressed ? 0 : timeout_ms;
            for (;;) {
                if (reactor_context().stopped.load(std::memory_order_acquire))
                    break;
                epoll_event events[64];
                const int n = ::epoll_wait(epfd, events, 64, wait_ms);
                if (n < 0) {
                    if (errno == EINTR) {
                        while (build_submissions_epoll(*this) || file_pool_drain_completions(file_pool, &complete_epoll_handle))
                            progressed = true;
                        return progressed;
                    }
                    return progressed;
                }
                if (n == 0)
                    break;

                bool got_wakeup = false;
                for (int i = 0; i < n; ++i) {
                    if (events[i].data.u64 == EPOLL_WAKEUP_TAG) {
                        got_wakeup = true;
                    } else {
                        dispatch_epoll_event(*this, events[i]);
                        progressed = true;
                    }
                }
                if (got_wakeup)
                    drain_eventfd(wakeup_eventfd);

                bool more = false;
                while (build_submissions_epoll(*this) || file_pool_drain_completions(file_pool, &complete_epoll_handle)) {
                    more = true;
                    progressed = true;
                }

                if (n < 64 && !more)
                    break;
                wait_ms = 0;
            }
            return progressed;
        }

        void epoll_reactor_state::shutdown_drain() noexcept {
            file_pool_shutdown(file_pool, &complete_epoll_handle);

            io_request* handles[256];
            size_t count;
            while ((count = queue.try_dequeue_bulk(handles, 256)) > 0) {
                pending_submissions.fetch_sub(static_cast<uint32_t>(count), std::memory_order_acq_rel);
                for (size_t i = 0; i < count; ++i) {
                    if (linux_io_access::data(handles[i]).opcode == operations::close)
                        handle_close_epoll(*this, handles[i]);
                    else
                        complete_epoll_handle(handles[i], -ECANCELED, 0);
                }
            }

            std::vector<io_request*> dangling;
            for (;;) {
                io_request* overflow[64]{};
                size_t overflow_count = 0;
                bool more_overflow = false;
                {
                    std::lock_guard<std::mutex> lk(epoll_fd_mtx);
                    size_t estimated = 0;
                    for (const auto& s : fd_vec) {
                        estimated += (s.read_handle ? 1u : 0u) + (s.write_handle ? 1u : 0u) + (s.poll_handle ? 1u : 0u) +
                                     s.extra_reads.size() + s.extra_writes.size() + s.extra_polls.size();
                    }
                    for (const auto& [fd, s] : fd_map) {
                        (void)fd;
                        estimated += (s.read_handle ? 1u : 0u) + (s.write_handle ? 1u : 0u) + (s.poll_handle ? 1u : 0u) +
                                     s.extra_reads.size() + s.extra_writes.size() + s.extra_polls.size();
                    }
                    try {
                        dangling.reserve(estimated);
                    } catch (...) {
                    }
                    auto push_or_stage = [&](io_request* req) -> bool {
                        if (!req)
                            return true;
                        try {
                            dangling.push_back(req);
                            return true;
                        } catch (...) {
                            if (overflow_count < 64) {
                                overflow[overflow_count++] = req;
                                return true;
                            }
                            more_overflow = true;
                            return false;
                        }
                    };
                    auto drain_slot = [&](int fd, fd_epoll_slot& slot) {
                        ++slot.epoch;
                        if (slot.in_epfd && epfd >= 0) {
                            ::epoll_ctl(epfd, EPOLL_CTL_DEL, fd, nullptr);
                            slot.in_epfd = false;
                            slot.armed_mask = 0;
                        }
                        if (slot.read_handle && push_or_stage(slot.read_handle))
                            slot.read_handle = nullptr;
                        if (slot.write_handle && push_or_stage(slot.write_handle))
                            slot.write_handle = nullptr;
                        if (slot.poll_handle && push_or_stage(slot.poll_handle)) {
                            slot.poll_handle = nullptr;
                            slot.poll_events = 0;
                        }
                        while (!slot.extra_reads.empty()) {
                            if (!push_or_stage(slot.extra_reads.back()))
                                break;
                            slot.extra_reads.pop_back();
                        }
                        while (!slot.extra_writes.empty()) {
                            if (!push_or_stage(slot.extra_writes.back()))
                                break;
                            slot.extra_writes.pop_back();
                        }
                        while (!slot.extra_polls.empty()) {
                            if (!push_or_stage(slot.extra_polls.back()))
                                break;
                            slot.extra_polls.pop_back();
                        }
                    };
                    for (size_t fd = 0; fd < fd_vec.size() && !more_overflow; ++fd)
                        drain_slot(static_cast<int>(fd), fd_vec[fd]);
                    for (auto& [fd, slot] : fd_map) {
                        if (more_overflow)
                            break;
                        drain_slot(fd, slot);
                    }
                    if (!more_overflow) {
                        fd_vec.clear();
                        fd_map.clear();
                    }
                }
                for (size_t i = 0; i < overflow_count; ++i)
                    complete_epoll_handle(overflow[i], -ECANCELED, 0);
                if (!more_overflow)
                    break;
            }
            for (auto* dh : dangling)
                complete_epoll_handle(dh, -ECANCELED, 0);
        }

        void epoll_reactor_state::submit(io_request* handle, bool allow_spawn, bool is_resubmit) {
            auto& req = linux_io_access::data(handle);
            if (!is_resubmit && req.opcode != operations::async_cancel)
                linux_io_access::cancel_requested(handle).store(false, std::memory_order_relaxed);
            linux_io_access::io_in_flight(handle).store(true, std::memory_order_release);
            on_io_op_started();

            if (req.opcode != operations::async_cancel &&
                req.opcode != operations::nop &&
                req.opcode != operations::close &&
                req.fd >= 0) {
                std::lock_guard<std::mutex> lk(epoll_fd_mtx);
                linux_io_access::fd_epoch(handle) = get_fd_epoch_locked(*this, req.fd);
            }

            if (req.opcode == operations::read || req.opcode == operations::write) {
                try {
                    file_pool_submit(*this, file_pool, handle);
                } catch (...) {
                    on_io_op_finished();
                    linux_io_access::io_in_flight(handle).store(false, std::memory_order_release);
                    throw;
                }
                if (allow_spawn)
                    fast_task::util::driver_notify_io_submission();
                else
                    fast_task::util::driver_notify_io_submission_no_spawn();
                return;
            }

            pending_submissions.fetch_add(1, std::memory_order_release);
            try {
                queue.enqueue(handle);
            } catch (...) {
                pending_submissions.fetch_sub(1, std::memory_order_release);
                on_io_op_finished();
                linux_io_access::io_in_flight(handle).store(false, std::memory_order_release);
                throw;
            }

            if (allow_spawn)
                fast_task::util::driver_notify_io_submission();
            else
                fast_task::util::driver_notify_io_submission_no_spawn();
        }

        bool epoll_reactor_state::is_fd_epoch_current(int fd, uint32_t epoch) noexcept {
            if (fd < 0)
                return true;
            std::lock_guard<std::mutex> lk(epoll_fd_mtx);
            return get_fd_epoch_locked(*this, fd) == epoch;
        }

        void epoll_reactor_state::cleanup_fd(int fd) noexcept {
            if (fd < 0)
                return;
            std::vector<io_request*> dangling;
            {
                std::lock_guard<std::mutex> lk(epoll_fd_mtx);
                if (epfd < 0)
                    return;
                detach_fd_locked(*this, fd, dangling);
            }
            file_pool_cancel_fd(file_pool, fd, dangling);
            for (auto* dh : dangling)
                complete_epoll_handle(dh, -ECANCELED, 0);
        }
    }

    linux_io_backend* create_epoll_reactor(int wakeup_eventfd, int& out_err) {
        const int epfd = ::epoll_create1(EPOLL_CLOEXEC);
        if (epfd < 0) {
            out_err = errno;
            std::fprintf(stderr, "fast_task: epoll_create1 failed: %s\n", std::strerror(out_err));
            return nullptr;
        }
        if (wakeup_eventfd >= 0) {
            epoll_event ev{};
            ev.events = EPOLLIN;
            ev.data.u64 = EPOLL_WAKEUP_TAG;
            if (::epoll_ctl(epfd, EPOLL_CTL_ADD, wakeup_eventfd, &ev) < 0) {
                out_err = errno;
                ::close(epfd);
                std::fprintf(stderr, "fast_task: epoll_ctl wakeup_eventfd failed: %s\n", std::strerror(out_err));
                return nullptr;
            }
        }
        auto* st = new epoll_reactor_state();
        st->wakeup_eventfd = wakeup_eventfd;
        st->epfd = epfd;
        out_err = 0;
        return st;
    }
}

#endif /* !_WIN32 */
