// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include <algorithm>
#include <cassert>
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
#include <tasks/util/log.hpp>

namespace fast_task::io::detail {
    namespace {
        constexpr uint32_t MAX_SPLICE_CHUNK = 65536u;
        constexpr uint64_t EPOLL_WAKEUP_TAG = UINT64_MAX;
        constexpr size_t FD_VEC_FAST_LIMIT = 4096;

        struct fd_epoll_slot {
            struct extra_queues {
                std::vector<io_request*> reads;
                std::vector<io_request*> writes;
                std::vector<io_request*> polls;
            };

            io_request* read_handle = nullptr;
            io_request* write_handle = nullptr;
            io_request* poll_handle = nullptr;
            std::unique_ptr<extra_queues> extras;
            uint32_t armed_mask = 0;
            uint32_t poll_events = 0;
            uint32_t epoch = 0;
            uint32_t pending_epoch_refs = 0;
            bool in_epfd = false;

            extra_queues& ensure_extras() {
                if (!extras)
                    extras = std::make_unique<extra_queues>();
                return *extras;
            }

            void maybe_release_extras() noexcept {
                if (extras && extras->reads.empty() && extras->writes.empty() && extras->polls.empty())
                    extras.reset();
            }

            bool empty() const noexcept {
                return !in_epfd && !read_handle && !write_handle && !poll_handle &&
                       (!extras || (extras->reads.empty() && extras->writes.empty() && extras->polls.empty()));
            }
        };
        static_assert(sizeof(fd_epoll_slot) <= 64, "fd_epoll_slot must fit in one 64-byte cache line");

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
            bool poll_impl(int timeout_ms, bool allow_when_stopped);
            bool poll(int timeout_ms) override;
            bool poll_one_for_cancel() noexcept override;
            void shutdown_drain() noexcept override;
            void submit(io_request* handle, bool allow_spawn, bool is_resubmit) override;
            void cleanup_fd(int fd) noexcept override;
            bool is_fd_epoch_current(int fd, uint32_t epoch) noexcept override;
        };

        fd_epoll_slot* get_fd_slot(epoll_reactor_state& st, int fd, bool create);

        void erase_fd_slot_if_empty(epoll_reactor_state& st, int fd, fd_epoll_slot& slot) {
            if (fd >= 0 && static_cast<size_t>(fd) >= FD_VEC_FAST_LIMIT && slot.empty() && slot.pending_epoch_refs == 0)
                st.fd_map.erase(fd);
        }

        void release_fd_epoch_ref(epoll_reactor_state& st, io_request* h) noexcept {
            const uint32_t cap = linux_io_access::fd_epoch(h);
            if ((cap & 0x80000000u) == 0)
                return;
            linux_io_access::fd_epoch(h) = 0;
            const auto& req = linux_io_access::data(h);
            if (req.fd < 0)
                return;
            std::lock_guard<std::mutex> lk(st.epoll_fd_mtx);
            if (fd_epoll_slot* slot = get_fd_slot(st, req.fd, false)) {
                if (slot->pending_epoch_refs > 0)
                    --slot->pending_epoch_refs;
                erase_fd_slot_if_empty(st, req.fd, *slot);
            }
        }

        void complete_epoll_handle(linux_io_backend& base, io_request* h, int32_t res, uint32_t flags) noexcept {
            if (!h)
                return;
            release_fd_epoch_ref(static_cast<epoll_reactor_state&>(base), h);
            completing_request_guard comp_guard(h);
            op_finish_guard finish_guard;
            const auto& req = linux_io_access::data(h);
            auto cb = linux_io_access::callback(h);
            if (req.opcode == operations::async_cancel || !cb) {
                finish_guard.release();
                on_io_op_finished();
                h->mark_completed();
                return;
            }
            finish_guard.release();
            on_io_op_finished();
            try {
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
                    return &st.fd_vec[fd];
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

        uint32_t get_fd_epoch_locked(const epoll_reactor_state& st, int fd) noexcept {
            if (fd < 0)
                return 0;
            if (static_cast<size_t>(fd) < FD_VEC_FAST_LIMIT)
                return static_cast<size_t>(fd) < st.fd_vec.size() ? st.fd_vec[fd].epoch : 0;
            auto it = st.fd_map.find(fd);
            return it != st.fd_map.end() ? it->second.epoch : 0;
        }

        struct detached_fd_slots {
            io_request* read_h = nullptr;
            io_request* write_h = nullptr;
            io_request* poll_h = nullptr;
            std::vector<io_request*> extra_reads;
            std::vector<io_request*> extra_writes;
            std::vector<io_request*> extra_polls;
        };

        void extract_slot_noexcept(fd_epoll_slot& slot, detached_fd_slots& out) noexcept {
            assert(!out.read_h && !out.write_h && !out.poll_h &&
                   out.extra_reads.empty() && out.extra_writes.empty() && out.extra_polls.empty());
            if (slot.read_handle) {
                out.read_h = slot.read_handle;
                slot.read_handle = nullptr;
            }
            if (slot.write_handle) {
                out.write_h = slot.write_handle;
                slot.write_handle = nullptr;
            }
            if (slot.poll_handle) {
                out.poll_h = slot.poll_handle;
                slot.poll_handle = nullptr;
                slot.poll_events = 0;
            }
            if (slot.extras) {
                if (!slot.extras->reads.empty()) {
                    out.extra_reads = std::move(slot.extras->reads);
                    slot.extras->reads.clear();
                }
                if (!slot.extras->writes.empty()) {
                    out.extra_writes = std::move(slot.extras->writes);
                    slot.extras->writes.clear();
                }
                if (!slot.extras->polls.empty()) {
                    out.extra_polls = std::move(slot.extras->polls);
                    slot.extras->polls.clear();
                }
                slot.extras.reset();
            }
        }

        void complete_detached_slots(epoll_reactor_state& st, const detached_fd_slots& out, int32_t res) noexcept {
            if (out.read_h)
                complete_epoll_handle(st, out.read_h, res, 0);
            if (out.write_h)
                complete_epoll_handle(st, out.write_h, res, 0);
            if (out.poll_h)
                complete_epoll_handle(st, out.poll_h, res, 0);
            for (auto* h : out.extra_reads)
                complete_epoll_handle(st, h, res, 0);
            for (auto* h : out.extra_writes)
                complete_epoll_handle(st, h, res, 0);
            for (auto* h : out.extra_polls)
                complete_epoll_handle(st, h, res, 0);
        }

        void detach_fd_locked(epoll_reactor_state& st, int fd, detached_fd_slots& out) {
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
            extract_slot_noexcept(*slot, out);
        }

        void detach_existing_fd_locked(epoll_reactor_state& st, int fd, detached_fd_slots& out) noexcept {
            if (fd < 0)
                return;
            if (fd_epoll_slot* slot = get_fd_slot(st, fd, false)) {
                ++slot->epoch;
                if (slot->in_epfd && st.epfd >= 0) {
                    ::epoll_ctl(st.epfd, EPOLL_CTL_DEL, fd, nullptr);
                    slot->in_epfd = false;
                    slot->armed_mask = 0;
                }
                extract_slot_noexcept(*slot, out);
            }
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
            detached_fd_slots dangling;
            int32_t res = 0;
            {
                std::lock_guard<std::mutex> lk(st.epoll_fd_mtx);
                if (fd >= 0) {
                    try {
                        detach_fd_locked(st, fd, dangling);
                    } catch (...) {
                        detach_existing_fd_locked(st, fd, dangling);
                    }
                }
                const int rc = (fd >= 0) ? ::close(fd) : -1;
                res = (rc == 0) ? 0 : -(fd >= 0 ? errno : EBADF);
            }
            complete_detached_slots(st, dangling, -ECANCELED);
            complete_epoll_handle(st, h, res, 0);
        }

        void handle_async_cancel_epoll(epoll_reactor_state& st, io_request* cancel_req) {
            auto* target = static_cast<io_request*>(linux_io_access::data(cancel_req).cancel_target);
            bool cancelled_target = false;
            if (target && target->is_in_flight()) {
                const auto& treq = linux_io_access::data(target);
                const auto op = treq.opcode;
                if (op == operations::read || op == operations::write || op == operations::fsync) {
                    cancelled_target = file_pool_try_cancel(st.file_pool, target);
                } else {
                    const int fd = treq.fd;
                    if (fd >= 0) {
                        std::lock_guard<std::mutex> lk(st.epoll_fd_mtx);
                        if (fd_epoll_slot* slot = get_fd_slot(st, fd, false)) {
                            if (slot->read_handle == target) {
                                slot->read_handle = nullptr;
                                if (slot->extras && !slot->extras->reads.empty()) {
                                    slot->read_handle = slot->extras->reads.front();
                                    slot->extras->reads.erase(slot->extras->reads.begin());
                                }
                                cancelled_target = true;
                            } else if (slot->extras) {
                                auto it = std::find(slot->extras->reads.begin(), slot->extras->reads.end(), target);
                                if (it != slot->extras->reads.end()) {
                                    slot->extras->reads.erase(it);
                                    cancelled_target = true;
                                }
                            }

                            if (!cancelled_target) {
                                if (slot->write_handle == target) {
                                    slot->write_handle = nullptr;
                                    if (slot->extras && !slot->extras->writes.empty()) {
                                        slot->write_handle = slot->extras->writes.front();
                                        slot->extras->writes.erase(slot->extras->writes.begin());
                                    }
                                    cancelled_target = true;
                                } else if (slot->extras) {
                                    auto it = std::find(slot->extras->writes.begin(), slot->extras->writes.end(), target);
                                    if (it != slot->extras->writes.end()) {
                                        slot->extras->writes.erase(it);
                                        cancelled_target = true;
                                    }
                                }
                            }

                            if (!cancelled_target) {
                                if (slot->poll_handle == target) {
                                    slot->poll_handle = nullptr;
                                    slot->poll_events = 0;
                                    if (slot->extras && !slot->extras->polls.empty()) {
                                        slot->poll_handle = slot->extras->polls.front();
                                        slot->poll_events = poll_mask_to_epoll(linux_io_access::data(slot->poll_handle).mask);
                                        slot->extras->polls.erase(slot->extras->polls.begin());
                                    }
                                    cancelled_target = true;
                                } else if (slot->extras) {
                                    auto it = std::find(slot->extras->polls.begin(), slot->extras->polls.end(), target);
                                    if (it != slot->extras->polls.end()) {
                                        slot->extras->polls.erase(it);
                                        cancelled_target = true;
                                    }
                                }
                            }

                            if (cancelled_target) {
                                slot->maybe_release_extras();
                                sync_fd_epoll(st, fd, *slot);
                            }
                        }
                    }
                }
            }
            if (cancelled_target)
                complete_epoll_handle(st, target, -ECANCELED, 0);
            complete_epoll_handle(st, cancel_req, 0, 0);
        }

        void fail_slot_on_epoll_error_locked(epoll_reactor_state& st, int fd, fd_epoll_slot& slot, detached_fd_slots& out) noexcept {
            extract_slot_noexcept(slot, out);
            slot.in_epfd = false;
            slot.armed_mask = 0;
            erase_fd_slot_if_empty(st, fd, slot);
        }

        bool build_submissions_epoll(epoll_reactor_state& st) {
            io_request* handles[256];
            size_t count;
            bool any = false;
            pending_done completed[256];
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
                    size_t completed_count = 0;
                    detached_fd_slots err_slots;
                    int32_t err_code = 0;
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
                                    completed[completed_count++] = {h, -ECANCELED};
                                    continue;
                                }
                                if (req.opcode != operations::nop && fd >= 0 &&
                                    (get_fd_epoch_locked(st, fd) & 0x7FFFFFFFu) != (linux_io_access::fd_epoch(h) & 0x7FFFFFFFu)) {
                                    completed[completed_count++] = {h, -ECANCELED};
                                    continue;
                                }

                                int32_t res = 0;
                                uint32_t poll_mask = 0;
                                const op_status status = try_execute_socket_op(h, res, poll_mask);
                                if (status == op_status::done) {
                                    completed[completed_count++] = {h, res};
                                    continue;
                                }

                                fd_epoll_slot* slot = get_fd_slot(st, fd, true);
                                if (!slot) {
                                    completed[completed_count++] = {h, -EBADF};
                                    continue;
                                }
                                active_slot = slot;
                                if (status == op_status::wait_read) {
                                    if (!slot->read_handle) {
                                        slot->read_handle = h;
                                        inserted = inserted_kind::read_head;
                                    } else {
                                        slot->ensure_extras().reads.push_back(h);
                                        inserted = inserted_kind::read_extra;
                                    }
                                } else if (status == op_status::wait_write) {
                                    if (!slot->write_handle) {
                                        slot->write_handle = h;
                                        inserted = inserted_kind::write_head;
                                    } else {
                                        slot->ensure_extras().writes.push_back(h);
                                        inserted = inserted_kind::write_extra;
                                    }
                                } else {
                                    if (!slot->poll_handle) {
                                        slot->poll_handle = h;
                                        slot->poll_events = poll_mask;
                                        inserted = inserted_kind::poll_head;
                                    } else {
                                        slot->ensure_extras().polls.push_back(h);
                                        inserted = inserted_kind::poll_extra;
                                    }
                                }
                                if (const int err = sync_fd_epoll(st, fd, *slot); err != 0) {
                                    err_code = -err;
                                    fail_slot_on_epoll_error_locked(st, fd, *slot, err_slots);
                                    break;
                                }
                            } catch (...) {
                                if (active_slot) {
                                    switch (inserted) {
                                    case inserted_kind::read_head:
                                        if (active_slot->read_handle == h)
                                            active_slot->read_handle = nullptr;
                                        break;
                                    case inserted_kind::read_extra:
                                        if (active_slot->extras && !active_slot->extras->reads.empty() && active_slot->extras->reads.back() == h)
                                            active_slot->extras->reads.pop_back();
                                        break;
                                    case inserted_kind::write_head:
                                        if (active_slot->write_handle == h)
                                            active_slot->write_handle = nullptr;
                                        break;
                                    case inserted_kind::write_extra:
                                        if (active_slot->extras && !active_slot->extras->writes.empty() && active_slot->extras->writes.back() == h)
                                            active_slot->extras->writes.pop_back();
                                        break;
                                    case inserted_kind::poll_head:
                                        if (active_slot->poll_handle == h) {
                                            active_slot->poll_handle = nullptr;
                                            active_slot->poll_events = 0;
                                        }
                                        break;
                                    case inserted_kind::poll_extra:
                                        if (active_slot->extras && !active_slot->extras->polls.empty() && active_slot->extras->polls.back() == h)
                                            active_slot->extras->polls.pop_back();
                                        break;
                                    case inserted_kind::none:
                                        break;
                                    }
                                    active_slot->maybe_release_extras();
                                }
                                failed_oom = true;
                                failed_at = idx - 1;
                                break;
                            }
                        }
                    }
                    for (size_t i = 0; i < completed_count; ++i)
                        complete_epoll_handle(st, completed[i].h, completed[i].res, 0);
                    if (err_code != 0)
                        complete_detached_slots(st, err_slots, err_code);
                    if (failed_oom) {
                        for (std::size_t rem = failed_at; rem < count; ++rem)
                            complete_epoll_handle(st, handles[rem], -ENOMEM, 0);
                        break;
                    }
                }
            }
            return any;
        }

        void dispatch_epoll_event(epoll_reactor_state& st, const epoll_event& ev) {
            const int fd = static_cast<int>(ev.data.u64);
            pending_done stack_done[3]{};
            size_t stack_count = 0;
            detached_fd_slots err_slots;
            int32_t err_code = 0;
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
                        if (slot->extras && !slot->extras->reads.empty()) {
                            slot->read_handle = slot->extras->reads.front();
                            slot->extras->reads.erase(slot->extras->reads.begin());
                        }
                        stack_done[stack_count++] = {rh, res};
                    }
                }

                if (slot->write_handle && (ev.events & (EPOLLOUT | EPOLLERR | EPOLLHUP))) {
                    io_request* wh = slot->write_handle;
                    int32_t res = 0;
                    uint32_t unused = 0;
                    if (try_execute_socket_op(wh, res, unused) == op_status::done) {
                        slot->write_handle = nullptr;
                        if (slot->extras && !slot->extras->writes.empty()) {
                            slot->write_handle = slot->extras->writes.front();
                            slot->extras->writes.erase(slot->extras->writes.begin());
                        }
                        stack_done[stack_count++] = {wh, res};
                    }
                }

                if (slot->poll_handle && (ev.events & (slot->poll_events | EPOLLERR | EPOLLHUP))) {
                    io_request* ph = slot->poll_handle;
                    slot->poll_handle = nullptr;
                    slot->poll_events = 0;
                    if (slot->extras && !slot->extras->polls.empty()) {
                        slot->poll_handle = slot->extras->polls.front();
                        slot->poll_events = poll_mask_to_epoll(linux_io_access::data(slot->poll_handle).mask);
                        slot->extras->polls.erase(slot->extras->polls.begin());
                    }
                    const int32_t poll_res = linux_io_access::cancel_requested(ph).load(std::memory_order_acquire)
                                                 ? -ECANCELED
                                                 : epoll_to_poll_mask(ev.events);
                    stack_done[stack_count++] = {ph, poll_res};
                }
                slot->maybe_release_extras();

                try {
                    if (const int err = sync_fd_epoll(st, fd, *slot); err != 0) {
                        err_code = -err;
                        detach_existing_fd_locked(st, fd, err_slots);
                        erase_fd_slot_if_empty(st, fd, *slot);
                    }
                } catch (...) {
                    err_code = -ENOMEM;
                    detach_existing_fd_locked(st, fd, err_slots);
                    erase_fd_slot_if_empty(st, fd, *slot);
                }
            }

            for (size_t i = 0; i < stack_count; ++i)
                complete_epoll_handle(st, stack_done[i].h, stack_done[i].res, 0);
            if (err_code != 0)
                complete_detached_slots(st, err_slots, err_code);
        }

        bool epoll_reactor_state::has_ready_work() noexcept {
            if (pending_submissions.load(std::memory_order_acquire) != 0)
                return true;
            return file_pool.ready_completions.load(std::memory_order_acquire) != 0;
        }

        bool epoll_reactor_state::poll_impl(int timeout_ms, bool allow_when_stopped) {
            if (epfd < 0 || (!allow_when_stopped && reactor_context().stopped.load(std::memory_order_acquire)))
                return false;
            bool progressed = false;
            while (build_submissions_epoll(*this) || file_pool_drain_completions(*this, file_pool, &complete_epoll_handle))
                progressed = true;

            int wait_ms = progressed ? 0 : timeout_ms;
            for (;;) {
                if (!allow_when_stopped && reactor_context().stopped.load(std::memory_order_acquire))
                    break;
                epoll_event events[64];
                const int n = ::epoll_wait(epfd, events, 64, wait_ms);
                if (n < 0) {
                    if (errno == EINTR) {
                        while (build_submissions_epoll(*this) || file_pool_drain_completions(*this, file_pool, &complete_epoll_handle))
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
                while (build_submissions_epoll(*this) || file_pool_drain_completions(*this, file_pool, &complete_epoll_handle)) {
                    more = true;
                    progressed = true;
                }

                if (n < 64 && !more)
                    break;
                wait_ms = 0;
            }
            return progressed;
        }

        bool epoll_reactor_state::poll(int timeout_ms) {
            return poll_impl(timeout_ms, false);
        }

        bool epoll_reactor_state::poll_one_for_cancel() noexcept {
            try {
                return poll_impl(1, true);
            } catch (...) {
                return false;
            }
        }

        void epoll_reactor_state::shutdown_drain() noexcept {
            file_pool_shutdown(*this, file_pool, &complete_epoll_handle);

            io_request* handles[256];
            size_t count;
            while ((count = queue.try_dequeue_bulk(handles, 256)) > 0) {
                pending_submissions.fetch_sub(static_cast<uint32_t>(count), std::memory_order_acq_rel);
                for (size_t i = 0; i < count; ++i) {
                    if (linux_io_access::data(handles[i]).opcode == operations::close)
                        handle_close_epoll(*this, handles[i]);
                    else
                        complete_epoll_handle(*this, handles[i], -ECANCELED, 0);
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
                                     (s.extras ? (s.extras->reads.size() + s.extras->writes.size() + s.extras->polls.size()) : 0u);
                    }
                    for (const auto& [fd, s] : fd_map) {
                        (void)fd;
                        estimated += (s.read_handle ? 1u : 0u) + (s.write_handle ? 1u : 0u) + (s.poll_handle ? 1u : 0u) +
                                     (s.extras ? (s.extras->reads.size() + s.extras->writes.size() + s.extras->polls.size()) : 0u);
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
                        if (slot.extras) {
                            while (!slot.extras->reads.empty()) {
                                if (!push_or_stage(slot.extras->reads.back()))
                                    break;
                                slot.extras->reads.pop_back();
                            }
                            while (!slot.extras->writes.empty()) {
                                if (!push_or_stage(slot.extras->writes.back()))
                                    break;
                                slot.extras->writes.pop_back();
                            }
                            while (!slot.extras->polls.empty()) {
                                if (!push_or_stage(slot.extras->polls.back()))
                                    break;
                                slot.extras->polls.pop_back();
                            }
                            slot.maybe_release_extras();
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
                    complete_epoll_handle(*this, overflow[i], -ECANCELED, 0);
                if (!more_overflow)
                    break;
            }
            for (auto* dh : dangling)
                complete_epoll_handle(*this, dh, -ECANCELED, 0);
        }

        void epoll_reactor_state::submit(io_request* handle, bool allow_spawn, bool is_resubmit) {
            auto& req = linux_io_access::data(handle);
            if (!is_resubmit && req.opcode != operations::async_cancel)
                linux_io_access::cancel_requested(handle).store(false, std::memory_order_relaxed);
            linux_io_access::mark_in_flight(handle);
            on_io_op_started();

            if (req.opcode != operations::async_cancel &&
                req.opcode != operations::nop &&
                req.opcode != operations::close &&
                req.fd >= 0) {
                try {
                    std::lock_guard<std::mutex> lk(epoll_fd_mtx);
                    if (fd_epoll_slot* slot = get_fd_slot(*this, req.fd, true)) {
                        const uint32_t ep = slot->epoch & 0x7FFFFFFFu;
                        linux_io_access::fd_epoch(handle) = ep | 0x80000000u;
                        ++slot->pending_epoch_refs;
                    } else {
                        linux_io_access::fd_epoch(handle) = 0;
                    }
                } catch (...) {
                    on_io_op_finished();
                    linux_io_access::clear_in_flight(handle);
                    throw;
                }
            }

            if (req.opcode == operations::read || req.opcode == operations::write || req.opcode == operations::fsync) {
                try {
                    file_pool_submit(*this, file_pool, handle);
                } catch (...) {
                    release_fd_epoch_ref(*this, handle);
                    on_io_op_finished();
                    linux_io_access::clear_in_flight(handle);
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
                release_fd_epoch_ref(*this, handle);
                on_io_op_finished();
                linux_io_access::clear_in_flight(handle);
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
            return (get_fd_epoch_locked(*this, fd) & 0x7FFFFFFFu) == (epoch & 0x7FFFFFFFu);
        }

        void epoll_reactor_state::cleanup_fd(int fd) noexcept {
            if (fd < 0)
                return;
            detached_fd_slots slot_dangling;
            {
                std::lock_guard<std::mutex> lk(epoll_fd_mtx);
                if (epfd < 0)
                    return;
                try {
                    detach_fd_locked(*this, fd, slot_dangling);
                } catch (...) {
                    detach_existing_fd_locked(*this, fd, slot_dangling);
                }
                if (fd_epoll_slot* slot = get_fd_slot(*this, fd, false))
                    erase_fd_slot_if_empty(*this, fd, *slot);
            }
            complete_detached_slots(*this, slot_dangling, -ECANCELED);
            io_request* file_dangling = file_pool_cancel_fd(file_pool, fd);
            while (file_dangling) {
                auto& fc = linux_io_access::data(file_dangling).file_comp;
                io_request* next = fc.next;
                fc.next = nullptr;
                complete_epoll_handle(*this, file_dangling, -ECANCELED, 0);
                file_dangling = next;
            }
        }
    }

    linux_io_backend* create_epoll_reactor(int wakeup_eventfd, int& out_err) {
        const int epfd = ::epoll_create1(EPOLL_CLOEXEC);
        if (epfd < 0) {
            out_err = errno;
            fast_task::detail::log_printf(
                fast_task::log_level::error,
                "io/epoll",
                "epoll_create1 failed: %s",
                std::strerror(out_err)
            );
            return nullptr;
        }
        if (wakeup_eventfd >= 0) {
            epoll_event ev{};
            ev.events = EPOLLIN;
            ev.data.u64 = EPOLL_WAKEUP_TAG;
            if (::epoll_ctl(epfd, EPOLL_CTL_ADD, wakeup_eventfd, &ev) < 0) {
                out_err = errno;
                ::close(epfd);
                fast_task::detail::log_printf(
                    fast_task::log_level::error,
                    "io/epoll",
                    "epoll_ctl wakeup_eventfd failed: %s",
                    std::strerror(out_err)
                );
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
