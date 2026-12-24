// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include <tasks/io/linux/linux_state.hpp>

#if FT_ENABLE_IO_URING

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <liburing.h>
#include <mutex>
#include <poll.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

#include <tasks/util/log.hpp>

namespace fast_task::io::detail {
    namespace {
        constexpr uintptr_t WAKEUP_USER_DATA = 1;
        constexpr uintptr_t LINKED_PREREQ_TAG = 2;
        constexpr uint32_t MAX_SPLICE_CHUNK = 65536u;

        constexpr uint8_t URING_REMAINING_MASK = 0x03u;
        constexpr uint8_t URING_MAIN_CQE_SEEN = 0x04u;
        constexpr uint8_t URING_IS_CLOSE = 0x08u;
        constexpr uint8_t URING_NEED_PREREQ_CANCEL = 0x10u;
        constexpr uint8_t URING_CANCEL_SENT = 0x20u;
        constexpr uint8_t URING_IN_LIST = 0x40u;

        struct uring_reactor_state final : linux_io_backend {
            io_uring ring{};
            std::mutex cq_lock;
            std::mutex in_ring_mtx;
            io_request* in_ring_head = nullptr;
            io_request* in_ring_tail = nullptr;
            size_t in_ring_count = 0;
            bool wake_armed = false;
            bool multishot_poll_supported = true;
            bool ring_initialized = false;

            void in_ring_insert_locked(io_request* req, uint8_t remaining_sqes, bool is_close, bool need_prereq_cancel) noexcept {
                uint8_t flags = static_cast<uint8_t>(remaining_sqes & URING_REMAINING_MASK);
                if (is_close)
                    flags |= URING_IS_CLOSE;
                if (need_prereq_cancel)
                    flags |= URING_NEED_PREREQ_CANCEL;
                flags |= URING_IN_LIST;
                linux_io_access::uring_flags(req) = flags;
                linux_io_access::ring_main_res(req) = 0;
                linux_io_access::ring_main_flags(req) = 0;
                linux_io_access::ring_prev(req) = in_ring_tail;
                linux_io_access::ring_next(req) = nullptr;
                if (in_ring_tail)
                    linux_io_access::ring_next(in_ring_tail) = req;
                else
                    in_ring_head = req;
                in_ring_tail = req;
                ++in_ring_count;
            }

            void in_ring_remove_locked(io_request* req) noexcept {
                uint8_t& flags = linux_io_access::uring_flags(req);
                if ((flags & URING_IN_LIST) == 0)
                    return;
                flags &= static_cast<uint8_t>(~URING_IN_LIST);
                io_request* prev = linux_io_access::ring_prev(req);
                io_request* next = linux_io_access::ring_next(req);
                if (prev)
                    linux_io_access::ring_next(prev) = next;
                else
                    in_ring_head = next;
                if (next)
                    linux_io_access::ring_prev(next) = prev;
                else
                    in_ring_tail = prev;
                linux_io_access::ring_prev(req) = nullptr;
                linux_io_access::ring_next(req) = nullptr;
                --in_ring_count;
            }

            ~uring_reactor_state() override {
                shutdown_drain();
            }

            bool has_ready_work() noexcept override;
            bool poll_impl(int timeout_ms, bool allow_when_stopped);
            bool poll(int timeout_ms) override;
            bool poll_one_for_cancel() noexcept override;
            void shutdown_drain() noexcept override;
            void submit(io_request* handle, bool allow_spawn, bool is_resubmit) override;
        };

        void complete_uring_handle_noexcept(io_request* h, int32_t res, uint32_t flags) noexcept {
            if (!h)
                return;
            completing_request_guard comp_guard(h);
            op_finish_guard finish_guard;
            auto cb = linux_io_access::callback(h);
            const auto op = linux_io_access::data(h).opcode;
            if (op == operations::async_cancel || !cb) {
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

        void* linked_prereq_data(io_request* h) noexcept {
            return reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(h) | LINKED_PREREQ_TAG);
        }

        unsigned needed_sqes_for(const io_request* h) noexcept {
            const auto& req = linux_io_access::data(h);
            switch (req.opcode) {
            case operations::fast_connect:
                return (req.b.buf && req.b.len > 0) ? 2u : 1u;
            case operations::async_cancel:
                if (req.cancel_target) {
                    const auto& target_req = linux_io_access::data(static_cast<const io_request*>(req.cancel_target));
                    if (target_req.opcode == operations::fast_connect && target_req.b.buf && target_req.b.len > 0)
                        return 2u;
                }
                return 1u;
            default:
                return 1u;
            }
        }

        void arm_wakeup_on(uring_reactor_state& st) noexcept {
            if (!st.ring_initialized || st.wakeup_eventfd < 0) {
                st.wake_armed = false;
                return;
            }
            io_uring_sqe* sqe = io_uring_get_sqe(&st.ring);
            if (!sqe) {
                io_uring_submit(&st.ring);
                sqe = io_uring_get_sqe(&st.ring);
            }
            if (!sqe) {
                st.wake_armed = false;
                return;
            }
#ifdef IORING_POLL_ADD_MULTI
            if (st.multishot_poll_supported)
                io_uring_prep_poll_multishot(sqe, st.wakeup_eventfd, POLLIN);
            else
#endif
                io_uring_prep_poll_add(sqe, st.wakeup_eventfd, POLLIN);
            io_uring_sqe_set_data(sqe, reinterpret_cast<void*>(WAKEUP_USER_DATA));
            st.wake_armed = true;
        }

        bool resubmit_uring(uring_reactor_state& st, io_request* handle) {
            if (linux_io_access::cancel_requested(handle).load(std::memory_order_acquire))
                return false;
            st.pending_submissions.fetch_add(1, std::memory_order_release);
            try {
                st.queue.enqueue(handle);
            } catch (...) {
                st.pending_submissions.fetch_sub(1, std::memory_order_release);
                throw;
            }
            return true;
        }

        void drain_uring(uring_reactor_state& st, bool draining_for_shutdown = false) {
            if (!st.ring_initialized)
                return;

            struct raw_cqe {
                uintptr_t user_data;
                int32_t res;
                uint32_t flags;
            };
            static constexpr unsigned MAX_CQE_BATCH = 64;
            io_uring_cqe* cqes[MAX_CQE_BATCH];
            raw_cqe batch[MAX_CQE_BATCH];
            bool ready[MAX_CQE_BATCH];

            for (;;) {
                unsigned n = 0;
                {
                    std::lock_guard cq_guard(st.cq_lock);
                    n = io_uring_peek_batch_cqe(&st.ring, cqes, MAX_CQE_BATCH);
                    if (n == 0)
                        break;
                    for (unsigned i = 0; i < n; ++i) {
                        batch[i].user_data = reinterpret_cast<uintptr_t>(io_uring_cqe_get_data(cqes[i]));
                        batch[i].res = cqes[i]->res;
                        batch[i].flags = cqes[i]->flags;
                    }
                    io_uring_cq_advance(&st.ring, n);
                }

                bool need_rearm_wake = false;
                bool any_req = false;
                for (unsigned i = 0; i < n; ++i) {
                    ready[i] = false;
                    const uintptr_t ud = batch[i].user_data;
                    if (ud == static_cast<uintptr_t>(LIBURING_UDATA_TIMEOUT))
                        continue;
                    if (ud == WAKEUP_USER_DATA) {
                        drain_eventfd(st.wakeup_eventfd);
#ifdef IORING_CQE_F_MORE
                        if ((batch[i].flags & IORING_CQE_F_MORE) == 0) {
                            st.wake_armed = false;
                            if (batch[i].res == -EINVAL)
                                st.multishot_poll_supported = false;
                            need_rearm_wake = true;
                        }
#else
                        st.wake_armed = false;
                        need_rearm_wake = true;
#endif
                        continue;
                    }
                    if ((ud & ~LINKED_PREREQ_TAG) != 0)
                        any_req = true;
                }

                if (need_rearm_wake && !draining_for_shutdown && !reactor_context().stopped.load(std::memory_order_acquire))
                    arm_wakeup_on(st);

                if (any_req) {
                    std::lock_guard rg(st.in_ring_mtx);
                    for (unsigned i = 0; i < n; ++i) {
                        const uintptr_t ud = batch[i].user_data;
                        if (ud == static_cast<uintptr_t>(LIBURING_UDATA_TIMEOUT) || ud == WAKEUP_USER_DATA)
                            continue;
                        if ((ud & LINKED_PREREQ_TAG) != 0) {
                            auto* handle = reinterpret_cast<io_request*>(ud & ~LINKED_PREREQ_TAG);
                            if (!handle)
                                continue;
                            uint8_t& uflags = linux_io_access::uring_flags(handle);
                            if ((uflags & URING_IN_LIST) != 0) {
                                auto& hreq = linux_io_access::data(handle);
                                if (batch[i].res < 0 && hreq.linked_error == 0)
                                    hreq.linked_error = batch[i].res;
                                uint8_t rem = static_cast<uint8_t>(uflags & URING_REMAINING_MASK);
                                if (rem > 0) {
                                    --rem;
                                    uflags = static_cast<uint8_t>((uflags & ~URING_REMAINING_MASK) | rem);
                                }
                                if (rem == 0 && (uflags & URING_MAIN_CQE_SEEN) != 0) {
                                    batch[i].res = linux_io_access::ring_main_res(handle);
                                    batch[i].flags = linux_io_access::ring_main_flags(handle);
                                    st.in_ring_remove_locked(handle);
                                    ready[i] = true;
                                }
                            }
                        } else {
                            auto* handle = reinterpret_cast<io_request*>(ud);
                            if (!handle)
                                continue;
                            uint8_t& uflags = linux_io_access::uring_flags(handle);
                            if ((uflags & URING_IN_LIST) != 0) {
                                uint8_t rem = static_cast<uint8_t>(uflags & URING_REMAINING_MASK);
                                if (rem > 0) {
                                    --rem;
                                    uflags = static_cast<uint8_t>((uflags & ~URING_REMAINING_MASK) | rem);
                                }
                                if (rem > 0) {
                                    uflags |= URING_MAIN_CQE_SEEN;
                                    linux_io_access::ring_main_res(handle) = batch[i].res;
                                    linux_io_access::ring_main_flags(handle) = batch[i].flags;
                                } else {
                                    st.in_ring_remove_locked(handle);
                                    ready[i] = true;
                                }
                            } else {
                                ready[i] = true;
                            }
                        }
                    }
                }

                for (unsigned i = 0; i < n; ++i) {
                    if (!ready[i])
                        continue;
                    auto* handle = reinterpret_cast<io_request*>(batch[i].user_data & ~LINKED_PREREQ_TAG);
                    int32_t res = batch[i].res;
                    uint32_t flags = batch[i].flags;

                auto& req = linux_io_access::data(handle);
                auto cb = linux_io_access::callback(handle);

                if (req.opcode == operations::async_cancel || !cb) {
                    complete_uring_handle_noexcept(handle, res, flags);
                    continue;
                }

                if (draining_for_shutdown) {
                    if (req.opcode == operations::close) {
                        int32_t close_res = res;
                        if (close_res == -ECANCELED && req.fd >= 0)
                            close_res = (::close(req.fd) == 0) ? 0 : -errno;
                        complete_uring_handle_noexcept(handle, close_res, flags);
                    } else {
                        complete_uring_handle_noexcept(handle, -ECANCELED, flags);
                    }
                    continue;
                }

                if (res == -ECANCELED && req.linked_error < 0)
                    res = req.linked_error;

                if (req.opcode == operations::write &&
                    req.offset == UINT64_MAX &&
                    (res == -EOPNOTSUPP || res == -ENOTSUP || res == -EINVAL || res == -ENOSYS)) {
                    res = fallback_append_write(st, req.fd, req.b.buf, req.b.len);
                }

                if (req.opcode == operations::sendfile || req.opcode == operations::sendv_file) {
                    auto try_resubmit = [&]() -> bool {
                        try {
                            if (resubmit_uring(st, handle))
                                return true;
                        } catch (...) {
                            res = -ENOMEM;
                            return false;
                        }
                        res = -ECANCELED;
                        return false;
                    };

                    auto next_after_pipe_empty = [&]() -> bool {
                        if (req.splice_fds.len > 0) {
                            req.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::file_to_pipe);
                            return try_resubmit();
                        }
                        if (req.opcode == operations::sendv_file && req.send_file_v.postfix_len > 0) {
                            req.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::postfix);
                            return try_resubmit();
                        }
                        res = static_cast<int32_t>(req.splice_total);
                        return false;
                    };

                    const auto stage = static_cast<splice_stage_t>(req.send_file_v.splice_stage);
                    bool need_resubmit = false;
                    switch (stage) {
                    case splice_stage_t::prefix:
                        if (res > 0) {
                            const uint32_t sent = static_cast<uint32_t>(res);
                            const uint32_t adv = std::min(sent, req.send_file_v.prefix_len);
                            req.send_file_v.prefix = static_cast<const uint8_t*>(req.send_file_v.prefix) + adv;
                            req.send_file_v.prefix_len -= adv;
                            req.splice_total += adv;
                            if (req.send_file_v.prefix_len > 0)
                                need_resubmit = try_resubmit();
                            else
                                need_resubmit = next_after_pipe_empty();
                        } else if (res == -EAGAIN || res == -EWOULDBLOCK) {
                            req.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::wait_pollout_prefix);
                            need_resubmit = try_resubmit();
                        } else if (res == -EINTR) {
                            need_resubmit = try_resubmit();
                        } else if (res == 0) {
                            res = -EPIPE;
                        }
                        break;

                    case splice_stage_t::wait_pollout_prefix:
                        if (res >= 0) {
                            req.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::prefix);
                            need_resubmit = try_resubmit();
                        }
                        break;

                    case splice_stage_t::file_to_pipe:
                        if (req.splice_fds.len == 0) {
                            res = static_cast<int32_t>(req.splice_total);
                        } else if (res > 0) {
                            const uint32_t got = static_cast<uint32_t>(res);
                            req.send_file_v.pipe_buffered = got;
                            req.offset += got;
                            if (req.splice_fds.len != UINT32_MAX) {
                                req.splice_fds.len = (req.splice_fds.len > got) ? (req.splice_fds.len - got) : 0;
                            }
                            req.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::pipe_to_sock);
                            need_resubmit = try_resubmit();
                        } else if (res == 0) {
                            req.splice_fds.len = 0;
                            need_resubmit = next_after_pipe_empty();
                        } else if (res == -EINTR || res == -EAGAIN || res == -EWOULDBLOCK) {
                            need_resubmit = try_resubmit();
                        }
                        break;

                    case splice_stage_t::pipe_to_sock:
                        if (res > 0) {
                            const uint32_t sent = static_cast<uint32_t>(res);
                            const uint32_t drained = std::min(sent, req.send_file_v.pipe_buffered);
                            req.send_file_v.pipe_buffered -= drained;
                            req.splice_total += drained;
                            if (req.send_file_v.pipe_buffered > 0)
                                need_resubmit = try_resubmit();
                            else
                                need_resubmit = next_after_pipe_empty();
                        } else if (res == -EAGAIN || res == -EWOULDBLOCK) {
                            req.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::wait_pollout_pipe);
                            need_resubmit = try_resubmit();
                        } else if (res == -EINTR) {
                            need_resubmit = try_resubmit();
                        } else if (res == 0) {
                            res = -EPIPE;
                        }
                        break;

                    case splice_stage_t::wait_pollout_pipe:
                        if (res >= 0) {
                            req.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::pipe_to_sock);
                            need_resubmit = try_resubmit();
                        }
                        break;

                    case splice_stage_t::postfix:
                        if (res > 0) {
                            const uint32_t sent = static_cast<uint32_t>(res);
                            const uint32_t adv = std::min(sent, req.send_file_v.postfix_len);
                            req.send_file_v.postfix = static_cast<const uint8_t*>(req.send_file_v.postfix) + adv;
                            req.send_file_v.postfix_len -= adv;
                            req.splice_total += adv;
                            if (req.send_file_v.postfix_len > 0)
                                need_resubmit = try_resubmit();
                            else
                                res = static_cast<int32_t>(req.splice_total);
                        } else if (res == -EAGAIN || res == -EWOULDBLOCK) {
                            req.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::wait_pollout_postfix);
                            need_resubmit = try_resubmit();
                        } else if (res == -EINTR) {
                            need_resubmit = try_resubmit();
                        } else if (res == 0) {
                            res = -EPIPE;
                        }
                        break;

                    case splice_stage_t::wait_pollout_postfix:
                        if (res >= 0) {
                            req.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::postfix);
                            need_resubmit = try_resubmit();
                        }
                        break;

                    default:
                        break;
                    }

                    if (need_resubmit)
                        continue;
                } else if (req.opcode == operations::sendv_file_postfix) {
                    if (res >= 0)
                        res += static_cast<int32_t>(req.splice_total);
                }

                complete_uring_handle_noexcept(handle, res, flags);
                }
            }
        }

        bool prepare_handle_sqe(uring_reactor_state& st, io_request* h) {
            if (!st.ring_initialized)
                return false;

            auto& req = linux_io_access::data(h);
            if (req.opcode != operations::async_cancel &&
                req.opcode != operations::close &&
                req.opcode != operations::nop &&
                linux_io_access::cancel_requested(h).load(std::memory_order_acquire)) {
                complete_uring_handle_noexcept(h, -ECANCELED, 0);
                return true;
            }

            const unsigned needed = needed_sqes_for(h);
            if (io_uring_sq_space_left(&st.ring) < needed)
                io_uring_submit(&st.ring);
            if (io_uring_sq_space_left(&st.ring) < needed) {
                drain_uring(st);
                io_uring_submit(&st.ring);
            }
            if (io_uring_sq_space_left(&st.ring) < needed)
                return false;

            io_uring_sqe* sqes[4] = {};
            for (unsigned i = 0; i < needed; ++i) {
                sqes[i] = io_uring_get_sqe(&st.ring);
                if (!sqes[i]) {
                    for (unsigned j = 0; j < i; ++j) {
                        io_uring_prep_nop(sqes[j]);
                        io_uring_sqe_set_data(sqes[j], nullptr);
                    }
                    return false;
                }
            }

            req.linked_error = 0;

            {
                std::lock_guard rg(st.in_ring_mtx);
                const bool is_close = (req.opcode == operations::close);
                const bool need_prereq_cancel = (req.opcode == operations::fast_connect && needed == 2u);
                st.in_ring_insert_locked(h, static_cast<uint8_t>(needed), is_close, need_prereq_cancel);
            }

            switch (req.opcode) {
            case operations::nop:
                io_uring_prep_nop(sqes[0]);
                io_uring_sqe_set_data(sqes[0], h);
                break;
            case operations::connect:
                io_uring_prep_connect(sqes[0], req.fd, req.addr_target.addr, req.addr_target.len);
                io_uring_sqe_set_data(sqes[0], h);
                break;
            case operations::fast_connect:
                io_uring_prep_connect(sqes[0], req.fd, req.addr_target.addr, req.addr_target.len);
                if (needed == 2u) {
                    io_uring_sqe_set_data(sqes[0], linked_prereq_data(h));
                    sqes[0]->flags |= IOSQE_IO_LINK;
                    io_uring_prep_send(sqes[1], req.fd, req.b.buf, req.b.len, 0);
                    io_uring_sqe_set_data(sqes[1], h);
                } else {
                    io_uring_sqe_set_data(sqes[0], h);
                }
                break;
            case operations::recv:
                io_uring_prep_recv(sqes[0], req.fd, const_cast<void*>(req.b.buf), req.b.len, req.flags);
                io_uring_sqe_set_data(sqes[0], h);
                break;
            case operations::send:
                io_uring_prep_send(sqes[0], req.fd, req.b.buf, req.b.len, req.flags);
                io_uring_sqe_set_data(sqes[0], h);
                break;
            case operations::close:
                io_uring_prep_close(sqes[0], req.fd);
                io_uring_sqe_set_data(sqes[0], h);
                break;
            case operations::accept:
                io_uring_prep_accept(sqes[0], req.fd, req.addr_recv.addr, req.addr_recv.len, req.flags);
                io_uring_sqe_set_data(sqes[0], h);
                break;
            case operations::recvmsg:
                io_uring_prep_recvmsg(sqes[0], req.fd, req.pMsg, req.flags);
                io_uring_sqe_set_data(sqes[0], h);
                break;
            case operations::sendmsg:
                io_uring_prep_sendmsg(sqes[0], req.fd, req.pMsg, req.flags);
                io_uring_sqe_set_data(sqes[0], h);
                break;
            case operations::sendfile:
            case operations::sendv_file: {
                const auto stage = static_cast<splice_stage_t>(req.send_file_v.splice_stage);
                switch (stage) {
                case splice_stage_t::prefix:
                    io_uring_prep_send(sqes[0], req.fd, req.send_file_v.prefix, req.send_file_v.prefix_len, MSG_NOSIGNAL);
                    io_uring_sqe_set_data(sqes[0], h);
                    break;
                case splice_stage_t::file_to_pipe:
                    if (req.splice_fds.len == 0) {
                        if (req.opcode == operations::sendv_file && req.send_file_v.postfix_len > 0) {
                            req.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::postfix);
                            io_uring_prep_send(sqes[0], req.fd, req.send_file_v.postfix, req.send_file_v.postfix_len, MSG_NOSIGNAL);
                        } else {
                            io_uring_prep_nop(sqes[0]);
                        }
                        io_uring_sqe_set_data(sqes[0], h);
                    } else {
                        const uint32_t splice_len = std::min<uint32_t>(req.splice_fds.len, MAX_SPLICE_CHUNK);
                        io_uring_prep_splice(sqes[0], req.splice_fds.file_fd, static_cast<int64_t>(req.offset), req.splice_fds.pipe_wfd, -1, splice_len, SPLICE_F_MOVE);
                        io_uring_sqe_set_data(sqes[0], h);
                    }
                    break;
                case splice_stage_t::pipe_to_sock:
                    io_uring_prep_splice(sqes[0], req.splice_fds.pipe_rfd, -1, req.fd, -1, req.send_file_v.pipe_buffered, SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
                    io_uring_sqe_set_data(sqes[0], h);
                    break;
                case splice_stage_t::postfix:
                    io_uring_prep_send(sqes[0], req.fd, req.send_file_v.postfix, req.send_file_v.postfix_len, MSG_NOSIGNAL);
                    io_uring_sqe_set_data(sqes[0], h);
                    break;
                case splice_stage_t::wait_pollout_prefix:
                case splice_stage_t::wait_pollout_pipe:
                case splice_stage_t::wait_pollout_postfix:
                    io_uring_prep_poll_add(sqes[0], req.fd, POLLOUT);
                    io_uring_sqe_set_data(sqes[0], h);
                    break;
                default:
                    io_uring_prep_nop(sqes[0]);
                    io_uring_sqe_set_data(sqes[0], h);
                    break;
                }
                break;
            }
            case operations::sendv_file_postfix:
                io_uring_prep_send(sqes[0], req.fd, req.send_file_v.postfix, req.send_file_v.postfix_len, MSG_NOSIGNAL);
                io_uring_sqe_set_data(sqes[0], h);
                break;
            case operations::async_cancel:
                if (needed == 2u) {
                    io_uring_prep_cancel(sqes[0], linked_prereq_data(static_cast<io_request*>(req.cancel_target)), 0);
                    io_uring_sqe_set_data(sqes[0], linked_prereq_data(h));
                    io_uring_prep_cancel(sqes[1], req.cancel_target, 0);
                    io_uring_sqe_set_data(sqes[1], h);
                } else {
                    io_uring_prep_cancel(sqes[0], req.cancel_target, 0);
                    io_uring_sqe_set_data(sqes[0], h);
                }
                break;
            case operations::read:
                io_uring_prep_read(sqes[0], req.fd, const_cast<void*>(req.b.buf), req.b.len, req.offset);
                io_uring_sqe_set_data(sqes[0], h);
                break;
            case operations::write:
                io_uring_prep_write(sqes[0], req.fd, req.b.buf, req.b.len, req.offset);
                if (req.offset == UINT64_MAX)
                    sqes[0]->rw_flags |= RWF_APPEND;
                io_uring_sqe_set_data(sqes[0], h);
                break;
            case operations::readv:
                io_uring_prep_readv2(sqes[0], req.fd, req.vector.iovs, req.vector.iovcnt, req.offset, req.flags);
                io_uring_sqe_set_data(sqes[0], h);
                break;
            case operations::writev:
                io_uring_prep_writev2(sqes[0], req.fd, req.vector.iovs, req.vector.iovcnt, req.offset, req.flags);
                io_uring_sqe_set_data(sqes[0], h);
                break;
            case operations::poll_add:
                io_uring_prep_poll_add(sqes[0], req.fd, static_cast<uint32_t>(static_cast<unsigned short>(req.mask)));
                io_uring_sqe_set_data(sqes[0], h);
                break;
            case operations::fsync:
                io_uring_prep_fsync(sqes[0], req.fd, req.flags ? IORING_FSYNC_DATASYNC : 0u);
                io_uring_sqe_set_data(sqes[0], h);
                break;
            default:
                io_uring_prep_nop(sqes[0]);
                io_uring_sqe_set_data(sqes[0], h);
                break;
            }
            return true;
        }

        void build_submissions(uring_reactor_state& st) {
            if (!st.ring_initialized)
                return;

            io_request* handles[256];
            size_t count;
            while ((count = st.queue.try_dequeue_bulk(handles, 256)) > 0) {
                bool stalled = false;
                for (size_t i = 0; i < count; ++i) {
                    if (!prepare_handle_sqe(st, handles[i])) {
                        const size_t remaining = count - i;
                        st.pending_submissions.fetch_add(static_cast<uint32_t>(remaining), std::memory_order_release);
                        try {
                            st.queue.enqueue_bulk(handles + i, remaining);
                        } catch (...) {
                            st.pending_submissions.fetch_sub(static_cast<uint32_t>(remaining), std::memory_order_acq_rel);
                            for (size_t j = i; j < count; ++j)
                                complete_uring_handle_noexcept(handles[j], -ENOMEM, 0);
                        }
                        stalled = true;
                        break;
                    }
                }
                st.pending_submissions.fetch_sub(static_cast<uint32_t>(count), std::memory_order_acq_rel);
                if (stalled)
                    break;
            }
        }

        bool uring_reactor_state::has_ready_work() noexcept {
            if (!ring_initialized)
                return false;
            if (pending_submissions.load(std::memory_order_acquire) != 0)
                return true;
            if (!cq_lock.try_lock())
                return false;
            std::lock_guard cq_guard(cq_lock, std::adopt_lock);
            return io_uring_cq_ready(&ring) != 0 || io_uring_cq_has_overflow(&ring);
        }

        bool uring_reactor_state::poll_impl(int timeout_ms, bool allow_when_stopped) {
            if (!ring_initialized || (!allow_when_stopped && reactor_context().stopped.load(std::memory_order_acquire)))
                return false;
            if (!wake_armed && wakeup_eventfd >= 0 && !reactor_context().stopped.load(std::memory_order_acquire))
                arm_wakeup_on(*this);

            auto flush_uring_nonblocking = [&]() -> bool {
                for (int round = 0; round < 64; ++round) {
                    if (!allow_when_stopped && reactor_context().stopped.load(std::memory_order_acquire))
                        return false;
                    build_submissions(*this);
                    const bool has_sq = io_uring_sq_ready(&ring) != 0;
                    const bool has_overflow = io_uring_cq_has_overflow(&ring);
                    if (has_sq || has_overflow) {
                        const int sret = io_uring_submit(&ring);
                        if (sret < 0 && sret != -EINTR && sret != -EBUSY && sret != -EAGAIN) {
                            drain_uring(*this);
                            return false;
                        }
                    }
                    drain_uring(*this);
                    if (pending_submissions.load(std::memory_order_acquire) == 0 &&
                        io_uring_sq_ready(&ring) == 0 &&
                        io_uring_cq_ready(&ring) == 0 &&
                        !io_uring_cq_has_overflow(&ring)) {
                        break;
                    }
                }
                return true;
            };

            if (timeout_ms == 0)
                return flush_uring_nonblocking();

            build_submissions(*this);
            if (io_uring_cq_ready(&ring) != 0 || io_uring_cq_has_overflow(&ring))
                return flush_uring_nonblocking();
            if (!allow_when_stopped && reactor_context().stopped.load(std::memory_order_acquire))
                return false;

            io_uring_cqe* cqe = nullptr;
            __kernel_timespec ts{};
            __kernel_timespec* ts_ptr = nullptr;
            if (timeout_ms > 0) {
                ts.tv_sec = timeout_ms / 1000;
                ts.tv_nsec = static_cast<long long>(timeout_ms % 1000) * 1000000LL;
                ts_ptr = &ts;
            }

            const int ret = io_uring_submit_and_wait_timeout(&ring, &cqe, 1, ts_ptr, nullptr);
            if (ret < 0 && ret != -ETIME && ret != -EINTR && ret != -EBUSY && ret != -EAGAIN) {
                drain_uring(*this);
                return false;
            }

            drain_uring(*this);
            return flush_uring_nonblocking();
        }

        bool uring_reactor_state::poll(int timeout_ms) {
            return poll_impl(timeout_ms, false);
        }

        bool uring_reactor_state::poll_one_for_cancel() noexcept {
            try {
                return poll_impl(1, true);
            } catch (...) {
                return false;
            }
        }

        void uring_reactor_state::shutdown_drain() noexcept {
            if (!ring_initialized)
                return;
            drain_uring(*this, /*draining_for_shutdown=*/true);

            io_request* handles[256];
            size_t count;
            while ((count = queue.try_dequeue_bulk(handles, 256)) > 0) {
                pending_submissions.fetch_sub(static_cast<uint32_t>(count), std::memory_order_acq_rel);
                for (size_t i = 0; i < count; ++i) {
                    const auto& req = linux_io_access::data(handles[i]);
                    if (req.opcode == operations::close) {
                        const int32_t close_res = (req.fd >= 0) ? ((::close(req.fd) == 0) ? 0 : -errno) : 0;
                        complete_uring_handle_noexcept(handles[i], close_res, 0);
                    } else {
                        complete_uring_handle_noexcept(handles[i], -ECANCELED, 0);
                    }
                }
            }

            // Flush any SQEs already placed in the SQ ring before issuing cancellations.
            if (io_uring_sq_ready(&ring) > 0)
                io_uring_submit(&ring);
            drain_uring(*this, /*draining_for_shutdown=*/true);

            bool wake_cancel_pending = wake_armed;
            for (;;) {
                void* cancel_batch[64]{};
                size_t cancel_count = 0;
                {
                    std::lock_guard rg(in_ring_mtx);
                    if (wake_cancel_pending) {
                        cancel_batch[cancel_count++] = reinterpret_cast<void*>(WAKEUP_USER_DATA);
                        wake_cancel_pending = false;
                    }
                    for (io_request* req = in_ring_head; req; req = linux_io_access::ring_next(req)) {
                        uint8_t& uflags = linux_io_access::uring_flags(req);
                        if ((uflags & URING_CANCEL_SENT) != 0)
                            continue;
                        const bool need_prereq_cancel = (uflags & URING_NEED_PREREQ_CANCEL) != 0;
                        const bool is_close = (uflags & URING_IS_CLOSE) != 0;
                        const size_t needed_keys =
                            (need_prereq_cancel ? 1u : 0u) + (is_close ? 0u : 1u);
                        if (needed_keys == 0) {
                            uflags |= URING_CANCEL_SENT;
                            continue;
                        }
                        if (cancel_count + needed_keys > 64)
                            break;
                        uflags |= URING_CANCEL_SENT;
                        if (need_prereq_cancel)
                            cancel_batch[cancel_count++] = linked_prereq_data(req);
                        if (!is_close)
                            cancel_batch[cancel_count++] = req;
                    }
                }
                if (cancel_count == 0)
                    break;
                bool sq_stalled = false;
                for (size_t i = 0; i < cancel_count; ++i) {
                    io_uring_sqe* sqe = io_uring_get_sqe(&ring);
                    if (!sqe) {
                        io_uring_submit(&ring);
                        drain_uring(*this, /*draining_for_shutdown=*/true);
                        sqe = io_uring_get_sqe(&ring);
                    }
                    if (!sqe) {
                        sq_stalled = true;
                        break;
                    }
                    io_uring_prep_cancel(sqe, cancel_batch[i], 0);
                    io_uring_sqe_set_data(sqe, nullptr);
                }
                if (io_uring_sq_ready(&ring) > 0)
                    io_uring_submit(&ring);
                if (sq_stalled)
                    break;
            }

            const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(2000);
            for (;;) {
                drain_uring(*this, /*draining_for_shutdown=*/true);
                bool empty = false;
                {
                    std::lock_guard rg(in_ring_mtx);
                    empty = (in_ring_head == nullptr);
                }
                if (empty)
                    break;
                if (std::chrono::steady_clock::now() >= deadline) {
                    size_t remaining = 0;
                    {
                        std::lock_guard rg(in_ring_mtx);
                        remaining = in_ring_count;
                    }
                    fast_task::detail::log_printf(
                        fast_task::log_level::warning,
                        "io/uring",
                        "shutdown_drain timed out with %zu in-flight requests remaining",
                        remaining
                    );
                    break;
                }

                __kernel_timespec ts{};
                ts.tv_sec = 0;
                ts.tv_nsec = 50000000LL;
                io_uring_cqe* cqe = nullptr;
                const int wret = io_uring_submit_and_wait_timeout(&ring, &cqe, 1, &ts, nullptr);
                drain_uring(*this, /*draining_for_shutdown=*/true);
                if (wret < 0 && wret != -ETIME && wret != -EINTR && wret != -EBUSY && wret != -EAGAIN)
                    break;
            }

            drain_uring(*this, /*draining_for_shutdown=*/true);
            io_uring_queue_exit(&ring);
            ring_initialized = false;

            for (;;) {
                io_request* req = nullptr;
                bool is_close = false;
                int close_fd = -1;
                {
                    std::lock_guard rg(in_ring_mtx);
                    if (!in_ring_head)
                        break;
                    req = in_ring_head;
                    const uint8_t uflags = linux_io_access::uring_flags(req);
                    is_close = (uflags & URING_IS_CLOSE) != 0;
                    close_fd = is_close ? linux_io_access::data(req).fd : -1;
                    in_ring_remove_locked(req);
                }
                if (is_close && close_fd >= 0) {
                    const int32_t close_res = (::close(close_fd) == 0) ? 0 : -errno;
                    complete_uring_handle_noexcept(req, close_res, 0);
                } else {
                    complete_uring_handle_noexcept(req, -ECANCELED, 0);
                }
            }
        }

        void uring_reactor_state::submit(io_request* handle, bool allow_spawn, bool is_resubmit) {
            auto& req = linux_io_access::data(handle);
            if (!is_resubmit && req.opcode != operations::async_cancel)
                linux_io_access::cancel_requested(handle).store(false, std::memory_order_relaxed);
            linux_io_access::mark_in_flight(handle);
            on_io_op_started();

            pending_submissions.fetch_add(1, std::memory_order_release);
            try {
                queue.enqueue(handle);
            } catch (...) {
                pending_submissions.fetch_sub(1, std::memory_order_release);
                on_io_op_finished();
                linux_io_access::clear_in_flight(handle);
                throw;
            }

            if (allow_spawn)
                fast_task::util::driver_notify_io_submission();
            else
                fast_task::util::driver_notify_io_submission_no_spawn();
        }
    }

    linux_io_backend* try_create_uring_reactor(int wakeup_eventfd, int& out_err) {
        struct rlimit mem_rl = {};
        getrlimit(RLIMIT_MEMLOCK, &mem_rl);
        size_t locked_kb = 0;
        if (mem_rl.rlim_cur != RLIM_INFINITY) {
            if (FILE* f = fopen("/proc/self/status", "r")) {
                char line[256];
                while (fgets(line, sizeof(line), f)) {
                    if (sscanf(line, "VmLck: %zu kB", &locked_kb) == 1)
                        break;
                }
                fclose(f);
            }
        }

        auto ring_bytes_estimate = [](unsigned int q) -> size_t {
            return static_cast<size_t>(q) * 112 + 16384;
        };

        static constexpr unsigned int candidates[] = {1024, 512, 256, 128, 64};
        static constexpr unsigned int num_candidates = sizeof(candidates) / sizeof(*candidates);
        unsigned int start_idx = 0;
        if (mem_rl.rlim_cur != RLIM_INFINITY) {
            const size_t available = static_cast<size_t>(mem_rl.rlim_cur) > locked_kb * 1024
                                         ? static_cast<size_t>(mem_rl.rlim_cur) - locked_kb * 1024
                                         : 0;
            start_idx = num_candidates - 1;
            for (unsigned int ci = 0; ci < num_candidates; ++ci) {
                if (ring_bytes_estimate(candidates[ci]) <= available) {
                    start_idx = ci;
                    break;
                }
            }
        }

        auto* st = new uring_reactor_state();
        struct io_uring_params params;
        std::memset(&params, 0, sizeof(params));
        unsigned int setup_flags = 0;
#ifdef IORING_SETUP_COOP_TASKRUN
        setup_flags |= IORING_SETUP_COOP_TASKRUN;
#endif
#ifdef IORING_SETUP_TASKRUN_FLAG
        setup_flags |= IORING_SETUP_TASKRUN_FLAG;
#endif
        int uring_ret = -ENOMEM;
        for (unsigned int ci = start_idx; ci < num_candidates && (uring_ret == -ENOMEM || uring_ret == -EINVAL); ++ci) {
            for (int flag_try = 0; flag_try < 2; ++flag_try) {
                std::memset(&params, 0, sizeof(params));
                params.flags = (flag_try == 0) ? setup_flags : 0u;
                for (int attempt = 0; attempt < 10; ++attempt) {
                    uring_ret = io_uring_queue_init_params(candidates[ci], &st->ring, &params);
                    if (uring_ret != -ENOMEM)
                        break;
                    struct timespec ts = {0, static_cast<long>(20000000L * (attempt + 1))};
                    nanosleep(&ts, nullptr);
                }
                if (uring_ret == 0 || uring_ret != -EINVAL)
                    break;
                if (params.flags == 0)
                    break;
            }
            if (uring_ret == 0)
                break;
        }

        if (uring_ret < 0) {
            out_err = -uring_ret;
            st->wakeup_eventfd = -1; // keep wakeup_eventfd owned by caller for epoll fallback
            delete st;
            return nullptr;
        }

        st->wakeup_eventfd = wakeup_eventfd;
        st->ring_initialized = true;
        arm_wakeup_on(*st);
        out_err = 0;
        return st;
    }
}

#endif /* FT_ENABLE_IO_URING */

#endif /* !_WIN32 */
