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
#include <cstdio>
#include <cstring>
#include <liburing.h>
#include <mutex>
#include <poll.h>
#include <sys/resource.h>
#include <time.h>

namespace fast_task::io::detail {
    namespace {
        constexpr uintptr_t WAKEUP_USER_DATA = 1;
        constexpr uintptr_t LINKED_PREREQ_TAG = 2;
        constexpr uint32_t MAX_SPLICE_CHUNK = 65536u;

        struct uring_reactor_state final : linux_io_backend {
            io_uring ring{};
            std::mutex cq_lock;
            bool wake_armed = false;
            bool ring_initialized = false;

            ~uring_reactor_state() override {
                if (ring_initialized) {
                    io_uring_queue_exit(&ring);
                    ring_initialized = false;
                }
            }

            bool has_ready_work() noexcept override;
            bool poll(int timeout_ms) override;
            void submit(io_request* handle, bool allow_spawn, bool is_resubmit) override;
        };

        void* linked_prereq_data(io_request* h) noexcept {
            return reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(h) | LINKED_PREREQ_TAG);
        }

        unsigned needed_sqes_for(const io_request* h) noexcept {
            const auto& req = linux_io_access::data(h);
            switch (req.opcode) {
            case operations::fast_connect:
                return (req.b.buf && req.b.len > 0) ? 2u : 1u;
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

        void drain_uring(uring_reactor_state& st) {
            if (!st.ring_initialized)
                return;

            for (;;) {
                io_uring_cqe* cqe = nullptr;
                uintptr_t user_data = 0;
                int32_t res = 0;
                uint32_t flags = 0;
                {
                    std::lock_guard cq_guard(st.cq_lock);
                    if (io_uring_peek_cqe(&st.ring, &cqe) != 0)
                        break;
                    user_data = reinterpret_cast<uintptr_t>(io_uring_cqe_get_data(cqe));
                    res = cqe->res;
                    flags = cqe->flags;
                    io_uring_cqe_seen(&st.ring, cqe);
                }

                if (user_data == static_cast<uintptr_t>(LIBURING_UDATA_TIMEOUT))
                    continue;

                if (user_data == WAKEUP_USER_DATA) {
                    drain_eventfd(st.wakeup_eventfd);
                    st.wake_armed = false;
                    arm_wakeup_on(st);
                    continue;
                }

                if ((user_data & LINKED_PREREQ_TAG) != 0) {
                    auto* handle = reinterpret_cast<io_request*>(user_data & ~LINKED_PREREQ_TAG);
                    if (handle && res < 0) {
                        auto& req = linux_io_access::data(handle);
                        if (req.linked_error == 0)
                            req.linked_error = res;
                    }
                    continue;
                }

                auto* handle = reinterpret_cast<io_request*>(user_data);
                if (!handle)
                    continue;

                auto& req = linux_io_access::data(handle);
                auto cb = linux_io_access::callback(handle);

                if (req.opcode == operations::async_cancel || !cb) {
                    handle->mark_completed();
                    on_io_op_finished();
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
                            on_io_op_finished();
                            throw;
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

                cb(handle, res, flags);
                on_io_op_finished();
            }
        }

        bool prepare_handle_sqe(uring_reactor_state& st, io_request* h) {
            if (!st.ring_initialized)
                return false;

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

            auto& req = linux_io_access::data(h);
            req.linked_error = 0;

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
                io_uring_prep_cancel(sqes[0], req.cancel_target, 0);
                io_uring_sqe_set_data(sqes[0], h);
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
                        st.queue.enqueue_bulk(handles + i, remaining);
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

        bool uring_reactor_state::poll(int timeout_ms) {
            if (!ring_initialized)
                return false;
            if (!wake_armed && wakeup_eventfd >= 0)
                arm_wakeup_on(*this);

            auto flush_uring_nonblocking = [&]() -> bool {
                for (int round = 0; round < 64; ++round) {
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

        void uring_reactor_state::submit(io_request* handle, bool allow_spawn, bool is_resubmit) {
            auto& req = linux_io_access::data(handle);
            if (!is_resubmit && req.opcode != operations::async_cancel)
                linux_io_access::cancel_requested(handle).store(false, std::memory_order_relaxed);
            linux_io_access::io_in_flight(handle).store(true, std::memory_order_release);
            on_io_op_started();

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
        int uring_ret = -ENOMEM;
        for (unsigned int ci = start_idx; ci < num_candidates && uring_ret == -ENOMEM; ++ci) {
            for (int attempt = 0; attempt < 10 && uring_ret == -ENOMEM; ++attempt) {
                uring_ret = io_uring_queue_init_params(candidates[ci], &st->ring, &params);
                if (uring_ret != -ENOMEM)
                    break;
                struct timespec ts = {0, static_cast<long>(20000000L * (attempt + 1))};
                nanosleep(&ts, nullptr);
            }
            if (uring_ret == 0)
                break;
            std::memset(&params, 0, sizeof(params));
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
