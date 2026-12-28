// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include <tasks/io/linux/linux_state.hpp>

#if FT_ENABLE_IO_URING

#include <cerrno>
#include <chrono>
#include <csignal>
#include <mutex>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <tasks/io/linux/uring_core.hpp>
#include <tasks/io/linux/uring_splice.hpp>
#include <tasks/util/log.hpp>

namespace fast_task::io::detail {
    namespace {
        void complete_shared_uring_handle_noexcept(io_request* h, int32_t res, uint32_t flags) noexcept {
            if (!h)
                return;
            completing_request_guard comp_guard(h);
            op_finish_guard finish_guard;
            auto cb = linux_io_access::callback(h);
            if (!cb) {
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

        struct shared_uring_backend final : linux_io_backend {
            uring_core core;
            std::mutex cq_lock;
            std::mutex in_ring_mtx;
            std::atomic<bool> ring_needs_enable{false};
            bool single_issuer_mode = false;
            std::atomic<pid_t> single_issuer_tid{0};
            std::atomic<bool> in_ring_drained{false};

            static pid_t current_kernel_tid() noexcept {
                return static_cast<pid_t>(::syscall(SYS_gettid));
            }

            ~shared_uring_backend() override {
                shutdown_drain();
            }

            int pollable_fd() const noexcept override {
                return core.ring_fd();
            }

            void unregister_fixed_fd(int fd) noexcept override {
                uring_fixed_files::notify_fd_closed(fd);
            }

            void cleanup_fd(int fd) noexcept override {
                unregister_fixed_fd(fd);
            }

            bool has_ready_work() noexcept override {
                if (!core.ring_initialized)
                    return false;
                if (pending_submissions.load(std::memory_order_acquire) != 0)
                    return true;
                if (core.fixed_files.has_stale.load(std::memory_order_acquire))
                    return true;
                if (!cq_lock.try_lock())
                    return false;
                std::lock_guard cq_guard(cq_lock, std::adopt_lock);
                return io_uring_cq_ready(&core.ring) != 0 || io_uring_cq_has_overflow(&core.ring);
            }

            bool resubmit(io_request* handle) {
                if (linux_io_access::cancel_requested(handle).load(std::memory_order_acquire))
                    return false;
                pending_submissions.fetch_add(1, std::memory_order_release);
                try {
                    if (!queue.enqueue(handle)) {
                        pending_submissions.fetch_sub(1, std::memory_order_acq_rel);
                        return false;
                    }
                } catch (...) {
                    pending_submissions.fetch_sub(1, std::memory_order_acq_rel);
                    throw;
                }
                return true;
            }

            void drain_cqes(bool draining_for_shutdown = false) {
                if (!core.ring_initialized)
                    return;

                static constexpr unsigned MAX_CQE_BATCH = 64;
                uring_core::raw_cqe batch[MAX_CQE_BATCH];
                bool ready[MAX_CQE_BATCH];

                for (;;) {
                    unsigned n = 0;
                    {
                        std::lock_guard cq_guard(cq_lock);
                        n = core.peek_raw_cqes(batch, MAX_CQE_BATCH);
                        if (n == 0)
                            break;
                    }

                    bool need_rearm_wake = false;
                    bool any_req = false;
                    for (unsigned i = 0; i < n; ++i) {
                        ready[i] = false;
                        const uintptr_t ud = batch[i].user_data;
                        if (ud == static_cast<uintptr_t>(LIBURING_UDATA_TIMEOUT) || ud == uring_core::TIER2_POLL_USER_DATA)
                            continue;
                        if (ud == uring_core::WAKEUP_USER_DATA) {
                            drain_eventfd(wakeup_eventfd);
#ifdef IORING_CQE_F_MORE
                            if ((batch[i].flags & IORING_CQE_F_MORE) == 0) {
                                core.wake_armed = false;
                                if (batch[i].res == -EINVAL)
                                    core.multishot_poll_supported = false;
                                need_rearm_wake = true;
                            }
#else
                            core.wake_armed = false;
                            need_rearm_wake = true;
#endif
                            continue;
                        }
                        if ((ud & ~uring_core::LINKED_PREREQ_TAG) != 0)
                            any_req = true;
                    }

                    if (need_rearm_wake && !draining_for_shutdown && !reactor_context().stopped.load(std::memory_order_acquire)) {
                        std::lock_guard rg(in_ring_mtx);
                        core.arm_wakeup();
                    }

                    if (any_req) {
                        std::lock_guard rg(in_ring_mtx);
                        for (unsigned i = 0; i < n; ++i) {
                            if (core.resolve_cqe_locked(batch[i]))
                                ready[i] = true;
                        }
                    }

                    unsigned to_complete[MAX_CQE_BATCH];
                    unsigned to_complete_count = 0;
                    for (unsigned i = 0; i < n; ++i) {
                        if (!ready[i])
                            continue;
                        auto* handle = reinterpret_cast<io_request*>(batch[i].user_data & ~uring_core::LINKED_PREREQ_TAG);
                        int32_t res = batch[i].res;
                        uint32_t flags = batch[i].flags;
                        auto& req = linux_io_access::data(handle);
                        auto cb = linux_io_access::callback(handle);

                        if (req.opcode == operations::async_cancel || !cb) {
                            to_complete[to_complete_count++] = i;
                            continue;
                        }
                        if (draining_for_shutdown) {
                            if (req.opcode == operations::close) {
                                int32_t close_res = res;
                                if (close_res == -ECANCELED && req.fd >= 0)
                                    close_res = (::close(req.fd) == 0) ? 0 : -errno;
                                batch[i].res = close_res;
                            } else {
                                batch[i].res = -ECANCELED;
                            }
                            to_complete[to_complete_count++] = i;
                            continue;
                        }
                        if (res == -ECANCELED && req.linked_error < 0)
                            res = req.linked_error;
                        if (req.opcode == operations::write &&
                            req.offset == UINT64_MAX &&
                            (res == -EOPNOTSUPP || res == -ENOTSUP || res == -EINVAL || res == -ENOSYS)) {
                            res = fallback_append_write(req.fd, req.b.buf, req.b.len);
                        }
                        if (req.opcode == operations::sendfile ||
                            req.opcode == operations::sendv_file ||
                            req.opcode == operations::sendv_file_postfix) {
                            if (advance_uring_splice_cqe(handle, req, res)) {
                                try {
                                    if (resubmit(handle))
                                        continue;
                                    res = -ECANCELED;
                                } catch (...) {
                                    res = -ENOMEM;
                                }
                            }
                        }

                        batch[i].res = res;
                        batch[i].flags = flags;
                        to_complete[to_complete_count++] = i;
                    }

                    if (to_complete_count > 0) {
                        completing_batch_guard batch_guard;
                        on_io_op_finished_batch(to_complete_count);
                        for (unsigned k = 0; k < to_complete_count; ++k) {
                            const unsigned idx = to_complete[k];
                            auto* handle = reinterpret_cast<io_request*>(batch[idx].user_data & ~uring_core::LINKED_PREREQ_TAG);
                            batch_guard.set_request(handle);
                            auto cb = linux_io_access::callback(handle);
                            if (!cb) {
                                handle->mark_completed();
                                continue;
                            }
                            try {
                                cb(handle, batch[idx].res, batch[idx].flags);
                            } catch (...) {
                                handle->mark_completed();
                            }
                        }
                    }
                }
            }

            void build_submissions() {
                if (!core.ring_initialized)
                    return;

                {
                    std::lock_guard rg(in_ring_mtx);
                    core.fixed_files.sweep_stale(&core.ring);
                }

                io_request* handles[256];
                size_t count;
                for (int batch_round = 0; batch_round < 4 && (count = queue.try_dequeue_bulk(handles, 256)) > 0; ++batch_round) {
                    bool stalled = false;
                    size_t stalled_at = count;
                    {
                        std::unique_lock<std::mutex> rg(in_ring_mtx);
                        for (size_t i = 0; i < count; ++i) {
                            auto status = core.prep_sqe(handles[i]);
                            if (status == uring_core::prep_status::cancelled) {
                                rg.unlock();
                                complete_shared_uring_handle_noexcept(handles[i], -ECANCELED, 0);
                                rg.lock();
                                continue;
                            }
                            if (status == uring_core::prep_status::sq_full) {
                                (void)core.submit_ring();
                                status = core.prep_sqe(handles[i]);
                                if (status == uring_core::prep_status::sq_full) {
                                    rg.unlock();
                                    drain_cqes();
                                    (void)core.submit_ring();
                                    rg.lock();
                                    status = core.prep_sqe(handles[i]);
                                }
                                if (status == uring_core::prep_status::cancelled) {
                                    rg.unlock();
                                    complete_shared_uring_handle_noexcept(handles[i], -ECANCELED, 0);
                                    rg.lock();
                                    continue;
                                }
                                if (status == uring_core::prep_status::sq_full) {
                                    stalled = true;
                                    stalled_at = i;
                                    break;
                                }
                            }
                        }
                    }
                    if (stalled) {
                        const size_t remaining = count - stalled_at;
                        pending_submissions.fetch_add(static_cast<uint32_t>(remaining), std::memory_order_release);
                        bool requeued = false;
                        try {
                            requeued = queue.enqueue_bulk(handles + stalled_at, remaining);
                        } catch (...) {
                            requeued = false;
                        }
                        if (!requeued) {
                            pending_submissions.fetch_sub(static_cast<uint32_t>(remaining), std::memory_order_acq_rel);
                            for (size_t j = stalled_at; j < count; ++j)
                                complete_shared_uring_handle_noexcept(handles[j], -ENOMEM, 0);
                        }
                    }
                    pending_submissions.fetch_sub(static_cast<uint32_t>(count), std::memory_order_acq_rel);
                    if (stalled)
                        break;
                }
            }

            void on_dedicated_poller_start() noexcept override {
#ifdef IORING_SETUP_R_DISABLED
                if (!core.ring_initialized || !single_issuer_mode)
                    return;
                if (ring_needs_enable.load(std::memory_order_acquire)) {
                    single_issuer_tid.store(current_kernel_tid(), std::memory_order_release);
                    const int eret = io_uring_enable_rings(&core.ring);
                    ring_needs_enable.store(false, std::memory_order_release);
                    if (eret < 0) {
                        drain_queued_for_shutdown(/*same_pid=*/core.is_same_pid());
                        return;
                    }
                    std::lock_guard rg(in_ring_mtx);
                    (void)core.arm_wakeup();
                }
#endif
            }

            bool poll_impl(int timeout_ms, bool allow_when_stopped) {
                if (!core.ring_initialized || (!allow_when_stopped && reactor_context().stopped.load(std::memory_order_acquire)))
                    return false;
                if (single_issuer_mode) {
                    if (ring_needs_enable.load(std::memory_order_acquire) ||
                        single_issuer_tid.load(std::memory_order_acquire) != current_kernel_tid()) {
                        wake();
                        return false;
                    }
                }
                if (!core.wake_armed && wakeup_eventfd >= 0 && !reactor_context().stopped.load(std::memory_order_acquire)) {
                    std::lock_guard rg(in_ring_mtx);
                    (void)core.arm_wakeup();
                }

                auto fail_in_ring_on_fatal = [&](int err_code) noexcept {
                    drain_cqes();
                    for (;;) {
                        io_request* req = nullptr;
                        {
                            std::lock_guard rg(in_ring_mtx);
                            req = core.pop_in_ring_head();
                        }
                        if (!req)
                            break;
                        complete_shared_uring_handle_noexcept(req, err_code, 0);
                    }
                };

                auto flush_nonblocking = [&]() -> bool {
                    for (int round = 0; round < 64; ++round) {
                        if (!allow_when_stopped && reactor_context().stopped.load(std::memory_order_acquire))
                            return false;
                        clear_wake_sent();
                        build_submissions();
                        const bool has_sq = io_uring_sq_ready(&core.ring) != 0;
                        const bool has_overflow = io_uring_cq_has_overflow(&core.ring);
                        if (has_sq || has_overflow) {
                            const int sret = core.submit_ring();
                            if (sret < 0 && sret != -EINTR && sret != -EBUSY && sret != -EAGAIN) {
                                if (sret == -EBADF || sret == -ENXIO)
                                    fail_in_ring_on_fatal(sret);
                                else
                                    drain_cqes();
                                return false;
                            }
                        }
                        drain_cqes();
                        if (pending_submissions.load(std::memory_order_acquire) == 0 &&
                            io_uring_sq_ready(&core.ring) == 0 &&
                            io_uring_cq_ready(&core.ring) == 0 &&
                            !io_uring_cq_has_overflow(&core.ring)) {
                            break;
                        }
                    }
                    return true;
                };

                if (timeout_ms == 0)
                    return flush_nonblocking();

                clear_wake_sent();
                build_submissions();
                if (pending_submissions.load(std::memory_order_acquire) != 0 ||
                    io_uring_cq_ready(&core.ring) != 0 ||
                    io_uring_cq_has_overflow(&core.ring)) {
                    return flush_nonblocking();
                }
                if (!allow_when_stopped && reactor_context().stopped.load(std::memory_order_acquire))
                    return false;

                io_uring_cqe* cqe = nullptr;
                __kernel_timespec ts{};
                __kernel_timespec* ts_ptr = nullptr;
                if (timeout_ms > 0) {
                    ts.tv_sec = timeout_ms / 1000;
                    ts.tv_nsec = static_cast<long long>(timeout_ms % 1000) * 1000000LL;
                    ts_ptr = &ts;
                } else if (!core.wake_armed) {
                    ts.tv_sec = 0;
                    ts.tv_nsec = 1000000LL;
                    ts_ptr = &ts;
                }

                const int ret = core.submit_and_wait_one(cqe, ts_ptr);
                if (ret < 0 && ret != -ETIME && ret != -EINTR && ret != -EBUSY && ret != -EAGAIN) {
                    if (ret == -EBADF || ret == -ENXIO)
                        fail_in_ring_on_fatal(ret);
                    else
                        drain_cqes();
                    return false;
                }

                drain_cqes();
                return flush_nonblocking();
            }

            bool poll(int timeout_ms) override {
                return poll_impl(timeout_ms, false);
            }

            bool poll_one_for_cancel() noexcept override {
                try {
                    return poll_impl(1, true);
                } catch (...) {
                    return false;
                }
            }

            void drain_queued_for_shutdown(bool same_pid) noexcept {
                io_request* handles[256];
                size_t count;
                while ((count = queue.try_dequeue_bulk(handles, 256)) > 0) {
                    pending_submissions.fetch_sub(static_cast<uint32_t>(count), std::memory_order_acq_rel);
                    for (size_t i = 0; i < count; ++i) {
                        const auto& req = linux_io_access::data(handles[i]);
                        if (same_pid && req.opcode == operations::close) {
                            const int32_t close_res = (req.fd >= 0) ? ((::close(req.fd) == 0) ? 0 : -errno) : 0;
                            complete_shared_uring_handle_noexcept(handles[i], close_res, 0);
                        } else {
                            complete_shared_uring_handle_noexcept(handles[i], -ECANCELED, 0);
                        }
                    }
                }
            }

            void cancel_and_drain_in_ring_owner() noexcept {
                if (io_uring_sq_ready(&core.ring) > 0)
                    io_uring_submit(&core.ring);
                drain_cqes(/*draining_for_shutdown=*/true);

                bool wake_cancel_pending = core.wake_armed;
                bool tier2_unused = false;
                for (int stall_retries = 0; stall_retries < 16;) {
                    void* cancel_batch[64]{};
                    io_request* cancel_reqs[64]{};
                    size_t cancel_count = 0;
                    {
                        std::lock_guard rg(in_ring_mtx);
                        cancel_count = core.collect_cancel_batch(
                            cancel_batch, cancel_reqs, 64, wake_cancel_pending, tier2_unused);
                    }
                    if (cancel_count == 0)
                        break;
                    bool sq_stalled = false;
                    const size_t sent = core.submit_cancel_batch_sqes(cancel_batch, cancel_count, sq_stalled);
                    // Safe: drain_cqes() has not run yet, so every cancel_reqs[i] is still in_ring.
                    if (sent > 0) {
                        std::lock_guard rg(in_ring_mtx);
                        core.mark_cancel_batch_sent(cancel_reqs, cancel_count, sent);
                    }
                    if (io_uring_sq_ready(&core.ring) > 0)
                        io_uring_submit(&core.ring);
                    if (sq_stalled) {
                        drain_cqes(/*draining_for_shutdown=*/true);
                        ++stall_retries;
                    }
                }

                const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(2000);
                for (;;) {
                    drain_cqes(/*draining_for_shutdown=*/true);
                    bool empty = false;
                    {
                        std::lock_guard rg(in_ring_mtx);
                        empty = (core.in_ring_head == nullptr);
                    }
                    if (empty)
                        break;
                    if (std::chrono::steady_clock::now() >= deadline) {
                        size_t remaining = 0;
                        {
                            std::lock_guard rg(in_ring_mtx);
                            remaining = core.in_ring_count;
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
                    const int wret = io_uring_submit_and_wait_timeout(&core.ring, &cqe, 1, &ts, nullptr);
                    drain_cqes(/*draining_for_shutdown=*/true);
                    if (wret < 0 && wret != -ETIME && wret != -EINTR && wret != -EBUSY && wret != -EAGAIN)
                        break;
                }

                drain_cqes(/*draining_for_shutdown=*/true);
            }

            void on_dedicated_poller_stop() noexcept override {
                if (!core.ring_initialized || !single_issuer_mode || ring_needs_enable.load(std::memory_order_acquire))
                    return;
                if (!core.is_same_pid() || single_issuer_tid.load(std::memory_order_acquire) != current_kernel_tid())
                    return;
                drain_cqes(/*draining_for_shutdown=*/true);
                drain_queued_for_shutdown(/*same_pid=*/true);
                cancel_and_drain_in_ring_owner();
                in_ring_drained.store(true, std::memory_order_release);
            }

            void shutdown_drain() noexcept override {
                if (!core.ring_initialized)
                    return;
                const bool same_pid = core.is_same_pid();
                const bool can_touch_ring =
                    same_pid && !ring_needs_enable.load(std::memory_order_acquire) &&
                    (!single_issuer_mode || single_issuer_tid.load(std::memory_order_acquire) == current_kernel_tid());
                if (can_touch_ring)
                    drain_cqes(/*draining_for_shutdown=*/true);

                drain_queued_for_shutdown(same_pid);

                if (can_touch_ring && !in_ring_drained.load(std::memory_order_acquire)) {
                    cancel_and_drain_in_ring_owner();
                    in_ring_drained.store(true, std::memory_order_release);
                }
                core.exit();

                for (;;) {
                    io_request* req = nullptr;
                    bool is_close = false;
                    int close_fd = -1;
                    {
                        std::lock_guard rg(in_ring_mtx);
                        req = core.pop_in_ring_head();
                        if (!req)
                            break;
                        const uint8_t uflags = linux_io_access::uring_flags(req);
                        is_close = (uflags & uring_core::URING_IS_CLOSE) != 0;
                        close_fd = is_close ? linux_io_access::data(req).fd : -1;
                    }
                    if (is_close && close_fd >= 0) {
                        const int32_t close_res = (::close(close_fd) == 0) ? 0 : -errno;
                        complete_shared_uring_handle_noexcept(req, close_res, 0);
                    } else {
                        complete_shared_uring_handle_noexcept(req, -ECANCELED, 0);
                    }
                }
            }

            void submit(io_request* handle, bool allow_spawn, bool is_resubmit) override {
                auto& req = linux_io_access::data(handle);
                if (!is_resubmit && req.opcode != operations::async_cancel)
                    linux_io_access::cancel_requested(handle).store(false, std::memory_order_relaxed);
                linux_io_access::owner_engine(handle).store(this, std::memory_order_release);
                linux_io_access::mark_in_flight(handle);
                on_io_op_started();

                pending_submissions.fetch_add(1, std::memory_order_release);
                try {
                    if (!queue.enqueue(handle))
                        throw std::bad_alloc();
                } catch (...) {
                    pending_submissions.fetch_sub(1, std::memory_order_acq_rel);
                    on_io_op_finished();
                    linux_io_access::owner_engine(handle).store(nullptr, std::memory_order_release);
                    linux_io_access::clear_in_flight(handle);
                    throw;
                }

                notify_submission_coalesced(allow_spawn);
            }

            void submit_bulk(io_request** handles, size_t count, bool allow_spawn, bool pre_marked) override {
                if (count == 0)
                    return;
                for (size_t i = 0; i < count; ++i) {
                    linux_io_access::owner_engine(handles[i]).store(this, std::memory_order_release);
                    if (!pre_marked) {
                        auto& req = linux_io_access::data(handles[i]);
                        if (req.opcode != operations::async_cancel)
                            linux_io_access::cancel_requested(handles[i]).store(false, std::memory_order_relaxed);
                        linux_io_access::mark_in_flight(handles[i]);
                    }
                }
                on_io_op_started_batch(count);
                pending_submissions.fetch_add(static_cast<uint32_t>(count), std::memory_order_release);
                try {
                    if (!queue.enqueue_bulk(handles, count))
                        throw std::bad_alloc();
                } catch (...) {
                    pending_submissions.fetch_sub(static_cast<uint32_t>(count), std::memory_order_acq_rel);
                    on_io_op_finished_batch(count);
                    for (size_t i = 0; i < count; ++i)
                        linux_io_access::owner_engine(handles[i]).store(nullptr, std::memory_order_release);
                    if (!pre_marked) {
                        for (size_t i = 0; i < count; ++i)
                            linux_io_access::clear_in_flight(handles[i]);
                    }
                    throw;
                }
                notify_submission_coalesced(allow_spawn);
            }
        };
    }

    linux_io_backend* try_create_uring_reactor(int wakeup_eventfd, int& out_err, const uring_options& opts) {
        auto* st = new shared_uring_backend();
        unsigned int setup_flags = 0;
        bool use_single_poller = false;
#if defined(IORING_SETUP_SINGLE_ISSUER) && defined(IORING_SETUP_DEFER_TASKRUN) && defined(IORING_SETUP_R_DISABLED)
        if (opts.single_poller_dedicated && !opts.enable_sqpoll) {
            setup_flags = IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN | IORING_SETUP_R_DISABLED;
            use_single_poller = true;
        }
#endif
        if (!use_single_poller) {
#ifdef IORING_SETUP_COOP_TASKRUN
            setup_flags |= IORING_SETUP_COOP_TASKRUN;
#endif
#ifdef IORING_SETUP_TASKRUN_FLAG
            setup_flags |= IORING_SETUP_TASKRUN_FLAG;
#endif
        }
        bool ok = st->core.init(
            opts.entries ? opts.entries : 1024u,
            setup_flags,
            /*require_setup_flags=*/use_single_poller,
            opts.fixed_file_slots,
            opts.adaptive_ring_sizing,
            opts.enable_sqpoll,
            opts.sqpoll_idle_ms,
            use_single_poller ? -1 : wakeup_eventfd,
            out_err
        );
        if (!ok && use_single_poller) {
            use_single_poller = false;
            setup_flags = 0;
#ifdef IORING_SETUP_COOP_TASKRUN
            setup_flags |= IORING_SETUP_COOP_TASKRUN;
#endif
#ifdef IORING_SETUP_TASKRUN_FLAG
            setup_flags |= IORING_SETUP_TASKRUN_FLAG;
#endif
            ok = st->core.init(
                opts.entries ? opts.entries : 1024u,
                setup_flags,
                /*require_setup_flags=*/false,
                opts.fixed_file_slots,
                opts.adaptive_ring_sizing,
                opts.enable_sqpoll,
                opts.sqpoll_idle_ms,
                wakeup_eventfd,
                out_err
            );
        }
        if (!ok) {
            st->wakeup_eventfd = -1; // caller owns wakeup_eventfd for epoll fallback
            delete st;
            return nullptr;
        }
        st->wakeup_eventfd = wakeup_eventfd;
        if (use_single_poller) {
            st->core.wakeup_eventfd = wakeup_eventfd;
            st->ring_needs_enable.store(true, std::memory_order_release);
            st->single_issuer_mode = true;
        }
        out_err = 0;
        return st;
    }
}

#endif /* FT_ENABLE_IO_URING */

#endif /* !_WIN32 */
