// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include <tasks/io/linux/linux_state.hpp>

#if FT_HAS_IO_URING

#include <cerrno>
#include <chrono>
#include <csignal>
#include <limits>
#include <mutex>
#include <optional>
#include <sys/eventfd.h>
#include <time.h>
#include <unistd.h>

#include <fast_task/interrupt.hpp>
#include <tasks/core/execution/executors_local.hpp>
#include <tasks/core/notify/driver.hpp>
#include <tasks/core/pool/pool.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/io/io_config.hpp>
#include <tasks/io/io_reactor.hpp>
#include <tasks/io/io_reactor_ops.hpp>
#include <tasks/io/linux/uring_splice.hpp>
#include <tasks/io/linux/worker_uring.hpp>
#include <tasks/util/log.hpp>

namespace fast_task::io {
    struct FT_API_LOCAL worker_uring final : detail::linux_io_engine {
        detail::uring_core core;
        std::atomic<uint64_t> in_flight_count{0};
        std::atomic<io_request*> remote_cancel_head{nullptr};
        std::atomic<bool> exiting{false};
        std::atomic<bool> wake_sent{false};
        uint32_t pending_sq = 0;
        uint32_t poll_ops_since_reap = 0;
        uint32_t local_callback_depth = 0;
        bool ring_active_token_held = false;
        bool sq_error_logged = false;
        bool sq_fatal = false;
        bool tier2_poll_armed = false;
        bool tier2_poll_fired = false;
        worker_uring* reg_prev = nullptr;
        worker_uring* reg_next = nullptr;
        worker_pool_storage* owner_pool = nullptr;
        bool in_registry = false;

        ~worker_uring() override {
            if (ring_active_token_held) {
                ring_active_token_held = false;
                detail::on_worker_ring_deactivated();
            }
            const int wfd = core.wakeup_eventfd;
            core.wakeup_eventfd = -1;
            core.exit();
            if (wfd >= 0)
                ::close(wfd);
        }

        void wake() noexcept override {
            if (!wake_sent.exchange(true, std::memory_order_acq_rel))
                detail::wake_eventfd(core.wakeup_eventfd);
        }
    };

    namespace {
        std::mutex g_worker_rings_mtx;
        worker_uring* g_worker_rings_head = nullptr;
        thread_local worker_uring* tl_worker_ring = nullptr;

        void register_worker_ring(worker_uring* r) noexcept {
            std::lock_guard<std::mutex> lk(g_worker_rings_mtx);
            r->reg_prev = nullptr;
            r->reg_next = g_worker_rings_head;
            if (g_worker_rings_head)
                g_worker_rings_head->reg_prev = r;
            g_worker_rings_head = r;
            r->in_registry = true;
        }

        void unregister_worker_ring_locked(worker_uring* r) noexcept {
            if (!r->in_registry)
                return;
            if (r->reg_prev)
                r->reg_prev->reg_next = r->reg_next;
            else
                g_worker_rings_head = r->reg_next;
            if (r->reg_next)
                r->reg_next->reg_prev = r->reg_prev;
            r->reg_prev = nullptr;
            r->reg_next = nullptr;
            r->in_registry = false;
        }

        bool is_ring_registered_locked(const detail::linux_io_engine* ptr) noexcept {
            for (worker_uring* r = g_worker_rings_head; r; r = r->reg_next) {
                if (static_cast<const detail::linux_io_engine*>(r) == ptr)
                    return true;
            }
            return false;
        }

        inline bool try_acquire_ring_active_token(worker_uring* r) noexcept {
            if (r->ring_active_token_held)
                return true;
            auto& ctx = detail::reactor_context();
            if ((ctx.lifecycle.load(std::memory_order_acquire) & io_reactor_context::stopping_bit) != 0)
                return false;
            r->ring_active_token_held = true;
            detail::on_worker_ring_activated();
            std::atomic_thread_fence(std::memory_order_seq_cst);
            if ((ctx.lifecycle.load(std::memory_order_acquire) & io_reactor_context::stopping_bit) != 0) {
                r->ring_active_token_held = false;
                detail::on_worker_ring_deactivated();
                return false;
            }
            return true;
        }

        inline void acquire_ring_active_token(worker_uring* r) noexcept {
            if (!r->ring_active_token_held) {
                r->ring_active_token_held = true;
                detail::on_worker_ring_activated();
            }
        }

        inline void maybe_release_ring_active_token(worker_uring* r) noexcept {
            if (r->ring_active_token_held &&
                r->local_callback_depth == 0 &&
                r->in_flight_count.load(std::memory_order_relaxed) == 0) {
                r->ring_active_token_held = false;
                detail::on_worker_ring_deactivated();
            }
        }

        // Owner-thread-only single-writer updates avoid lock xadd on every op (F-1).
        inline void local_in_flight_inc(worker_uring* r) noexcept {
            const uint64_t cur = r->in_flight_count.load(std::memory_order_relaxed);
            r->in_flight_count.store(cur + 1, std::memory_order_relaxed);
            acquire_ring_active_token(r);
        }

        inline void local_in_flight_dec(worker_uring* r, uint64_t count) noexcept {
            const uint64_t cur = r->in_flight_count.load(std::memory_order_relaxed);
            r->in_flight_count.store(cur >= count ? (cur - count) : 0, std::memory_order_release);
            // Lazy active_worker_rings release: keep the token while the worker loop stays busy
            // and release only when parking idle or tearing down the ring (avoids 2 global RMWs
            // and 2 seq_cst fences per ping-pong RTT).
        }

        struct reaping_local_scope {
            executors_local* loc;
            bool prev;
            explicit reaping_local_scope(executors_local* l) noexcept
                : loc(l), prev(l ? l->reaping_local_io : false) {
                if (loc)
                    loc->reaping_local_io = true;
            }
            ~reaping_local_scope() noexcept {
                if (loc)
                    loc->reaping_local_io = prev;
            }
        };

        void complete_local_handle_noexcept(worker_uring* r, io_request* h, int32_t res, uint32_t flags) noexcept {
            if (!h)
                return;
            ++r->local_callback_depth;
            detail::completing_batch_guard comp_guard(/*is_tier1_local=*/true);
            comp_guard.set_request(h);
            detail::linux_io_access::owner_engine(h).store(nullptr, std::memory_order_release);
            local_in_flight_dec(r, 1);
            auto cb = detail::linux_io_access::callback(h);
            if (!cb) {
                h->mark_completed();
            } else {
                try {
                    cb(h, res, flags);
                } catch (...) {
                    h->mark_completed();
                }
            }
            --r->local_callback_depth;
            maybe_release_ring_active_token(r);
        }

        bool flush_sq_locked(worker_uring* r) noexcept {
            if (!r->core.ring_initialized)
                return true;
            if (io_uring_sq_ready(&r->core.ring) == 0 && r->pending_sq == 0)
                return true;
            r->pending_sq = 0;
            const int ret = r->core.submit_ring();
            if (ret >= 0 || ret == -EINTR || ret == -EAGAIN || ret == -EBUSY)
                return true;
            r->sq_fatal = true;
            if (!r->sq_error_logged) {
                r->sq_error_logged = true;
                fast_task::detail::log_printf(
                    fast_task::log_level::error,
                    "io/worker_uring",
                    "io_uring_submit failed with fatal error %d",
                    ret
                );
            }
            return false;
        }

        void drain_remote_cancels(worker_uring* r) noexcept {
            io_request* head = r->remote_cancel_head.exchange(nullptr, std::memory_order_acq_rel);
            if (!head)
                return;
            bool need_flush = false;
            uint32_t drained = 0;
            while (head) {
                io_request* next = detail::linux_io_access::ring_next(head);
                detail::linux_io_access::ring_next(head) = nullptr;
                ++drained;
                bool submitted = false;
                {
                    interrupt_unsafe_region ir;
                    const auto status = r->core.prep_sqe(head);
                    if (status == detail::uring_core::prep_status::ok) {
                        detail::linux_io_access::owner_engine(head).store(detail::linux_io_access::tag_worker_engine(r), std::memory_order_release);
                        local_in_flight_inc(r);
                        ++r->pending_sq;
                        need_flush = true;
                        submitted = true;
                    } else if (status == detail::uring_core::prep_status::sq_full) {
                        (void)flush_sq_locked(r);
                        if (r->core.prep_sqe(head) == detail::uring_core::prep_status::ok) {
                            detail::linux_io_access::owner_engine(head).store(detail::linux_io_access::tag_worker_engine(r), std::memory_order_release);
                            local_in_flight_inc(r);
                            ++r->pending_sq;
                            need_flush = true;
                            submitted = true;
                        }
                    }
                }
                if (!submitted) {
                    detail::linux_io_access::owner_engine(head).store(nullptr, std::memory_order_release);
                    auto cb = detail::linux_io_access::callback(head);
                    if (cb) {
                        detail::completing_request_guard guard(head);
                        try {
                            cb(head, -ECANCELED, 0);
                        } catch (...) {
                            head->mark_completed();
                        }
                    } else {
                        head->mark_completed();
                    }
                }
                head = next;
            }
            if (drained > 0) {
                if (glob.io.pending_remote_cancels.fetch_sub(drained, std::memory_order_acq_rel) == drained) {
                    std::atomic_thread_fence(std::memory_order_seq_cst);
                    if (!io_reactor::has_active_or_pending_io() && !io_reactor::has_active_callbacks())
                        notify_quiescence_waiters();
                }
            }
            if (need_flush) {
                interrupt_unsafe_region ir;
                (void)flush_sq_locked(r);
            }
        }

        bool migrate_op_to_tier2(worker_uring* r, io_request* h) noexcept {
            if (detail::io_is_disabled() || detail::reactor_context().stopped.load(std::memory_order_acquire))
                return false;
            try {
                auto lease = detail::acquire_backend(detail::reactor_context(), true);
                if (!lease)
                    return false;
                // Submit to Tier 2 BEFORE decrementing local in_flight/active_worker_rings
                // so has_active_or_pending_io() never transiently dips to 0.
                static_cast<detail::linux_io_backend*>(lease.get())->submit(h, /*allow_spawn=*/true, /*is_resubmit=*/true);
                local_in_flight_dec(r, 1);
                return true;
            } catch (...) {
                return false;
            }
        }

        bool drain_cqes(worker_uring* r, bool draining_for_exit) noexcept {
            if (!r || !r->core.ring_initialized)
                return false;

            static constexpr unsigned MAX_CQE_BATCH = 64;
            detail::uring_core::raw_cqe batch[MAX_CQE_BATCH];
            bool ready[MAX_CQE_BATCH];
            bool progressed = false;

            for (;;) {
                unsigned n = 0;
                bool need_rearm_wake = false;
                {
                    interrupt_unsafe_region ir;
                    n = r->core.peek_raw_cqes(batch, MAX_CQE_BATCH);
                    if (n == 0)
                        break;

                    for (unsigned i = 0; i < n; ++i) {
                        ready[i] = false;
                        const uintptr_t ud = batch[i].user_data;
                        if (ud == static_cast<uintptr_t>(LIBURING_UDATA_TIMEOUT))
                            continue;
                        if (ud == detail::uring_core::TIER2_POLL_USER_DATA) {
                            r->tier2_poll_armed = false;
                            r->tier2_poll_fired = true;
                            progressed = true;
                            continue;
                        }
                        if (ud == detail::uring_core::WAKEUP_USER_DATA) {
                            detail::drain_eventfd(r->core.wakeup_eventfd);
                            r->wake_sent.store(false, std::memory_order_release);
#ifdef IORING_CQE_F_MORE
                            if ((batch[i].flags & IORING_CQE_F_MORE) == 0) {
                                r->core.wake_armed = false;
                                if (batch[i].res == -EINVAL)
                                    r->core.multishot_poll_supported = false;
                                need_rearm_wake = true;
                            }
#else
                            r->core.wake_armed = false;
                            need_rearm_wake = true;
#endif
                            continue;
                        }
                        if (r->core.resolve_cqe_locked(batch[i])) {
                            ready[i] = true;
                            progressed = true;
                        }
                    }

                    if (need_rearm_wake && !draining_for_exit && !detail::reactor_context().stopped.load(std::memory_order_acquire))
                        r->core.arm_wakeup();
                }

                unsigned to_complete[MAX_CQE_BATCH];
                unsigned to_complete_count = 0;

                for (unsigned i = 0; i < n; ++i) {
                    if (!ready[i])
                        continue;
                    auto* handle = reinterpret_cast<io_request*>(batch[i].user_data & ~detail::uring_core::LINKED_PREREQ_TAG);
                    int32_t res = batch[i].res;
                    auto& req = detail::linux_io_access::data(handle);
                    auto cb = detail::linux_io_access::callback(handle);

                    if (req.opcode == detail::operations::async_cancel || !cb) {
                        to_complete[to_complete_count++] = i;
                        continue;
                    }

                    // Normalize linked_error BEFORE draining_for_exit so failed fast-connect is not
                    // misclassified as cancel and migrated (A-03).
                    if (res == -ECANCELED && req.linked_error < 0)
                        res = req.linked_error;

                    if (draining_for_exit) {
                        const bool user_cancelled = detail::linux_io_access::cancel_requested(handle).load(std::memory_order_acquire);
                        const bool runtime_stopping = detail::reactor_context().stopped.load(std::memory_order_acquire) ||
                                                      glob.shutdown.executors_down.load(std::memory_order_acquire);
                        if (req.opcode == detail::operations::close) {
                            if (res == -ECANCELED && req.fd >= 0)
                                batch[i].res = (::close(req.fd) == 0) ? 0 : -errno;
                            to_complete[to_complete_count++] = i;
                            continue;
                        }
                        if (req.opcode == detail::operations::sendfile ||
                            req.opcode == detail::operations::sendv_file ||
                            req.opcode == detail::operations::sendv_file_postfix) {
                            if (runtime_stopping || user_cancelled) {
                                batch[i].res = -ECANCELED;
                                to_complete[to_complete_count++] = i;
                                continue;
                            }
                            if (res == -ECANCELED) {
                                if (migrate_op_to_tier2(r, handle))
                                    continue;
                                batch[i].res = -ECANCELED;
                                to_complete[to_complete_count++] = i;
                                continue;
                            }
                            if (detail::advance_uring_splice_cqe(handle, req, res)) {
                                if (migrate_op_to_tier2(r, handle))
                                    continue;
                                res = -ECANCELED;
                            }
                            batch[i].res = res;
                            to_complete[to_complete_count++] = i;
                            continue;
                        }
                        if (!runtime_stopping && !user_cancelled && res == -ECANCELED) {
                            if (migrate_op_to_tier2(r, handle))
                                continue;
                        }
                        batch[i].res = runtime_stopping ? -ECANCELED : res;
                        to_complete[to_complete_count++] = i;
                        continue;
                    }

                    if (req.opcode == detail::operations::write &&
                        req.offset == UINT64_MAX &&
                        (res == -EOPNOTSUPP || res == -ENOTSUP || res == -EINVAL || res == -ENOSYS)) {
                        res = detail::fallback_append_write(req.fd, req.b.buf, req.b.len);
                    }

                    if (req.opcode == detail::operations::sendfile ||
                        req.opcode == detail::operations::sendv_file ||
                        req.opcode == detail::operations::sendv_file_postfix) {
                        if (detail::advance_uring_splice_cqe(handle, req, res)) {
                            bool resubmitted = false;
                            {
                                interrupt_unsafe_region ir;
                                const auto st = r->core.prep_sqe(handle);
                                if (st == detail::uring_core::prep_status::ok) {
                                    ++r->pending_sq;
                                    resubmitted = true;
                                } else if (st == detail::uring_core::prep_status::cancelled) {
                                    res = -ECANCELED;
                                }
                            }
                            if (resubmitted)
                                continue;
                            if (res != -ECANCELED && migrate_op_to_tier2(r, handle))
                                continue;
                            if (res != -ECANCELED)
                                res = -ENOMEM;
                        }
                    }

                    batch[i].res = res;
                    to_complete[to_complete_count++] = i;
                }

                if (to_complete_count > 0) {
                    ++r->local_callback_depth;
                    detail::completing_batch_guard batch_guard(/*is_tier1_local=*/true);
                    local_in_flight_dec(r, to_complete_count);
                    for (unsigned k = 0; k < to_complete_count; ++k) {
                        const unsigned idx = to_complete[k];
                        auto* handle = reinterpret_cast<io_request*>(batch[idx].user_data & ~detail::uring_core::LINKED_PREREQ_TAG);
                        batch_guard.set_request(handle);
                        detail::linux_io_access::owner_engine(handle).store(nullptr, std::memory_order_release);
                        auto cb = detail::linux_io_access::callback(handle);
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
                    --r->local_callback_depth;
                }
            }
            return progressed;
        }

        worker_io_state* ensure_worker_io_state(executors_local* loc) noexcept {
            if (!loc)
                return nullptr;
            if (!loc->local_io) {
                try {
                    loc->local_io = new worker_io_state{};
                } catch (...) {
                    return nullptr;
                }
            }
            return loc->local_io;
        }

        void teardown_worker_ring(worker_io_state* st) noexcept {
            if (!st || !st->ring)
                return;
            worker_uring* r = st->ring;
            st->ring = nullptr;
            // Keep tl_worker_ring = r across teardown drain and straggler callbacks so nested
            // cancel_and_drain_linux() from a callback can drive/drain this ring (A-08).
            tl_worker_ring = r;

            {
                std::lock_guard<std::mutex> lk(g_worker_rings_mtx);
                r->exiting.store(true, std::memory_order_release);
                r->owner_pool = nullptr;
                unregister_worker_ring_locked(r);
            }

            const bool same_pid = r->core.is_same_pid();
            if (same_pid) {
                // No new remote cancels can arrive after unlinking from registry.
                drain_remote_cancels(r);
                if (r->core.ring_initialized) {
                    interrupt_unsafe_region ir;
                    flush_sq_locked(r);
                }
                drain_cqes(r, /*draining_for_exit=*/true);
            }

            // Cancel all remaining non-close in-flight ops on this ring so they can either
            // complete normally or transparently migrate to Tier 2 on -ECANCELED.
            if (same_pid && r->core.ring_initialized) {
                bool wake_cancel_pending = r->core.wake_armed;
                bool tier2_cancel_pending = r->tier2_poll_armed;
                for (int stall_retries = 0; stall_retries < 16;) {
                    void* cancel_batch[64]{};
                    io_request* cancel_reqs[64]{};
                    size_t cancel_count = 0;
                    bool stalled = false;
                    {
                        interrupt_unsafe_region ir;
                        cancel_count = r->core.collect_cancel_batch(
                            cancel_batch, cancel_reqs, 64, wake_cancel_pending, tier2_cancel_pending);
                        if (cancel_count > 0) {
                            const size_t sent = r->core.submit_cancel_batch_sqes(cancel_batch, cancel_count, stalled);
                            // Only mark URING_CANCEL_SENT for requests whose cancel SQEs actually allocated (A-04).
                            r->core.mark_cancel_batch_sent(cancel_reqs, cancel_count, sent);
                            if (io_uring_sq_ready(&r->core.ring) > 0)
                                io_uring_submit(&r->core.ring);
                        }
                    }
                    if (cancel_count == 0)
                        break;
                    if (stalled) {
                        drain_cqes(r, /*draining_for_exit=*/true);
                        ++stall_retries;
                    }
                }

                const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(2000);
                for (;;) {
                    drain_cqes(r, /*draining_for_exit=*/true);
                    if (!r->core.in_ring_head)
                        break;
                    if (std::chrono::steady_clock::now() >= deadline) {
                        fast_task::detail::log_printf(
                            fast_task::log_level::warning,
                            "io/worker_uring",
                            "thread-exit drain timed out with %zu in-flight requests remaining",
                            r->core.in_ring_count
                        );
                        break;
                    }
                    __kernel_timespec ts{};
                    ts.tv_sec = 0;
                    ts.tv_nsec = 20000000LL;
                    io_uring_cqe* cqe = nullptr;
                    const int wret = io_uring_submit_and_wait_timeout(&r->core.ring, &cqe, 1, &ts, nullptr);
                    drain_cqes(r, /*draining_for_exit=*/true);
                    if (wret < 0 && wret != -ETIME && wret != -EINTR && wret != -EBUSY && wret != -EAGAIN)
                        break;
                }
            }

            // Exit kernel ring BEFORE completing timed-out leftovers (never migrate or manually
            // close fds whose kernel SQE might still have raced) (A-02).
            const int wfd = r->core.wakeup_eventfd;
            r->core.wakeup_eventfd = -1;
            r->core.exit();
            io_request* leftover = nullptr;
            while ((leftover = r->core.pop_in_ring_head()) != nullptr)
                complete_local_handle_noexcept(r, leftover, -ECANCELED, 0);
            maybe_release_ring_active_token(r);
            tl_worker_ring = nullptr;
            if (wfd >= 0)
                ::close(wfd);
            delete r;
        }

        worker_uring* get_or_init_worker_ring(executors_local* loc) noexcept {
            if (!loc || !loc->is_task_thread || !loc->driver_polling_enabled)
                return nullptr;
            if (!detail::worker_uring_enabled() || detail::io_is_disabled())
                return nullptr;
            auto& ctx = detail::reactor_context();
            if (ctx.stopped.load(std::memory_order_acquire) ||
                (ctx.lifecycle.load(std::memory_order_acquire) & io_reactor_context::stopping_bit) != 0)
                return nullptr;
            worker_io_state* st = ensure_worker_io_state(loc);
            if (!st || !st->serving)
                return nullptr;

            if (st->ring) {
                if (st->ring->sq_fatal)
                    return nullptr;
                return st->ring;
            }
            if (st->local_io_failed)
                return nullptr;

            std::lock_guard<std::mutex> init_lk(ctx.init_mtx);
            if (!detail::worker_uring_enabled() || detail::io_is_disabled() || ctx.stopped.load(std::memory_order_acquire))
                return nullptr;
            detail::mark_io_initialized();

            const int wfd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
            if (wfd < 0) {
                st->local_io_failed = true;
                return nullptr;
            }
            auto* r = new (std::nothrow) worker_uring();
            if (!r) {
                ::close(wfd);
                st->local_io_failed = true;
                return nullptr;
            }
            const auto cfg = detail::snapshot_io_config();
            const uint32_t entries = (cfg.kind == active_backend_kind::io_uring) ? cfg.uring.worker_entries : 512u;
            const uint32_t fixed_slots = (cfg.kind == active_backend_kind::io_uring) ? cfg.uring.fixed_file_slots : detail::uring_fixed_files::DEFAULT_SLOTS;
            const bool adaptive = (cfg.kind == active_backend_kind::io_uring) ? cfg.uring.adaptive_ring_sizing : true;

            unsigned int setup_flags = 0;
#if defined(IORING_SETUP_SINGLE_ISSUER) && defined(IORING_SETUP_DEFER_TASKRUN)
            setup_flags = IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN;
#else
            ::close(wfd);
            delete r;
            st->local_io_failed = true;
            return nullptr;
#endif
            int out_err = 0;
            if (!r->core.init(
                    entries,
                    setup_flags,
                    /*require_setup_flags=*/true,
                    fixed_slots,
                    adaptive,
                    /*enable_sqpoll=*/false,
                    /*sqpoll_idle_ms=*/2000u,
                    wfd,
                    out_err
                )) {
                ::close(wfd);
                delete r;
                st->local_io_failed = true;
                return nullptr;
            }
            r->owner_pool = loc->owner_pool;
            register_worker_ring(r);
            st->ring = r;
            tl_worker_ring = r;
            return r;
        }
    }

    namespace detail {
        local_submit_result worker_uring_try_submit(io_request* handle, bool deferred, bool is_resubmit) noexcept {
            auto* loc = get_loc();
            worker_uring* r = get_or_init_worker_ring(loc);
            if (!r)
                return local_submit_result::fallback_tier2;
            if (!try_acquire_ring_active_token(r))
                return local_submit_result::fallback_tier2;

            auto& req = linux_io_access::data(handle);
            if (!is_resubmit && req.opcode != operations::async_cancel)
                linux_io_access::cancel_requested(handle).store(false, std::memory_order_relaxed);

            uring_core::prep_status status = uring_core::prep_status::sq_full;
            bool need_flush = false;
            auto try_prep_locked = [&](bool flush_on_full) {
                status = r->core.prep_sqe(handle);
                if (flush_on_full && status == uring_core::prep_status::sq_full) {
                    flush_sq_locked(r);
                    status = r->core.prep_sqe(handle);
                }
                if (status == uring_core::prep_status::ok) {
                    linux_io_access::owner_engine(handle).store(linux_io_access::tag_worker_engine(r), std::memory_order_release);
                    linux_io_access::mark_in_flight(handle);
                    local_in_flight_inc(r);
                    ++r->pending_sq;
                    if (!deferred || r->pending_sq >= active_submit_batch_size())
                        need_flush = true;
                }
            };
            {
                interrupt_unsafe_region ir;
                r->core.fixed_files.sweep_stale(&r->core.ring);
                try_prep_locked(true);
            }
            if (status == uring_core::prep_status::sq_full) {
                drain_cqes(r, /*draining_for_exit=*/false);
                interrupt_unsafe_region ir;
                try_prep_locked(false);
            }
            if (status == uring_core::prep_status::cancelled) {
                maybe_release_ring_active_token(r);
                return local_submit_result::cancelled;
            }
            if (status == uring_core::prep_status::sq_full) {
                maybe_release_ring_active_token(r);
                return local_submit_result::fallback_tier2;
            }
            if (need_flush) {
                interrupt_unsafe_region ir;
                (void)flush_sq_locked(r);
            }
            return local_submit_result::submitted;
        }

        bool worker_uring_try_submit_cancel(
            linux_io_engine* owner,
            io_request* target,
            io_request* cancel_req,
            bool& out_submitted_local
        ) noexcept {
            out_submitted_local = false;
            if (!owner || !linux_io_access::is_worker_engine_ptr(owner))
                return false;
            linux_io_engine* raw_owner = linux_io_access::untag_engine_ptr(owner);

            auto& req = linux_io_access::data(cancel_req);
            req.opcode = operations::async_cancel;
            req.cancel_target = target;

            if (tl_worker_ring && static_cast<linux_io_engine*>(tl_worker_ring) == raw_owner) {
                worker_uring* r = tl_worker_ring;
                // Handle nested cancel during post-core.exit() straggler completion on this thread (A-08).
                if (!r->core.ring_initialized) {
                    if (target && (linux_io_access::uring_flags(target) & uring_core::URING_IN_LIST) != 0) {
                        r->core.in_ring_remove(target);
                        complete_local_handle_noexcept(r, target, -ECANCELED, 0);
                    }
                    if (auto cb = linux_io_access::callback(cancel_req))
                        cb(cancel_req, 0, 0);
                    out_submitted_local = true;
                    return true;
                }
                uring_core::prep_status status;
                {
                    interrupt_unsafe_region ir;
                    status = r->core.prep_sqe(cancel_req);
                    if (status == uring_core::prep_status::sq_full) {
                        flush_sq_locked(r);
                        status = r->core.prep_sqe(cancel_req);
                    }
                    if (status == uring_core::prep_status::ok) {
                        linux_io_access::owner_engine(cancel_req).store(linux_io_access::tag_worker_engine(r), std::memory_order_release);
                        linux_io_access::mark_in_flight(cancel_req);
                        local_in_flight_inc(r);
                        ++r->pending_sq;
                        (void)flush_sq_locked(r);
                    }
                }
                if (status == uring_core::prep_status::ok) {
                    out_submitted_local = true;
                    return true;
                }
                // Local SQ completely full even after flush: let caller drain local CQEs and retry.
                out_submitted_local = true;
                return false;
            }

            std::lock_guard<std::mutex> lk(g_worker_rings_mtx);
            if (!is_ring_registered_locked(raw_owner))
                return false;
            auto* r = static_cast<worker_uring*>(raw_owner);
            if (r->exiting.load(std::memory_order_acquire))
                return false;
            if (target->owner_engine() != owner)
                return false;

            glob.io.pending_remote_cancels.fetch_add(1, std::memory_order_acq_rel);
            linux_io_access::owner_engine(cancel_req).store(linux_io_access::tag_worker_engine(r), std::memory_order_release);
            linux_io_access::mark_in_flight(cancel_req);
            io_request* cur = r->remote_cancel_head.load(std::memory_order_relaxed);
            do {
                linux_io_access::ring_next(cancel_req) = cur;
            } while (!r->remote_cancel_head.compare_exchange_weak(
                cur, cancel_req, std::memory_order_release, std::memory_order_relaxed));
            std::atomic_thread_fence(std::memory_order_seq_cst);
            r->wake();
            if (r->owner_pool) {
                r->owner_pool->work_event.notify_all();
                if (r->owner_pool->threads.dormant() != 0)
                    r->owner_pool->dormant_event.notify_all();
            }
            return true;
        }

        bool is_current_worker_ring(const linux_io_engine* engine) noexcept {
            return tl_worker_ring && static_cast<const linux_io_engine*>(tl_worker_ring) == engine;
        }
    }

    namespace worker_io {
        bool prefer_batched_submission() noexcept {
            worker_uring* r = tl_worker_ring;
            if (!r || r->sq_fatal || !detail::worker_uring_enabled() || detail::io_is_disabled())
                return false;
            auto* loc = get_loc();
            return loc && !loc->local_tasks.empty();
        }
        bool has_local_active_io(const executors_local* loc) noexcept {
            if (!loc || !loc->local_io || !loc->local_io->ring)
                return false;
            worker_uring* r = loc->local_io->ring;
            return r->in_flight_count.load(std::memory_order_acquire) != 0 ||
                   r->remote_cancel_head.load(std::memory_order_acquire) != nullptr;
        }

        bool set_serving(executors_local* loc, bool serving) noexcept {
            if (!loc)
                return false;
            if (!serving) {
                if (!loc->local_io)
                    return false;
                const bool prev = loc->local_io->serving;
                loc->local_io->serving = false;
                if (worker_uring* r = loc->local_io->ring) {
                    if (io_uring_sq_ready(&r->core.ring) != 0) {
                        interrupt_unsafe_region ir;
                        (void)flush_sq_locked(r);
                    }
                    maybe_release_ring_active_token(r);
                }
                return prev;
            }
            worker_io_state* st = ensure_worker_io_state(loc);
            if (!st)
                return false;
            const bool prev = st->serving;
            st->serving = true;
            return prev;
        }

        void flush_local_sq(executors_local* loc) noexcept {
            if (!loc || !loc->local_io || !loc->local_io->ring)
                return;
            worker_uring* r = loc->local_io->ring;
            if (r->pending_sq != 0) {
                interrupt_unsafe_region ir;
                flush_sq_locked(r);
            }
        }

        void poll_local_if_due(executors_local* loc) noexcept {
            if (!loc || !loc->local_io || !loc->local_io->ring)
                return;
            worker_uring* r = loc->local_io->ring;
            if (r->core.fixed_files.has_stale.load(std::memory_order_acquire)) {
                interrupt_unsafe_region ir;
                r->core.fixed_files.sweep_stale(&r->core.ring);
            }
            if (r->remote_cancel_head.load(std::memory_order_acquire) != nullptr)
                drain_remote_cancels(r);
            const bool local_empty = loc->local_tasks.empty();
            if (r->pending_sq != 0 && (local_empty || r->pending_sq >= detail::active_submit_batch_size())) {
                interrupt_unsafe_region ir;
                (void)flush_sq_locked(r);
            }
            if (r->in_flight_count.load(std::memory_order_relaxed) != 0) {
                const bool cq_ready = io_uring_cq_ready(&r->core.ring) != 0 || io_uring_cq_has_overflow(&r->core.ring);
                if (cq_ready) {
                    r->poll_ops_since_reap = 0;
                    reaping_local_scope rs(loc);
                    drain_cqes(r, /*draining_for_exit=*/false);
                } else if (!local_empty && ++r->poll_ops_since_reap >= 16) {
                    r->poll_ops_since_reap = 0;
                    {
                        interrupt_unsafe_region ir;
                        if (r->pending_sq != 0)
                            (void)flush_sq_locked(r);
                        (void)io_uring_get_events(&r->core.ring);
                    }
                    reaping_local_scope rs(loc);
                    drain_cqes(r, /*draining_for_exit=*/false);
                }
            }
        }

        bool reap_local_io(executors_local* loc) noexcept {
            worker_uring* r = (loc && loc->local_io && loc->local_io->ring) ? loc->local_io->ring : tl_worker_ring;
            if (!r || !r->core.ring_initialized)
                return false;
            const bool exiting = r->exiting.load(std::memory_order_acquire);
            drain_remote_cancels(r);
            {
                interrupt_unsafe_region ir;
                r->core.fixed_files.sweep_stale(&r->core.ring);
                (void)flush_sq_locked(r);
            }
            reaping_local_scope rs(loc);
            bool progressed = drain_cqes(r, /*draining_for_exit=*/exiting);
            if (r->in_flight_count.load(std::memory_order_acquire) != 0) {
                // DEFER_TASKRUN requires GETEVENTS to flush completed kernel task_work.
                __kernel_timespec ts{0, progressed ? 0LL : 1000000LL};
                io_uring_cqe* cqe = nullptr;
                (void)r->core.submit_and_wait_one(cqe, &ts);
                if (drain_cqes(r, /*draining_for_exit=*/exiting))
                    progressed = true;
            }
            return progressed;
        }

        void park_local_io(worker_pool_storage& pool, executors_local* loc, stw_active_guard& guard, bool claim_driver) noexcept {
            if (!loc || !loc->local_io || !loc->local_io->ring)
                return;
            worker_uring* r = loc->local_io->ring;
            drain_remote_cancels(r);
            {
                interrupt_unsafe_region ir;
                r->core.fixed_files.sweep_stale(&r->core.ring);
            }
            if (io_uring_cq_ready(&r->core.ring) != 0 || io_uring_cq_has_overflow(&r->core.ring)) {
                reaping_local_scope rs(loc);
                if (drain_cqes(r, /*draining_for_exit=*/false)) {
                    if (io_uring_sq_ready(&r->core.ring) != 0) {
                        interrupt_unsafe_region ir;
                        (void)flush_sq_locked(r);
                    }
                    maybe_release_ring_active_token(r);
                    return;
                }
            }
            if (r->in_flight_count.load(std::memory_order_acquire) == 0 &&
                r->remote_cancel_head.load(std::memory_order_acquire) == nullptr) {
                maybe_release_ring_active_token(r);
                return;
            }
            if (pool.ops.queue.has_runnable_work(pool, loc) ||
                pool.runtime.stop_requested.load(std::memory_order_acquire) ||
                glob.shutdown.executors_down.load(std::memory_order_acquire)) {
                if (io_uring_sq_ready(&r->core.ring) != 0) {
                    interrupt_unsafe_region ir;
                    (void)flush_sq_locked(r);
                }
                maybe_release_ring_active_token(r);
                return;
            }
            {
                interrupt_unsafe_region ir;
                if (!r->core.wake_armed && r->core.wakeup_eventfd >= 0)
                    r->core.arm_wakeup();
            }

            std::optional<driver_context::lock_guard> driver_guard;
            uint32_t tok_before = 0;
            bool owns_driver = false;
            if (claim_driver && !detail::io_is_dedicated_polling() && glob.driver.try_claim()) {
                driver_guard.emplace(glob.driver, std::adopt_lock);
                owns_driver = true;
                tok_before = glob.driver.wake_token.load(std::memory_order_seq_cst);
            }

            io_park_waiter waiter;
            waiter.wakeup_fd = r->core.wakeup_eventfd;
            r->wake_sent.store(false, std::memory_order_release);
            const uint32_t work_epoch = pool.work_event.current_epoch();
            pool.io_park.push(&waiter);

            __kernel_timespec ts{};
            __kernel_timespec* ts_ptr = nullptr;
            auto deadline = fast_task::time_point::max();
            if (loc->local_timers && loc->local_timers->has_live()) {
                const auto local_dl = loc->local_timers->next_deadline();
                if (local_dl < deadline)
                    deadline = local_dl;
            }
            if (owns_driver) {
                const bool timers_live = glob.timing.enabled.load(std::memory_order_acquire);
                glob.driver.armed_deadline_ticks.store(UINT64_MAX, std::memory_order_seq_cst);
                if (timers_live) {
                    const auto next_dl = glob.timing.wheel.next_deadline();
                    if (next_dl < deadline)
                        deadline = next_dl;
                    const auto locals_dl = glob.timing.locals.earliest_deadline();
                    if (locals_dl < deadline)
                        deadline = locals_dl;
                }
            }
            if (deadline != fast_task::time_point::max()) {
                const auto now = fast_task::clock::now();
                if (deadline <= now) {
                    pool.io_park.remove(&waiter);
                    if (io_uring_sq_ready(&r->core.ring) != 0) {
                        interrupt_unsafe_region ir;
                        (void)flush_sq_locked(r);
                    }
                    if (loc->local_timers && loc->local_timers->has_live())
                        (void)poll_local_timers(*loc);
                    if (owns_driver) {
                        glob.driver.poll(loc);
                        driver_guard->unlock();
                        if (glob.driver.driver_needed())
                            glob.driver.handoff();
                    }
                    maybe_release_ring_active_token(r);
                    return;
                }
                const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(deadline - now).count();
                ts.tv_sec = ns / 1000000000LL;
                ts.tv_nsec = ns % 1000000000LL;
                ts_ptr = &ts;
                if (owns_driver)
                    glob.driver.parked_deadline_ticks.store(glob.timing.wheel.to_ticks(deadline), std::memory_order_relaxed);
            } else if (owns_driver) {
                glob.driver.parked_deadline_ticks.store(UINT64_MAX, std::memory_order_relaxed);
            }
            if (owns_driver) {
                if (io_reactor::has_shared_active_io() && !r->tier2_poll_armed) {
                    if (auto lease = detail::acquire_backend(detail::reactor_context(), false)) {
                        const int t2_fd = lease->pollable_fd();
                        if (t2_fd >= 0) {
                            interrupt_unsafe_region ir;
                            if (r->core.arm_poll_fd_oneshot(t2_fd, detail::uring_core::TIER2_POLL_USER_DATA))
                                r->tier2_poll_armed = true;
                        }
                    }
                }

                glob.driver.parked_wakeup_fd.store(r->core.wakeup_eventfd, std::memory_order_release);
                glob.driver.parked_pool.store(loc->pool_index, std::memory_order_release);
                glob.driver.parked.store(true, std::memory_order_release);
            }

            // Never sleep indefinitely if wake eventfd or Tier-2 poll failed to arm (A-13).
            if (!r->core.wake_armed || (owns_driver && io_reactor::has_shared_active_io() && !r->tier2_poll_armed)) {
                if (!ts_ptr || ts.tv_sec > 0 || ts.tv_nsec > 1000000LL) {
                    ts.tv_sec = 0;
                    ts.tv_nsec = 1000000LL;
                    ts_ptr = &ts;
                }
            }

            std::atomic_thread_fence(std::memory_order_seq_cst);

            const bool abort_park =
                pool.ops.queue.has_runnable_work(pool, loc) ||
                pool.work_event.current_epoch() != work_epoch ||
                r->remote_cancel_head.load(std::memory_order_acquire) != nullptr ||
                pool.runtime.stop_requested.load(std::memory_order_acquire) ||
                glob.shutdown.executors_down.load(std::memory_order_acquire) ||
                (owns_driver && glob.driver.wake_token.load(std::memory_order_seq_cst) != tok_before);

            bool entered_wait = false;
            if (!abort_park) {
                const uint32_t spin_iters = detail::active_park_spin_iters();
                bool cq_woke = false;
                if (io_uring_sq_ready(&r->core.ring) == 0 && spin_iters > 0) {
                    for (uint32_t i = 0; i < spin_iters; ++i) {
                        if (io_uring_cq_ready(&r->core.ring) != 0 ||
                            io_uring_cq_has_overflow(&r->core.ring)) {
                            cq_woke = true;
                            break;
                        }
                        if (pool.work_event.current_epoch() != work_epoch ||
                            r->remote_cancel_head.load(std::memory_order_acquire) != nullptr) {
                            break;
                        }
#if defined(__x86_64__) || defined(_M_X64)
                        __builtin_ia32_pause();
#elif defined(__aarch64__)
                        __asm__ __volatile__("yield" ::: "memory");
#endif
                    }
                }
                if (!cq_woke &&
                    pool.work_event.current_epoch() == work_epoch &&
                    r->remote_cancel_head.load(std::memory_order_acquire) == nullptr) {
                    entered_wait = true;
                    guard.release();
                    io_uring_cqe* cqe = nullptr;
                    // Fuse pending SQE submission (including deferred op + wakeup poll) with
                    // GETEVENTS + wait into a single io_uring_enter syscall.
                    (void)r->core.submit_and_wait_one(cqe, ts_ptr);
                    r->pending_sq = io_uring_sq_ready(&r->core.ring);
                    guard.reacquire();
                }
            }
            if (!entered_wait && io_uring_sq_ready(&r->core.ring) != 0) {
                interrupt_unsafe_region ir;
                (void)flush_sq_locked(r);
            }

            pool.io_park.remove(&waiter);
            if (owns_driver) {
                glob.driver.parked.store(false, std::memory_order_release);
                glob.driver.parked_pool.store(UINT16_MAX, std::memory_order_release);
                glob.driver.parked_wakeup_fd.store(-1, std::memory_order_release);
                glob.driver.parked_deadline_ticks.store(UINT64_MAX, std::memory_order_relaxed);
            }

            drain_remote_cancels(r);
            {
                reaping_local_scope rs(loc);
                drain_cqes(r, /*draining_for_exit=*/false);
            }
            if (loc->local_timers && loc->local_timers->has_live())
                (void)poll_local_timers(*loc);

            if (owns_driver) {
                const bool t2_fired = r->tier2_poll_fired;
                r->tier2_poll_fired = false;
                const bool timers_due = glob.timing.enabled.load(std::memory_order_acquire) &&
                                        (!all_timing_wheels_empty()) &&
                                        ((!glob.timing.wheel.empty() && glob.timing.wheel.next_deadline() <= fast_task::clock::now()) ||
                                         glob.timing.locals.has_any_due(glob.timing.wheel.to_ticks(fast_task::clock::now())));
                if (t2_fired || timers_due || io_reactor::has_ready_work())
                    glob.driver.poll(loc);
                driver_guard->unlock();
                std::atomic_thread_fence(std::memory_order_seq_cst);
                if (!pool.runtime.paused.load(std::memory_order_acquire) && glob.driver.driver_needed())
                    glob.driver.handoff();
            }
            maybe_release_ring_active_token(r);
        }

        void release_if_idle(executors_local* loc) noexcept {
            if (!loc || !loc->local_io || !loc->local_io->ring)
                return;
            worker_uring* r = loc->local_io->ring;
            if (r->core.fixed_files.has_stale.load(std::memory_order_acquire)) {
                interrupt_unsafe_region ir;
                r->core.fixed_files.sweep_stale(&r->core.ring);
            }
            maybe_release_ring_active_token(r);
        }

        void on_worker_thread_exit(executors_local* loc) noexcept {
            if (!loc || !loc->local_io)
                return;
            worker_io_state* st = loc->local_io;
            loc->local_io = nullptr;
            teardown_worker_ring(st);
            delete st;
        }

        void notify_fixed_fd_closed(int fd) noexcept {
            detail::uring_fixed_files::notify_fd_closed(fd);
        }

        bool has_any_in_flight() noexcept {
            std::lock_guard<std::mutex> lk(g_worker_rings_mtx);
            for (worker_uring* r = g_worker_rings_head; r; r = r->reg_next) {
                if (r->in_flight_count.load(std::memory_order_acquire) != 0)
                    return true;
            }
            return false;
        }
    }
}

#endif /* FT_HAS_IO_URING */

#endif /* !_WIN32 */
