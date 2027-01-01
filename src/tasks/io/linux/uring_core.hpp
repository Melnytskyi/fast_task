// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_TASKS_IO_LINUX_URING_CORE
#define SRC_TASKS_IO_LINUX_URING_CORE

#ifndef _WIN32

#include <tasks/io/linux/linux_state.hpp>

#if FT_HAS_IO_URING

#include <chrono>
#include <cstdint>
#include <errno.h>
#include <sys/types.h>
#include <type_traits>
#include <unistd.h>
#include <liburing.h>
#undef BLOCK_SIZE

#include <tasks/io/linux/uring_fixed_files.hpp>
#include <tasks/io/linux/uring_splice.hpp>
#include <tasks/util/log.hpp>

namespace fast_task::io::detail {
    struct FT_API_LOCAL uring_core {
        static constexpr uintptr_t WAKEUP_USER_DATA = 1;
        static constexpr uintptr_t LINKED_PREREQ_TAG = 2;
        static constexpr uintptr_t TIER2_POLL_USER_DATA = 3;

        static constexpr uint8_t URING_REMAINING_MASK = 0x03u;
        static constexpr uint8_t URING_MAIN_CQE_SEEN = 0x04u;
        static constexpr uint8_t URING_IS_CLOSE = 0x08u;
        static constexpr uint8_t URING_NEED_PREREQ_CANCEL = 0x10u;
        static constexpr uint8_t URING_CANCEL_SENT = 0x20u;
        static constexpr uint8_t URING_IN_LIST = 0x40u;

        enum class prep_status : uint8_t {
            ok,
            sq_full,
            cancelled,
        };

        struct raw_cqe {
            uintptr_t user_data;
            int32_t res;
            uint32_t flags;
        };

        io_uring ring{};
        uring_fixed_files fixed_files;
        io_request* in_ring_head = nullptr;
        io_request* in_ring_tail = nullptr;
        size_t in_ring_count = 0;
        int wakeup_eventfd = -1;
        pid_t owner_pid = 0;
        bool wake_armed = false;
        bool multishot_poll_supported = true;
        bool ring_initialized = false;
        bool pending_splice_sqe = false;

        bool is_same_pid() const noexcept {
            return owner_pid == 0 || ::getpid() == owner_pid;
        }

        static void* linked_prereq_data(io_request* h) noexcept {
            return reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(h) | LINKED_PREREQ_TAG);
        }

        static unsigned needed_sqes_for(const io_request* h) noexcept;

        // Initializes the ring. Does NOT take ownership of wakeup_fd on failure.
        bool init(
            uint32_t requested_entries,
            unsigned int setup_flags,
            bool require_setup_flags,
            uint32_t fixed_file_slots,
            bool adaptive_sizing,
            bool enable_sqpoll,
            uint32_t sqpoll_idle_ms,
            int wakeup_fd,
            int& out_err
        ) noexcept;

        void exit() noexcept;

        int ring_fd() const noexcept {
            return ring_initialized ? ring.ring_fd : -1;
        }

        void in_ring_insert(io_request* req, uint8_t remaining_sqes, bool is_close, bool need_prereq_cancel) noexcept;
        void in_ring_remove(io_request* req) noexcept;

        bool arm_wakeup() noexcept;
        bool arm_poll_fd_oneshot(int fd, uintptr_t user_data) noexcept;

        using prep_fn_t = prep_status (*)(uring_core*, io_request*) noexcept;
        prep_fn_t prep_fn = &uring_core::prep_sqe_dispatch<false>;

        template <bool FixedFiles>
        static prep_status prep_sqe_dispatch(uring_core* self, io_request* h) noexcept {
            return self->prep_sqe_impl<FixedFiles>(h);
        }

        template <bool FixedFiles>
        prep_status prep_sqe_impl(io_request* h) noexcept;

        prep_status prep_sqe(io_request* h) noexcept {
            return prep_fn(this, h);
        }
        bool resolve_cqe_locked(raw_cqe& entry) noexcept;

        int submit_ring() noexcept;
        int submit_and_wait_one(io_uring_cqe*& cqe, __kernel_timespec* ts_ptr) noexcept;
        unsigned peek_raw_cqes(raw_cqe* out, unsigned max_n) noexcept;
        size_t collect_cancel_batch(
            void** cancel_batch,
            io_request** cancel_reqs,
            size_t max_batch,
            bool& wake_cancel_pending,
            bool& tier2_cancel_pending
        ) noexcept;
        size_t submit_cancel_batch_sqes(void* const* cancel_batch, size_t cancel_count, bool& out_stalled) noexcept;
        void mark_cancel_batch_sent(io_request* const* cancel_reqs, size_t cancel_count, size_t sent) noexcept;

        io_request* pop_in_ring_head() noexcept;

        template <typename Policy>
        bool handle_special_cqe(const raw_cqe& cqe, Policy& policy, bool& need_rearm_wake, bool& progressed) noexcept {
            const uintptr_t ud = cqe.user_data;
            if (ud == static_cast<uintptr_t>(LIBURING_UDATA_TIMEOUT))
                return true;
            if (ud == TIER2_POLL_USER_DATA) {
                if (policy.on_tier2_poll())
                    progressed = true;
                return true;
            }
            if (ud == WAKEUP_USER_DATA) {
                drain_eventfd(policy.wakeup_fd());
                policy.on_wakeup_drained();
#ifdef IORING_CQE_F_MORE
                if ((cqe.flags & IORING_CQE_F_MORE) == 0) {
                    wake_armed = false;
                    if (cqe.res == -EINVAL)
                        multishot_poll_supported = false;
                    need_rearm_wake = true;
                }
#else
                wake_armed = false;
                need_rearm_wake = true;
#endif
                return true;
            }
            return false;
        }

        template <typename Policy>
        bool drain_cqes_with(Policy&& policy, bool draining) noexcept {
            if (!ring_initialized)
                return false;

            static constexpr unsigned MAX_CQE_BATCH = 64;
            raw_cqe batch[MAX_CQE_BATCH];
            bool ready[MAX_CQE_BATCH];
            bool progressed = false;

            for (;;) {
                unsigned n = 0;
                bool need_rearm_wake = false;
                if constexpr (std::decay_t<Policy>::single_lock) {
                    auto lock = policy.lock_cq_and_ring();
                    n = peek_raw_cqes(batch, MAX_CQE_BATCH);
                    if (n == 0)
                        break;

                    for (unsigned i = 0; i < n; ++i) {
                        ready[i] = false;
                        if (handle_special_cqe(batch[i], policy, need_rearm_wake, progressed))
                            continue;
                        if (resolve_cqe_locked(batch[i])) {
                            ready[i] = true;
                            progressed = true;
                        }
                    }

                    if (need_rearm_wake && !draining && !policy.is_stopped())
                        arm_wakeup();
                } else {
                    {
                        auto cq_lk = policy.lock_cq();
                        n = peek_raw_cqes(batch, MAX_CQE_BATCH);
                        if (n == 0)
                            break;
                    }

                    bool any_req = false;
                    for (unsigned i = 0; i < n; ++i) {
                        ready[i] = false;
                        if (handle_special_cqe(batch[i], policy, need_rearm_wake, progressed))
                            continue;
                        if ((batch[i].user_data & ~LINKED_PREREQ_TAG) != 0)
                            any_req = true;
                    }

                    if ((need_rearm_wake && !draining && !policy.is_stopped()) || any_req) {
                        auto ring_lk = policy.lock_ring();
                        if (need_rearm_wake && !draining && !policy.is_stopped())
                            arm_wakeup();
                        if (any_req) {
                            for (unsigned i = 0; i < n; ++i) {
                                if (resolve_cqe_locked(batch[i])) {
                                    ready[i] = true;
                                    progressed = true;
                                }
                            }
                        }
                    }
                }

                unsigned to_complete[MAX_CQE_BATCH];
                unsigned to_complete_count = 0;

                for (unsigned i = 0; i < n; ++i) {
                    if (!ready[i])
                        continue;
                    auto* handle = reinterpret_cast<io_request*>(batch[i].user_data & ~LINKED_PREREQ_TAG);
                    int32_t res = batch[i].res;
                    auto& req = linux_io_access::data(handle);
                    auto cb = linux_io_access::callback(handle);

                    if (req.opcode == operations::async_cancel || !cb) {
                        to_complete[to_complete_count++] = i;
                        continue;
                    }

                    // Normalize linked_error BEFORE draining check so failed fast-connect is not
                    // misclassified as cancel and migrated or overwritten with -ECANCELED (A-03).
                    if (res == -ECANCELED && req.linked_error < 0)
                        res = req.linked_error;

                    if (draining) {
                        if (policy.handle_draining(handle, req, res))
                            continue;
                        batch[i].res = res;
                        to_complete[to_complete_count++] = i;
                        continue;
                    }

                    if (req.opcode == operations::write &&
                        req.offset == UINT64_MAX &&
                        (res == -EOPNOTSUPP || res == -ENOTSUP || res == -EINVAL || res == -ENOSYS)) {
                        res = fallback_append_write(req.fd, req.b.buf, req.b.len);
                    }

                    if (req.opcode == operations::sendfile || req.opcode == operations::sendv_file) {
                        if (advance_uring_splice_cqe(handle, req, res)) {
                            if (policy.resubmit_splice(handle, req, res))
                                continue;
                        }
                    }

                    batch[i].res = res;
                    to_complete[to_complete_count++] = i;
                }

                if (to_complete_count > 0)
                    policy.complete_batch(batch, to_complete, to_complete_count);
            }
            return progressed;
        }

        template <typename Policy>
        void cancel_and_drain_all(
            Policy&& policy,
            bool& wake_cancel_pending,
            bool& tier2_cancel_pending,
            int wait_step_ms,
            const char* log_tag
        ) noexcept {
            for (int stall_retries = 0; stall_retries < 16;) {
                void* cancel_batch[64]{};
                io_request* cancel_reqs[64]{};
                size_t cancel_count = 0;
                bool sq_stalled = false;
                if constexpr (std::decay_t<Policy>::single_lock) {
                    auto lk = policy.lock_cq_and_ring();
                    cancel_count = collect_cancel_batch(
                        cancel_batch, cancel_reqs, 64, wake_cancel_pending, tier2_cancel_pending);
                    if (cancel_count > 0) {
                        const size_t sent = submit_cancel_batch_sqes(cancel_batch, cancel_count, sq_stalled);
                        // Only mark URING_CANCEL_SENT for requests whose cancel SQEs actually allocated (A-04).
                        mark_cancel_batch_sent(cancel_reqs, cancel_count, sent);
                        if (io_uring_sq_ready(&ring) > 0)
                            io_uring_submit(&ring);
                    }
                } else {
                    {
                        auto lk = policy.lock_ring();
                        cancel_count = collect_cancel_batch(
                            cancel_batch, cancel_reqs, 64, wake_cancel_pending, tier2_cancel_pending);
                    }
                    if (cancel_count > 0) {
                        const size_t sent = submit_cancel_batch_sqes(cancel_batch, cancel_count, sq_stalled);
                        // Safe: drain_cqes_with() has not run yet, so every cancel_reqs[i] is still in_ring.
                        if (sent > 0) {
                            auto lk = policy.lock_ring();
                            mark_cancel_batch_sent(cancel_reqs, cancel_count, sent);
                        }
                        if (io_uring_sq_ready(&ring) > 0)
                            io_uring_submit(&ring);
                    }
                }
                if (cancel_count == 0)
                    break;
                if (sq_stalled) {
                    (void)drain_cqes_with(policy, /*draining=*/true);
                    ++stall_retries;
                }
            }

            const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(2000);
            for (;;) {
                (void)drain_cqes_with(policy, /*draining=*/true);
                bool empty = false;
                if constexpr (std::decay_t<Policy>::single_lock) {
                    empty = (in_ring_head == nullptr);
                } else {
                    auto lk = policy.lock_ring();
                    empty = (in_ring_head == nullptr);
                }
                if (empty)
                    break;
                if (std::chrono::steady_clock::now() >= deadline) {
                    size_t remaining = 0;
                    if constexpr (std::decay_t<Policy>::single_lock) {
                        remaining = in_ring_count;
                    } else {
                        auto lk = policy.lock_ring();
                        remaining = in_ring_count;
                    }
                    fast_task::detail::log_printf(
                        fast_task::log_level::warning,
                        log_tag,
                        "drain timed out with %zu in-flight requests remaining",
                        remaining
                    );
                    break;
                }

                __kernel_timespec ts{};
                ts.tv_sec = 0;
                ts.tv_nsec = static_cast<long long>(wait_step_ms) * 1000000LL;
                io_uring_cqe* cqe = nullptr;
                const int wret = io_uring_submit_and_wait_timeout(&ring, &cqe, 1, &ts, nullptr);
                (void)drain_cqes_with(policy, /*draining=*/true);
                if (wret < 0 && wret != -ETIME && wret != -EINTR && wret != -EBUSY && wret != -EAGAIN)
                    break;
            }
        }
    };
}

#endif /* FT_HAS_IO_URING */

#endif /* !_WIN32 */

#endif /* SRC_TASKS_IO_LINUX_URING_CORE */
