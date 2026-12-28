// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_TASKS_IO_LINUX_URING_CORE
#define SRC_TASKS_IO_LINUX_URING_CORE

#ifndef _WIN32

#include <tasks/io/linux/linux_state.hpp>

#if FT_ENABLE_IO_URING

#include <csignal>
#include <cstdint>
#include <errno.h>
#include <pthread.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <liburing.h>
#undef BLOCK_SIZE

#include <tasks/io/linux/uring_fixed_files.hpp>

namespace fast_task::io::detail {
    struct FT_API_LOCAL uring_sigpipe_guard {
        sigset_t old_mask{};
        sigset_t pipe_mask{};
        bool blocked_here = false;

        explicit uring_sigpipe_guard(bool active) noexcept {
            if (!active)
                return;
            sigemptyset(&pipe_mask);
            sigaddset(&pipe_mask, SIGPIPE);
            if (::pthread_sigmask(SIG_BLOCK, &pipe_mask, &old_mask) == 0)
                blocked_here = (sigismember(&old_mask, SIGPIPE) == 0);
        }

        ~uring_sigpipe_guard() noexcept {
            if (!blocked_here)
                return;
            const int saved_errno = errno;
            struct timespec ts{0, 0};
            int rc;
            do {
                rc = ::sigtimedwait(&pipe_mask, nullptr, &ts);
            } while (rc < 0 && errno == EINTR);
            ::pthread_sigmask(SIG_SETMASK, &old_mask, nullptr);
            errno = saved_errno;
        }
    };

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

        prep_status prep_sqe(io_request* h) noexcept;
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

        void prep_cancel_sqe(void* target_user_data) noexcept;
        io_request* pop_in_ring_head() noexcept;
    };

    bool is_regular_file_opcode(operations op) noexcept;
}

#endif /* FT_ENABLE_IO_URING */

#endif /* !_WIN32 */

#endif /* SRC_TASKS_IO_LINUX_URING_CORE */
