// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_TASKS_IO_LINUX_WORKER_URING
#define SRC_TASKS_IO_LINUX_WORKER_URING

#ifndef _WIN32

#include <tasks/io/linux/linux_state.hpp>

#if FT_ENABLE_IO_URING

#include <atomic>
#include <cstdint>

#include <tasks/io/linux/uring_core.hpp>
#include <tasks/io/worker_io.hpp>

namespace fast_task::io {
    struct worker_uring;

    struct FT_API_LOCAL worker_io_state {
        worker_uring* ring = nullptr;
        uint32_t observed_epoch = 0;
        bool serving = false;
        bool local_io_failed = false;
    };

    namespace detail {
        enum class local_submit_result : uint8_t {
            submitted,
            cancelled,
            fallback_tier2,
        };

        // Attempts to submit handle on the calling worker's thread-local worker_uring.
        // Returns submitted if accepted, cancelled if cancel_requested was already set (and caller must complete),
        // or fallback_tier2 if Tier 1 is unavailable / disabled / full.
        local_submit_result worker_uring_try_submit(io_request* handle, bool deferred, bool is_resubmit) noexcept;

        // Attempts to submit a cancellation request targeting a worker_uring-owned request.
        // Sets out_submitted_local=true when queued directly on this thread's own ring.
        // Returns false if owner exited / migrated target (caller should retry reading owner_engine()).
        bool worker_uring_try_submit_cancel(
            linux_io_engine* owner,
            io_request* target,
            io_request* cancel_req,
            bool& out_submitted_local
        ) noexcept;

        bool is_current_worker_ring(const linux_io_engine* engine) noexcept;
    }
}

#endif /* FT_ENABLE_IO_URING */

#endif /* !_WIN32 */

#endif /* SRC_TASKS_IO_LINUX_WORKER_URING */
