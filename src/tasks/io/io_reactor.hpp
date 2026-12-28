// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_TASKS_IO_IO_REACTOR
#define SRC_TASKS_IO_IO_REACTOR

#include <atomic>
#include <cstdint>
#include <mutex>

#include <fast_task/shared.hpp>

namespace fast_task::io {
    struct io_backend;

    struct FT_API_LOCAL io_reactor_context {
        static constexpr uint32_t stopping_bit = 1u << 31;

        std::atomic<io_backend*> backend{nullptr};
        // Tier-2 (shared ring / epoll / IOCP / file_pool) ops.
        std::atomic<uint64_t> active_ops{0};
        std::atomic<uint64_t> shared_active_ops{0};
        // Tier-2 active completion callbacks (checked by driver_needed()).
        std::atomic<uint32_t> active_callbacks{0};
        // Tier-1 (worker_uring) active-ring token count: incremented on 0->1, decremented on 1->0.
        // Held continuously across local CQE callbacks so steady-state ops do 0 global RMWs.
        std::atomic<uint32_t> active_worker_rings{0};
        // Pending thread-local batched requests not yet flushed to Tier 2 (A-10).
        std::atomic<uint64_t> pending_tl_batches{0};
        // Pending remote cancels pushed to worker_uring::remote_cancel_head (A-07).
        std::atomic<uint32_t> pending_remote_cancels{0};
        std::atomic<uint32_t> lifecycle{0};
        std::atomic<bool> stopped{false};
        std::atomic<uint32_t> drain_state{0};
        std::atomic<bool> finalize_on_last_lease{false};
        std::atomic<bool> finalize_claimed{false};
        std::mutex init_mtx;
    };

    class FT_API_LOCAL io_reactor {
    public:
        static bool is_stopped() noexcept;
        static bool is_shutdown_drained() noexcept;
        static bool is_disabled() noexcept;
        static bool is_dedicated_polling() noexcept;
        static bool is_in_io_callback_or_lease() noexcept;
        static bool needs_sendfile_pipes() noexcept;
        static bool ensure_initialized() noexcept;
        static bool wait_for_shutdown_drain(const void* handle = nullptr) noexcept;
        static bool has_active_or_pending_io() noexcept;
        static bool has_shared_active_io() noexcept;
        static bool has_active_callbacks() noexcept;
        static bool has_ready_work() noexcept;
        static bool poll_all(int timeout_ms);
        static bool poll_for_cancel() noexcept;
        static bool drive_step(bool for_cancel, bool wake_driver_after = true) noexcept;
        static void wake_all() noexcept;
        static void wake_fd(int fd) noexcept;
        static void shutdown(io_reactor_context& ctx) noexcept;
    };

    namespace detail {
        void on_io_op_started() noexcept;
        void on_io_op_started_batch(uint64_t count) noexcept;
        void on_io_op_finished() noexcept;
        void on_io_op_finished_batch(uint64_t count) noexcept;
        void on_worker_ring_activated() noexcept;
        void on_worker_ring_deactivated() noexcept;
        void on_tl_batch_queued() noexcept;
        void on_tl_batch_flushed(uint64_t count) noexcept;
#ifndef _WIN32
        extern thread_local uint8_t tl_io_batch_count;
#endif
    }

#ifndef _WIN32
    inline bool has_tl_io_batch() noexcept {
        return detail::tl_io_batch_count != 0;
    }
    void flush_tl_io_batch() noexcept;
#else
    inline bool has_tl_io_batch() noexcept {
        return false;
    }
    inline void flush_tl_io_batch() noexcept {}
#endif
}

#endif /* SRC_TASKS_IO_IO_REACTOR */
