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
#include <tasks/io/io_platform.hpp>

namespace fast_task::io {
    struct io_backend;

    struct FT_API_LOCAL io_reactor_context {
        static constexpr uint32_t stopping_bit = 1u << 31;

        struct config_state {
            std::atomic<bool> disabled{false};
            std::atomic<bool> worker_uring_enabled{FT_HAS_IO_URING != 0};
            std::atomic<bool> dedicated_polling{false};
            std::atomic<uint8_t> submit_batch_size{32};
            std::atomic<uint32_t> park_spin_iters{64};
            std::atomic<uint8_t> active_backend{0}; // scheduler::io::active_backend::automatic
            std::atomic<bool> initialized{false};
        };

        struct io_dispatch_ops {
            static constexpr uint32_t cap_native_sockets  = 1u << 0;
            static constexpr uint32_t cap_native_file_io  = 1u << 1;
            static constexpr uint32_t cap_native_fsync    = 1u << 2;
            static constexpr uint32_t cap_native_close    = 1u << 3;
            static constexpr uint32_t cap_native_poll_fd  = 1u << 4;
            static constexpr uint32_t cap_native_sendfile = 1u << 5;
            static constexpr uint32_t cap_sendfile_pipes  = 1u << 6;
            static constexpr uint32_t cap_dedicated_poll  = 1u << 7;
            static constexpr uint32_t cap_worker_uring    = 1u << 8;
            static constexpr uint32_t cap_disabled        = 1u << 9;

            uint32_t caps = 0;
            bool (*poll_all)(int timeout_ms) = nullptr;
            bool (*poll_for_cancel)() noexcept = nullptr;
            bool (*has_ready_work)() noexcept = nullptr;
            void (*wake_all)() noexcept = nullptr;
        };

        std::atomic<io_backend*> backend{nullptr};
        std::atomic<const io_dispatch_ops*> ops{nullptr};
        // Tier-2 (shared ring / epoll / kqueue / posix_poll / IOCP / blocking_pool) ops.
        std::atomic<uint64_t> active_ops{0};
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
        config_state config{};
        std::atomic<void*> fixed_files_registry{nullptr};
        void (*destroy_fixed_files_registry)(void*) noexcept = nullptr;
        std::atomic<void*> blocking_pool{nullptr};
        void (*destroy_blocking_pool)(void*) noexcept = nullptr;
        // Consolidated process-wide I/O state (formerly scattered file-scope globals).
        std::mutex worker_rings_mtx;
        void* worker_rings_head = nullptr;
        std::mutex append_mtx;
#if FT_OS_WINDOWS
        std::atomic<bool> skip_iocp_on_sync_success{true};
        std::atomic<uint64_t> iocp_epoch{1};
#endif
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
