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
        std::atomic<uint64_t> active_ops{0};
        std::atomic<uint32_t> active_callbacks{0};
        std::atomic<uint32_t> lifecycle{0};
        std::atomic<bool> stopped{false};
        std::atomic<uint32_t> drain_state{0};
        std::atomic<bool> finalize_on_last_lease{false};
        std::atomic<bool> finalize_claimed{false};
        std::once_flag init_once;
    };

    class FT_API_LOCAL io_reactor {
    public:
        static bool is_stopped() noexcept;
        static bool is_shutdown_drained() noexcept;
        static bool ensure_initialized() noexcept;
        static bool wait_for_shutdown_drain(const void* handle = nullptr) noexcept;
        static bool has_active_or_pending_io() noexcept;
        static bool has_active_callbacks() noexcept;
        static bool has_ready_work() noexcept;
        static bool poll_all(int timeout_ms);
        static bool poll_for_cancel() noexcept;
        static void wake_all() noexcept;
        static void shutdown(io_reactor_context& ctx) noexcept;
    };

    namespace detail {
        void on_io_op_started() noexcept;
        void on_io_op_finished() noexcept;
    }
}

#endif /* SRC_TASKS_IO_IO_REACTOR */
