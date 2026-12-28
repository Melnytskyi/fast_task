// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_CORE_NOTIFY_IO_DEADLINE
#define FAST_TASK_CORE_NOTIFY_IO_DEADLINE

#include <atomic>
#include <chrono>
#include <cstdint>

#include <fast_task/clock.hpp>
#include <tasks/util/hashed_timing_wheel.hpp>
#include <tasks/util/macro.hpp>

namespace fast_task {
    // Pooled timing-wheel deadline shared by File and Net async I/O.
    // Zero allocation and zero overhead when timeout_ms == 0 and no awaiter deadline is set.
    struct FT_API_LOCAL io_deadline_node {
        timer_node node;
        std::atomic<void*> target{nullptr};
        void (*cancel_fn)(void*) noexcept = nullptr;
        std::atomic<uint8_t> phase{0}; // 0=idle, 1=firing
        std::atomic<uint32_t> refs{2}; // 1=caller, 1=timer wheel
        std::atomic<bool> timed_out{false};

        static io_deadline_node* already_expired_sentinel() noexcept {
            return reinterpret_cast<io_deadline_node*>(uintptr_t(1));
        }

        static void release_ref(io_deadline_node* d) noexcept;
        static void on_fire(void* raw) noexcept;

        static io_deadline_node* arm_at(fast_task::time_point tp, void* target_ptr, void (*cancel_cb)(void*) noexcept) noexcept;
        static io_deadline_node* arm(uint32_t timeout_ms, void* target_ptr, void (*cancel_cb)(void*) noexcept) noexcept;
        static bool disarm(io_deadline_node*& slot) noexcept;
    };

    void FT_API_LOCAL set_next_io_deadline(fast_task::time_point tp) noexcept;
    void FT_API_LOCAL clear_next_io_deadline() noexcept;
    fast_task::time_point FT_API_LOCAL consume_next_io_deadline() noexcept;
} // namespace fast_task

#endif /* FAST_TASK_CORE_NOTIFY_IO_DEADLINE */
