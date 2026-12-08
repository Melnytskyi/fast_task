// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_CORE_DRIVER
#define FAST_TASK_CORE_DRIVER

#include <atomic>
#include <cstddef>
#include <cstdint>

#include <fast_task/native/spin_lock.hpp>
#include <fast_task/shared.hpp>
#include <fast_task/task/task.hpp>
#include <tasks/core/runtime/hdi.hpp>

namespace fast_task {
    struct executors_local;

    struct alignas(hardware_destructive_interference_size) FT_API_LOCAL driver_context {
        // Line 1 (0..63): Driver ownership, handoff claim, active poll flag, handoff epoch
        fast_task::native::spin_lock driver_lock;
        std::atomic<bool> claim_handoff{false};
        std::atomic<bool> polling{false};
        std::atomic<uint64_t> handoff_epoch{0};

        // Line 2 (64..127): Park state & wake token (read-shared on pure-task wakeups)
        alignas(hardware_destructive_interference_size) std::atomic<bool> parked{false};
        std::atomic<uint16_t> parked_pool{UINT16_MAX};
        std::atomic<uint32_t> wake_token{0};

        // Line 3 (128..191): Timer arm/park deadlines
        alignas(hardware_destructive_interference_size) std::atomic<uint64_t> parked_deadline_ticks{UINT64_MAX};
        std::atomic<uint64_t> armed_deadline_ticks{UINT64_MAX};

        // Line 4 (192..255): 256-bit mask of driver-polling pools (slots 0..254 + global 255)
        alignas(hardware_destructive_interference_size) std::atomic<uint64_t> driver_pools_mask[4]{};

        void register_driver_pool(uint8_t index) noexcept {
            driver_pools_mask[index >> 6].fetch_or(uint64_t(1) << (index & 63), std::memory_order_seq_cst);
        }

        void unregister_driver_pool(uint8_t index) noexcept {
            driver_pools_mask[index >> 6].fetch_and(~(uint64_t(1) << (index & 63)), std::memory_order_seq_cst);
        }

        bool driver_needed() const noexcept;
        bool try_claim() noexcept;
        void poll(executors_local* loc);
        void park_until(executors_local* loc, fast_task::time_point max_wait, uint32_t token_before, uint32_t work_epoch_before);
        void wake();
        void handoff();
        uint64_t handoff_with_epoch() noexcept;
        void ensure_driver();
        bool wake_existing_driver_no_spawn() noexcept;
        void wake_driver_candidate();
        uint64_t wake_driver_candidate_with_epoch();
    };

    static_assert(alignof(driver_context) == hardware_destructive_interference_size,
                  "driver_context must be cache-line aligned");
    static_assert(sizeof(driver_context) == 4 * hardware_destructive_interference_size,
                  "driver_context must occupy 4 cache lines");

    void FT_API_LOCAL notify_driver_of_timer(uint64_t tick) noexcept;

    void FT_API_LOCAL startTimeController();
    void FT_API_LOCAL makeTimeWait(fast_task::time_point t);
    void FT_API_LOCAL makeTimeWait_extern(task, fast_task::time_point time_point);
    void FT_API_LOCAL resetTimeWait();
}

#endif /* FAST_TASK_CORE_DRIVER */
