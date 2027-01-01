// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_CORE_DRIVER
#define FAST_TASK_CORE_DRIVER

#include <atomic>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <mutex>

#include <fast_task/native/spin_lock.hpp>
#include <fast_task/shared.hpp>
#include <fast_task/task/task.hpp>
#include <tasks/core/runtime/hdi.hpp>

namespace fast_task {
    struct executors_local;
    struct timer_node;
    struct timer_payload;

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
        std::atomic<int> parked_wakeup_fd{-1};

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

        // Iterates over all registered non-global driver-polling pool slots (0..254),
        // skipping `skip_idx` when < 255. Slot 255 (global) is masked off (bit 63 of word 3)
        // because callers always handle the global pool explicitly last (C-03).
        template <class Fn>
        bool for_each_user_driver_pool(uint8_t skip_idx, Fn&& fn) const noexcept {
            for (size_t w = 0; w < 4; ++w) {
                uint64_t word = driver_pools_mask[w].load(std::memory_order_acquire);
                if (w == 3)
                    word &= ~(uint64_t(1) << 63);
                while (word != 0) {
                    const uint32_t bit = static_cast<uint32_t>(std::countr_zero(word));
                    word &= (word - 1);
                    const uint8_t idx = static_cast<uint8_t>(w * 64 + bit);
                    if (idx == skip_idx)
                        continue;
                    if (fn(idx))
                        return true;
                }
            }
            return false;
        }

        template <class Fn>
        bool for_each_user_driver_pool_self_first(uint8_t self_idx, Fn&& fn) const noexcept {
            if (self_idx < 255) {
                const uint64_t word = driver_pools_mask[self_idx >> 6].load(std::memory_order_acquire);
                if ((word & (uint64_t(1) << (self_idx & 63))) != 0 && fn(self_idx))
                    return true;
            }
            return for_each_user_driver_pool(self_idx, static_cast<Fn&&>(fn));
        }

        fast_task::time_point earliest_timer_deadline() const noexcept;
        bool has_due_timers(bool drain = false) const noexcept;

        bool driver_needed() const noexcept;
        bool try_claim() noexcept;

        static inline thread_local uint32_t tl_lock_depth = 0;

        static bool owns_driver_lock() noexcept {
            return tl_lock_depth != 0;
        }

        struct FT_API_LOCAL lock_guard {
            driver_context* ctx = nullptr;
            bool owns = false;

            lock_guard() noexcept = default;
            explicit lock_guard(driver_context& c, std::adopt_lock_t) noexcept
                : ctx(&c), owns(true) {
                ++tl_lock_depth;
            }
            lock_guard(const lock_guard&) = delete;
            lock_guard& operator=(const lock_guard&) = delete;

            void unlock() noexcept {
                if (owns) {
                    owns = false;
                    --tl_lock_depth;
                    ctx->driver_lock.unlock();
                }
            }

            ~lock_guard() noexcept {
                unlock();
            }
        };

        void poll(executors_local* loc);
        bool try_poll_once(executors_local* loc, bool handoff_after = false);
        void park_until(executors_local* loc, fast_task::time_point max_wait, uint32_t token_before, uint32_t work_epoch_before);
        void wake();
        void handoff();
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
    void FT_API_LOCAL notify_quiescence_waiters(bool wake_no_tasks, bool wake_pool_idle) noexcept;
    inline void notify_quiescence_waiters() noexcept {
        notify_quiescence_waiters(true, true);
    }

    void FT_API_LOCAL startTimeController();
    void FT_API_LOCAL makeTimeWait(fast_task::time_point t, timer_node* caller_node = nullptr);
    void FT_API_LOCAL makeTimeWait_extern(task, fast_task::time_point time_point);
    void FT_API_LOCAL arm_scheduled_task_timer(const task& t, fast_task::time_point time_point, bool is_cold);
    void FT_API_LOCAL cancel_and_free_task_timer(task_object& td) noexcept;
    void FT_API_LOCAL resetTimeWait();
    bool FT_API_LOCAL arm_timer_node(timer_node& node, uint64_t tick, const timer_payload& payload, bool replacing = false) noexcept;
    bool FT_API_LOCAL arm_timer_node_no_notify(timer_node& node, uint64_t tick, const timer_payload& payload, bool replacing = false, bool* armed_local = nullptr) noexcept;
    bool FT_API_LOCAL arm_inline_task_timer(const task& t, enter_state& timer_state, fast_task::time_point tp, uint64_t& out_tick) noexcept;
    void FT_API_LOCAL migrate_local_timers(executors_local* loc, bool release_wheel) noexcept;
    bool FT_API_LOCAL poll_local_timers(executors_local& loc) noexcept;
    bool FT_API_LOCAL all_timing_wheels_empty() noexcept;
}

#endif /* FAST_TASK_CORE_DRIVER */
