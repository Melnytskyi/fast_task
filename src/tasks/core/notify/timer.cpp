// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <fast_task/native/thread.hpp>
#include <tasks/core/execution/executors_local.hpp>
#include <tasks/core/execution/task_access.hpp>
#include <tasks/core/notify/driver.hpp>
#include <tasks/core/pool/router.hpp>
#include <tasks/core/runtime/allocators.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/util/hashed_timing_wheel.hpp>
#include <tasks/util/interrupt.hpp>
#include <tasks/util/light_stack.hpp>

namespace fast_task {

    // The dedicated timer thread is gone: driver_context::poll() performs the
    // exact same wheel collection from whichever worker is idle. Enabling the
    // controller is now just a flag flip plus a driver wake-up.
    void startTimeController() {
        if (glob.timing.enabled.load(std::memory_order_acquire))
            return;
        bool expected = false;
        if (glob.timing.enabled.compare_exchange_strong(expected, true, std::memory_order_acq_rel, std::memory_order_acquire))
            glob.driver.wake();
    }

    namespace {
        timer_node* alloc_pool_timer_node() {
            void* raw = get_alloc_loc().timing_cache.allocate();
            auto* n = static_cast<timer_node*>(raw);
            const uint16_t saved_offset = n->arena_offset_pages;
            ::new (raw) timer_node{};
            n->arena_offset_pages = saved_offset;
            return n;
        }

        void free_pool_timer_node(timer_node* n) noexcept {
            if (!n)
                return;
            const uint16_t saved_offset = n->arena_offset_pages;
            (void)glob.timing.wheel.cancel(*n);
            n->~timer_node();
            if (alloc_globals_alive) {
                n->arena_offset_pages = saved_offset;
                get_alloc_loc().timing_cache.deallocate(n);
            }
        }

        // Arm a pooled timer_node and publish it in td.unused with seq_cst
        // ordering against task::notify_cancel() / task_object::free().
        uint64_t arm_pooled_timer_on_task(task_object& td, fast_task::time_point t, bool is_cold) {
            const uint64_t tick = glob.timing.wheel.to_ticks(t);
            timer_node* n = alloc_pool_timer_node();
            timer_payload payload{
                &td,
                td.get_awake_check(),
                static_cast<uint8_t>(is_cold ? 1u : 0u)
            };
            glob.timing.wheel.arm(*n, tick, payload);
            if (auto* prev = static_cast<timer_node*>(td.unused.exchange(n, std::memory_order_seq_cst)))
                free_pool_timer_node(prev);
            if (td.get_cancellation_requested() || td.get_completed())
                cancel_and_free_task_timer(td);
            return tick;
        }
    }

    void cancel_and_free_task_timer(task_object& td) noexcept {
        if (auto* n = static_cast<timer_node*>(td.unused.exchange(nullptr, std::memory_order_seq_cst)))
            free_pool_timer_node(n);
    }

    void makeTimeWait_extern(task _task, fast_task::time_point time_point) {
        auto& td = get_data(_task);
        td.reset_wait_flags();
        if (time_point == fast_task::time_point::max())
            return;
        startTimeController();

        const uint64_t tick = arm_pooled_timer_on_task(td, time_point, !can_be_scheduled_task_to_hot());
        notify_driver_of_timer(tick);
    }

    void arm_scheduled_task_timer(const task& _task, fast_task::time_point time_point, bool is_cold) {
        auto& td = get_data(_task);
        td.reset_wait_flags();
        if (time_point == fast_task::time_point::max())
            return;
        startTimeController();

        const uint64_t tick = arm_pooled_timer_on_task(td, time_point, is_cold);
        notify_driver_of_timer(tick);
    }

    void makeTimeWait(fast_task::time_point t, timer_node* caller_node) {
        auto loc = get_loc();
        auto& td = get_data(loc->curr_task);
        td.reset_wait_flags();
        if (t == fast_task::time_point::max())
            return;
        startTimeController();

        const bool is_cold = !can_be_scheduled_task_to_hot();
        if (caller_node != nullptr) {
            const uint64_t tick = glob.timing.wheel.to_ticks(t);
            timer_payload payload{
                &td,
                td.get_awake_check(),
                static_cast<uint8_t>(is_cold ? 1u : 0u)
            };
            glob.timing.wheel.arm_replacing(*caller_node, tick, payload);
            notify_driver_of_timer(tick);
        } else {
            const uint64_t tick = arm_pooled_timer_on_task(td, t, is_cold);
            notify_driver_of_timer(tick);
        }
    }

    void resetTimeWait() {
        auto loc = get_loc();
        if (loc && loc->curr_task)
            get_data(loc->curr_task).reset_wait_flags();
    }
} // namespace fast_task
