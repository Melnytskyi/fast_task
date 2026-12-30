// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <fast_task/native.hpp>
#include <fast_task/task.hpp>

#include <tasks/core/execution/context_switch.hpp>
#include <tasks/core/execution/executors_local.hpp>
#include <tasks/core/execution/task_access.hpp>
#include <tasks/core/notify/pool_wake.hpp>
#include <tasks/core/pool/pool_table.hpp>
#include <tasks/core/pool/router.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/util/interrupt.hpp>
#include <tasks/util/light_stack.hpp>

namespace fast_task {
#ifdef FT_ENABLE_PREEMPTIVE_SCHEDULER
    void timer_reinit() {
        auto* loc = get_loc();
        if (!loc || !loc->is_task_thread || !loc->curr_task)
            return;
        if (loc->policy == scheduler::preemption_policy::cooperative_only)
            return;
        auto& task_obj = get_data(loc->curr_task);
        if (task_obj.get_is_on_scheduler())
            return;
        const task_priority prio = task_obj.get_priority();
        if (prio == task_priority::semi_realtime)
            return;
        auto* exec = get_fiber_header(&task_obj);
        if (!exec)
            return;
        exec->priority = prio;
        std::chrono::nanoseconds interval = next_quantum(prio, exec->current_available_quantum);
        if (interval <= std::chrono::nanoseconds::zero())
            return;
        interrupt::itimerval timer;
        timer.it_interval.tv_sec = 0;
        timer.it_interval.tv_usec = 0;
        timer.it_value.tv_sec = static_cast<decltype(timer.it_value.tv_sec)>(interval.count() / 1000000000);
        timer.it_value.tv_usec = static_cast<decltype(timer.it_value.tv_usec)>((interval.count() % 1000000000) / 1000);
        if (timer.it_value.tv_sec == 0 && timer.it_value.tv_usec == 0)
            timer.it_value.tv_usec = 1;
        interrupt::setitimer(&timer, nullptr);
    }

    void interruptTask() noexcept {
        try {
            auto* loc = get_loc();
            if (!loc || !loc->is_task_thread || loc->context_in_swap || !loc->curr_task)
                return;
            if (loc->policy == scheduler::preemption_policy::cooperative_only)
                return;
            auto& task_data = get_data(loc->curr_task);
            if (task_data.get_is_on_scheduler())
                return;
    #ifdef FT_EXCEPTION_POLICY_CHECK
            if (std::uncaught_exceptions())
                return;
    #endif
            {
                pool_ref pool_guard = task_data.get_pool_assigned()
                                        ? acquire_pool_ref_slot(task_data.get_pool_slot())
                                        : pool_ref{};
                worker_pool_storage* pool = pool_guard.get();
                if (!pool || (!pool->is_global && pool->closing.load(std::memory_order_acquire)))
                    pool = &global_storage();
                if (!has_queued_work(pool, loc))
                    return;
                if (pool->is_global && task::max_running_tasks && !can_be_scheduled_task_to_hot())
                    return;
            }

            ++glob.interrupts;
            task_data.interrupt_count.fetch_add(1, std::memory_order_relaxed);
            loc->yield_request = true;
            swapCtxFromPreempt();
        } catch (const boost::context::detail::forced_unwind&) {
            std::terminate();
        } catch (...) {
        }
    }

    void set_interruptTask() {
        interrupt::timer_callback(interruptTask);
    }

    void stop_timer() {
        interrupt::stop_timer();
    }

    void preserve_interrupt_data() {
        auto* loc = get_loc();
        if (!loc || !loc->curr_task)
            return;
        if (auto* hdr = get_fiber_header(loc->curr_task))
            hdr->interrupt_data = interrupt_unsafe_region::lock_swap(0);
        else
            interrupt_unsafe_region::lock_swap(0);
    }

    void restore_interrupt_data() {
        auto* loc = get_loc();
        if (!loc || !loc->curr_task)
            return;
        if (auto* hdr = get_fiber_header(loc->curr_task))
            interrupt_unsafe_region::lock_swap(hdr->interrupt_data);
    }

    void flush_interrupt_data() {
        interrupt_unsafe_region::lock_swap(0);
    }
#else
#endif
}
