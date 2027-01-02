// Copyright Danyil Melnytskyi 2025-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <fast_task/exceptions.hpp>
#include <fast_task/task.hpp>
#include <tasks/core/execution/executors_local.hpp>
#include <tasks/core/execution/task_access.hpp>
#include <tasks/core/execution/task_accounting.hpp>
#include <tasks/core/pool/pool_impl.hpp>
#include <tasks/core/runtime/debug_objects.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/core/runtime/thread_identity.hpp>
#include <tasks/util/cpu_relax.hpp>
#include <tasks/util/hashed_timing_wheel.hpp>

namespace fast_task::this_task {
    size_t get_id() noexcept {
        auto* loc = get_loc();
        if (loc && loc->is_task_thread)
            return loc->curr_task.get_id();
        else
            return ((size_t)_thread_id() & native_thread_mask) | native_thread_flag;
    }

    bool is_task() noexcept {
        auto* loc = get_loc();
        return loc && loc->is_task_thread;
    }

    bool check_cancellation() noexcept {
        auto* loc = get_loc();
        if (!loc || !loc->curr_task)
            return false;
        return get_data(loc->curr_task).get_cancellation_requested();
    }

    bool is_cancellation_requested() noexcept {
        return check_cancellation();
    }

    void self_cancel() noexcept {
        auto* loc = get_loc();
        if (loc && loc->is_task_thread && loc->curr_task)
            loc->curr_task.notify_cancel();
    }

    void the_coroutine_ended(const task& task) noexcept {
        if (task) {
            auto* loc = get_loc();
            auto& data = get_data(task);
            if (loc && loc->is_task_thread && loc->curr_task && &get_data(loc->curr_task) == &data &&
                data.get_execution_mode() == task_object::execution_mode::as_coroutine) {
                data.set_is_restartable(false);
                return;
            }
            uint32_t acc_pool_slot = task_object::unassigned_pool_slot;
            const bool claimed = data.claim_completion_for_end(&acc_pool_slot);
            if (claimed && acc_pool_slot != task_object::unassigned_pool_slot)
                task_mark_completed(data, loc, acc_pool_slot, false);
            data.publish_ended_and_notify(false, true);
            if (claimed && acc_pool_slot != task_object::unassigned_pool_slot)
                task_notify_completed(loc, acc_pool_slot);
        }
    }

    bool transfer_to(const task& target) {
        auto* loc = get_loc();
        if (!loc || !loc->is_task_thread)
            return false;
        if (!target || !loc->curr_task)
            return false;
        if (loc->yield_request)
            return false;
        if (loc->transfer_state.pending)
            return false;
        if (target == loc->curr_task)
            return false;

        task_object& target_data = get_data(target);
        if (!get_data(loc->curr_task).get_is_on_scheduler())
            return false;
        if (!target_data.get_is_on_scheduler())
            return false;
        if (target_data.get_pool_assigned() && target_data.get_pool_slot() != loc->owner_pool->slot_token())
            return false;

#if FT_TASK_TRANSFERS_LIMIT > 0
        if (loc->transfer_state.transfers >= FT_TASK_TRANSFERS_LIMIT)
            return false;
#endif
        {
            bool was_created = false;
            uint64_t cur = target_data.control.load(std::memory_order_acquire);
            unsigned mig_spins = 0;
            for (;;) {
                if ((cur & task_object::ctrl_pool_migrating_bit) != 0) {
                    spin_backoff(mig_spins);
                    cur = target_data.control.load(std::memory_order_acquire);
                    continue;
                }
                if ((cur & task_object::ctrl_pool_assigned_bit) != 0 &&
                    task_object::extract_pool_slot(cur) != loc->owner_pool->slot_token())
                    return false;
                const auto st = task_object::extract_status(cur);
                const bool restartable = (cur & static_cast<uint64_t>(task_object::state_f::is_restartable)) != 0;
                if (!(st == task_object::status_e::created || (st == task_object::status_e::suspended && restartable)))
                    return false;
                was_created = (st == task_object::status_e::created);
                const uint64_t next = task_object::with_status(cur, task_object::status_e::scheduled);
                if (target_data.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire))
                    break;
            }
            if (was_created)
                task_mark_created(target_data);
        }
#if FT_TASK_TRANSFERS_LIMIT > 0
        ++loc->transfer_state.transfers;
#endif
        loc->transfer_state.pending = target;
        return true;
    }

    void set_pool(scheduler::worker_pool& target_pool) noexcept {
        auto* loc = get_loc();
        if (!loc || !loc->curr_task)
            return;
        retarget_task(get_data(loc->curr_task), scheduler::storage_of(target_pool));
    }

    void switch_to(scheduler::worker_pool& target_pool) {
        auto* loc = get_loc();
        if (!loc || !loc->curr_task)
            throw invalid_context{};
        auto& target = scheduler::storage_of(target_pool);
        if (loc->owner_pool == &target)
            return;
        if (get_data(loc->curr_task).get_is_on_scheduler())
            throw std::logic_error("this_task::switch_to: a stackless coroutine cannot change pools while it runs");
        retarget_task(get_data(loc->curr_task), target);
        loc->yield_request = true;
        swapCtx();
    }

    scheduler::worker_pool& current_pool() noexcept {
        auto* loc = get_loc();
        worker_pool_storage* pool = (loc && loc->owner_pool) ? loc->owner_pool : &global_storage();
        if (auto* handle = pool->public_handle)
            return *handle;
        return scheduler::worker_pool::global();
    }

    void sleep_until(fast_task::time_point time_point) {
        if (auto* loc = get_loc(); loc && loc->is_task_thread) {
            if (!fast_task::is_no_deadline(time_point) && fast_task::clock::now() >= time_point) {
                get_data(loc->curr_task).set_time_end(true);
                return;
            }
            timer_node timer{};
            if (!fast_task::is_no_deadline(time_point)) {
                loc->pending_timer = time_point;
                loc->pending_timer_node = &timer;
            }
            swapCtx();
            resetTimeWait();
        } else
            native::this_thread::sleep_until(time_point);
    }

    bool FT_API enter_sleep_until(enter_state& st, fast_task::time_point time_point) {
        auto* loc = get_loc();
        if (!loc || !loc->is_task_thread)
            return true;
        if (!fast_task::is_no_deadline(time_point) && fast_task::clock::now() >= time_point)
            return true;
        if (!fast_task::is_no_deadline(time_point)) {
            loc->pending_timer = time_point;
            loc->pending_timer_node = st.use<timer_node>();
        }
        return false;
    }

    bool FT_API enter_yield(enter_state&) {
        auto* loc = get_loc();
        if (!loc || !loc->is_task_thread)
            throw invalid_context();
        loc->yield_request = true;
        return false;
    }

    void yield() {
        if (auto* loc = get_loc(); loc && loc->is_task_thread) {
            loc->yield_request = true;
            swapCtx();
        } else
            native::this_thread::yield();
    }
}