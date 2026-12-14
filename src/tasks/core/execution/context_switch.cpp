// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <fast_task/native.hpp>
#include <fast_task/task.hpp>
#include <tasks/core/execution/executors_local.hpp>
#include <tasks/core/execution/task_access.hpp>
#include <tasks/core/execution/task_accounting.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/util/interrupt.hpp>
#include <tasks/util/light_stack.hpp>

namespace fast_task {
    static void swapCtxImpl(bool from_preempt) {
        auto pre_switch_loc = get_loc();
        if (pre_switch_loc) {
            stop_timer();
            auto& task_data = get_data(pre_switch_loc->curr_task);
            if (task_data.get_is_on_scheduler()) {
                if (from_preempt)
                    return;
                throw invalid_context();
            }
            pre_switch_loc->context_in_swap = true;
            preserve_interrupt_data();
#ifdef FT_ENABLE_PREEMPTIVE_SCHEDULER
            if (pre_switch_loc->pending_unlock_spin != nullptr) {
                auto& interrupt_data = get_execution_data(&task_data).interrupt_data;
                if (interrupt_data > 0)
                    --interrupt_data;
            }
#endif

            auto& stack_current_context = get_execution_data(&task_data).context;
#ifndef NDEBUG
            glob.tasks_in_swap.fetch_add(1, std::memory_order_release);
#endif
            ++get_execution_data(&task_data).context_switch_count;

#ifdef FT_EXCEPTION_POLICY_CHECK
            if (std::uncaught_exceptions()) {
                assert(false && "Unexpected exception during context switch");
                std::abort();
            }
#elif defined(FT_EXCEPTION_POLICY_PRESERVE)
            if (std::uncaught_exceptions())
                get_execution_data(&task_data).switch_preserve = std::current_exception();
#endif
            try {
                stack_current_context = std::move(stack_current_context).resume();
            } catch (const boost::context::detail::forced_unwind&) {
                flush_interrupt_data();
                auto post_switch_loc = get_loc();
#ifndef NDEBUG
                glob.tasks_in_swap.fetch_sub(1, std::memory_order_release);
#endif

                if (post_switch_loc)
                    post_switch_loc->context_in_swap = false;
                throw;
            }
#if defined(FT_EXCEPTION_POLICY_PRESERVE)
            if (!from_preempt && get_execution_data(&task_data).switch_preserve)
                std::rethrow_exception(std::move(get_execution_data(&task_data).switch_preserve));
#endif
            restore_interrupt_data();
#ifndef NDEBUG
            glob.tasks_in_swap.fetch_sub(1, std::memory_order_release);
#endif
            task_data.increment_awake_check();
            get_loc()->context_in_swap = false;
            if (!from_preempt) {
                if (task_data.get_invalid_switch_caught()) {
                    task_data.set_invalid_switch_caught(false);
                    throw invalid_switch();
                }
                constexpr auto timeout_disabled = fast_task::time_point::min().time_since_epoch().count();
                if (get_execution_data(&task_data).timeout != timeout_disabled)
                    if (get_execution_data(&task_data).timeout <= fast_task::clock::now().time_since_epoch().count())
                        throw task_cancellation();
                timer_reinit();
            }
        } else {
            if (from_preempt)
                return;
            throw invalid_context();
        }
    }

    void swapCtx() {
        swapCtxImpl(false);
    }

    void swapCtxFromPreempt() noexcept {
        try {
            swapCtxImpl(true);
        } catch (const boost::context::detail::forced_unwind&) {
            std::terminate();
        } catch (...) {
        }
    }

    void swapCtxUnlock(native::spin_lock& lock) {
        auto* loc = get_loc();
        if (!loc || !loc->is_task_thread || !loc->curr_task || get_data(loc->curr_task).get_is_on_scheduler()) {
            lock.unlock();
            throw invalid_context();
        }
        loc->pending_unlock_spin = &lock;
        try {
            swapCtx();
        } catch (...) {
            if (auto* cur = get_loc()) {
                if (cur->pending_unlock_spin == &lock)
                    cur->pending_unlock_spin = nullptr;
            }
            throw;
        }
    }

    boost::context::continuation context_exec(boost::context::continuation&& sink) {
        auto& task_obj = get_data(get_loc()->curr_task);
        auto& stack_current_context = get_execution_data(&task_obj).context;
        stack_current_context = std::move(sink);
        try {
            if (!checkCancellation()) {
                flush_interrupt_data();
                timer_reinit();
                auto vtable = task_obj.vtable;
                if (auto* ov = task_obj.on_start_override.load(std::memory_order_acquire))
                    ov->callback(&task_obj);
                else if (vtable && vtable->on_start)
                    vtable->on_start(task_obj.user_data());
            } else {
                task_obj.set_is_restartable(false);
            }
        } catch (const task_cancellation& cancel) {
            forceCancelCancellation(cancel);
        } catch (const boost::context::detail::forced_unwind&) {
            stop_timer();
            flush_interrupt_data();
            throw;
        } catch (...) {
            get_loc()->ex_ptr = std::current_exception();
        }
        stop_timer();
        flush_interrupt_data();
        return std::move(stack_current_context);
    }

    boost::context::continuation context_ex_handle(boost::context::continuation&& sink) {
        auto& task_obj = get_data(get_loc()->curr_task);
        auto& stack_current_context = get_execution_data(&task_obj).context;
        stack_current_context = std::move(sink);
        try {
            if (!checkCancellation()) {
                flush_interrupt_data();
                timer_reinit();
                auto vtable = task_obj.vtable;
                if (vtable && vtable->on_exception) {
                    std::exception_ptr ex = get_loc()->ex_ptr;
                    vtable->on_exception(task_obj.user_data(), ex);
                }
            } else {
                task_obj.set_is_restartable(false);
            }
        } catch (task_cancellation& cancel) {
            forceCancelCancellation(cancel);
        } catch (const boost::context::detail::forced_unwind&) {
            stop_timer();
            flush_interrupt_data();
            auto* loc = get_loc();
            uint32_t acc_pool_slot = task_object::unassigned_pool_slot;
            const bool claimed = task_obj.claim_completion_for_end(&acc_pool_slot);
            if (claimed && acc_pool_slot != task_object::unassigned_pool_slot)
                task_mark_completed(task_obj, loc, acc_pool_slot, false);
            task_obj.publish_ended_and_notify(false, true);
            if (claimed && acc_pool_slot != task_object::unassigned_pool_slot)
                task_notify_completed(loc, acc_pool_slot);
            throw;
        } catch (...) {
            get_loc()->ex_ptr = std::current_exception();
        }
        stop_timer();
        flush_interrupt_data();
        get_loc()->ex_ptr = nullptr;
        task_obj.set_is_restartable(false);
        return std::move(stack_current_context);
    }
}
