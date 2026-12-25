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
#include <tasks/io/io_reactor.hpp>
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
#ifdef FT_ASAN_ENABLED
            void* asan_fiber_fake = nullptr;
#endif
            try {
                if (io::has_tl_io_batch())
                    io::flush_tl_io_batch();
#ifdef FT_ASAN_ENABLED
                auto& asan_ex = get_execution_data(&task_data);
                __sanitizer_start_switch_fiber(&asan_fiber_fake, asan_ex.asan_caller_stack_bottom, asan_ex.asan_caller_stack_size);
#endif
                stack_current_context = std::move(stack_current_context).resume();
#ifdef FT_ASAN_ENABLED
                auto& asan_ex_after = get_execution_data(&task_data);
                const void* prev_bottom = nullptr;
                size_t prev_size = 0;
                __sanitizer_finish_switch_fiber(asan_fiber_fake, &prev_bottom, &prev_size);
                asan_ex_after.asan_caller_stack_bottom = prev_bottom;
                asan_ex_after.asan_caller_stack_size = prev_size;
#endif
            } catch (const boost::context::detail::forced_unwind&) {
#ifdef FT_ASAN_ENABLED
            if (auto* post_loc = get_loc(); post_loc && post_loc->curr_task) {
                auto& ex = get_execution_data(&task_data);
                __sanitizer_finish_switch_fiber(asan_fiber_fake, &ex.asan_caller_stack_bottom, &ex.asan_caller_stack_size);
            }
#endif
            flush_interrupt_data();
            auto post_switch_loc = get_loc();

            if (post_switch_loc)
                post_switch_loc->context_in_swap = false;
            throw;
        }
#if defined(FT_EXCEPTION_POLICY_PRESERVE)
            if (!from_preempt && get_execution_data(&task_data).switch_preserve)
                std::rethrow_exception(std::move(get_execution_data(&task_data).switch_preserve));
#endif
            restore_interrupt_data();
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
        auto& ex = get_execution_data(&task_obj);
#ifdef FT_ASAN_ENABLED
        const void* prev_bottom = nullptr;
        size_t prev_size = 0;
        __sanitizer_finish_switch_fiber(nullptr, &prev_bottom, &prev_size);
        ex.asan_caller_stack_bottom = prev_bottom;
        ex.asan_caller_stack_size = prev_size;
#endif
        auto& stack_current_context = ex.context;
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
#ifdef FT_ASAN_ENABLED
        __sanitizer_start_switch_fiber(nullptr, ex.asan_caller_stack_bottom, ex.asan_caller_stack_size);
#endif
        return std::move(stack_current_context);
    }

    boost::context::continuation context_ex_handle(boost::context::continuation&& sink) {
        auto& task_obj = get_data(get_loc()->curr_task);
        auto& ex = get_execution_data(&task_obj);
#ifdef FT_ASAN_ENABLED
        const void* prev_bottom = nullptr;
        size_t prev_size = 0;
        __sanitizer_finish_switch_fiber(nullptr, &prev_bottom, &prev_size);
        ex.asan_caller_stack_bottom = prev_bottom;
        ex.asan_caller_stack_size = prev_size;
#endif
        auto& stack_current_context = ex.context;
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
#ifdef FT_ASAN_ENABLED
        __sanitizer_start_switch_fiber(nullptr, ex.asan_caller_stack_bottom, ex.asan_caller_stack_size);
#endif
        return std::move(stack_current_context);
    }
}
