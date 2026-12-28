// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <fast_task/internal/contract.hpp>
#include <fast_task/native.hpp>
#include <fast_task/task.hpp>
#include <tasks/core/execution/executors_local.hpp>
#include <tasks/core/execution/task_accounting.hpp>
#include <tasks/core/notify/driver.hpp>
#include <tasks/core/pool/pool.hpp>
#include <tasks/core/pool/router.hpp>
#include <tasks/core/runtime/debug_objects.hpp>
#include <tasks/util/cpu_relax.hpp>
#include <tasks/util/interrupt.hpp>
#include <tasks/util/light_stack.hpp>

namespace fast_task {
    namespace {
        void worker_mode_desk(std::string_view mode, size_t id) {
            if (!task::enable_task_naming)
                return;
            _set_name_thread_dbg("Worker " + std::to_string(_thread_id()) + ": " + std::string(mode) + std::to_string(id));
        }
    }

    namespace {
        template <counter_mode C>
        struct FT_API_LOCAL run_scope_guard;

        template <>
        struct FT_API_LOCAL run_scope_guard<counter_mode::enabled> {
            executors_local& loc;
            bool exited = false;

            explicit run_scope_guard(executors_local& l) noexcept : loc(l) {
                task_run_enter<counter_mode::enabled>(loc);
            }

            void exit_now() noexcept {
                if (!exited) {
                    exited = true;
                    task_run_exit<counter_mode::enabled>(loc);
                }
            }

            ~run_scope_guard() noexcept {
                exit_now();
            }

            run_scope_guard(const run_scope_guard&) = delete;
            run_scope_guard& operator=(const run_scope_guard&) = delete;
        };

        template <>
        struct FT_API_LOCAL run_scope_guard<counter_mode::disabled> {
            explicit run_scope_guard(executors_local&) noexcept {}
            void exit_now() noexcept {}
            run_scope_guard(const run_scope_guard&) = delete;
            run_scope_guard& operator=(const run_scope_guard&) = delete;
        };

        template <counter_mode C>
        inline void complete_and_account(executors_local& loc, task_object* data, bool clear_resume_requested, bool clear_restartable, run_scope_guard<C>* run_guard = nullptr) noexcept {
            uint32_t acc_pool_slot = task_object::unassigned_pool_slot;
            const bool claimed = data->claim_completion_for_end(&acc_pool_slot);
            if (claimed) {
                if constexpr (C == counter_mode::enabled) {
                    task_mark_completed(*data, &loc, acc_pool_slot, false);
                } else {
                    if (acc_pool_slot != task_object::unassigned_pool_slot) [[unlikely]]
                        task_mark_completed(*data, &loc, acc_pool_slot, false);
                }
            }
            // Hold run_guard (in_run >= 1) across task_mark_completed and publish_ended_status
            // so quiescent observers cannot see idle before ended status is published (E-06).
            const bool need_wake = data->publish_ended_status(clear_resume_requested, clear_restartable);
            if (run_guard)
                run_guard->exit_now();
            if (need_wake)
                data->wake_ended_waiters();
            if (claimed && acc_pool_slot != task_object::unassigned_pool_slot)
                task_notify_completed(&loc, acc_pool_slot);
        }

        template <counter_mode C>
        inline void mark_completed_and_account(executors_local& loc, task_object* data) noexcept {
            uint32_t acc_pool_slot = task_object::unassigned_pool_slot;
            if (data->mark_completed_on_ended(&acc_pool_slot)) {
                if constexpr (C == counter_mode::enabled) {
                    task_mark_completed(*data, &loc, acc_pool_slot);
                } else {
                    if (acc_pool_slot != task_object::unassigned_pool_slot) [[unlikely]]
                        task_mark_completed(*data, &loc, acc_pool_slot);
                }
            }
        }
    }

    template <counter_mode C>
    void in_place_run(executors_local& loc, task_object* data) {
        run_scope_guard<C> run_guard(loc);
        try {
            if (!checkCancellation()) {
                if (auto* ov = data->on_start_override.load(std::memory_order_acquire))
                    ov->callback(data);
                else if (data->vtable && data->vtable->on_start)
                    data->vtable->on_start(data->user_data());
            } else if (auto* ov = data->on_start_override.exchange(nullptr, std::memory_order_acq_rel)) {
                ov->on_destruct(ov);
            }
            complete_and_account<C>(loc, data, false, false, &run_guard);
        } catch (const task_cancellation& cancel) {
            forceCancelCancellation(cancel);
            complete_and_account<C>(loc, data, false, false, &run_guard);
        } catch (...) {
            loc.ex_ptr = std::current_exception();
        }
        if (loc.ex_ptr) {
            if (data->vtable && data->vtable->on_exception) {
                try {
                    std::exception_ptr ex = loc.ex_ptr;
                    loc.ex_ptr = nullptr;
                    data->vtable->on_exception(data->user_data(), ex);
                } catch (const task_cancellation& cancel) {
                    forceCancelCancellation(cancel);
                    loc.ex_ptr = nullptr;
                } catch (...) {
                    loc.ex_ptr = std::current_exception();
                }
            }
            complete_and_account<C>(loc, data, false, false, &run_guard);
        }
    }

    namespace {
        void cleanup_aborted_coroutine(task_object* data) noexcept {
            data->control.fetch_or(static_cast<uint64_t>(task_object::state_f::is_aborted), std::memory_order_acq_rel);
            if (auto* ov = data->on_start_override.exchange(nullptr, std::memory_order_acq_rel))
                ov->on_destruct(ov);
            if (data->get_is_restartable() && !data->get_is_sbo() && data->vtable && data->vtable->on_destruct &&
                (data->control.load(std::memory_order_acquire) & static_cast<uint64_t>(task_object::state_f::is_destructed)) == 0) {
                void* udata = *reinterpret_cast<void**>(data->sbo_buffer);
                data->control.fetch_or(static_cast<uint64_t>(task_object::state_f::is_destructed), std::memory_order_acq_rel);
                if (udata) {
                    *reinterpret_cast<void**>(data->sbo_buffer) = nullptr;
                    data->vtable->on_destruct(udata);
                }
            }
        }
    }

    template <counter_mode C>
    void in_coroutine_run(executors_local& loc, task_object* data) {
        run_scope_guard<C> run_guard(loc);
        try {
            if (!checkCancellation()) {
                if (auto* ov = data->on_start_override.load(std::memory_order_acquire))
                    ov->callback(data);
                else if (data->vtable && data->vtable->on_start)
                    data->vtable->on_start(data->user_data());
                if (!data->get_is_restartable()) {
                    loc.pending_timer = fast_task::time_point::min();
                    loc.pending_timer_node = nullptr;
                    complete_and_account<C>(loc, data, true, false, &run_guard);
                }
            } else {
                loc.pending_timer = fast_task::time_point::min();
                loc.pending_timer_node = nullptr;
                cleanup_aborted_coroutine(data);
                complete_and_account<C>(loc, data, true, true, &run_guard);
            }
        } catch (const task_cancellation& cancel) {
            forceCancelCancellation(cancel);
            loc.pending_timer = fast_task::time_point::min();
            loc.pending_timer_node = nullptr;
            cleanup_aborted_coroutine(data);
            complete_and_account<C>(loc, data, true, true, &run_guard);
        } catch (...) {
            loc.ex_ptr = std::current_exception();
        }
        if (loc.ex_ptr) {
            if (data->vtable && data->vtable->on_exception) {
                try {
                    std::exception_ptr ex = loc.ex_ptr;
                    loc.ex_ptr = nullptr;
                    data->vtable->on_exception(data->user_data(), ex);
                } catch (const task_cancellation& cancel) {
                    forceCancelCancellation(cancel);
                    loc.ex_ptr = nullptr;
                } catch (...) {
                    loc.ex_ptr = std::current_exception();
                }
            }
            loc.pending_timer = fast_task::time_point::min();
            loc.pending_timer_node = nullptr;
            cleanup_aborted_coroutine(data);
            complete_and_account<C>(loc, data, true, true, &run_guard);
        }
    }

    namespace {
        inline void arm_pending_timer(executors_local& loc) {
            if (loc.pending_timer == fast_task::time_point::min() ||
                loc.pending_timer == fast_task::time_point::max()) {
                loc.pending_timer = fast_task::time_point::min();
                loc.pending_timer_node = nullptr;
                return;
            }
            const auto tp = loc.pending_timer;
            timer_node* node = loc.pending_timer_node;
            loc.pending_timer = fast_task::time_point::min();
            loc.pending_timer_node = nullptr;
            makeTimeWait(tp, node);
        }

        inline void unlock_pending_spin(executors_local& loc) noexcept {
            if (loc.pending_unlock_spin) {
                auto* spin = loc.pending_unlock_spin;
                loc.pending_timer = fast_task::time_point::min();
        loc.pending_timer_node = nullptr;
        loc.pending_unlock_spin = nullptr;
                interrupt_unsafe_region::lock();
                spin->unlock();
            }
        }

        inline void run_pending_post_unlock(executors_local& loc) {
            if (loc.pending_post_unlock_fn) {
                auto fn = loc.pending_post_unlock_fn;
                void* arg = loc.pending_post_unlock_arg;
                loc.pending_post_unlock_fn = nullptr;
                loc.pending_post_unlock_arg = nullptr;
                fn(arg);
            }
        }
    }

    template <counter_mode C>
    void in_stackfull_run(executors_local& loc, task_object* data) {
        auto& ex = get_execution_data(data);
        auto& stack_current_context = ex.context;
        if (stack_current_context) {
            run_scope_guard<C> run_guard(loc);
#ifdef FT_TSAN_ENABLED
            void* caller_fiber = __tsan_get_current_fiber();
            __tsan_switch_to_fiber(ex.tsan_fiber, 0);
#endif
#ifdef FT_ASAN_FIBER_SWITCH
            // Keep the caller's fake_stack strictly local so worker and fiber never overwrite each other.
            void* asan_caller_fake = nullptr;
            __sanitizer_start_switch_fiber(&asan_caller_fake, ex.stack_ptr, ex.stack_size);
#endif
            stack_current_context = std::move(stack_current_context).resume();
#ifdef FT_ASAN_FIBER_SWITCH
            {
                const void* prev_bottom = nullptr;
                size_t prev_size = 0;
                __sanitizer_finish_switch_fiber(asan_caller_fake, &prev_bottom, &prev_size);
            }
#endif
#ifdef FT_TSAN_ENABLED
            __tsan_switch_to_fiber(caller_fiber, 0);
            if (!stack_current_context && ex.tsan_fiber) {
                __tsan_destroy_fiber(ex.tsan_fiber);
                ex.tsan_fiber = nullptr;
            }
#endif
            arm_pending_timer(loc);
            unlock_pending_spin(loc);
            run_pending_post_unlock(loc);
            if (!stack_current_context && !loc.ex_ptr && !data->get_is_restartable())
                complete_and_account<C>(loc, data, false, false, &run_guard);
        } else {
            run_scope_guard<C> run_guard(loc);
#ifdef BOOST_USE_WINFIB
            stack_current_context = boost::context::callcc(std::allocator_arg, boost::context::fixedsize_stack(1048576 /*1 mb*/), context_exec);
#else
            light_stack stack_alloc(1048576 /*1 mb*/);
            auto ss = stack_alloc.allocate();
    #if PLATFORM_LINUX || defined(FT_ASAN_FIBER_SWITCH)
            ex.stack_ptr = ((char*)ss.sp) - ss.size;
            ex.stack_size = ss.size;
    #endif
    #ifdef FT_TSAN_ENABLED
            void* caller_fiber = __tsan_get_current_fiber();
            ex.tsan_fiber = __tsan_create_fiber(0);
            __tsan_switch_to_fiber(ex.tsan_fiber, 0);
    #endif
    #ifdef FT_ASAN_FIBER_SWITCH
            void* asan_caller_fake = nullptr;
            __sanitizer_start_switch_fiber(&asan_caller_fake, ex.stack_ptr, ex.stack_size);
    #endif
            stack_current_context = boost::context::callcc(std::allocator_arg, boost::context::preallocated(ss.sp, ss.size, ss), stack_alloc, context_exec);
    #ifdef FT_ASAN_FIBER_SWITCH
            {
                const void* prev_bottom = nullptr;
                size_t prev_size = 0;
                __sanitizer_finish_switch_fiber(asan_caller_fake, &prev_bottom, &prev_size);
            }
    #endif
    #ifdef FT_TSAN_ENABLED
            __tsan_switch_to_fiber(caller_fiber, 0);
            if (!stack_current_context && ex.tsan_fiber) {
                __tsan_destroy_fiber(ex.tsan_fiber);
                ex.tsan_fiber = nullptr;
            }
    #endif
#endif
            arm_pending_timer(loc);
            unlock_pending_spin(loc);
            run_pending_post_unlock(loc);
            if (!stack_current_context && !loc.ex_ptr && !data->get_is_restartable())
                complete_and_account<C>(loc, data, false, false, &run_guard);
        }
        if (loc.ex_ptr) {
            {
                run_scope_guard<C> run_guard(loc);
#ifdef BOOST_USE_WINFIB
                stack_current_context = boost::context::callcc(std::allocator_arg, boost::context::fixedsize_stack(1048576 /*1 mb*/), context_ex_handle);
#else
                light_stack stack_alloc(1048576 /*1 mb*/);
                auto ss = stack_alloc.allocate();
    #if PLATFORM_LINUX || defined(FT_ASAN_FIBER_SWITCH)
                ex.stack_ptr = ((char*)ss.sp) - ss.size;
                ex.stack_size = ss.size;
    #endif
    #ifdef FT_TSAN_ENABLED
                void* caller_fiber = __tsan_get_current_fiber();
                ex.tsan_fiber = __tsan_create_fiber(0);
                __tsan_switch_to_fiber(ex.tsan_fiber, 0);
    #endif
    #ifdef FT_ASAN_FIBER_SWITCH
                void* asan_caller_fake = nullptr;
                __sanitizer_start_switch_fiber(&asan_caller_fake, ex.stack_ptr, ex.stack_size);
    #endif
                stack_current_context = boost::context::callcc(std::allocator_arg, boost::context::preallocated(ss.sp, ss.size, ss), stack_alloc, context_ex_handle);
    #ifdef FT_ASAN_FIBER_SWITCH
                {
                    const void* prev_bottom = nullptr;
                    size_t prev_size = 0;
                    __sanitizer_finish_switch_fiber(asan_caller_fake, &prev_bottom, &prev_size);
                }
    #endif
    #ifdef FT_TSAN_ENABLED
                __tsan_switch_to_fiber(caller_fiber, 0);
                if (!stack_current_context && ex.tsan_fiber) {
                    __tsan_destroy_fiber(ex.tsan_fiber);
                    ex.tsan_fiber = nullptr;
                }
    #endif
#endif
                arm_pending_timer(loc);
                unlock_pending_spin(loc);
                run_pending_post_unlock(loc);
                loc.ex_ptr = nullptr;
                if (!stack_current_context)
                    complete_and_account<C>(loc, data, false, true, &run_guard);
            }
        }
    }

    template <counter_mode C>
    bool execute_task() {
        auto* loc_ptr = get_loc();
        assert(loc_ptr && "execute_task requires a worker context");
        auto& loc = *loc_ptr;
        if (!loc.curr_task)
            return true;
        task_object* data = &get_data(loc.curr_task);
        auto& vtable = data->vtable;
        if (!vtable || (vtable->on_start == nullptr && vtable->on_destruct == nullptr)) {
            complete_and_account<C>(loc, data, false, false);
            loc.curr_task = nullptr;
            return true;
        } else if (!vtable->on_start) {
            complete_and_account<C>(loc, data, false, false);
            goto end_task;
        }

        if constexpr (FT_TASK_TRANSFERS_LIMIT > 0)
            loc.transfer_state.transfers = 0;

        loc.is_task_thread = true;
        while (true) {
            const auto mode = data->get_execution_mode();
            {
                uint64_t cur = data->control.load(std::memory_order_acquire);
                for (;;) {
                    const auto st = task_object::extract_status(cur);
                    if (st == task_object::status_e::ended || st == task_object::status_e::cancelling) {
                        if (data->active_timer_node.load(std::memory_order_acquire) != nullptr)
                            cancel_and_free_task_timer(*data);
                        goto end_task;
                    }
                    uint64_t next = task_object::with_status(cur, task_object::status_e::running) |
                                    static_cast<uint64_t>(task_object::state_f::has_started);
                    if (mode == task_object::execution_mode::stackless_callback ||
                        mode == task_object::execution_mode::as_coroutine) {
                        const uint16_t next_ac = static_cast<uint16_t>(task_object::extract_awake_check(cur) + 1u);
                        next = task_object::with_awake_check(next, next_ac);
                    }
                    if (mode != task_object::execution_mode::stackless_callback)
                        next &= ~static_cast<uint64_t>(task_object::state_f::resume_requested);
                    if (data->control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire))
                        break;
                }
            }

            if (data->active_timer_node.load(std::memory_order_acquire) != nullptr)
                cancel_and_free_task_timer(*data);
            if (task::enable_task_naming) [[unlikely]]
                worker_mode_desk("process task - ", this_task::get_id());
            switch (mode) {
            case task_object::execution_mode::stackfull:
            case task_object::execution_mode::_stackfull_reserved:
                in_stackfull_run<C>(loc, data);
                break;
            case task_object::execution_mode::stackless_callback:
                in_place_run<C>(loc, data);
                break;
            case task_object::execution_mode::as_coroutine:
                in_coroutine_run<C>(loc, data);
                break;
            default:
                break;
            }
            if (loc.pending_timer != fast_task::time_point::min())
                arm_pending_timer(loc);
            if (loc.transfer_state.pending == nullptr)
                break;
#if FT_TASK_TRANSFERS_LIMIT > 0
            else if (loc.transfer_state.transfers > FT_TASK_TRANSFERS_LIMIT) {
                transfer_task(std::move(loc.transfer_state.pending));
                loc.transfer_state.pending.reset();
                break;
            }
#endif
            else {
                if (data->is_ended()) {
                    mark_completed_and_account<C>(loc, data);
                } else if (mode != task_object::execution_mode::stackless_callback) {
                    bool re_enqueue = false;
                    uint64_t cur = data->control.load(std::memory_order_acquire);
                    for (;;) {
                        const auto st = task_object::extract_status(cur);
                        if (st == task_object::status_e::ended || st == task_object::status_e::cancelling) {
                            if (st == task_object::status_e::ended)
                                mark_completed_and_account<C>(loc, data);
                            re_enqueue = false;
                            break;
                        }
                        uint64_t next = cur;
                        bool iter_re_enqueue = false;
                        if ((cur & static_cast<uint64_t>(task_object::state_f::resume_requested)) != 0) {
                            next &= ~static_cast<uint64_t>(task_object::state_f::resume_requested);
                            next = task_object::with_status(next, task_object::status_e::suspended);
                            iter_re_enqueue = true;
                        } else if (mode == task_object::execution_mode::as_coroutine &&
                                   (cur & static_cast<uint64_t>(task_object::state_f::cancellation_requested)) != 0 &&
                                   (cur & static_cast<uint64_t>(task_object::state_f::awaked)) == 0) {
                            next |= static_cast<uint64_t>(task_object::state_f::awaked);
                            next = task_object::with_status(next, task_object::status_e::suspended);
                            iter_re_enqueue = true;
                        } else {
                            next = task_object::with_status(next, task_object::status_e::suspended);
                            iter_re_enqueue = false;
                        }
                        if (data->control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                            re_enqueue = iter_re_enqueue;
                            break;
                        }
                    }
                    if (re_enqueue)
                        transfer_task(task{loc.curr_task});
                }
                loc.curr_task = std::move(loc.transfer_state.pending);
                data = &get_data(loc.curr_task);
                data->increment_awake_check();
            }
        }
    end_task:
        if constexpr (FT_TASK_TRANSFERS_LIMIT > 0)
            loc.transfer_state.transfers = 0;
        loc.is_task_thread = false;
        loc.context_in_swap = false;
        loc.pending_timer = fast_task::time_point::min();
        loc.pending_timer_node = nullptr;
        loc.pending_unlock_spin = nullptr;
        loc.pending_post_unlock_fn = nullptr;
        loc.pending_post_unlock_arg = nullptr;
        bool end_of_life = false;
        bool should_decrement = false;
        uint32_t acc_pool_slot = task_object::unassigned_pool_slot;
        bool do_yield_transfer = loc.yield_request;
        bool do_invalid_transfer = false;
        {
            task_object& finished = get_data(loc.curr_task);
            uint64_t cur = finished.control.load(std::memory_order_acquire);
            unsigned mig_spins = 0;
            for (;;) {
                const auto st = task_object::extract_status(cur);
                if (st == task_object::status_e::ended || st == task_object::status_e::cancelling) {
                    end_of_life = true;
                    do_yield_transfer = false;
                    do_invalid_transfer = false;
                    if (st == task_object::status_e::cancelling || (cur & static_cast<uint64_t>(task_object::state_f::completed)) != 0) {
                        should_decrement = false;
                        break;
                    }
                    if ((cur & task_object::ctrl_pool_migrating_bit) != 0) {
                        spin_backoff(mig_spins);
                        cur = finished.control.load(std::memory_order_acquire);
                        continue;
                    }
                    const uint64_t next = cur | static_cast<uint64_t>(task_object::state_f::completed);
                    if (finished.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                        acc_pool_slot = ((cur & static_cast<uint64_t>(task_object::state_f::exec_accounted)) != 0)
                                            ? task_object::extract_pool_slot(cur)
                                            : task_object::unassigned_pool_slot;
                        should_decrement = (acc_pool_slot != task_object::unassigned_pool_slot);
                        break;
                    }
                    continue;
                }

                const auto mode = static_cast<task_object::execution_mode>(cur & 0x03u);
                if (mode == task_object::execution_mode::stackless_callback) {
                    end_of_life = false;
                    should_decrement = false;
                    break;
                }

                bool iter_yield = loc.yield_request;
                bool iter_invalid = false;
                uint64_t next = cur;

                if ((cur & static_cast<uint64_t>(task_object::state_f::resume_requested)) != 0) {
                    next &= ~static_cast<uint64_t>(task_object::state_f::resume_requested);
                    iter_yield = true;
                } else if ((cur & static_cast<uint64_t>(task_object::state_f::cancellation_requested)) != 0 &&
                           (cur & static_cast<uint64_t>(task_object::state_f::awaked)) == 0) {
                    next |= static_cast<uint64_t>(task_object::state_f::awaked);
                    iter_yield = true;
#if FT_HARDENING_LEVEL >= FT_HARDENING_EXTENSIVE
                } else if (mode != task_object::execution_mode::as_coroutine &&
                           !iter_yield &&
                           finished.link_counter.load(std::memory_order_acquire) == 1) {
                    next |= static_cast<uint64_t>(task_object::state_f::invalid_switch_caught);
                    iter_invalid = true;
#endif
                }

                const auto target_status = iter_yield
                                               ? task_object::status_e::scheduled
                                               : task_object::status_e::suspended;
                next = task_object::with_status(next, target_status);
                if (finished.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                    end_of_life = false;
                    do_yield_transfer = iter_yield;
                    do_invalid_transfer = iter_invalid;
                    break;
                }
            }
        }
        loc.yield_request = false;
        if (end_of_life) {
            auto& finished_end = get_data(loc.curr_task);
            if (finished_end.on_start_override.load(std::memory_order_acquire) != nullptr) {
                if (auto* ov = finished_end.on_start_override.exchange(nullptr, std::memory_order_acq_rel))
                    ov->on_destruct(ov);
            }
            if (should_decrement) {
                if constexpr (C == counter_mode::enabled) {
                    task_mark_completed(finished_end, &loc, acc_pool_slot);
                } else {
                    if (acc_pool_slot != task_object::unassigned_pool_slot) [[unlikely]]
                        task_mark_completed(finished_end, &loc, acc_pool_slot);
                }
            }
        } else if (do_yield_transfer) {
            yield_task(std::move(loc.curr_task));
        } else if (do_invalid_transfer) {
            transfer_task(std::move(loc.curr_task));
        }

        loc.curr_task = nullptr;
        if (task::enable_task_naming) [[unlikely]]
            worker_mode_desk("idle ", 0);
        return false;
    }

    template bool FT_API_LOCAL execute_task<counter_mode::enabled>();
    template bool FT_API_LOCAL execute_task<counter_mode::disabled>();
}
