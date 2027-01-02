// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_TASK_DETAIL_CORO_ENTER_AWAITER
#define FAST_TASK_INCLUDE_TASK_DETAIL_CORO_ENTER_AWAITER

#include "../../clock.hpp"
#include "../../shared.hpp"
#include "../enter_state.hpp"
#include "../task.hpp"

    #include "../../coroutine/foreign.hpp"
    #include <coroutine>
    #include <exception>
    #include <utility>

namespace fast_task::detail {
    // Shared C++20 awaiter driving a `coro_resume_hook` retry loop over any
    // enter_wait / enter_wait_until primitive. Eliminates duplication across
    // bounded/unbounded/spsc/watch channel awaiters.
    //
    // Policy contract:
    //   - using result_type = ...;
    //   - bool try_resolve(bool timed_out_flag) noexcept;  (stores result/ex on success)
    //   - bool enter(const task& t, enter_state& st);
    //   - result_type take_result();
    //   - static constexpr bool timed = ...;
    //   - static constexpr bool resets_awake = timed;
    template <class Policy>
    struct coro_enter_awaiter {
        enter_state state{};
        enter_state timer_state{};
        Policy policy;
        task task_obj{};
        coro_resume_hook_token hook_tok{};
        std::exception_ptr ex{};

        template <class... Args>
        explicit coro_enter_awaiter(Args&&... args)
            : policy(std::forward<Args>(args)...) {}

        ~coro_enter_awaiter() noexcept {
            if (hook_tok.handle && task_obj) {
                uninstall_coro_resume_hook(task_obj, hook_tok);
                hook_tok = {};
            }
            state.release();
            timer_state.release();
        }

        bool try_step(bool timed_out_flag) noexcept {
            try {
                return policy.try_resolve(timed_out_flag);
            } catch (...) {
                ex = std::current_exception();
                return true;
            }
        }

        static bool on_wake(void* ctx) noexcept {
            auto* self = static_cast<coro_enter_awaiter*>(ctx);
            self->state.release();
            self->timer_state.release();
            bool timed_out = Policy::timed ? self->task_obj.has_wait_timed_out() : false;
            for (;;) {
                if (self->try_step(timed_out)) {
                    self->hook_tok = {};
                    return true;
                }
                if constexpr (Policy::timed)
                    self->task_obj.reset_awake();
                bool ready = false;
                if constexpr (Policy::timed)
                    ready = self->policy.enter(self->task_obj, self->state, self->timer_state);
                else
                    ready = self->policy.enter(self->task_obj, self->state);
                if (!ready)
                    return false;
                self->state.release();
                self->timer_state.release();
                if constexpr (Policy::timed)
                    timed_out = self->task_obj.has_wait_timed_out();
            }
        }

        bool await_ready() noexcept {
            return try_step(false);
        }

        template <class Promise>
        bool await_suspend(std::coroutine_handle<Promise> h) {
            task_obj = fast_task::detail::await_task_for(h);
            hook_tok = install_coro_resume_hook(task_obj, &on_wake, this);
            struct hook_guard {
                task& t;
                coro_resume_hook_token& tok;
                bool active = true;
                ~hook_guard() noexcept {
                    if (active && tok.handle) {
                        uninstall_coro_resume_hook(t, tok);
                        tok = {};
                    }
                }
            } hg{task_obj, hook_tok};
            bool timed_out = false;
            for (;;) {
                if (try_step(timed_out))
                    return false;
                if constexpr (Policy::timed)
                    task_obj.reset_awake();
                bool ready = false;
                if constexpr (Policy::timed)
                    ready = policy.enter(task_obj, state, timer_state);
                else
                    ready = policy.enter(task_obj, state);
                if (!ready) {
                    hg.active = false;
                    return true;
                }
                state.release();
                timer_state.release();
                if constexpr (Policy::timed)
                    timed_out = task_obj.has_wait_timed_out();
            }
        }

        auto await_resume() {
            state.release();
            timer_state.release();
            if (ex)
                std::rethrow_exception(ex);
            return policy.take_result();
        }
    };
} // namespace fast_task::detail

#endif /* FAST_TASK_INCLUDE_TASK_DETAIL_CORO_ENTER_AWAITER */
