// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_COROUTINE_DETAIL_LOCK_MISC
#define FAST_TASK_INCLUDE_COROUTINE_DETAIL_LOCK_MISC
#include "../../task/scheduler.hpp"

namespace fast_task::detail {
    template <class T>
    struct async_lock_awaiter {
        enter_state state;
        T& mutex;

        bool await_ready() {
            return mutex.try_lock();
        }

        template <class Promise>
        bool await_suspend(std::coroutine_handle<Promise> h) {
            return !mutex.enter_wait(detail::await_task_for(h), state);
        }

        void await_resume() {
            state.release();
        }
    };

    template <class T>
    [[nodiscard]] auto async_lock(T& mut) {
        return async_lock_awaiter<T>{{}, mut};
    }

    template <class T>
    struct async_try_lock_until_awaiter {
        enter_state state;
        enter_state timer_state;
        T& mutex;
        fast_task::time_point time_point;
        fast_task::task task_obj;
        bool successful = false;
        bool suspended = false;

        bool await_ready() {
            successful = mutex.try_lock();
            return successful;
        }

        template <class Promise>
        bool await_suspend(std::coroutine_handle<Promise> h) {
            task_obj = detail::await_task_for(h);
            if (mutex.enter_wait_until(task_obj, state, timer_state, time_point)) {
                successful = !task_obj.has_wait_timed_out();
                return false;
            }
            suspended = true;
            return true;
        }

        bool await_resume() {
            state.release();
            timer_state.release();
            if (!suspended || successful)
                return successful;
            successful = !task_obj.has_wait_timed_out();
            return successful;
        }
    };

    template <class T>
    [[nodiscard]] auto async_try_lock_until(T& mut, fast_task::time_point time_point) {
        return async_try_lock_until_awaiter<T>{{}, {}, mut, time_point, {}};
    }

    template <class T, class Guard>
    struct async_scoped_lock_awaiter {
        enter_state state;
        T& mutex;

        bool await_ready() {
            return mutex.try_lock();
        }

        template <class Promise>
        bool await_suspend(std::coroutine_handle<Promise> h) {
            return !mutex.enter_wait(detail::await_task_for(h), state);
        }

        [[nodiscard]] Guard await_resume() {
            state.release();
            return Guard(mutex, adopt_lock);
        }
    };

    template <class T, class Guard = fast_task::unique_lock<T>>
    [[nodiscard]] auto async_scoped_lock(T& mut) {
        return async_scoped_lock_awaiter<T, Guard>{{}, mut};
    }

    template <class T, class Guard>
    struct async_try_scoped_lock_until_awaiter {
        enter_state state;
        enter_state timer_state;
        T& mutex;
        fast_task::time_point time_point;
        fast_task::task task_obj;
        bool successful = false;
        bool suspended = false;

        bool await_ready() {
            successful = mutex.try_lock();
            return successful;
        }

        template <class Promise>
        bool await_suspend(std::coroutine_handle<Promise> h) {
            task_obj = detail::await_task_for(h);
            if (mutex.enter_wait_until(task_obj, state, timer_state, time_point)) {
                successful = !task_obj.has_wait_timed_out();
                return false;
            }
            suspended = true;
            return true;
        }

        [[nodiscard]] Guard await_resume() {
            state.release();
            timer_state.release();
            if (!suspended || successful)
                return successful ? Guard(mutex, adopt_lock) : Guard(mutex, defer_lock);
            successful = !task_obj.has_wait_timed_out();
            return successful ? Guard(mutex, adopt_lock) : Guard(mutex, defer_lock);
        }
    };

    template <class T, class Guard = fast_task::unique_lock<T>>
    [[nodiscard]] auto async_try_scoped_lock_until(T& mut, fast_task::time_point time_point) {
        return async_try_scoped_lock_until_awaiter<T, Guard>{{}, {}, mut, time_point, {}};
    }
}

#endif /* FAST_TASK_INCLUDE_COROUTINE_DETAIL_LOCK_MISC */
