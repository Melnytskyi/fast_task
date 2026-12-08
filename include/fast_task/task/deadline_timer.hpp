// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_TASK_DEADLINE_TIMER
#define FAST_TASK_INCLUDE_TASK_DEADLINE_TIMER
#include "enter_state.hpp"
#include "fwd.hpp"
#include <functional>

#if __cplusplus >= 202002
    #include "../coroutine/core.hpp"
    #include "task.hpp"
#endif

namespace fast_task {
    class FT_API deadline_timer {
        friend struct debug::_debug_collect;
        struct handle;
        handle* hh;

    public:
        enum class status {
            timeouted, //normal timeout
            canceled,  //set when used cancel,cancel_one, expires_from_now or expires_at
            shutdown,  //set when deadline_timer is destructed
        };
        deadline_timer();
        deadline_timer(fast_task::clock::duration);
        deadline_timer(fast_task::time_point);
        deadline_timer(deadline_timer&&);
        ~deadline_timer();

        deadline_timer& operator=(deadline_timer&&) = delete;

        size_t cancel();
        bool cancel_one();

        //awoken when timeouted
        void async_wait(const task&);

        //true if got timeout
        void async_wait(std::function<void(status)>&&);
        void async_wait(const std::function<void(status)>&);

        //returns count of canceled tasks
        size_t expires_at(fast_task::time_point dur);

        status wait();

        template <class Lock>
        status wait(Lock& lock) {
            fast_task::relock_guard<Lock> relock(lock);
            return wait();
        }

        bool timed_out();

        bool enter_wait(const task&, enter_state& task, fast_task::time_point& out_time);
        status get_status(const task& task, fast_task::time_point timeout_time);

        template <class Rep, class Period>
        size_t expires_from_now(const std::chrono::duration<Rep, Period>& duration) {
            return expires_at(fast_task::deadline_after(duration));
        }

#if __cplusplus >= 202002
    private:
        struct wait_awaiter {
            enter_state state;
            deadline_timer& timer;
            fast_task::time_point timeout_time;
            task task_obj;

            bool await_ready() noexcept {
                return timer.timed_out();
            }

            template <std::derived_from<task_promise_base> Promise>
            bool await_suspend(std::coroutine_handle<Promise> h) {
                task_obj = h.promise().task_object;
                return !timer.enter_wait(task_obj, state, timeout_time);
            }

            deadline_timer::status await_resume() noexcept {
                if (!task_obj)
                    return deadline_timer::status::timeouted;
                return timer.get_status(task_obj, timeout_time);
            }
        };

    public:
        [[nodiscard]] auto async_wait() {
            return wait_awaiter{{}, *this, {}, {}};
        }
#endif
    };
}
#endif /* FAST_TASK_INCLUDE_TASK_DEADLINE_TIMER */
