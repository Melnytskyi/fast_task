// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_TASK_THIS_TASK
#define FAST_TASK_INCLUDE_TASK_THIS_TASK
#include "enter_state.hpp"
#include "fwd.hpp"

#if FT_HAS_CXX20
    #include "../coroutine/foreign.hpp"
#endif
namespace fast_task::scheduler {
    class worker_pool;
}

namespace fast_task::this_task {
    size_t FT_API get_id() noexcept;
    void FT_API yield();
    void FT_API sleep_until(fast_task::time_point time_point);

    void FT_API switch_to(scheduler::worker_pool& target_pool);
    void FT_API set_pool(scheduler::worker_pool& target_pool) noexcept;
    FT_API scheduler::worker_pool& current_pool() noexcept;

    template <class Dur_resolution, class Dur_type>
    void sleep_for(std::chrono::duration<Dur_resolution, Dur_type> duration) {
        sleep_until(fast_task::deadline_after(duration));
    }
    
    bool FT_API check_cancellation() noexcept;
    bool FT_API is_cancellation_requested() noexcept;
    void FT_API self_cancel() noexcept;
    bool FT_API is_task() noexcept;
    void FT_API the_coroutine_ended(const task&) noexcept;
    bool FT_API transfer_to(const task& target);


    bool FT_API enter_sleep_until(enter_state&, fast_task::time_point time_point);
    bool FT_API enter_yield(enter_state&);

#if FT_HAS_CXX20
    namespace detail {
        struct yield_awaiter {
            enter_state state;

            bool await_ready() noexcept {
                return false;
            }

            template <class Promise>
            bool await_suspend(std::coroutine_handle<Promise> h) {
                (void)fast_task::detail::await_task_for(h);
                return !enter_yield(state);
            }

            void await_resume() {}
        };

        struct switch_to_awaiter {
            enter_state state;
            scheduler::worker_pool* target;

            bool await_ready() noexcept {
                return false;
            }

            template <class Promise>
            bool await_suspend(std::coroutine_handle<Promise> h) {
                (void)fast_task::detail::await_task_for(h);
                set_pool(*target);
                return !enter_yield(state);
            }

            void await_resume() {}
        };

        struct sleep_until_awaiter {
            enter_state state;
            fast_task::time_point time_point;

            bool await_ready() noexcept {
                return fast_task::is_no_deadline(time_point) || fast_task::clock::now() >= time_point;
            }

            template <class Promise>
            bool await_suspend(std::coroutine_handle<Promise> h) {
                (void)fast_task::detail::await_task_for(h);
                return !enter_sleep_until(state, time_point);
            }

            void await_resume() {}
        };
    }

    [[nodiscard]] inline auto async_yield() {
        return detail::yield_awaiter{};
    }

    [[nodiscard]] inline auto async_switch_to(scheduler::worker_pool& target_pool) {
        return detail::switch_to_awaiter{{}, &target_pool};
    }

    [[nodiscard]] inline auto async_sleep_until(fast_task::time_point time_point) {
        return detail::sleep_until_awaiter{{}, time_point};
    }

    template <class Rep, class Period>
    [[nodiscard]] inline auto async_sleep_for(const std::chrono::duration<Rep, Period>& duration) {
        return async_sleep_until(fast_task::deadline_after(duration));
    }

#endif
}
#endif /* FAST_TASK_INCLUDE_TASK_THIS_TASK */
