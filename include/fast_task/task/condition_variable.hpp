// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_TASK_CONDITION_VARIABLE
#define FAST_TASK_INCLUDE_TASK_CONDITION_VARIABLE
#include "enter_state.hpp"
#include "fwd.hpp"
#include "mutex.hpp"
#include <mutex>

#if FT_HAS_CXX20
    #include "../coroutine/core.hpp"
#endif

namespace fast_task {
    class FT_API condition_variable {
        friend struct debug::_debug_collect;
        std::atomic_uint8_t address;

        static bool unlock_mutex_cb(void* mut, bool more_present, void*) noexcept;
        static bool recheck_mutex_cb(void* mut, bool mark_request, void*) noexcept;
        template <class Lock>
        void wait_impl(Lock& guard);
        template <class Lock>
        bool wait_until_impl(Lock& guard, fast_task::time_point time_point);

    public:
        condition_variable();
        ~condition_variable();
        void wait(fast_task::unique_lock<mutex>& lock);
        bool wait_until(fast_task::unique_lock<mutex>& lock, fast_task::time_point time_point);
        void wait(std::unique_lock<mutex>& lock);
        bool wait_until(std::unique_lock<mutex>& lock, fast_task::time_point time_point);
        void notify_one();
        void notify_all();
        bool has_waiters();

        void callback(fast_task::unique_lock<mutex>& mut, const task& task);
        void callback(std::unique_lock<mutex>& mut, const task& task);

        bool enter_wait(mutex& mut, const task& task, enter_state&);                                                       //always returns false, requires mut to be locked
        bool enter_wait_until(mutex& mut, const task& task, enter_state&, enter_state& timer_state, fast_task::time_point); //could return true on early timeout, requires mut to be locked

        template <class Rep, class Period>
        bool wait_for(fast_task::unique_lock<mutex>& lock, const std::chrono::duration<Rep, Period>& duration) {
            return wait_until(lock, fast_task::deadline_after(duration));
        }

        template <class Rep, class Period>
        bool wait_for(std::unique_lock<mutex>& lock, const std::chrono::duration<Rep, Period>& duration) {
            return wait_until(lock, fast_task::deadline_after(duration));
        }

        template <class Predicate>
        void wait(fast_task::unique_lock<mutex>& lock, Predicate stop_waiting) {
            while (!stop_waiting())
                wait(lock);
        }

        template <class Predicate>
        void wait(std::unique_lock<mutex>& lock, Predicate stop_waiting) {
            while (!stop_waiting())
                wait(lock);
        }

        template <class Predicate>
        bool wait_until(fast_task::unique_lock<mutex>& lock, fast_task::time_point time_point, Predicate stop_waiting) {
            while (!stop_waiting()) {
                if (!wait_until(lock, time_point))
                    return stop_waiting();
            }
            return true;
        }

        template <class Predicate>
        bool wait_until(std::unique_lock<mutex>& lock, fast_task::time_point time_point, Predicate stop_waiting) {
            while (!stop_waiting()) {
                if (!wait_until(lock, time_point))
                    return stop_waiting();
            }
            return true;
        }

        template <class Rep, class Period, class Predicate>
        bool wait_for(fast_task::unique_lock<mutex>& lock, const std::chrono::duration<Rep, Period>& duration, Predicate stop_waiting) {
            return wait_until(lock, fast_task::deadline_after(duration), std::move(stop_waiting));
        }

        template <class Rep, class Period, class Predicate>
        bool wait_for(std::unique_lock<mutex>& lock, const std::chrono::duration<Rep, Period>& duration, Predicate stop_waiting) {
            return wait_until(lock, fast_task::deadline_after(duration), std::move(stop_waiting));
        }

#if FT_HAS_CXX20
    private:
        template <class Lock, class AdoptTag>
        struct wait_awaiter {
            enter_state state;
            Lock& lock;
            mutex* mut = nullptr;
            condition_variable& cv;

            bool await_ready() noexcept {
                return false;
            }

            template <class Promise>
            bool await_suspend(std::coroutine_handle<Promise> h) {
                if (!lock.owns_lock())
                    throw std::logic_error("condition_variable::async_wait requires lock to be owned");
                mut = lock.release();
                try {
                    if (cv.enter_wait(*mut, detail::await_task_for(h), state)) {
                        lock = Lock(*mut, AdoptTag{});
                        mut = nullptr;
                        return false;
                    }
                } catch (...) {
                    lock = Lock(*mut, AdoptTag{});
                    mut = nullptr;
                    throw;
                }
                return true;
            }

            void await_resume() noexcept {
                state.release();
                if (mut) {
                    lock = Lock(*mut, AdoptTag{});
                    mut = nullptr;
                }
            }
        };

        template <class Lock, class AdoptTag>
        struct wait_until_awaiter {
            enter_state state;
            enter_state timer_state;
            Lock& lock;
            mutex* mut = nullptr;
            condition_variable& cv;
            fast_task::time_point time_point;
            fast_task::task task_obj;
            bool timed_out_early = false;

            bool await_ready() noexcept {
                if (fast_task::is_no_deadline(time_point) || fast_task::clock::now() >= time_point) {
                    timed_out_early = true;
                    return true;
                }
                return false;
            }

            template <class Promise>
            bool await_suspend(std::coroutine_handle<Promise> h) {
                if (!lock.owns_lock())
                    throw std::logic_error("condition_variable::async_wait_until requires lock to be owned");
                task_obj = detail::await_task_for(h);
                mut = lock.release();
                try {
                    if (cv.enter_wait_until(*mut, task_obj, state, timer_state, time_point)) {
                        lock = Lock(*mut, AdoptTag{});
                        mut = nullptr;
                        return false;
                    }
                } catch (...) {
                    lock = Lock(*mut, AdoptTag{});
                    mut = nullptr;
                    throw;
                }
                return true;
            }

            bool await_resume() noexcept {
                state.release();
                timer_state.release();
                if (timed_out_early)
                    return false;
                if (mut) {
                    lock = Lock(*mut, AdoptTag{});
                    mut = nullptr;
                }
                return !task_obj.has_wait_timed_out();
            }
        };

    public:
        [[nodiscard]] auto async_wait(fast_task::unique_lock<mutex>& lock) {
            return wait_awaiter<fast_task::unique_lock<mutex>, fast_task::adopt_lock_t>{{}, lock, nullptr, *this};
        }

        [[nodiscard]] auto async_wait_until(fast_task::unique_lock<mutex>& lock, fast_task::time_point time_point) {
            return wait_until_awaiter<fast_task::unique_lock<mutex>, fast_task::adopt_lock_t>{{}, {}, lock, nullptr, *this, time_point, {}};
        }

        template <class Rep, class Period>
        [[nodiscard]] auto async_wait_for(fast_task::unique_lock<mutex>& lock, const std::chrono::duration<Rep, Period>& duration) {
            return async_wait_until(lock, fast_task::deadline_after(duration));
        }

        [[nodiscard]] auto async_wait(std::unique_lock<mutex>& lock) {
            return wait_awaiter<std::unique_lock<mutex>, std::adopt_lock_t>{{}, lock, nullptr, *this};
        }

        [[nodiscard]] auto async_wait_until(std::unique_lock<mutex>& lock, fast_task::time_point time_point) {
            return wait_until_awaiter<std::unique_lock<mutex>, std::adopt_lock_t>{{}, {}, lock, nullptr, *this, time_point, {}};
        }

        template <class Rep, class Period>
        [[nodiscard]] inline auto async_wait_for(std::unique_lock<mutex>& lock, const std::chrono::duration<Rep, Period>& duration) {
            return async_wait_until(lock, fast_task::deadline_after(duration));
        }
#endif
    };

    class FT_API condition_variable_any {
        mutex _mutex;
        condition_variable _cond;

    public:
        condition_variable_any() = default;

        void notify_one() {
            lock_guard<mutex> lock(_mutex);
            _cond.notify_one();
        }

        void notify_all() {
            lock_guard<mutex> lock(_mutex);
            _cond.notify_all();
        }

        bool has_waiters() {
            return _cond.has_waiters();
        }

        template <class mut>
        void wait(mut& mtx) {
            fast_task::unique_lock<mutex> lock(_mutex);
            mtx.unlock();
            try {
                _cond.wait(lock);
            } catch (...) {
                lock.unlock();
                mtx.lock();
                throw;
            }
            lock.unlock();
            mtx.lock();
        }

        template <class mut, class Rep, class Period>
        bool wait_for(mut& mtx, const std::chrono::duration<Rep, Period>& dur) {
            return wait_until(mtx, fast_task::deadline_after(dur));
        }

        template <class mut>
        bool wait_until(mut& mtx, fast_task::time_point time) {
            fast_task::unique_lock<mutex> lock(_mutex);
            mtx.unlock();
            bool ret = false;
            try {
                ret = _cond.wait_until(lock, time);
            } catch (...) {
                lock.unlock();
                mtx.lock();
                throw;
            }
            lock.unlock();
            mtx.lock();
            return ret;
        }
    };
}

#endif /* FAST_TASK_INCLUDE_TASK_CONDITION_VARIABLE */
