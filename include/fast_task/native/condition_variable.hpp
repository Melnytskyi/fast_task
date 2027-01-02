// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_NATIVE_CONDITION_VARIABLE
#define FAST_TASK_INCLUDE_NATIVE_CONDITION_VARIABLE
#include "../clock.hpp"
#include "../shared.hpp"
#include "../shared/primitives.hpp"
#include "mutex.hpp"
#include <atomic>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <stdexcept>

namespace fast_task::native {
    namespace detail {
        template <class M>
        struct full_state_relock_guard {
            M& ref;

            explicit full_state_relock_guard(M& ref)
                : ref(ref) {
                ref.unlock();
            }

            ~full_state_relock_guard() noexcept {
                ref.lock();
            }
        };

        template <>
        struct full_state_relock_guard<recursive_mutex> {
            recursive_mutex& ref;
            recursive_mutex::relock_state state;

            explicit full_state_relock_guard(recursive_mutex& ref)
                : ref(ref) {
                state = ref.relock_begin();
                ref.unlock();
            }

            ~full_state_relock_guard() noexcept {
                ref.lock();
                ref.relock_end(state);
            }
        };

        template <>
        struct full_state_relock_guard<::fast_task::unique_lock<recursive_mutex>> {
            ::fast_task::unique_lock<recursive_mutex>& ref;
            recursive_mutex::relock_state state;

            explicit full_state_relock_guard(::fast_task::unique_lock<recursive_mutex>& ref)
                : ref(ref) {
                if (!ref.mutex() || !ref.owns_lock())
                    throw std::logic_error("condition_variable requires a locked unique_lock");
                state = ref.mutex()->relock_begin();
                ref.unlock();
            }

            ~full_state_relock_guard() noexcept {
                ref.lock();
                ref.mutex()->relock_end(state);
            }
        };

        template <>
        struct full_state_relock_guard<std::unique_lock<recursive_mutex>> {
            std::unique_lock<recursive_mutex>& ref;
            recursive_mutex::relock_state state;

            explicit full_state_relock_guard(std::unique_lock<recursive_mutex>& ref)
                : ref(ref) {
                if (!ref.mutex() || !ref.owns_lock())
                    throw std::logic_error("condition_variable requires a locked unique_lock");
                state = ref.mutex()->relock_begin();
                ref.unlock();
            }

            ~full_state_relock_guard() noexcept {
                ref.lock();
                ref.mutex()->relock_end(state);
            }
        };
    }

    class FT_API condition_variable {
        struct recursive_cv_wait_guard;
#ifdef _WIN32
        void* _cond = nullptr; // inline CONDITION_VARIABLE
#else
        std::atomic<uint32_t> _seq{0};
        std::atomic<uint32_t> _waiters{0};
#endif

        static void check_locked(const ::fast_task::unique_lock<mutex>& lk) {
            if (!lk.mutex() || !lk.owns_lock())
                throw std::logic_error("condition_variable requires a locked unique_lock");
        }

        static void check_locked(const ::fast_task::unique_lock<recursive_mutex>& lk) {
            if (!lk.mutex() || !lk.owns_lock())
                throw std::logic_error("condition_variable requires a locked unique_lock");
        }

    public:
        condition_variable() noexcept;
        condition_variable(const condition_variable& other) = delete;
        condition_variable(condition_variable&& other) = delete;
        condition_variable& operator=(const condition_variable& other) = delete;
        condition_variable& operator=(condition_variable&& other) = delete;
        ~condition_variable() noexcept;
        void notify_one() noexcept;
        void notify_all() noexcept;
        void wait(mutex& mtx);
        cv_status wait_until(mutex& mtx, fast_task::time_point time);

        template <class Rep, class Period>
        cv_status wait_for(mutex& mtx, const std::chrono::duration<Rep, Period>& dur) {
            return wait_until(mtx, fast_task::deadline_after(dur));
        }

        void wait(recursive_mutex& mtx);
        cv_status wait_until(recursive_mutex& mtx, fast_task::time_point time);

        template <class Rep, class Period>
        cv_status wait_for(recursive_mutex& mtx, const std::chrono::duration<Rep, Period>& dur) {
            return wait_until(mtx, fast_task::deadline_after(dur));
        }

        inline void wait(::fast_task::unique_lock<mutex>& mtx) {
            check_locked(mtx);
            wait(*mtx.mutex());
        }

        template <class Rep, class Period>
        inline cv_status wait_for(::fast_task::unique_lock<mutex>& mtx, const std::chrono::duration<Rep, Period>& dur) {
            check_locked(mtx);
            return wait_until(*mtx.mutex(), fast_task::deadline_after(dur));
        }

        inline cv_status wait_until(::fast_task::unique_lock<mutex>& mtx, fast_task::time_point time) {
            check_locked(mtx);
            return wait_until(*mtx.mutex(), time);
        }

        inline void wait(::fast_task::unique_lock<recursive_mutex>& mtx) {
            check_locked(mtx);
            wait(*mtx.mutex());
        }

        template <class Rep, class Period>
        inline cv_status wait_for(::fast_task::unique_lock<recursive_mutex>& mtx, const std::chrono::duration<Rep, Period>& dur) {
            check_locked(mtx);
            return wait_until(*mtx.mutex(), fast_task::deadline_after(dur));
        }

        inline cv_status wait_until(::fast_task::unique_lock<recursive_mutex>& mtx, fast_task::time_point time) {
            check_locked(mtx);
            return wait_until(*mtx.mutex(), time);
        }

        template <class Lock, class Predicate>
        void wait(Lock& lock, Predicate stop_waiting) {
            while (!stop_waiting())
                wait(lock);
        }

        template <class Lock, class Predicate>
        bool wait_until(Lock& lock, fast_task::time_point time, Predicate stop_waiting) {
            while (!stop_waiting()) {
                if (wait_until(lock, time) == cv_status::timeout)
                    return stop_waiting();
            }
            return true;
        }

        template <class Lock, class Rep, class Period, class Predicate>
        bool wait_for(Lock& lock, const std::chrono::duration<Rep, Period>& dur, Predicate stop_waiting) {
            return wait_until(lock, fast_task::deadline_after(dur), std::move(stop_waiting));
        }
    };

    class FT_API condition_variable_any {
        condition_variable _cond;
        mutex _mutex;

    public:
        condition_variable_any() noexcept = default;
        void notify_one() noexcept;
        void notify_all() noexcept;

        template <class mut>
        void wait(mut& mtx) {
            fast_task::unique_lock<mutex> lock(_mutex);
            detail::full_state_relock_guard<mut> relock(mtx);
            _cond.wait(_mutex);
        }

        template <class mut, class Rep, class Period>
        cv_status wait_for(mut& mtx, const std::chrono::duration<Rep, Period>& dur) {
            return wait_until(mtx, fast_task::deadline_after(dur));
        }

        template <class mut>
        cv_status wait_until(mut& mtx, fast_task::time_point time) {
            fast_task::unique_lock<mutex> lock(_mutex);
            detail::full_state_relock_guard<mut> relock(mtx);
            return _cond.wait_until(_mutex, time);
        }

        template <class mut, class Predicate>
        void wait(mut& mtx, Predicate stop_waiting) {
            while (!stop_waiting())
                wait(mtx);
        }

        template <class mut, class Predicate>
        bool wait_until(mut& mtx, fast_task::time_point time, Predicate stop_waiting) {
            while (!stop_waiting()) {
                if (wait_until(mtx, time) == cv_status::timeout)
                    return stop_waiting();
            }
            return true;
        }

        template <class mut, class Rep, class Period, class Predicate>
        bool wait_for(mut& mtx, const std::chrono::duration<Rep, Period>& dur, Predicate stop_waiting) {
            return wait_until(mtx, fast_task::deadline_after(dur), std::move(stop_waiting));
        }

        void unsafe_notify_one() noexcept; //used in scheduler
        void unsafe_notify_all() noexcept;
    };
}

#endif /* FAST_TASK_INCLUDE_NATIVE_CONDITION_VARIABLE */
