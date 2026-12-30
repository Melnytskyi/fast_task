// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_TASK_EVENT
#define FAST_TASK_INCLUDE_TASK_EVENT

#include "../clock.hpp"
#include "../futex.hpp"
#include "enter_state.hpp"
#include "task.hpp"
#include <atomic>
#include <cstdint>

#if __cplusplus >= 202002 || (defined(_MSVC_LANG) && _MSVC_LANG >= 202002)
    #include "../coroutine/core.hpp"
    #include <concepts>
    #include <coroutine>
#endif

namespace fast_task {
    namespace detail {
        inline constexpr uint8_t event_set_bit = 1u << 0;
        inline constexpr uint8_t event_waiter_bit = 1u << 1;

#if __cplusplus >= 202002 || (defined(_MSVC_LANG) && _MSVC_LANG >= 202002)
        template <class Event>
        struct event_wait_awaiter {
            enter_state state;
            Event& ev;

            bool await_ready() noexcept {
                return ev.try_wait();
            }

            template <class Promise>
            bool await_suspend(std::coroutine_handle<Promise> h) {
                return !ev.enter_wait(detail::await_task_for(h), state);
            }

            void await_resume() noexcept {
                state.release();
            }
        };

        template <class Event>
        struct event_wait_until_awaiter {
            enter_state state;
            enter_state timer_state;
            Event& ev;
            fast_task::time_point deadline;
            task task_obj;
            bool acquired = false;
            bool suspended = false;

            bool await_ready() noexcept {
                if (ev.try_wait()) {
                    acquired = true;
                    return true;
                }
                if (fast_task::is_no_deadline(deadline) || fast_task::clock::now() >= deadline) {
                    acquired = false;
                    return true;
                }
                return false;
            }

            template <class Promise>
            bool await_suspend(std::coroutine_handle<Promise> h) {
                task_obj = detail::await_task_for(h);
                if (ev.enter_wait_until(task_obj, state, timer_state, deadline)) {
                    acquired = !task_obj.has_wait_timed_out();
                    return false;
                }
                suspended = true;
                return true;
            }

            bool await_resume() noexcept {
                state.release();
                timer_state.release();
                if (!suspended || acquired)
                    return acquired;
                return !task_obj || !task_obj.has_wait_timed_out();
            }
        };
#endif
    }

    // 1-byte futex-backed manual-reset event.
    // Once set(), stays signaled and wakes all waiters until reset().
    class manual_reset_event {
        std::atomic<uint8_t> state_;

        static futex::check_result check_set(void* addr, void*) noexcept {
            auto& st = *reinterpret_cast<std::atomic<uint8_t>*>(addr);
            uint8_t cur = st.load(std::memory_order_relaxed);
            for (;;) {
                if ((cur & detail::event_set_bit) != 0)
                    return futex::check_result::ready;
                if (st.compare_exchange_weak(
                        cur,
                        static_cast<uint8_t>(cur | detail::event_waiter_bit),
                        std::memory_order_acq_rel,
                        std::memory_order_relaxed
                    ))
                    return futex::check_result::park;
            }
        }

    public:
        explicit manual_reset_event(bool initially_set = false) noexcept
            : state_(initially_set ? detail::event_set_bit : 0) {}

        manual_reset_event(const manual_reset_event&) = delete;
        manual_reset_event& operator=(const manual_reset_event&) = delete;
        manual_reset_event(manual_reset_event&&) = delete;
        manual_reset_event& operator=(manual_reset_event&&) = delete;

        bool is_set() const noexcept {
            return (state_.load(std::memory_order_acquire) & detail::event_set_bit) != 0;
        }

        bool try_wait() const noexcept {
            return is_set();
        }

        void set() noexcept {
            // Publish set bit and clear waiter bit atomically before callback-free wake
            // so a waiter observing set cannot destroy the event under pre_release.
            uint8_t prev = state_.exchange(detail::event_set_bit, std::memory_order_acq_rel);
            if ((prev & detail::event_waiter_bit) != 0)
                futex::wake_on_address(&state_, SIZE_MAX);
        }

        void reset() noexcept {
            state_.fetch_and(static_cast<uint8_t>(~detail::event_set_bit), std::memory_order_release);
        }

        void wait() {
            while (!is_set())
                futex::wait_on_address(&state_, &check_set);
        }

        bool wait_until(fast_task::time_point time_point) {
            if (is_set())
                return true;
            while (!is_set()) {
                if (!futex::wait_on_address_until(&state_, &check_set, time_point))
                    return is_set();
            }
            return true;
        }

        template <class Rep, class Period>
        bool wait_for(const std::chrono::duration<Rep, Period>& duration) {
            return wait_until(fast_task::deadline_after(duration));
        }

        bool enter_wait(const task& t, enter_state& state) {
            if (is_set())
                return true;
            return futex::enter_wait_on_address(t, &state_, &check_set, state) != futex::enter_result::parked;
        }

        bool enter_wait_until(const task& t, enter_state& state, enter_state& timer_state, fast_task::time_point time_point) {
            t.reset_awake();
            if (is_set())
                return true;
            return futex::enter_wait_on_address_until(t, &state_, &check_set, state, timer_state, time_point) != futex::enter_result::parked;
        }

#if __cplusplus >= 202002 || (defined(_MSVC_LANG) && _MSVC_LANG >= 202002)
        [[nodiscard]] auto async_wait() {
            return detail::event_wait_awaiter<manual_reset_event>{{}, *this};
        }

        [[nodiscard]] auto async_wait_until(fast_task::time_point time_point) {
            return detail::event_wait_until_awaiter<manual_reset_event>{{}, {}, *this, time_point, {}};
        }

        template <class Rep, class Period>
        [[nodiscard]] auto async_wait_for(const std::chrono::duration<Rep, Period>& duration) {
            return async_wait_until(fast_task::deadline_after(duration));
        }
#endif
    };

    // 1-byte futex-backed auto-reset event.
    // set() wakes at most one waiter and atomically resets to unsignaled.
    class auto_reset_event {
        std::atomic<uint8_t> state_;

        static futex::check_result check_set(void* addr, void*) noexcept {
            auto& st = *reinterpret_cast<std::atomic<uint8_t>*>(addr);
            uint8_t cur = st.load(std::memory_order_relaxed);
            for (;;) {
                if ((cur & detail::event_set_bit) != 0)
                    return futex::check_result::ready;
                if (st.compare_exchange_weak(
                        cur,
                        static_cast<uint8_t>(cur | detail::event_waiter_bit),
                        std::memory_order_acq_rel,
                        std::memory_order_relaxed
                    ))
                    return futex::check_result::park;
            }
        }

        static bool claim_set(void* addr, const task&, futex::node_data, void*) noexcept {
            auto& st = *reinterpret_cast<std::atomic<uint8_t>*>(addr);
            uint8_t cur = st.load(std::memory_order_relaxed);
            while ((cur & detail::event_set_bit) != 0) {
                if (st.compare_exchange_weak(
                        cur,
                        static_cast<uint8_t>(cur & ~detail::event_set_bit),
                        std::memory_order_acq_rel,
                        std::memory_order_relaxed
                    ))
                    return true;
            }
            return false;
        }

        static void rollback_set(void* addr, size_t, futex::node_data, void*) noexcept {
            auto& st = *reinterpret_cast<std::atomic<uint8_t>*>(addr);
            uint8_t prev = st.fetch_or(detail::event_set_bit, std::memory_order_acq_rel);
            if ((prev & detail::event_waiter_bit) != 0)
                futex::wake_on_address(&st, 1);
        }

    public:
        explicit auto_reset_event(bool initially_set = false) noexcept
            : state_(initially_set ? detail::event_set_bit : 0) {}

        auto_reset_event(const auto_reset_event&) = delete;
        auto_reset_event& operator=(const auto_reset_event&) = delete;
        auto_reset_event(auto_reset_event&&) = delete;
        auto_reset_event& operator=(auto_reset_event&&) = delete;

        bool is_set() const noexcept {
            return (state_.load(std::memory_order_acquire) & detail::event_set_bit) != 0;
        }

        bool try_wait() noexcept {
            uint8_t cur = state_.load(std::memory_order_relaxed);
            while ((cur & detail::event_set_bit) != 0) {
                if (state_.compare_exchange_weak(
                        cur,
                        static_cast<uint8_t>(cur & ~detail::event_set_bit),
                        std::memory_order_acq_rel,
                        std::memory_order_relaxed
                    ))
                    return true;
            }
            return false;
        }

        void set() noexcept {
            uint8_t prev = state_.fetch_or(detail::event_set_bit, std::memory_order_acq_rel);
            if ((prev & detail::event_waiter_bit) != 0)
                futex::wake_on_address(&state_, 1);
        }

        void reset() noexcept {
            state_.fetch_and(static_cast<uint8_t>(~detail::event_set_bit), std::memory_order_release);
        }

        void wait() {
            while (!try_wait())
                futex::wait_on_address(&state_, &check_set);
        }

        bool wait_until(fast_task::time_point time_point) {
            if (try_wait())
                return true;
            while (!try_wait()) {
                if (!futex::wait_on_address_until(&state_, &check_set, time_point))
                    return try_wait();
            }
            return true;
        }

        template <class Rep, class Period>
        bool wait_for(const std::chrono::duration<Rep, Period>& duration) {
            return wait_until(fast_task::deadline_after(duration));
        }

        bool enter_wait(const task& t, enter_state& state) {
            if (try_wait())
                return true;
            return futex::enter_wait_on_address_lock(t, &state_, &check_set, &claim_set, state, nullptr, {0}, &rollback_set) != futex::enter_result::parked;
        }

        bool enter_wait_until(const task& t, enter_state& state, enter_state& timer_state, fast_task::time_point time_point) {
            t.reset_awake();
            if (try_wait())
                return true;
            return futex::enter_wait_on_address_lock_until(t, &state_, &check_set, &claim_set, state, timer_state, time_point, nullptr, {0}, &rollback_set) != futex::enter_result::parked;
        }

#if __cplusplus >= 202002 || (defined(_MSVC_LANG) && _MSVC_LANG >= 202002)
        [[nodiscard]] auto async_wait() {
            return detail::event_wait_awaiter<auto_reset_event>{{}, *this};
        }

        [[nodiscard]] auto async_wait_until(fast_task::time_point time_point) {
            return detail::event_wait_until_awaiter<auto_reset_event>{{}, {}, *this, time_point, {}};
        }

        template <class Rep, class Period>
        [[nodiscard]] auto async_wait_for(const std::chrono::duration<Rep, Period>& duration) {
            return async_wait_until(fast_task::deadline_after(duration));
        }
#endif
    };
}

#endif /* FAST_TASK_INCLUDE_TASK_EVENT */
