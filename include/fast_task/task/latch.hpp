// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_TASK_LATCH
#define FAST_TASK_INCLUDE_TASK_LATCH

#include "../clock.hpp"
#include "../futex.hpp"
#include "enter_state.hpp"
#include "event.hpp"
#include "task.hpp"
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <utility>

    #include "../coroutine/core.hpp"
    #include <concepts>
    #include <coroutine>

namespace fast_task {
    // Task/coroutine/native-thread-friendly std::latch backed by fast_task::futex.
    // Zero heap allocations; count_down() is a single atomic fetch_sub on fast path.
    class latch {
        static constexpr uint64_t WAITER_BIT = 1ull << 63;
        static constexpr uint64_t COUNT_MASK = ~WAITER_BIT;

        std::atomic<uint64_t> state_;

        static futex::check_result check_zero(void* addr, void*) noexcept {
            auto& st = *reinterpret_cast<std::atomic<uint64_t>*>(addr);
            uint64_t cur = st.load(std::memory_order_acquire);
            for (;;) {
                if ((cur & COUNT_MASK) == 0)
                    return futex::check_result::ready;
                if (st.compare_exchange_weak(cur, cur | WAITER_BIT, std::memory_order_acq_rel, std::memory_order_acquire))
                    return futex::check_result::park;
            }
        }

    public:
        explicit latch(std::ptrdiff_t expected)
            : state_(static_cast<uint64_t>(expected)) {
            if (expected < 0)
                throw std::invalid_argument("fast_task::latch expected count must be >= 0");
        }

        latch(const latch&) = delete;
        latch& operator=(const latch&) = delete;
        latch(latch&&) = delete;
        latch& operator=(latch&&) = delete;

        void count_down(std::ptrdiff_t update = 1) noexcept {
            if (update <= 0)
                return;
            const uint64_t delta = static_cast<uint64_t>(update);
            const uint64_t prev = state_.fetch_sub(delta, std::memory_order_acq_rel);
            const uint64_t rem = (prev & COUNT_MASK) - delta;
            if (rem == 0 && (prev & WAITER_BIT) != 0)
                futex::wake_on_address(&state_, SIZE_MAX);
        }

        bool try_wait() const noexcept {
            return (state_.load(std::memory_order_acquire) & COUNT_MASK) == 0;
        }

        void wait() {
            while (!try_wait())
                futex::wait_on_address(&state_, &check_zero);
        }

        bool wait_until(fast_task::time_point time_point) {
            if (try_wait())
                return true;
            while (!try_wait()) {
                if (!futex::wait_on_address_until(&state_, &check_zero, time_point))
                    return try_wait();
            }
            return true;
        }

        template <class Rep, class Period>
        bool wait_for(const std::chrono::duration<Rep, Period>& duration) {
            return wait_until(fast_task::deadline_after(duration));
        }

        void arrive_and_wait(std::ptrdiff_t update = 1) {
            count_down(update);
            wait();
        }

        bool enter_wait(const task& t, enter_state& state) {
            if (try_wait())
                return true;
            return futex::enter_wait_on_address(t, &state_, &check_zero, state) != futex::enter_result::parked;
        }

        bool enter_wait_until(const task& t, enter_state& state, enter_state& timer_state, fast_task::time_point time_point) {
            if (try_wait()) {
                detail::mark_task_wait_ready(t);
                return true;
            }
            return futex::enter_wait_on_address_until(t, &state_, &check_zero, state, timer_state, time_point) != futex::enter_result::parked;
        }

        [[nodiscard]] auto async_wait() {
            return detail::event_wait_awaiter<latch>{{}, *this};
        }

        [[nodiscard]] auto async_wait_until(fast_task::time_point time_point) {
            return detail::event_wait_until_awaiter<latch>{{}, {}, *this, time_point, {}};
        }

        template <class Rep, class Period>
        [[nodiscard]] auto async_wait_for(const std::chrono::duration<Rep, Period>& duration) {
            return async_wait_until(fast_task::deadline_after(duration));
        }
    };

    namespace detail {
        struct empty_barrier_completion {
            void operator()() noexcept {}
        };
    }

    // Reusable multi-phase barrier backed by fast_task::futex.
    // Uses dual-parity phase futex words tagged with the full 32-bit phase for ABA-free, allocation-free phase flips.
    template <class CompletionFunction = detail::empty_barrier_completion>
    class barrier {
        static constexpr uint64_t OPEN_BIT = 1ull << 0;
        static constexpr uint64_t WAITER_BIT = 1ull << 1;
        static constexpr unsigned FUTEX_PHASE_SHIFT = 8;

        fast_task::native::spin_lock lock_{};
        uint32_t phase_ = 0;
        uint32_t remaining_ = 0;
        uint32_t expected_ = 0;
        std::atomic<uint64_t> phase_futex_[2];
        CompletionFunction completion_;

        static futex::check_result check_phase_open(void* addr, void* user_data) noexcept {
            auto& st = *reinterpret_cast<std::atomic<uint64_t>*>(addr);
            const uint32_t expected_phase = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(user_data));
            uint64_t cur = st.load(std::memory_order_acquire);
            for (;;) {
                if (static_cast<uint32_t>(cur >> FUTEX_PHASE_SHIFT) != expected_phase || (cur & OPEN_BIT) != 0)
                    return futex::check_result::ready;
                if (st.compare_exchange_weak(
                        cur,
                        cur | WAITER_BIT,
                        std::memory_order_acq_rel,
                        std::memory_order_acquire
                    ))
                    return futex::check_result::park;
            }
        }

        bool is_phase_open(uint32_t token) const noexcept {
            const uint64_t cur = phase_futex_[token & 1u].load(std::memory_order_acquire);
            return static_cast<uint32_t>(cur >> FUTEX_PHASE_SHIFT) != token || (cur & OPEN_BIT) != 0;
        }

        void complete_phase(uint32_t completed_phase, uint32_t next_expected) noexcept {
            completion_();
            const uint32_t next_phase = completed_phase + 1;
            // Reset next phase's futex word tagged with next_phase BEFORE exposing next_phase.
            phase_futex_[next_phase & 1u].store(static_cast<uint64_t>(next_phase) << FUTEX_PHASE_SHIFT, std::memory_order_release);
            {
                fast_task::lock_guard<fast_task::native::spin_lock> guard(lock_);
                phase_ = next_phase;
                remaining_ = next_expected;
            }

            auto& pf = phase_futex_[completed_phase & 1u];
            void* pf_addr = &pf;
            const uint64_t prev = pf.exchange((static_cast<uint64_t>(completed_phase) << FUTEX_PHASE_SHIFT) | OPEN_BIT, std::memory_order_acq_rel);
            if ((prev & WAITER_BIT) != 0)
                futex::wake_on_address(pf_addr, SIZE_MAX);
        }

    public:
        using arrival_token = uint32_t;

        explicit barrier(std::ptrdiff_t expected, CompletionFunction f = CompletionFunction())
            : remaining_(static_cast<uint32_t>(expected)),
              expected_(static_cast<uint32_t>(expected)),
              completion_(std::move(f)) {
            if (expected <= 0 || static_cast<uint64_t>(expected) > UINT32_MAX)
                throw std::invalid_argument("fast_task::barrier expected count must be in [1, UINT32_MAX]");
            phase_futex_[0].store(0ull << FUTEX_PHASE_SHIFT, std::memory_order_relaxed);
            phase_futex_[1].store(1ull << FUTEX_PHASE_SHIFT, std::memory_order_relaxed);
        }

        barrier(const barrier&) = delete;
        barrier& operator=(const barrier&) = delete;
        barrier(barrier&&) = delete;
        barrier& operator=(barrier&&) = delete;

        [[nodiscard]] arrival_token arrive(std::ptrdiff_t update = 1) noexcept {
            const uint32_t delta = (update <= 0) ? 0u : (static_cast<uint64_t>(update) > UINT32_MAX ? UINT32_MAX : static_cast<uint32_t>(update));
            uint32_t completed_phase = 0;
            uint32_t next_exp = 0;
            bool should_complete = false;
            for (;;) {
                {
                    fast_task::lock_guard<fast_task::native::spin_lock> guard(lock_);
                    if (remaining_ == 0)
                        continue;
                    completed_phase = phase_;
                    if (remaining_ <= delta) {
                        remaining_ = 0;
                        next_exp = expected_;
                        should_complete = true;
                        break;
                    }
                    remaining_ -= delta;
                    return completed_phase;
                }
            }
            if (should_complete)
                complete_phase(completed_phase, next_exp);
            return completed_phase;
        }

        void wait(arrival_token token) {
            void* tok_ctx = reinterpret_cast<void*>(static_cast<uintptr_t>(token));
            while (!is_phase_open(token))
                futex::wait_on_address(&phase_futex_[token & 1u], &check_phase_open, tok_ctx);
        }

        void arrive_and_wait() {
            wait(arrive());
        }

        void arrive_and_drop() noexcept {
            uint32_t completed_phase = 0;
            uint32_t next_exp = 0;
            bool should_complete = false;
            for (;;) {
                fast_task::lock_guard<fast_task::native::spin_lock> guard(lock_);
                if (remaining_ == 0)
                    continue;
                if (expected_ > 0)
                    --expected_;
                completed_phase = phase_;
                if (remaining_ <= 1) {
                    remaining_ = 0;
                    next_exp = expected_;
                    should_complete = true;
                    break;
                }
                --remaining_;
                return;
            }
            if (should_complete)
                complete_phase(completed_phase, next_exp);
        }

        bool enter_wait(const task& t, enter_state& state, arrival_token token) {
            if (is_phase_open(token))
                return true;
            return futex::enter_wait_on_address(
                t,
                &phase_futex_[token & 1u],
                &check_phase_open,
                state,
                reinterpret_cast<void*>(static_cast<uintptr_t>(token))
            ) != futex::enter_result::parked;
        }

    private:
        struct wait_awaiter {
            enter_state state;
            barrier& b;
            arrival_token token;

            bool await_ready() noexcept {
                return b.is_phase_open(token);
            }

            template <class Promise>
            bool await_suspend(std::coroutine_handle<Promise> h) {
                return !b.enter_wait(detail::await_task_for(h), state, token);
            }

            void await_resume() noexcept {}
        };

    public:
        [[nodiscard]] auto async_wait(arrival_token token) {
            return wait_awaiter{{}, *this, token};
        }

        [[nodiscard]] auto async_arrive_and_wait() {
            return wait_awaiter{{}, *this, arrive()};
        }
    };
}

#endif /* FAST_TASK_INCLUDE_TASK_LATCH */
