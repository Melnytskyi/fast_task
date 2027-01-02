// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include "sync_destroy_check.hpp"
#include <fast_task/futex.hpp>
#include <fast_task/interrupt.hpp>
#include <fast_task/task.hpp>
#include <tasks/core/execution/task_access.hpp>
#include <tasks/core/runtime/debug_objects.hpp>
#include <tasks/core/runtime/thread_identity.hpp>

namespace fast_task {
    constexpr size_t SEM_COUNT_MASK = ~native_thread_data;
    constexpr size_t SEM_HAS_WAITER = native_thread_data;

    namespace {
        void semaphore_release_waiter_bit(void* address, size_t, bool has_remaining, void*) noexcept {
            auto& state = *reinterpret_cast<std::atomic_size_t*>(address);
            if (has_remaining)
                state.fetch_or(SEM_HAS_WAITER, std::memory_order_release);
            else
                state.fetch_and(SEM_COUNT_MASK, std::memory_order_release);
        }

        size_t semaphore_wake_some(std::atomic_size_t& state, size_t count) {
            if (count == 0)
                return 0;
            return futex::wake_on_address_with(&state, semaphore_release_waiter_bit, count);
        }

        futex::check_result sem_enter_check_callback(void* addr, void*) noexcept {
            auto& state = *reinterpret_cast<std::atomic_size_t*>(addr);
            size_t cur = state.load(std::memory_order_relaxed);
            while (true) {
                if ((cur & SEM_COUNT_MASK) > 0)
                    return futex::check_result::ready;
                if (state.compare_exchange_weak(cur, cur | SEM_HAS_WAITER, std::memory_order_release, std::memory_order_relaxed))
                    return futex::check_result::park;
            }
        }

        bool sem_enter_lock_callback(void* addr, const task&, futex::node_data, void*) noexcept {
            auto& state = *reinterpret_cast<std::atomic_size_t*>(addr);
            size_t cur = state.load(std::memory_order_relaxed);
            while ((cur & SEM_COUNT_MASK) > 0) {
                if (state.compare_exchange_weak(cur, cur - 1, std::memory_order_acquire, std::memory_order_relaxed))
                    return true;
            }
            return false;
        }
    }

    semaphore::semaphore() : values{.state = 0, .max_threshold = 0} {
        FT_DEBUG_ONLY(register_object(this));
    }

    semaphore::~semaphore() {
        FT_DEBUG_ONLY(unregister_object(this));
        sync_detail::check_destroyed_waited(
            values.state,
            (values.state.load(std::memory_order_relaxed) & SEM_HAS_WAITER) != 0,
            "fast_task::semaphore destroyed while waited",
            "Semaphore destroyed while waited"
        );
    }

    namespace {
        void semaphore_set_value_and_wake(std::atomic_size_t& state, size_t val) {
            val &= SEM_COUNT_MASK;
            size_t expected = state.load(std::memory_order_relaxed);
            while (!state.compare_exchange_weak(
                expected,
                (expected & SEM_HAS_WAITER) | val,
                std::memory_order_release,
                std::memory_order_relaxed
            )) {
            }
            if ((expected & SEM_HAS_WAITER) == 0)
                return;
            semaphore_wake_some(state, val);
        }

        void semaphore_release_one(std::atomic_size_t& state, std::atomic_size_t& max_threshold) noexcept {
            size_t cached = state.load(std::memory_order_relaxed);
            size_t max = max_threshold.load(std::memory_order_relaxed);
            while (true) {
                if ((cached & SEM_COUNT_MASK) >= max)
                    return;
                if (state.compare_exchange_weak(cached, cached + 1, std::memory_order_release, std::memory_order_relaxed))
                    break;
            }
            if ((cached & SEM_HAS_WAITER) != 0)
                semaphore_wake_some(state, 1);
        }
    }

    void semaphore::set_max_threshold(size_t val) {
        val &= SEM_COUNT_MASK;
        values.max_threshold.store(val, std::memory_order_release);
        semaphore_set_value_and_wake(values.state, val);
    }

    void semaphore::lock() {
        interrupt_unsafe_region region;
        size_t expected = values.state.load(std::memory_order_relaxed);
        while (true) {
            while ((expected & SEM_COUNT_MASK) > 0) {
                if (values.state.compare_exchange_weak(expected, expected - 1, std::memory_order_acquire, std::memory_order_relaxed))
                    return;
            }
            futex::wait_on_address(&values.state, &sem_enter_check_callback);
            expected = values.state.load(std::memory_order_relaxed);
        }
    }

    bool semaphore::try_lock() {
        size_t expected = values.state.load(std::memory_order_relaxed);
        while ((expected & SEM_COUNT_MASK) > 0) {
            if (values.state.compare_exchange_weak(expected, expected - 1, std::memory_order_acquire, std::memory_order_relaxed))
                return true;
        }
        return false;
    }

    bool semaphore::try_lock_until(fast_task::time_point time_point) {
        interrupt_unsafe_region region;
        size_t expected = values.state.load(std::memory_order_relaxed);
        while (true) {
            while ((expected & SEM_COUNT_MASK) > 0) {
                if (values.state.compare_exchange_weak(expected, expected - 1, std::memory_order_acquire, std::memory_order_relaxed))
                    return true;
            }
            if (!futex::wait_on_address_until(&values.state, &sem_enter_check_callback, time_point))
                return false;
            expected = values.state.load(std::memory_order_relaxed);
        }
    }

    void semaphore::release() {
        semaphore_release_one(values.state, values.max_threshold);
    }

    void semaphore::release_all() {
        semaphore_set_value_and_wake(values.state, values.max_threshold.load(std::memory_order_relaxed));
    }

    bool semaphore::is_locked() {
        return (values.state.load(std::memory_order_relaxed) & SEM_COUNT_MASK) == 0;
    }

    void semaphore::rollback_release(void* addr) noexcept {
        static_assert(offsetof(semaphore::private_values, state) == 0, "semaphore::private_values::state must be at offset 0");
        auto* vals = reinterpret_cast<semaphore::private_values*>(addr);
        semaphore_release_one(vals->state, vals->max_threshold);
    }

    bool semaphore::enter_wait(const task& task, enter_state& state) {
        interrupt_unsafe_region region;
        size_t expected = values.state.load(std::memory_order_relaxed);
        while ((expected & SEM_COUNT_MASK) > 0) {
            if (values.state.compare_exchange_weak(expected, expected - 1, std::memory_order_acquire, std::memory_order_relaxed))
                return true;
        }
        return futex::enter_wait_on_address_lock(
            task,
            &values.state,
            &sem_enter_check_callback,
            &sem_enter_lock_callback,
            state,
            this,
            {0},
            [](void* addr, size_t, futex::node_data, void*) noexcept { semaphore::rollback_release(addr); }
        ) != futex::enter_result::parked;
    }

    bool semaphore::enter_wait_until(const task& task, enter_state& state, enter_state& timer_state, fast_task::time_point time_point) {
        interrupt_unsafe_region region;
        size_t expected = values.state.load(std::memory_order_relaxed);
        while ((expected & SEM_COUNT_MASK) > 0) {
            if (values.state.compare_exchange_weak(expected, expected - 1, std::memory_order_acquire, std::memory_order_relaxed)) {
                get_data(task).mark_wait_ready();
                return true;
            }
        }
        return futex::enter_wait_on_address_lock_until(
            task,
            &values.state,
            &sem_enter_check_callback,
            &sem_enter_lock_callback,
            state,
            timer_state,
            time_point,
            this,
            {0},
            [](void* addr, size_t, futex::node_data, void*) noexcept { semaphore::rollback_release(addr); }
        ) != futex::enter_result::parked;
    }
}
