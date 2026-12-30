// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include "sync_destroy_check.hpp"
#include <fast_task/futex.hpp>
#include <tasks/core/task_object.hpp>
#include <fast_task/interrupt.hpp>
#include <fast_task/task.hpp>
#include <tasks/core/execution/task_access.hpp>
#include <tasks/core/runtime/debug_objects.hpp>
#include <tasks/core/runtime/thread_identity.hpp>
#include <tasks/util/cpu_relax.hpp>

namespace fast_task {
    constexpr size_t UNLOCKED = 0;
    constexpr size_t OWNER_MASK = ~native_thread_data;
    constexpr size_t HAS_WAITER = native_thread_data;

    namespace {
        futex::check_result mutex_enter_check_callback(void* addr, void*) noexcept {
            auto& state = *reinterpret_cast<std::atomic_size_t*>(addr);
            size_t cur = state.load(std::memory_order_relaxed);
            while (true) {
                if ((cur & OWNER_MASK) == UNLOCKED)
                    return futex::check_result::ready;
                if (state.compare_exchange_weak(cur, cur | HAS_WAITER, std::memory_order_release, std::memory_order_relaxed))
                    return futex::check_result::park;
            }
        }

        bool mutex_enter_lock_callback(void* addr, const task& t, futex::node_data, void*) noexcept {
            auto& state = *reinterpret_cast<std::atomic_size_t*>(addr);
            size_t self_id = t.get_id();
            size_t expected = state.load(std::memory_order_relaxed);
            while ((expected & OWNER_MASK) == UNLOCKED) {
                if (state.compare_exchange_weak(expected, self_id | (expected & HAS_WAITER), std::memory_order_acquire, std::memory_order_relaxed))
                    return true;
            }
            return false;
        }

        void mutex_wake_waiters(std::atomic_size_t& state) noexcept {
            futex::wake_on_address_with(
                &state,
                [](void* a, size_t, bool has_remaining, void*) noexcept {
                    reinterpret_cast<std::atomic_size_t*>(a)->store(has_remaining ? HAS_WAITER : UNLOCKED, std::memory_order_release);
                },
                [](void* a, void*) noexcept {
                    reinterpret_cast<std::atomic_size_t*>(a)->fetch_and(OWNER_MASK, std::memory_order_release);
                }
            );
        }

        void mutex_enter_rollback_callback(void* addr, size_t task_id, futex::node_data, void*) noexcept {
            auto& state = *reinterpret_cast<std::atomic_size_t*>(addr);
            size_t cached = state.load(std::memory_order_relaxed);
            if ((cached & OWNER_MASK) != task_id)
                return;
            if (cached == task_id) {
                size_t expected = task_id;
                if (state.compare_exchange_strong(expected, UNLOCKED, std::memory_order_release, std::memory_order_relaxed))
                    return;
            }
            mutex_wake_waiters(state);
        }
    }

    void mutex::transfer_ownership(size_t to_owner) {
        size_t expected = state.load(std::memory_order_relaxed);
        if ((expected & OWNER_MASK) != this_task::get_id())
            return;
        while (!state.compare_exchange_strong(expected, to_owner | (expected & HAS_WAITER), std::memory_order_acq_rel, std::memory_order_relaxed)) {
        }
    }

    void mutex::mark_has_wait() {
        size_t expected = state.load(std::memory_order_relaxed);
        while (true) {
            if (state.compare_exchange_strong(expected, expected | HAS_WAITER, std::memory_order_acq_rel, std::memory_order_relaxed))
                return;
        }
    }

    void mutex::set_unlocked(bool has_remaining) {
        state.store(has_remaining ? HAS_WAITER : UNLOCKED, std::memory_order_release);
    }

    mutex::mutex() : state(UNLOCKED) {
        FT_DEBUG_ONLY(register_object(this));
    }

    mutex::~mutex() {
        FT_DEBUG_ONLY(unregister_object(this));
        sync_detail::check_destroyed_waited(
            state,
            (state.load(std::memory_order_relaxed) & HAS_WAITER) != 0,
            "fast_task::mutex destroyed while waited",
            "Tried to destroy waited mutex"
        );
        sync_detail::check_destroyed_locked(
            is_locked(),
            "fast_task::mutex destroyed while locked",
            "Tried to destroy locked mutex"
        );
    }

    void mutex::lock() {
        interrupt_unsafe_region region;
        size_t expected = UNLOCKED;
        size_t self_id = this_task::get_id();
        if (state.compare_exchange_strong(expected, self_id, std::memory_order_acquire, std::memory_order_relaxed))
            return;
        if ((expected & OWNER_MASK) == self_id)
            throw std::logic_error("Tried lock mutex twice");
        while (true) {
            futex::wait_on_address(&state, &mutex_enter_check_callback);
            expected = state.load(std::memory_order_relaxed);
            while ((expected & OWNER_MASK) == UNLOCKED)
                if (state.compare_exchange_weak(expected, self_id | (expected & HAS_WAITER), std::memory_order_acquire, std::memory_order_relaxed))
                    return;
        }
    }

    bool mutex::try_lock() {
        interrupt_unsafe_region region;
        size_t self_id = this_task::get_id();
        size_t expected = UNLOCKED;
        do {
            if (state.compare_exchange_weak(expected, self_id | (expected & HAS_WAITER), std::memory_order_acquire, std::memory_order_relaxed))
                return true;
        } while ((expected & OWNER_MASK) == UNLOCKED);

        return false;
    }

    bool mutex::try_lock_until(fast_task::time_point time_point) {
        interrupt_unsafe_region region;
        size_t expected = UNLOCKED;
        size_t self_id = this_task::get_id();
        if (state.compare_exchange_strong(expected, self_id, std::memory_order_acquire, std::memory_order_relaxed))
            return true;
        if ((expected & OWNER_MASK) == self_id)
            return false;
        while (true) {
            if (!futex::wait_on_address_until(&state, &mutex_enter_check_callback, time_point))
                return false;
            expected = state.load(std::memory_order_acquire);
            if ((expected & OWNER_MASK) == UNLOCKED)
                if (state.compare_exchange_strong(expected, self_id | (expected & HAS_WAITER), std::memory_order_acquire, std::memory_order_relaxed))
                    return true;
        }
    }

    void mutex::unlock() {
        size_t self_id = this_task::get_id();
        size_t cached_state = state.load(std::memory_order_relaxed);

        if ((cached_state & OWNER_MASK) != self_id)
            throw std::logic_error("Tried unlock non owned mutex");

        if (cached_state == self_id)
            if (state.compare_exchange_strong(self_id, UNLOCKED, std::memory_order_release, std::memory_order_relaxed))
                return;

        mutex_wake_waiters(state);
    }

    bool mutex::is_locked() {
        return (state.load(std::memory_order_relaxed) & OWNER_MASK) != UNLOCKED;
    }

    bool mutex::is_own() {
        return (state.load(std::memory_order_relaxed) & OWNER_MASK) == this_task::get_id();
    }

    void mutex::lifecycle_lock(task&& lock_task) {
        sync_detail::validate_lifecycle_task(lock_task, "mutex::lifecycle_lock requires the on_start callback to be set");
        task::run([lock_task, this]() {
            fast_task::lock_guard guard(*this);
            task::await_task(lock_task, true);
        });
    }

    bool mutex::enter_wait(const task& task, enter_state& es) {
        interrupt_unsafe_region region;
        size_t self_id = task.get_id();
        size_t expected = UNLOCKED;
        do {
            if (state.compare_exchange_weak(expected, self_id | (expected & HAS_WAITER), std::memory_order_acquire, std::memory_order_relaxed))
                return true;
        } while ((expected & OWNER_MASK) == UNLOCKED);

        if ((expected & OWNER_MASK) == self_id)
            throw std::logic_error("Tried lock mutex twice");

        return futex::enter_wait_on_address_lock(
            task,
            &state,
            &mutex_enter_check_callback,
            &mutex_enter_lock_callback,
            es,
            nullptr,
            {0},
            &mutex_enter_rollback_callback
        ) != futex::enter_result::parked;
    }

    bool mutex::enter_wait_until(const task& task, enter_state& es, enter_state& timer_state, fast_task::time_point time_point) {
        interrupt_unsafe_region region;
        size_t self_id = task.get_id();
        get_data(task).set_time_end(false);

        size_t expected = UNLOCKED;
        do {
            if (state.compare_exchange_weak(expected, self_id | (expected & HAS_WAITER), std::memory_order_acquire, std::memory_order_relaxed))
                return true;
        } while ((expected & OWNER_MASK) == UNLOCKED);

        if ((expected & OWNER_MASK) == self_id)
            throw std::logic_error("Tried lock mutex twice");

        return futex::enter_wait_on_address_lock_until(
            task,
            &state,
            &mutex_enter_check_callback,
            &mutex_enter_lock_callback,
            es,
            timer_state,
            time_point,
            nullptr,
            {0},
            &mutex_enter_rollback_callback
        ) != futex::enter_result::parked;
    }

    namespace {
        constexpr uint8_t SLIM_UNLOCKED = 0;
        constexpr uint8_t SLIM_LOCKED = 1;
        constexpr uint8_t SLIM_CONTENDED = 2;

        futex::check_result slim_check_callback(void* addr, void*) noexcept {
            auto& st = *reinterpret_cast<std::atomic<uint8_t>*>(addr);
            uint8_t cur = st.load(std::memory_order_relaxed);
            while (true) {
                if (cur == SLIM_UNLOCKED)
                    return futex::check_result::ready;
                if (cur == SLIM_CONTENDED ||
                    st.compare_exchange_weak(cur, SLIM_CONTENDED, std::memory_order_release, std::memory_order_relaxed))
                    return futex::check_result::park;
            }
        }

        bool slim_lock_callback(void* addr, const task&, futex::node_data, void*) noexcept {
            return reinterpret_cast<std::atomic<uint8_t>*>(addr)->exchange(SLIM_CONTENDED, std::memory_order_acquire) == SLIM_UNLOCKED;
        }

        void slim_rollback_callback(void* addr, size_t, futex::node_data, void*) noexcept {
            auto& st = *reinterpret_cast<std::atomic<uint8_t>*>(addr);
            if (st.exchange(SLIM_UNLOCKED, std::memory_order_release) == SLIM_CONTENDED)
                futex::wake_on_address(addr, 1);
        }
    } // namespace

    slim_mutex::~slim_mutex() {
        sync_detail::check_destroyed_waited(
            state,
            state.load(std::memory_order_relaxed) == SLIM_CONTENDED,
            "fast_task::slim_mutex destroyed while waited",
            "Tried to destroy waited slim_mutex"
        );
        sync_detail::check_destroyed_locked(
            is_locked(),
            "fast_task::slim_mutex destroyed while locked",
            "Tried to destroy locked slim_mutex"
        );
    }

    void slim_mutex::lock() {
        uint8_t expected = SLIM_UNLOCKED;
        if (state.compare_exchange_strong(expected, SLIM_LOCKED, std::memory_order_acquire, std::memory_order_relaxed))
            return;
        if (expected == SLIM_LOCKED) {
            for (int i = 0; i < 4; ++i) {
                cpu_relax();
                expected = SLIM_UNLOCKED;
                if (state.compare_exchange_weak(expected, SLIM_LOCKED, std::memory_order_acquire, std::memory_order_relaxed))
                    return;
                if (expected == SLIM_CONTENDED)
                    break;
            }
        }
        while (state.exchange(SLIM_CONTENDED, std::memory_order_acquire) != SLIM_UNLOCKED)
            futex::wait_on_address(&state, &slim_check_callback);
    }

    bool slim_mutex::try_lock() noexcept {
        uint8_t expected = SLIM_UNLOCKED;
        return state.compare_exchange_strong(expected, SLIM_LOCKED, std::memory_order_acquire, std::memory_order_relaxed);
    }

    bool slim_mutex::try_lock_until(fast_task::time_point time_point) {
        uint8_t expected = SLIM_UNLOCKED;
        if (state.compare_exchange_strong(expected, SLIM_LOCKED, std::memory_order_acquire, std::memory_order_relaxed))
            return true;
        while (state.exchange(SLIM_CONTENDED, std::memory_order_acquire) != SLIM_UNLOCKED) {
            if (!futex::wait_on_address_until(&state, &slim_check_callback, time_point))
                return false;
        }
        return true;
    }

    void slim_mutex::unlock() noexcept {
        uint8_t expected = SLIM_LOCKED;
        if (state.compare_exchange_strong(expected, SLIM_UNLOCKED, std::memory_order_release, std::memory_order_relaxed))
            return;
        if (state.exchange(SLIM_UNLOCKED, std::memory_order_release) == SLIM_CONTENDED)
            futex::wake_on_address(&state, 1);
    }

    bool slim_mutex::is_locked() const noexcept {
        return state.load(std::memory_order_relaxed) != SLIM_UNLOCKED;
    }

    bool slim_mutex::enter_wait(const task& task_obj, enter_state& es) {
        uint8_t expected = SLIM_UNLOCKED;
        if (state.compare_exchange_strong(expected, SLIM_LOCKED, std::memory_order_acquire, std::memory_order_relaxed))
            return true;
        return futex::enter_wait_on_address_lock(
            task_obj,
            &state,
            &slim_check_callback,
            &slim_lock_callback,
            es,
            nullptr,
            {0},
            &slim_rollback_callback
        ) != futex::enter_result::parked;
    }

    bool slim_mutex::enter_wait_until(const task& task_obj, enter_state& es, enter_state& timer_state, fast_task::time_point time_point) {
        get_data(task_obj).set_time_end(false);
        uint8_t expected = SLIM_UNLOCKED;
        if (state.compare_exchange_strong(expected, SLIM_LOCKED, std::memory_order_acquire, std::memory_order_relaxed))
            return true;
        return futex::enter_wait_on_address_lock_until(
            task_obj,
            &state,
            &slim_check_callback,
            &slim_lock_callback,
            es,
            timer_state,
            time_point,
            nullptr,
            {0},
            &slim_rollback_callback
        ) != futex::enter_result::parked;
    }
}
