// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <fast_task/internal/contract.hpp>
#include <fast_task/internal/futex.hpp>
#include <fast_task/internal/task_object.hpp>
#include <fast_task/task.hpp>
#include <tasks/core/execution/task_access.hpp>
#include <tasks/core/runtime/debug_objects.hpp>
#include <tasks/core/runtime/thread_identity.hpp>
#include <tasks/util/log.hpp>

#include <cassert>

namespace fast_task {
    constexpr size_t UNLOCKED = 0;
    constexpr size_t OWNER_MASK = ~native_thread_data;
    constexpr size_t HAS_WAITER = native_thread_data;

    namespace {
        bool mutex_enter_check_callback(void* addr, void*) {
            auto& state = *reinterpret_cast<std::atomic_size_t*>(addr);
            size_t cur = state.load(std::memory_order_relaxed);
            while (true) {
                if ((cur & OWNER_MASK) == UNLOCKED)
                    return true;
                if (state.compare_exchange_weak(cur, cur | HAS_WAITER, std::memory_order_release, std::memory_order_relaxed))
                    return false;
            }
        }

        bool mutex_enter_lock_callback(void* addr, const task& t, futex::node_data) {
            auto& state = *reinterpret_cast<std::atomic_size_t*>(addr);
            size_t self_id = t.get_id();
            size_t expected = state.load(std::memory_order_relaxed);
            while ((expected & OWNER_MASK) == UNLOCKED) {
                if (state.compare_exchange_weak(expected, self_id | (expected & HAS_WAITER), std::memory_order_acquire, std::memory_order_relaxed))
                    return true;
            }
            return false;
        }

        void mutex_enter_rollback_callback(void* addr, size_t task_id, futex::node_data) noexcept {
            auto& state = *reinterpret_cast<std::atomic_size_t*>(addr);
            size_t cached = state.load(std::memory_order_relaxed);
            if ((cached & OWNER_MASK) != task_id)
                return;
            if (cached == task_id) {
                size_t expected = task_id;
                if (state.compare_exchange_strong(expected, UNLOCKED, std::memory_order_release, std::memory_order_relaxed))
                    return;
            }
            futex::wake_on_address(
                &state,
                [](void* a, size_t, bool has_remaining) {
                    reinterpret_cast<std::atomic_size_t*>(a)->store(has_remaining ? HAS_WAITER : UNLOCKED, std::memory_order_release);
                },
                [](void* a) {
                    reinterpret_cast<std::atomic_size_t*>(a)->fetch_and(OWNER_MASK, std::memory_order_release);
                }
            );
        }
    }

    void mutex::transfer_ownership(size_t to_owner) {
        if (!is_own())
            return;
        size_t expected = state.load(std::memory_order_relaxed);
        while (true) {
            if (state.compare_exchange_strong(expected, to_owner | (expected & HAS_WAITER), std::memory_order_acq_rel, std::memory_order_relaxed))
                return;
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
#if FT_HARDENING_LEVEL >= FT_HARDENING_FAST
    #if FT_HARDENING_LEVEL >= FT_HARDENING_DEBUG
        if (futex::has_waiters(&state)) {
    #else
        if ((state.load(std::memory_order_relaxed) & HAS_WAITER) != 0 && futex::has_waiters(&state)) {
    #endif
            fast_task::detail::log_emit(fast_task::log_level::error, "sync", "fast_task::mutex destroyed while waited");
            assert(false && "Tried to destroy waited mutex");
            std::terminate();
        }
        if (is_locked()) {
            fast_task::detail::log_emit(fast_task::log_level::error, "sync", "fast_task::mutex destroyed while locked");
            assert(false && "Tried to destroy locked mutex");
        }
#endif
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
            futex::wait_on_address(&state, [](void* addr, void*) {
                auto& state = *reinterpret_cast<std::atomic_size_t*>(addr);
                size_t cur = state.load(std::memory_order_relaxed);
                while (true) {
                    if ((cur & OWNER_MASK) == UNLOCKED)
                        return true;
                    if (state.compare_exchange_weak(cur, cur | HAS_WAITER, std::memory_order_release, std::memory_order_relaxed))
                        return false;
                }
            });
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
            if (!futex::wait_on_address_until(
                    &state,
                    [](void* addr, void*) {
                        auto& state = *reinterpret_cast<std::atomic_size_t*>(addr);
                        size_t cur = state.load(std::memory_order_relaxed);
                        while (true) {
                            if ((cur & OWNER_MASK) == UNLOCKED)
                                return true;
                            if (state.compare_exchange_weak(cur, cur | HAS_WAITER, std::memory_order_release, std::memory_order_relaxed))
                                return false;
                        }
                    },
                    time_point
                ))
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

        futex::wake_on_address(
            &state,
            [](void* addr, size_t, bool has_remaining) {
                reinterpret_cast<std::atomic_size_t*>(addr)->store(has_remaining ? HAS_WAITER : UNLOCKED, std::memory_order_release);
            },
            [](void* addr) {
                reinterpret_cast<std::atomic_size_t*>(addr)->fetch_and(OWNER_MASK, std::memory_order_release);
            }
        );
    }

    bool mutex::is_locked() {
        return (state.load(std::memory_order_relaxed) & OWNER_MASK) != UNLOCKED;
    }

    bool mutex::is_own() {
        return (state.load(std::memory_order_relaxed) & OWNER_MASK) == this_task::get_id();
    }

    void mutex::lifecycle_lock(task&& lock_task) {
        {
            const auto& ld = get_data(lock_task);
            const uint64_t cur = ld.control.load(std::memory_order_acquire);
            const auto st = task_object::extract_status(cur);
            if (st == task_object::status_e::running ||
                st == task_object::status_e::ended ||
                st == task_object::status_e::cancelling)
                throw std::runtime_error("Task is running or completed and cannot be registered");
            if (st == task_object::status_e::scheduled)
                throw std::runtime_error("Task is already in the scheduler queue");
            if (!ld.vtable || !ld.vtable->on_start)
                throw std::logic_error("mutex::lifecycle_lock requires the on_start callback to be set");
        }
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
        );
    }

    bool mutex::enter_wait_until(const task& task, enter_state& es, fast_task::time_point time_point) {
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
            time_point,
            nullptr,
            {0},
            &mutex_enter_rollback_callback
        );
    }

    namespace {
        constexpr uint8_t SLIM_UNLOCKED = 0;
        constexpr uint8_t SLIM_LOCKED = 1;
        constexpr uint8_t SLIM_CONTENDED = 2;

        bool slim_check_callback(void* addr, void*) noexcept {
            auto& st = *reinterpret_cast<std::atomic<uint8_t>*>(addr);
            uint8_t cur = st.load(std::memory_order_relaxed);
            while (true) {
                if (cur == SLIM_UNLOCKED)
                    return true;
                if (cur == SLIM_CONTENDED ||
                    st.compare_exchange_weak(cur, SLIM_CONTENDED, std::memory_order_release, std::memory_order_relaxed))
                    return false;
            }
        }

        bool slim_lock_callback(void* addr, const task&, futex::node_data) noexcept {
            return reinterpret_cast<std::atomic<uint8_t>*>(addr)->exchange(SLIM_CONTENDED, std::memory_order_acquire) == SLIM_UNLOCKED;
        }

        void slim_rollback_callback(void* addr, size_t, futex::node_data) noexcept {
            auto& st = *reinterpret_cast<std::atomic<uint8_t>*>(addr);
            if (st.exchange(SLIM_UNLOCKED, std::memory_order_release) == SLIM_CONTENDED)
                futex::wake_on_address(addr, 1);
        }
    } // namespace

    slim_mutex::~slim_mutex() {
#if FT_HARDENING_LEVEL >= FT_HARDENING_FAST
    #if FT_HARDENING_LEVEL >= FT_HARDENING_DEBUG
        if (futex::has_waiters(&state)) {
    #else
        if (state.load(std::memory_order_relaxed) == SLIM_CONTENDED && futex::has_waiters(&state)) {
    #endif
            fast_task::detail::log_emit(fast_task::log_level::error, "sync", "fast_task::slim_mutex destroyed while waited");
            assert(false && "Tried to destroy waited slim_mutex");
            std::terminate();
        }
        if (is_locked()) {
            fast_task::detail::log_emit(fast_task::log_level::error, "sync", "fast_task::slim_mutex destroyed while locked");
            assert(false && "Tried to destroy locked slim_mutex");
        }
#endif
    }

    void slim_mutex::lock() {
        uint8_t expected = SLIM_UNLOCKED;
        if (state.compare_exchange_strong(expected, SLIM_LOCKED, std::memory_order_acquire, std::memory_order_relaxed))
            return;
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
        );
    }

    bool slim_mutex::enter_wait_until(const task& task_obj, enter_state& es, fast_task::time_point time_point) {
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
            time_point,
            nullptr,
            {0},
            &slim_rollback_callback
        );
    }
}
