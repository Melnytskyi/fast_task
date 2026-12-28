// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <cassert>
#include <fast_task/internal/contract.hpp>
#include <fast_task/internal/futex.hpp>
#include <fast_task/task.hpp>
#include <tasks/core/execution/task_access.hpp>
#include <tasks/core/runtime/debug_objects.hpp>
#include <tasks/core/runtime/thread_identity.hpp>
#include <tasks/util/log.hpp>

namespace fast_task {
    constexpr size_t LIM_COUNT_MASK = ~native_thread_data;
    constexpr size_t LIM_HAS_WAITER = native_thread_data;

    namespace {
        void limiter_release_waiter_bit(void* address, size_t, bool has_remaining) {
            auto& state = *reinterpret_cast<std::atomic_size_t*>(address);
            if (has_remaining)
                state.fetch_or(LIM_HAS_WAITER, std::memory_order_release);
            else
                state.fetch_and(LIM_COUNT_MASK, std::memory_order_release);
        }

        size_t limiter_wake_some(std::atomic_size_t& state, size_t count) {
            if (count == 0)
                return 0;
            return futex::wake_on_address(&state, limiter_release_waiter_bit, count);
        }

        bool lim_enter_check_callback(void* addr, void*) {
            auto& state = *reinterpret_cast<std::atomic_size_t*>(addr);
            size_t cur = state.load(std::memory_order_relaxed);
            while (true) {
                if ((cur & LIM_COUNT_MASK) > 0)
                    return true;
                if (state.compare_exchange_weak(cur, cur | LIM_HAS_WAITER, std::memory_order_release, std::memory_order_relaxed))
                    return false;
            }
        }
    }

    ptrdiff_t limiter::state_to_limiter_offset(const limiter* self) noexcept {
        static ptrdiff_t offset = reinterpret_cast<const char*>(&self->values.state) - reinterpret_cast<const char*>(self);
        return offset;
    }

    limiter* limiter::from_state_addr(void* addr) noexcept {
        return reinterpret_cast<limiter*>(reinterpret_cast<char*>(addr) - state_to_limiter_offset());
    }

    limiter::limiter() : values{.lock_check = {}, .lock_check_lock = {}, .state = 1, .max_threshold = 1} {
        (void)state_to_limiter_offset(this);
        FT_DEBUG_ONLY(register_object(this));
    }

    limiter::~limiter() {
        FT_DEBUG_ONLY(unregister_object(this));
#if FT_HARDENING_LEVEL >= FT_HARDENING_FAST
    #if FT_HARDENING_LEVEL >= FT_HARDENING_DEBUG
        if (futex::has_waiters(&values.state)) {
    #else
        if ((values.state.load(std::memory_order_relaxed) & LIM_HAS_WAITER) != 0 && futex::has_waiters(&values.state)) {
    #endif
            fast_task::detail::log_emit(fast_task::log_level::error, "sync", "fast_task::limiter destroyed while waited");
            assert(false && "Tried to destroy waited limiter");
            std::terminate();
        }
        bool has_holders = false;
        {
            fast_task::lock_guard guard(values.lock_check_lock);
            has_holders = values.lock_check.count > 0;
        }
        if (has_holders || (values.state.load(std::memory_order_relaxed) & LIM_COUNT_MASK) < values.max_threshold.load(std::memory_order_relaxed)) {
            fast_task::detail::log_emit(fast_task::log_level::error, "sync", "fast_task::limiter destroyed while locked");
            assert(false && "Tried to destroy locked limiter");
        }
#endif
    }

    void limiter::check_deadlock(size_t lock_id) {
        bool is_reentrant = false;
        std::exception_ptr push_ex;
        {
            fast_task::lock_guard guard(values.lock_check_lock);
            if (values.lock_check.find(lock_id) != holder_set::npos) {
                is_reentrant = true;
            } else {
                try {
                    values.lock_check.push(lock_id);
                } catch (...) {
                    push_ex = std::current_exception();
                }
            }
        }
        if (is_reentrant) {
            unchecked_unlock();
            throw std::logic_error("Dead lock. task try lock already locked task limiter");
        }
        if (push_ex) {
            unchecked_unlock();
            std::rethrow_exception(push_ex);
        }
    }

    void limiter::set_max_threshold(size_t val) {
        if (val < 1)
            val = 1;
        size_t old_max = values.max_threshold.load(std::memory_order_relaxed);
        if (old_max == val)
            return;
        values.max_threshold.store(val, std::memory_order_release);

        if (val > old_max) {
            if (val > holder_set::inline_capacity && val <= 65536) {
                fast_task::lock_guard guard(values.lock_check_lock);
                const size_t needed_spill = val - holder_set::inline_capacity;
                if (values.lock_check.spilled.capacity() < needed_spill)
                    values.lock_check.spilled.reserve(needed_spill);
            }
            size_t added = val - old_max;
            size_t expected = values.state.load(std::memory_order_relaxed);
            while (true) {
                size_t cur_count = expected & LIM_COUNT_MASK;
                size_t new_count = cur_count + added;
                if (new_count > val)
                    new_count = val;
                if (values.state.compare_exchange_weak(expected, (expected & LIM_HAS_WAITER) | new_count, std::memory_order_release, std::memory_order_relaxed))
                    break;
            }
            if ((expected & LIM_HAS_WAITER) == 0)
                return;
            size_t waiters = futex::wait_items_on(&values.state);
            limiter_wake_some(values.state, std::min(added, waiters));
        } else {
            size_t remove = old_max - val;
            size_t expected = values.state.load(std::memory_order_relaxed);
            while (true) {
                size_t cur_count = expected & LIM_COUNT_MASK;
                size_t new_count = cur_count > remove ? cur_count - remove : 0;
                if (values.state.compare_exchange_weak(expected, (expected & LIM_HAS_WAITER) | new_count, std::memory_order_release, std::memory_order_relaxed))
                    break;
            }
        }
    }

    void limiter::lock() {
        interrupt_unsafe_region region;
        const size_t self_id = this_task::get_id();
        bool deadlock_checked = false;
        size_t expected = values.state.load(std::memory_order_relaxed);
        while (true) {
            while ((expected & LIM_COUNT_MASK) > 0) {
                if (values.state.compare_exchange_weak(expected, expected - 1, std::memory_order_acquire, std::memory_order_relaxed)) {
                    check_deadlock(self_id);
                    return;
                }
            }
            if (!deadlock_checked) {
                deadlock_checked = true;
                fast_task::lock_guard guard(values.lock_check_lock);
                if (values.lock_check.find(self_id) != holder_set::npos)
                    throw std::logic_error("Dead lock. task try lock already locked task limiter");
            }
            futex::wait_on_address(&values.state, [](void* addr, void*) {
                auto& state = *reinterpret_cast<std::atomic_size_t*>(addr);
                size_t cur = state.load(std::memory_order_relaxed);
                while (true) {
                    if ((cur & LIM_COUNT_MASK) > 0)
                        return true;
                    if (state.compare_exchange_weak(cur, cur | LIM_HAS_WAITER, std::memory_order_release, std::memory_order_relaxed))
                        return false;
                }
            });
            expected = values.state.load(std::memory_order_relaxed);
        }
    }

    bool limiter::try_lock() {
        interrupt_unsafe_region region;
        const size_t self_id = this_task::get_id();
        size_t expected = values.state.load(std::memory_order_relaxed);
        while ((expected & LIM_COUNT_MASK) > 0) {
            if (values.state.compare_exchange_weak(expected, expected - 1, std::memory_order_acquire, std::memory_order_relaxed)) {
                bool is_reentrant = false;
                std::exception_ptr push_ex;
                {
                    fast_task::lock_guard guard(values.lock_check_lock);
                    if (values.lock_check.find(self_id) != holder_set::npos) {
                        is_reentrant = true;
                    } else {
                        try {
                            values.lock_check.push(self_id);
                        } catch (...) {
                            push_ex = std::current_exception();
                        }
                    }
                }
                if (is_reentrant) {
                    unchecked_unlock();
                    return false;
                }
                if (push_ex) {
                    unchecked_unlock();
                    std::rethrow_exception(push_ex);
                }
                return true;
            }
        }
        return false;
    }

    bool limiter::try_lock_until(fast_task::time_point time_point) {
        interrupt_unsafe_region region;
        const size_t self_id = this_task::get_id();
        bool deadlock_checked = false;
        size_t expected = values.state.load(std::memory_order_relaxed);
        while (true) {
            while ((expected & LIM_COUNT_MASK) > 0) {
                if (values.state.compare_exchange_weak(expected, expected - 1, std::memory_order_acquire, std::memory_order_relaxed)) {
                    bool is_reentrant = false;
                    std::exception_ptr push_ex;
                    {
                        fast_task::lock_guard guard(values.lock_check_lock);
                        if (values.lock_check.find(self_id) != holder_set::npos) {
                            is_reentrant = true;
                        } else {
                            try {
                                values.lock_check.push(self_id);
                            } catch (...) {
                                push_ex = std::current_exception();
                            }
                        }
                    }
                    if (is_reentrant) {
                        unchecked_unlock();
                        return false;
                    }
                    if (push_ex) {
                        unchecked_unlock();
                        std::rethrow_exception(push_ex);
                    }
                    return true;
                }
            }
            if (!deadlock_checked) {
                deadlock_checked = true;
                fast_task::lock_guard guard(values.lock_check_lock);
                if (values.lock_check.find(self_id) != holder_set::npos)
                    return false;
            }
            if (!futex::wait_on_address_until(&values.state, [](void* addr, void*) {
                    auto& state = *reinterpret_cast<std::atomic_size_t*>(addr);
                    size_t cur = state.load(std::memory_order_relaxed);
                    while (true) {
                        if ((cur & LIM_COUNT_MASK) > 0)
                            return true;
                        if (state.compare_exchange_weak(cur, cur | LIM_HAS_WAITER, std::memory_order_release, std::memory_order_relaxed))
                            return false;
                    } }, time_point))
                return false;
            expected = values.state.load(std::memory_order_relaxed);
        }
    }

    void limiter::unlock() {
        size_t lock_id = this_task::get_id();
        {
            fast_task::lock_guard guard(values.lock_check_lock);
            size_t index = values.lock_check.find(lock_id);
            if (index == holder_set::npos)
                throw std::logic_error("Invalid unlock. task try unlock already unlocked task limiter");
            values.lock_check.erase(index);
        }
        unchecked_unlock();
    }

    void limiter::unchecked_unlock() {
        size_t max = values.max_threshold.load(std::memory_order_relaxed);
        size_t cached = values.state.load(std::memory_order_relaxed);
        while (true) {
            if ((cached & LIM_COUNT_MASK) >= max)
                return;
            if (values.state.compare_exchange_weak(cached, cached + 1, std::memory_order_release, std::memory_order_relaxed))
                break;
        }

        if ((cached & LIM_HAS_WAITER) == 0)
            return;

        limiter_wake_some(values.state, 1);
    }

    bool limiter::is_locked() {
        return (values.state.load(std::memory_order_relaxed) & LIM_COUNT_MASK) == 0;
    }

    void limiter::rollback_unlock(void* addr, size_t task_id) noexcept {
        limiter* lim = limiter::from_state_addr(addr);
        bool erased = false;
        {
            fast_task::lock_guard guard(lim->values.lock_check_lock);
            size_t index = lim->values.lock_check.find(task_id);
            if (index != holder_set::npos) {
                lim->values.lock_check.erase(index);
                erased = true;
            }
        }
        if (erased)
            lim->unchecked_unlock();
    }

    bool limiter::enter_wait(const task& task, enter_state& state) {
        interrupt_unsafe_region region;
        {
            const size_t self_id = task.get_id();
            fast_task::lock_guard guard(values.lock_check_lock);
            if (values.lock_check.find(self_id) != holder_set::npos)
                throw std::logic_error("Dead lock. task try lock already locked task limiter");
            const size_t max_thresh = values.max_threshold.load(std::memory_order_relaxed);
            if (max_thresh > holder_set::inline_capacity && max_thresh <= 65536) {
                const size_t needed_spill = max_thresh - holder_set::inline_capacity;
                if (values.lock_check.spilled.capacity() < needed_spill)
                    values.lock_check.spilled.reserve(needed_spill);
            } else if (values.lock_check.count >= holder_set::inline_capacity) {
                const size_t needed_spill = values.lock_check.count - holder_set::inline_capacity + 16;
                if (values.lock_check.spilled.capacity() < needed_spill)
                    values.lock_check.spilled.reserve(needed_spill);
            }
        }
        auto lock_cb = [](void* addr, const fast_task::task& t, futex::node_data) -> bool {
            auto& st = *reinterpret_cast<std::atomic_size_t*>(addr);
            auto* lim = limiter::from_state_addr(addr);
            const size_t tid = t.get_id();
            size_t cur = st.load(std::memory_order_relaxed);
            while ((cur & LIM_COUNT_MASK) > 0) {
                if (st.compare_exchange_weak(cur, cur - 1, std::memory_order_acquire, std::memory_order_relaxed)) {
                    bool pushed = false;
                    {
                        fast_task::lock_guard guard(lim->values.lock_check_lock);
                        if (lim->values.lock_check.find(tid) == holder_set::npos) {
                            try {
                                lim->values.lock_check.push(tid);
                                pushed = true;
                            } catch (...) {
                                pushed = false;
                            }
                        }
                    }
                    if (!pushed) {
                        const size_t max = lim->values.max_threshold.load(std::memory_order_relaxed);
                        size_t c = st.load(std::memory_order_relaxed);
                        while ((c & LIM_COUNT_MASK) < max) {
                            if (st.compare_exchange_weak(c, c + 1, std::memory_order_release, std::memory_order_relaxed))
                                break;
                        }
                        return false;
                    }
                    return true;
                }
            }
            return false;
        };

        size_t expected = values.state.load(std::memory_order_relaxed);
        while ((expected & LIM_COUNT_MASK) > 0) {
            if (values.state.compare_exchange_weak(expected, expected - 1, std::memory_order_acquire, std::memory_order_relaxed)) {
                check_deadlock(task.get_id());
                return true;
            }
        }
        return futex::enter_wait_on_address_lock(
            task,
            &values.state,
            &lim_enter_check_callback,
            lock_cb,
            state,
            nullptr,
            {0},
            [](void* addr, size_t tid, futex::node_data) noexcept { limiter::rollback_unlock(addr, tid); }
        );
    }

    bool limiter::enter_wait_until(const task& task, enter_state& state, fast_task::time_point time_point) {
        interrupt_unsafe_region region;
        get_data(task).set_time_end(false);
        {
            const size_t self_id = task.get_id();
            fast_task::lock_guard guard(values.lock_check_lock);
            if (values.lock_check.find(self_id) != holder_set::npos)
                throw std::logic_error("Dead lock. task try lock already locked task limiter");
            const size_t max_thresh = values.max_threshold.load(std::memory_order_relaxed);
            if (max_thresh > holder_set::inline_capacity && max_thresh <= 65536) {
                const size_t needed_spill = max_thresh - holder_set::inline_capacity;
                if (values.lock_check.spilled.capacity() < needed_spill)
                    values.lock_check.spilled.reserve(needed_spill);
            } else if (values.lock_check.count >= holder_set::inline_capacity) {
                const size_t needed_spill = values.lock_check.count - holder_set::inline_capacity + 16;
                if (values.lock_check.spilled.capacity() < needed_spill)
                    values.lock_check.spilled.reserve(needed_spill);
            }
        }
        auto lock_cb = [](void* addr, const fast_task::task& t, futex::node_data) -> bool {
            auto& st = *reinterpret_cast<std::atomic_size_t*>(addr);
            auto* lim = limiter::from_state_addr(addr);
            const size_t tid = t.get_id();
            size_t cur = st.load(std::memory_order_relaxed);
            while ((cur & LIM_COUNT_MASK) > 0) {
                if (st.compare_exchange_weak(cur, cur - 1, std::memory_order_acquire, std::memory_order_relaxed)) {
                    bool pushed = false;
                    {
                        fast_task::lock_guard guard(lim->values.lock_check_lock);
                        if (lim->values.lock_check.find(tid) == holder_set::npos) {
                            try {
                                lim->values.lock_check.push(tid);
                                pushed = true;
                            } catch (...) {
                                pushed = false;
                            }
                        }
                    }
                    if (!pushed) {
                        const size_t max = lim->values.max_threshold.load(std::memory_order_relaxed);
                        size_t c = st.load(std::memory_order_relaxed);
                        while ((c & LIM_COUNT_MASK) < max) {
                            if (st.compare_exchange_weak(c, c + 1, std::memory_order_release, std::memory_order_relaxed))
                                break;
                        }
                        return false;
                    }
                    return true;
                }
            }
            return false;
        };

        size_t expected = values.state.load(std::memory_order_relaxed);
        while ((expected & LIM_COUNT_MASK) > 0) {
            if (values.state.compare_exchange_weak(expected, expected - 1, std::memory_order_acquire, std::memory_order_relaxed)) {
                check_deadlock(task.get_id());
                return true;
            }
        }
        return futex::enter_wait_on_address_lock_until(
            task,
            &values.state,
            &lim_enter_check_callback,
            lock_cb,
            state,
            time_point,
            nullptr,
            {0},
            [](void* addr, size_t tid, futex::node_data) noexcept { limiter::rollback_unlock(addr, tid); }
        );
    }
}
