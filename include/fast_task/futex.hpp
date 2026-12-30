// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_FUTEX
#define FAST_TASK_INCLUDE_FUTEX

#include "task/task.hpp"
#include <cstddef>
#include <cstdint>

// Address-hashed userspace ParkingLot futex supporting OS threads, stackful tasks,
// and stackless C++20 coroutines in the same per-address wait queue.
//
// Callback contracts:
// - All callbacks MUST be `noexcept`, short, and non-blocking.
// - All callbacks EXCEPT `is_unlocked_callback` (when `mark_request == false`) and
//   `rollback_callback` run while the bucket spinlock for `address` is held. They
//   MUST NOT call any `fast_task::futex::*` function (bucket hash collisions can
//   self-deadlock), and callers MUST NOT call `wake_*` while holding an external
//   spinlock that a `check_callback` acquires (AB-BA deadlock on bucket collision).
// - `rollback_callback` runs outside the bucket lock and may safely call `wake_*`.
// - `is_unlocked_callback` receives `mark_request == true` only when `lock_address`
//   is atomically protected under the lock bucket; when `mark_request == false` it
//   is only a lock-free early-wakeup probe.
//
// Avoiding use-after-free on stack-allocated / destructible primitives:
// - Pattern A (reusable locks like mutex): publish the unlock/state transition
//   INSIDE `pre_release` while still holding ownership so waiters cannot observe
//   the unlock and destroy `*address` before `pre_release` finishes.
// - Pattern B (one-shot / non-owned notifications like latch, event, once_flag,
//   oneshot, barrier): atomically publish completion AND clear the waiter bit
//   BEFORE waking, and call callback-free `wake_on_address(addr, count)` so
//   `address` is never dereferenced after completion becomes visible.
//
// Fairness & spurious wakeups:
// - Wait queues are FIFO per address. Waiters requeued from `unlock_and_wait` onto
//   `lock_address` are appended to the tail of `lock_address`'s queue.
// - `wait_on_address` / `wait_on_address_until` may wake spuriously (e.g., on
//   cancellation, timer races, or address reuse). Callers MUST re-check their
//   predicate in a loop.
//
// Choosing a stackless coroutine entry point:
// - Use `enter_wait_on_address_lock` when ownership can be claimed atomically
//   inside the bucket lock (e.g., mutex, semaphore, auto_reset_event).
// - Use `enter_wait_on_address` + `install_coro_resume_hook` when retry logic must
//   run outside the bucket lock or move payloads (e.g., channels).
namespace fast_task::futex {
    enum class check_result : uint8_t {
        park = 0,
        ready = 1
    };

    enum class enter_result : uint8_t {
        parked = 0,
        ready = 1,
        timed_out = 2
    };

    struct node_data {
        uint8_t data : 6 = 0;
    };

    struct waiter_info {
        size_t task_id = 0;
        node_data key{};
        bool is_native = false;
    };

    using check_callback = check_result (*)(void* address, void* user_data) noexcept;
    using pre_release_callback = void (*)(void* address, size_t to_process, bool has_remaining, void* user_data) noexcept;
    using clear_waiter_callback = void (*)(void* address, void* user_data) noexcept;
    using select_callback = bool (*)(void* address, node_data data, bool first, void* user_data) noexcept;
    using mark_up_callback = void (*)(void* address, void* user_data) noexcept;
    using make_unlock_callback = bool (*)(void* lock_address, bool more_waiters_present, void* user_data) noexcept;
    using is_unlocked_callback = bool (*)(void* lock_address, bool mark_request, void* user_data) noexcept;
    using lock_callback = bool (*)(void* address, const task& task_obj, node_data data, void* user_data) noexcept;
    using rollback_callback = void (*)(void* address, size_t task_id, node_data data, void* user_data) noexcept;
    using count_callback = void (*)(void* address, void* user_data, size_t result) noexcept;
    using bool_callback = void (*)(void* address, void* user_data, bool result) noexcept;
    using iterate_callback = void (*)(void* address, void* user_data, const waiter_info& info) noexcept;

    void FT_API wait_on_address(
        void* address,
        check_callback check_cb,
        void* user_data = nullptr,
        node_data key = {}
    );
    bool FT_API wait_on_address_until(
        void* address,
        check_callback check_cb,
        fast_task::time_point time_point,
        void* user_data = nullptr,
        node_data key = {}
    );

    void FT_API unlock_and_wait(
        void* address,
        mark_up_callback mark_up_cb,
        check_callback check_cb,
        void* lock_address,
        make_unlock_callback make_unlock_cb,
        is_unlocked_callback is_unlocked_cb,
        void* user_data = nullptr,
        node_data key = {}
    );
    bool FT_API unlock_and_wait_until(
        void* address,
        mark_up_callback mark_up_cb,
        check_callback check_cb,
        void* lock_address,
        make_unlock_callback make_unlock_cb,
        is_unlocked_callback is_unlocked_cb,
        fast_task::time_point time_point,
        void* user_data = nullptr,
        node_data key = {}
    );

    // Callback-free wake and requeue (Pattern B — never dereferences `address`).
    // `wake_count` applies only to unlock_and_wait/enter_unlock_and_wait waiters;
    // other waiter types always wake.
    size_t FT_API wake_and_requeue_on_address(
        void* address,
        size_t process_count = SIZE_MAX,
        size_t wake_count = 1
    );

    // Wake and requeue with optional `pre_release` and `clear_waiter` callbacks (Pattern A).
    // Both callbacks are null-checked; `pre_release` is also invoked when `process_count == 0`.
    size_t FT_API wake_and_requeue_on_address_with(
        void* address,
        pre_release_callback pre_release,
        clear_waiter_callback clear_waiter = nullptr,
        size_t process_count = SIZE_MAX,
        size_t wake_count = 1,
        void* user_data = nullptr
    );

    // Extracts waiters from `address` in FIFO order, invoking `select_cb` for each candidate.
    // `select_cb(address, node_data, first, user_data)` returns true to extract the waiter and
    // continue, or false to skip it (leaving it queued). `first` is true for the first candidate.
    size_t FT_API wake_and_requeue_on_address_select(
        void* address,
        pre_release_callback pre_release,
        select_callback select_cb,
        size_t process_count = SIZE_MAX,
        size_t wake_count = 1,
        void* user_data = nullptr
    );

    // Inline convenience wrappers (intentionally without FT_API).
    inline size_t wake_on_address(void* address, size_t count = 1) {
        return wake_and_requeue_on_address(address, count, SIZE_MAX);
    }

    inline size_t wake_on_address_with(
        void* address,
        pre_release_callback pre_release,
        size_t count = 1,
        void* user_data = nullptr
    ) {
        return wake_and_requeue_on_address_with(address, pre_release, nullptr, count, SIZE_MAX, user_data);
    }

    inline size_t wake_on_address_with(
        void* address,
        pre_release_callback pre_release,
        clear_waiter_callback clear_waiter,
        size_t count = 1,
        void* user_data = nullptr
    ) {
        return wake_and_requeue_on_address_with(address, pre_release, clear_waiter, count, SIZE_MAX, user_data);
    }

    inline size_t wake_on_address_select(
        void* address,
        pre_release_callback pre_release,
        select_callback select_cb,
        size_t count = 1,
        void* user_data = nullptr
    ) {
        return wake_and_requeue_on_address_select(address, pre_release, select_cb, count, SIZE_MAX, user_data);
    }

    // Query APIs (all callbacks run while holding the bucket lock for `address`).
    size_t FT_API wait_items_on(void* address);
    bool FT_API more_wait_items_on(void* address, size_t count);
    size_t FT_API wait_items_on(void* address, count_callback callback, void* user_data);
    bool FT_API more_wait_items_on(void* address, size_t count, bool_callback callback, void* user_data);
    bool FT_API has_waiters(void* address);
    bool FT_API has_waiters(void* address, bool_callback callback, void* user_data);

    size_t FT_API wait_items_on(void* address, node_data key);
    bool FT_API more_wait_items_on(void* address, size_t count, node_data key);
    size_t FT_API wait_items_on(void* address, count_callback callback, void* user_data, node_data key);
    bool FT_API more_wait_items_on(void* address, size_t count, bool_callback callback, void* user_data, node_data key);
    bool FT_API has_waiters(void* address, node_data key);
    bool FT_API has_waiters(void* address, bool_callback callback, void* user_data, node_data key);

    size_t FT_API iterate_waiters(void* address, iterate_callback callback, void* user_data);
    size_t FT_API iterate_waiters(void* address, iterate_callback callback, void* user_data, node_data key);

    // Stackless / foreign-coroutine entry APIs.
    enter_result FT_API enter_wait_on_address(
        const task& task_obj,
        void* address,
        check_callback check_cb,
        enter_state& state,
        void* user_data = nullptr,
        node_data key = {}
    );
    enter_result FT_API enter_wait_on_address_until(
        const task& task_obj,
        void* address,
        check_callback check_cb,
        enter_state& state,
        enter_state& timer_state,
        fast_task::time_point time_point,
        void* user_data = nullptr,
        node_data key = {}
    );
    enter_result FT_API enter_unlock_and_wait(
        const task& task_obj,
        void* address,
        mark_up_callback mark_up_cb,
        check_callback check_cb,
        void* lock_address,
        make_unlock_callback make_unlock_cb,
        is_unlocked_callback is_unlocked_cb,
        enter_state& state,
        void* user_data = nullptr,
        node_data key = {}
    );
    enter_result FT_API enter_unlock_and_wait_until(
        const task& task_obj,
        void* address,
        mark_up_callback mark_up_cb,
        check_callback check_cb,
        void* lock_address,
        make_unlock_callback make_unlock_cb,
        is_unlocked_callback is_unlocked_cb,
        enter_state& state,
        enter_state& timer_state,
        fast_task::time_point time_point,
        void* user_data = nullptr,
        node_data key = {}
    );
    enter_result FT_API enter_wait_on_address_lock(
        const task& task_obj,
        void* address,
        check_callback check_cb,
        lock_callback lock_cb,
        enter_state& state,
        void* user_data = nullptr,
        node_data key = {},
        rollback_callback rollback_cb = nullptr
    );
    enter_result FT_API enter_wait_on_address_lock_until(
        const task& task_obj,
        void* address,
        check_callback check_cb,
        lock_callback lock_cb,
        enter_state& state,
        enter_state& timer_state,
        fast_task::time_point time_point,
        void* user_data = nullptr,
        node_data key = {},
        rollback_callback rollback_cb = nullptr
    );
} // namespace fast_task::futex

#endif /* FAST_TASK_INCLUDE_FUTEX */
