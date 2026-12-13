// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_INTERNAL_FUTEX
#define FAST_TASK_INCLUDE_INTERNAL_FUTEX

#include "../task/task.hpp"
#include <chrono>
#include <cstdint>

//in all callbacks the address they accept is atomically safe to read and modify, except in `is_unlocked_callback` callback
//also in all callbacks any heavy or async operations are not permited
//in `is_unlocked_callback` callback the `mark_request` means if the address is safe to modify, its used to safely check the state in `lock_address` to do early wakeup for race, on mark_request the address is atomically safe, if returns true the waiter is awoken, on false - not
namespace fast_task::futex {
    struct node_data {
        uint8_t data : 6;
    };

    struct waiter_info {
        size_t task_id;
        node_data key;
        bool is_native;
    };

    void FT_API wait_on_address(void* address, bool (*check_callback)(void* address, void* user_data), void* user_data = nullptr, node_data key = {0});
    bool FT_API wait_on_address_until(void* address, bool (*check_callback)(void* address, void* user_data), fast_task::time_point time_point, void* user_data = nullptr, node_data key = {0});

    void FT_API unlock_and_wait(
        void* address,
        void (*mark_up_callback)(void* address),
        bool (*check_callback)(void* address, void* user_data),
        void* lock_address,
        bool (*make_unlock_callback)(void* lock_address, bool more_waiters_present),
        bool (*is_unlocked_callback)(void* lock_address, bool mark_request),
        void* user_data = nullptr,
        node_data key = {0}
    );
    bool FT_API unlock_and_wait_until(
        void* address,
        void (*mark_up_callback)(void* address),
        bool (*check_callback)(void* address, void* user_data),
        void* lock_address,
        bool (*make_unlock_callback)(void* lock_address, bool more_waiters_present),
        bool (*is_unlocked_callback)(void* lock_address, bool mark_request),
        fast_task::time_point time_point,
        void* user_data = nullptr,
        node_data key = {0}
    );


    //wake_count is effective only for unlock_and_wait/unlock_and_wait_until/enter_unlock_and_wait/enter_unlock_and_wait_until waiters, if on address there other waiters, they ignore the wake_count
    size_t FT_API wake_and_requeue_on_address(void* address, size_t process_count = SIZE_MAX, size_t wake_count = 1);
    size_t FT_API wake_and_requeue_on_address(void* address, void (*pre_release)(void* address, size_t to_process, bool has_remaining), size_t process_count = SIZE_MAX, size_t wake_count = 1);
    size_t FT_API wake_and_requeue_on_address(void* address, void (*pre_release)(void* address, size_t to_process, bool has_remaining), void (*clear_waiter)(void* address), size_t process_count = SIZE_MAX, size_t wake_count = 1);

    //Extracts waiters from `address` in FIFO order, invoking `select_callback` for each candidate.
    //select_callback(address, node_data, first) returns true to include the waiter and continue, or
    //false to skip it (leaving it queued). `first` is true for the first candidate examined.
    //All extracted waiters are woken.
    size_t FT_API wake_and_requeue_on_address_select(void* address, void (*pre_release)(void* address, size_t to_process, bool has_remaining), bool (*select_callback)(void* address, node_data data, bool first), size_t process_count = SIZE_MAX, size_t wake_count = 1);


    size_t FT_API wait_items_on(void* address);
    bool FT_API more_wait_items_on(void* address, size_t count);
    size_t FT_API wait_items_on(void* address, void (*callback)(void* address, void* data, size_t result), void* data);
    bool FT_API more_wait_items_on(void* address, size_t count, void (*callback)(void* address, void* data, bool result), void* data);
    bool FT_API has_waiters(void* address);
    bool FT_API has_waiters(void* address, void (*callback)(void* address, void* data, bool result), void* data);

    size_t FT_API wait_items_on(void* address, node_data key);
    bool FT_API more_wait_items_on(void* address, size_t count, node_data key);
    size_t FT_API wait_items_on(void* address, void (*callback)(void* address, void* data, size_t result), void* data, node_data key);
    bool FT_API more_wait_items_on(void* address, size_t count, void (*callback)(void* address, void* data, bool result), void* data, node_data key);
    bool FT_API has_waiters(void* address, node_data key);
    bool FT_API has_waiters(void* address, void (*callback)(void* address, void* data, bool result), void* data, node_data key);

    size_t FT_API iterate_waiters(void* address, void (*callback)(void* address, void* data, const waiter_info& info), void* data);
    size_t FT_API iterate_waiters(void* address, void (*callback)(void* address, void* data, const waiter_info& info), void* data, node_data key);

    inline size_t FT_API wake_on_address(void* address, void (*pre_release)(void* address, size_t to_process, bool has_remaining), size_t count = 1) {
        return wake_and_requeue_on_address(address, pre_release, count, SIZE_MAX);
    }

    inline size_t FT_API wake_on_address(void* address, void (*pre_release)(void* address, size_t to_process, bool has_remaining), void (*clear_waiter)(void* address), size_t count = 1) {
        return wake_and_requeue_on_address(address, pre_release, clear_waiter, count, SIZE_MAX);
    }

    inline size_t FT_API wake_on_address_select(void* address, void (*pre_release)(void* address, size_t to_process, bool has_remaining), bool (*select_callback)(void* address, node_data data, bool first), size_t count = 1) {
        return wake_and_requeue_on_address_select(address, pre_release, select_callback, count, SIZE_MAX);
    }

    inline size_t FT_API wake_on_address(void* address, size_t count = 1) {
        return wake_and_requeue_on_address(address, count, SIZE_MAX);
    }

    bool FT_API enter_wait_on_address(const task& task_obj, void* address, bool (*check_callback)(void* address, void* user_data), enter_state& state, void* user_data = nullptr, node_data key = {0});
    bool FT_API enter_wait_on_address_until(
        const task& task_obj,
        void* address,
        bool (*check_callback)(void* address, void* user_data),
        enter_state& state,
        fast_task::time_point time_point,
        void* user_data = nullptr,
        node_data key = {0}
    );
    bool FT_API enter_unlock_and_wait(
        const task& task_obj,
        void* address,
        void (*mark_up_callback)(void* address),
        bool (*check_callback)(void* address, void* user_data),
        void* lock_address,
        bool (*make_unlock_callback)(void* lock_address, bool more_waiters_present),
        bool (*is_unlocked_callback)(void* lock_address, bool mark_request),
        enter_state& state,
        void* user_data = nullptr,
        node_data key = {0}
    );
    bool FT_API enter_unlock_and_wait_until(
        const task& task_obj,
        void* address,
        void (*mark_up_callback)(void* address),
        bool (*check_callback)(void* address, void* user_data),
        void* lock_address,
        bool (*make_unlock_callback)(void* lock_address, bool more_waiters_present),
        bool (*is_unlocked_callback)(void* lock_address, bool mark_request),
        enter_state& state,
        fast_task::time_point time_point,
        void* user_data = nullptr,
        node_data key = {0}
    );

    bool FT_API enter_wait_on_address_lock(
        const task& task_obj,
        void* address,
        bool (*check_callback)(void* address, void* user_data),
        bool (*lock_callback)(void* address, const task& task_obj, node_data),
        enter_state& state,
        void* user_data = nullptr,
        node_data key = {0},
        void (*rollback_callback)(void* address, size_t task_id, node_data) noexcept = nullptr
    );
    bool FT_API enter_wait_on_address_lock_until(
        const task& task_obj,
        void* address,
        bool (*check_callback)(void* address, void* user_data),
        bool (*lock_callback)(void* address, const task& task_obj, node_data),
        enter_state& state,
        fast_task::time_point time_point,
        void* user_data = nullptr,
        node_data key = {0},
        void (*rollback_callback)(void* address, size_t task_id, node_data) noexcept = nullptr
    );
}

#endif /* FAST_TASK_INCLUDE_INTERNAL_FUTEX */
