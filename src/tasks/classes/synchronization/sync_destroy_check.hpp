// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_TASKS_CLASSES_SYNCHRONIZATION_SYNC_DESTROY_CHECK
#define SRC_TASKS_CLASSES_SYNCHRONIZATION_SYNC_DESTROY_CHECK

#include <fast_task/internal/contract.hpp>
#include <fast_task/internal/futex.hpp>
#include <fast_task/internal/task_object.hpp>
#include <tasks/core/execution/task_access.hpp>
#include <tasks/util/log.hpp>

#include <cassert>
#include <cstdlib>
#include <stdexcept>

namespace fast_task::sync_detail {
    inline void validate_lifecycle_task(const task& lock_task, const char* on_start_msg) {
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
            throw std::logic_error(on_start_msg);
    }

    template <class AtomicT>
    inline void check_destroyed_waited(AtomicT& state, bool hint_has_waiters, const char* log_msg, const char* assert_msg) noexcept {
#if FT_HARDENING_LEVEL >= FT_HARDENING_FAST
    #if FT_HARDENING_LEVEL >= FT_HARDENING_DEBUG
        (void)hint_has_waiters;
        if (futex::has_waiters(&state)) {
    #else
        if (hint_has_waiters && futex::has_waiters(&state)) {
    #endif
            fast_task::detail::log_emit(fast_task::log_level::error, "sync", log_msg);
            (void)assert_msg;
            assert(false && "sync primitive destroyed while waited");
            std::terminate();
        }
#else
        (void)state;
        (void)hint_has_waiters;
        (void)log_msg;
        (void)assert_msg;
#endif
    }

    inline void check_destroyed_locked(bool is_locked, const char* log_msg, const char* assert_msg) noexcept {
#if FT_HARDENING_LEVEL >= FT_HARDENING_FAST
        if (is_locked) {
            fast_task::detail::log_emit(fast_task::log_level::error, "sync", log_msg);
            (void)assert_msg;
            assert(false && "sync primitive destroyed while locked");
        }
#else
        (void)is_locked;
        (void)log_msg;
        (void)assert_msg;
#endif
    }
}

#endif /* SRC_TASKS_CLASSES_SYNCHRONIZATION_SYNC_DESTROY_CHECK */
