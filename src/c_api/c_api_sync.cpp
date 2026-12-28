// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <c_api/c_api_internal.hpp>

using namespace fast_task::c_api_detail;

extern "C" {

/* Synchronization Primitives */
ft_mutex_t* ft_mutex_create(void) {
    try { return new ft_mutex{}; } catch (...) { (void)translate_exception(); return nullptr; }
}
void ft_mutex_destroy(ft_mutex_t* mtx) { delete mtx; }
ft_status_t ft_mutex_lock(ft_mutex_t* mtx) {
    if (!mtx) return FT_STATUS_INVALID_ARGUMENT;
    try { mtx->value.lock(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
bool ft_mutex_try_lock(ft_mutex_t* mtx) { return mtx && mtx->value.try_lock(); }
bool ft_mutex_try_lock_until(ft_mutex_t* mtx, ft_time_point_ns deadline) {
    return mtx && mtx->value.try_lock_until(ns_to_tp(deadline));
}
bool ft_mutex_try_lock_for(ft_mutex_t* mtx, int64_t duration_ns) {
    return ft_mutex_try_lock_until(mtx, ft_deadline_after_ns(duration_ns));
}
ft_status_t ft_mutex_unlock(ft_mutex_t* mtx) {
    if (!mtx) return FT_STATUS_INVALID_ARGUMENT;
    try { mtx->value.unlock(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
bool ft_mutex_is_locked(ft_mutex_t* mtx) { return mtx && mtx->value.is_locked(); }
bool ft_mutex_is_own(ft_mutex_t* mtx) { return mtx && mtx->value.is_own(); }
ft_status_t ft_mutex_lifecycle_lock(ft_mutex_t* mtx, const ft_task_t* task) {
    if (!mtx || !task) return FT_STATUS_INVALID_ARGUMENT;
    try { mtx->value.lifecycle_lock(fast_task::task(task->value)); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_mutex_enter_wait(ft_mutex_t* mtx, const ft_task_t* task, ft_enter_state_t* state, bool* out_acquired) {
    if (!mtx || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = mtx->value.enter_wait(task->value, *as_cpp_enter(state));
        if (out_acquired) *out_acquired = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_mutex_enter_wait_until(ft_mutex_t* mtx, const ft_task_t* task, ft_enter_state_t* state, ft_time_point_ns deadline, bool* out_acquired) {
    if (!mtx || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = mtx->value.enter_wait_until(task->value, *as_cpp_enter(state), ns_to_tp(deadline));
        if (out_acquired) *out_acquired = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}

ft_recursive_mutex_t* ft_recursive_mutex_create(void) {
    try { return new ft_recursive_mutex{}; } catch (...) { (void)translate_exception(); return nullptr; }
}
void ft_recursive_mutex_destroy(ft_recursive_mutex_t* mtx) { delete mtx; }
ft_status_t ft_recursive_mutex_lock(ft_recursive_mutex_t* mtx) {
    if (!mtx) return FT_STATUS_INVALID_ARGUMENT;
    try { mtx->value.lock(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
bool ft_recursive_mutex_try_lock(ft_recursive_mutex_t* mtx) { return mtx && mtx->value.try_lock(); }
bool ft_recursive_mutex_try_lock_until(ft_recursive_mutex_t* mtx, ft_time_point_ns deadline) {
    return mtx && mtx->value.try_lock_until(ns_to_tp(deadline));
}
bool ft_recursive_mutex_try_lock_for(ft_recursive_mutex_t* mtx, int64_t duration_ns) {
    return ft_recursive_mutex_try_lock_until(mtx, ft_deadline_after_ns(duration_ns));
}
ft_status_t ft_recursive_mutex_unlock(ft_recursive_mutex_t* mtx) {
    if (!mtx) return FT_STATUS_INVALID_ARGUMENT;
    try { mtx->value.unlock(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
bool ft_recursive_mutex_is_locked(ft_recursive_mutex_t* mtx) { return mtx && mtx->value.is_locked(); }
bool ft_recursive_mutex_is_own(ft_recursive_mutex_t* mtx) { return mtx && mtx->value.is_own(); }
ft_status_t ft_recursive_mutex_lifecycle_lock(ft_recursive_mutex_t* mtx, const ft_task_t* task) {
    if (!mtx || !task) return FT_STATUS_INVALID_ARGUMENT;
    try { mtx->value.lifecycle_lock(fast_task::task(task->value)); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_recursive_mutex_enter_wait(ft_recursive_mutex_t* mtx, const ft_task_t* task, ft_enter_state_t* state, bool* out_acquired) {
    if (!mtx || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = mtx->value.enter_wait(task->value, *as_cpp_enter(state));
        if (out_acquired) *out_acquired = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_recursive_mutex_enter_wait_until(ft_recursive_mutex_t* mtx, const ft_task_t* task, ft_enter_state_t* state, ft_time_point_ns deadline, bool* out_acquired) {
    if (!mtx || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = mtx->value.enter_wait_until(task->value, *as_cpp_enter(state), ns_to_tp(deadline));
        if (out_acquired) *out_acquired = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}

ft_rw_mutex_t* ft_rw_mutex_create(void) {
    try { return new ft_rw_mutex{}; } catch (...) { (void)translate_exception(); return nullptr; }
}
void ft_rw_mutex_destroy(ft_rw_mutex_t* mtx) { delete mtx; }
ft_status_t ft_rw_mutex_read_lock(ft_rw_mutex_t* mtx) {
    if (!mtx) return FT_STATUS_INVALID_ARGUMENT;
    try { mtx->value.read_lock(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
bool ft_rw_mutex_try_read_lock(ft_rw_mutex_t* mtx) { return mtx && mtx->value.try_read_lock(); }
bool ft_rw_mutex_try_read_lock_until(ft_rw_mutex_t* mtx, ft_time_point_ns deadline) {
    return mtx && mtx->value.try_read_lock_until(ns_to_tp(deadline));
}
bool ft_rw_mutex_try_read_lock_for(ft_rw_mutex_t* mtx, int64_t duration_ns) {
    return ft_rw_mutex_try_read_lock_until(mtx, ft_deadline_after_ns(duration_ns));
}
ft_status_t ft_rw_mutex_read_unlock(ft_rw_mutex_t* mtx) {
    if (!mtx) return FT_STATUS_INVALID_ARGUMENT;
    try { mtx->value.read_unlock(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_rw_mutex_write_lock(ft_rw_mutex_t* mtx) {
    if (!mtx) return FT_STATUS_INVALID_ARGUMENT;
    try { mtx->value.write_lock(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
bool ft_rw_mutex_try_write_lock(ft_rw_mutex_t* mtx) { return mtx && mtx->value.try_write_lock(); }
bool ft_rw_mutex_try_write_lock_until(ft_rw_mutex_t* mtx, ft_time_point_ns deadline) {
    return mtx && mtx->value.try_write_lock_until(ns_to_tp(deadline));
}
bool ft_rw_mutex_try_write_lock_for(ft_rw_mutex_t* mtx, int64_t duration_ns) {
    return ft_rw_mutex_try_write_lock_until(mtx, ft_deadline_after_ns(duration_ns));
}
ft_status_t ft_rw_mutex_write_unlock(ft_rw_mutex_t* mtx) {
    if (!mtx) return FT_STATUS_INVALID_ARGUMENT;
    try { mtx->value.write_unlock(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_rw_mutex_enter_read_wait(ft_rw_mutex_t* mtx, const ft_task_t* task, ft_enter_state_t* state, bool* out_acquired) {
    if (!mtx || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = mtx->value.enter_read_wait(task->value, *as_cpp_enter(state));
        if (out_acquired) *out_acquired = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_rw_mutex_enter_read_wait_until(ft_rw_mutex_t* mtx, const ft_task_t* task, ft_enter_state_t* state, ft_time_point_ns deadline, bool* out_acquired) {
    if (!mtx || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = mtx->value.enter_read_wait_until(task->value, *as_cpp_enter(state), ns_to_tp(deadline));
        if (out_acquired) *out_acquired = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_rw_mutex_enter_write_wait(ft_rw_mutex_t* mtx, const ft_task_t* task, ft_enter_state_t* state, bool* out_acquired) {
    if (!mtx || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = mtx->value.enter_write_wait(task->value, *as_cpp_enter(state));
        if (out_acquired) *out_acquired = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_rw_mutex_enter_write_wait_until(ft_rw_mutex_t* mtx, const ft_task_t* task, ft_enter_state_t* state, ft_time_point_ns deadline, bool* out_acquired) {
    if (!mtx || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = mtx->value.enter_write_wait_until(task->value, *as_cpp_enter(state), ns_to_tp(deadline));
        if (out_acquired) *out_acquired = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}

ft_condition_variable_t* ft_condition_variable_create(void) {
    try { return new ft_condition_variable{}; } catch (...) { (void)translate_exception(); return nullptr; }
}
void ft_condition_variable_destroy(ft_condition_variable_t* cv) { delete cv; }
void ft_condition_variable_notify_one(ft_condition_variable_t* cv) { if (cv) cv->value.notify_one(); }
void ft_condition_variable_notify_all(ft_condition_variable_t* cv) { if (cv) cv->value.notify_all(); }
bool ft_condition_variable_has_waiters(ft_condition_variable_t* cv) { return cv && cv->value.has_waiters(); }
ft_status_t ft_condition_variable_wait(ft_condition_variable_t* cv, ft_mutex_t* locked_mtx) {
    if (!cv || !locked_mtx) return FT_STATUS_INVALID_ARGUMENT;
    try {
        fast_task::unique_lock<fast_task::mutex> lk(locked_mtx->value, fast_task::adopt_lock);
        try {
            cv->value.wait(lk);
        } catch (...) {
            (void)lk.release();
            throw;
        }
        (void)lk.release();
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_condition_variable_wait_until(ft_condition_variable_t* cv, ft_mutex_t* locked_mtx, ft_time_point_ns deadline, bool* out_not_timed_out) {
    if (!cv || !locked_mtx) return FT_STATUS_INVALID_ARGUMENT;
    try {
        fast_task::unique_lock<fast_task::mutex> lk(locked_mtx->value, fast_task::adopt_lock);
        bool r = false;
        try {
            r = cv->value.wait_until(lk, ns_to_tp(deadline));
        } catch (...) {
            (void)lk.release();
            throw;
        }
        (void)lk.release();
        if (out_not_timed_out) *out_not_timed_out = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_condition_variable_wait_for(ft_condition_variable_t* cv, ft_mutex_t* locked_mtx, int64_t duration_ns, bool* out_not_timed_out) {
    return ft_condition_variable_wait_until(cv, locked_mtx, ft_deadline_after_ns(duration_ns), out_not_timed_out);
}
ft_status_t ft_condition_variable_enter_wait(ft_condition_variable_t* cv, ft_mutex_t* locked_mtx, const ft_task_t* task, ft_enter_state_t* state, bool* out_ready) {
    if (!cv || !locked_mtx || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = cv->value.enter_wait(locked_mtx->value, task->value, *as_cpp_enter(state));
        if (out_ready) *out_ready = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_condition_variable_enter_wait_until(ft_condition_variable_t* cv, ft_mutex_t* locked_mtx, const ft_task_t* task, ft_enter_state_t* state, ft_time_point_ns deadline, bool* out_ready) {
    if (!cv || !locked_mtx || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = cv->value.enter_wait_until(locked_mtx->value, task->value, *as_cpp_enter(state), ns_to_tp(deadline));
        if (out_ready) *out_ready = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}

ft_condition_variable_any_t* ft_condition_variable_any_create(void) {
    try { return new ft_condition_variable_any{}; } catch (...) { (void)translate_exception(); return nullptr; }
}
void ft_condition_variable_any_destroy(ft_condition_variable_any_t* cv) { delete cv; }
void ft_condition_variable_any_notify_one(ft_condition_variable_any_t* cv) { if (cv) cv->value.notify_one(); }
void ft_condition_variable_any_notify_all(ft_condition_variable_any_t* cv) { if (cv) cv->value.notify_all(); }
bool ft_condition_variable_any_has_waiters(ft_condition_variable_any_t* cv) { return cv && cv->value.has_waiters(); }
ft_status_t ft_condition_variable_any_wait_recursive(ft_condition_variable_any_t* cv, ft_recursive_mutex_t* locked_mtx) {
    if (!cv || !locked_mtx) return FT_STATUS_INVALID_ARGUMENT;
    try {
        cv->value.wait(locked_mtx->value);
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_condition_variable_any_wait_recursive_until(ft_condition_variable_any_t* cv, ft_recursive_mutex_t* locked_mtx, ft_time_point_ns deadline, bool* out_not_timed_out) {
    if (!cv || !locked_mtx) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = cv->value.wait_until(locked_mtx->value, ns_to_tp(deadline));
        if (out_not_timed_out) *out_not_timed_out = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}

ft_semaphore_t* ft_semaphore_create(void) {
    try { return new ft_semaphore{}; } catch (...) { (void)translate_exception(); return nullptr; }
}
void ft_semaphore_destroy(ft_semaphore_t* sem) { delete sem; }
void ft_semaphore_set_max_threshold(ft_semaphore_t* sem, size_t val) { if (sem) sem->value.set_max_threshold(val); }
ft_status_t ft_semaphore_lock(ft_semaphore_t* sem) {
    if (!sem) return FT_STATUS_INVALID_ARGUMENT;
    try { sem->value.lock(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
bool ft_semaphore_try_lock(ft_semaphore_t* sem) { return sem && sem->value.try_lock(); }
bool ft_semaphore_try_lock_until(ft_semaphore_t* sem, ft_time_point_ns deadline) {
    return sem && sem->value.try_lock_until(ns_to_tp(deadline));
}
bool ft_semaphore_try_lock_for(ft_semaphore_t* sem, int64_t duration_ns) {
    return ft_semaphore_try_lock_until(sem, ft_deadline_after_ns(duration_ns));
}
void ft_semaphore_release(ft_semaphore_t* sem) { if (sem) sem->value.release(); }
void ft_semaphore_release_all(ft_semaphore_t* sem) { if (sem) sem->value.release_all(); }
bool ft_semaphore_is_locked(ft_semaphore_t* sem) { return sem && sem->value.is_locked(); }
ft_status_t ft_semaphore_enter_wait(ft_semaphore_t* sem, const ft_task_t* task, ft_enter_state_t* state, bool* out_acquired) {
    if (!sem || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = sem->value.enter_wait(task->value, *as_cpp_enter(state));
        if (out_acquired) *out_acquired = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_semaphore_enter_wait_until(ft_semaphore_t* sem, const ft_task_t* task, ft_enter_state_t* state, ft_time_point_ns deadline, bool* out_acquired) {
    if (!sem || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = sem->value.enter_wait_until(task->value, *as_cpp_enter(state), ns_to_tp(deadline));
        if (out_acquired) *out_acquired = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}

ft_limiter_t* ft_limiter_create(void) {
    try { return new ft_limiter{}; } catch (...) { (void)translate_exception(); return nullptr; }
}
void ft_limiter_destroy(ft_limiter_t* lim) { delete lim; }
void ft_limiter_set_max_threshold(ft_limiter_t* lim, size_t val) { if (lim) lim->value.set_max_threshold(val); }
ft_status_t ft_limiter_lock(ft_limiter_t* lim) {
    if (!lim) return FT_STATUS_INVALID_ARGUMENT;
    try { lim->value.lock(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
bool ft_limiter_try_lock(ft_limiter_t* lim) { return lim && lim->value.try_lock(); }
bool ft_limiter_try_lock_until(ft_limiter_t* lim, ft_time_point_ns deadline) {
    return lim && lim->value.try_lock_until(ns_to_tp(deadline));
}
bool ft_limiter_try_lock_for(ft_limiter_t* lim, int64_t duration_ns) {
    return ft_limiter_try_lock_until(lim, ft_deadline_after_ns(duration_ns));
}
ft_status_t ft_limiter_unlock(ft_limiter_t* lim) {
    if (!lim) return FT_STATUS_INVALID_ARGUMENT;
    try { lim->value.unlock(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
bool ft_limiter_is_locked(ft_limiter_t* lim) { return lim && lim->value.is_locked(); }
ft_status_t ft_limiter_enter_wait(ft_limiter_t* lim, const ft_task_t* task, ft_enter_state_t* state, bool* out_acquired) {
    if (!lim || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = lim->value.enter_wait(task->value, *as_cpp_enter(state));
        if (out_acquired) *out_acquired = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_limiter_enter_wait_until(ft_limiter_t* lim, const ft_task_t* task, ft_enter_state_t* state, ft_time_point_ns deadline, bool* out_acquired) {
    if (!lim || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = lim->value.enter_wait_until(task->value, *as_cpp_enter(state), ns_to_tp(deadline));
        if (out_acquired) *out_acquired = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}

ft_latch_t* ft_latch_create(ptrdiff_t expected, ft_status_t* out_status) {
    try {
        auto* l = new ft_latch(expected);
        if (out_status) *out_status = FT_STATUS_OK;
        return l;
    } catch (...) {
        ft_status_t st = translate_exception();
        if (out_status) *out_status = st;
        return nullptr;
    }
}
void ft_latch_destroy(ft_latch_t* latch) { delete latch; }
void ft_latch_count_down(ft_latch_t* latch, ptrdiff_t update) { if (latch) latch->value.count_down(update); }
bool ft_latch_try_wait(const ft_latch_t* latch) { return latch && latch->value.try_wait(); }
ft_status_t ft_latch_wait(ft_latch_t* latch) {
    if (!latch) return FT_STATUS_INVALID_ARGUMENT;
    try { latch->value.wait(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_latch_wait_until(ft_latch_t* latch, ft_time_point_ns deadline, bool* out_ready) {
    if (!latch) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = latch->value.wait_until(ns_to_tp(deadline));
        if (out_ready) *out_ready = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_latch_wait_for(ft_latch_t* latch, int64_t duration_ns, bool* out_ready) {
    return ft_latch_wait_until(latch, ft_deadline_after_ns(duration_ns), out_ready);
}
ft_status_t ft_latch_enter_wait(ft_latch_t* latch, const ft_task_t* task, ft_enter_state_t* state, bool* out_ready) {
    if (!latch || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = latch->value.enter_wait(task->value, *as_cpp_enter(state));
        if (out_ready) *out_ready = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_latch_enter_wait_until(ft_latch_t* latch, const ft_task_t* task, ft_enter_state_t* state, ft_time_point_ns deadline, bool* out_ready) {
    if (!latch || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = latch->value.enter_wait_until(task->value, *as_cpp_enter(state), ns_to_tp(deadline));
        if (out_ready) *out_ready = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}

ft_barrier_t* ft_barrier_create(ptrdiff_t expected, void (*on_complete)(void* user_data), void* user_data, ft_status_t* out_status) {
    try {
        auto* b = new ft_barrier(expected, ft_barrier_cb{on_complete, user_data});
        if (out_status) *out_status = FT_STATUS_OK;
        return b;
    } catch (...) {
        ft_status_t st = translate_exception();
        if (out_status) *out_status = st;
        return nullptr;
    }
}
void ft_barrier_destroy(ft_barrier_t* bar) { delete bar; }
uint32_t ft_barrier_arrive(ft_barrier_t* bar, ptrdiff_t update) { return bar ? bar->value.arrive(update) : 0; }
ft_status_t ft_barrier_wait(ft_barrier_t* bar, uint32_t token) {
    if (!bar) return FT_STATUS_INVALID_ARGUMENT;
    try { bar->value.wait(token); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_barrier_arrive_and_wait(ft_barrier_t* bar) {
    if (!bar) return FT_STATUS_INVALID_ARGUMENT;
    try { bar->value.arrive_and_wait(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
void ft_barrier_arrive_and_drop(ft_barrier_t* bar) { if (bar) bar->value.arrive_and_drop(); }
ft_status_t ft_barrier_enter_wait(ft_barrier_t* bar, const ft_task_t* task, ft_enter_state_t* state, uint32_t token, bool* out_ready) {
    if (!bar || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = bar->value.enter_wait(task->value, *as_cpp_enter(state), token);
        if (out_ready) *out_ready = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}

ft_manual_reset_event_t* ft_manual_reset_event_create(bool initially_set) {
    try { return new ft_manual_reset_event(initially_set); } catch (...) { (void)translate_exception(); return nullptr; }
}
void ft_manual_reset_event_destroy(ft_manual_reset_event_t* ev) { delete ev; }
void ft_manual_reset_event_set(ft_manual_reset_event_t* ev) { if (ev) ev->value.set(); }
void ft_manual_reset_event_reset(ft_manual_reset_event_t* ev) { if (ev) ev->value.reset(); }
bool ft_manual_reset_event_is_set(const ft_manual_reset_event_t* ev) { return ev && ev->value.is_set(); }
ft_status_t ft_manual_reset_event_wait(ft_manual_reset_event_t* ev) {
    if (!ev) return FT_STATUS_INVALID_ARGUMENT;
    try { ev->value.wait(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_manual_reset_event_wait_until(ft_manual_reset_event_t* ev, ft_time_point_ns deadline, bool* out_ready) {
    if (!ev) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = ev->value.wait_until(ns_to_tp(deadline));
        if (out_ready) *out_ready = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_manual_reset_event_wait_for(ft_manual_reset_event_t* ev, int64_t duration_ns, bool* out_ready) {
    return ft_manual_reset_event_wait_until(ev, ft_deadline_after_ns(duration_ns), out_ready);
}
ft_status_t ft_manual_reset_event_enter_wait(ft_manual_reset_event_t* ev, const ft_task_t* task, ft_enter_state_t* state, bool* out_ready) {
    if (!ev || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = ev->value.enter_wait(task->value, *as_cpp_enter(state));
        if (out_ready) *out_ready = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}

ft_auto_reset_event_t* ft_auto_reset_event_create(bool initially_set) {
    try { return new ft_auto_reset_event(initially_set); } catch (...) { (void)translate_exception(); return nullptr; }
}
void ft_auto_reset_event_destroy(ft_auto_reset_event_t* ev) { delete ev; }
void ft_auto_reset_event_set(ft_auto_reset_event_t* ev) { if (ev) ev->value.set(); }
void ft_auto_reset_event_reset(ft_auto_reset_event_t* ev) { if (ev) ev->value.reset(); }
bool ft_auto_reset_event_try_wait(ft_auto_reset_event_t* ev) { return ev && ev->value.try_wait(); }
bool ft_auto_reset_event_is_set(const ft_auto_reset_event_t* ev) { return ev && ev->value.is_set(); }
ft_status_t ft_auto_reset_event_wait(ft_auto_reset_event_t* ev) {
    if (!ev) return FT_STATUS_INVALID_ARGUMENT;
    try { ev->value.wait(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_auto_reset_event_wait_until(ft_auto_reset_event_t* ev, ft_time_point_ns deadline, bool* out_ready) {
    if (!ev) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = ev->value.wait_until(ns_to_tp(deadline));
        if (out_ready) *out_ready = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_auto_reset_event_wait_for(ft_auto_reset_event_t* ev, int64_t duration_ns, bool* out_ready) {
    return ft_auto_reset_event_wait_until(ev, ft_deadline_after_ns(duration_ns), out_ready);
}
ft_status_t ft_auto_reset_event_enter_wait(ft_auto_reset_event_t* ev, const ft_task_t* task, ft_enter_state_t* state, bool* out_ready) {
    if (!ev || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = ev->value.enter_wait(task->value, *as_cpp_enter(state));
        if (out_ready) *out_ready = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}

ft_queue_t* ft_queue_create(size_t at_execution_max) {
    try { return new ft_queue(at_execution_max); } catch (...) { (void)translate_exception(); return nullptr; }
}
void ft_queue_destroy(ft_queue_t* q) { delete q; }
void ft_queue_add(ft_queue_t* q, const ft_task_t* task) {
    if (q && task) {
        fast_task::task copy(task->value);
        q->value.add(copy);
    }
}
void ft_queue_enable(ft_queue_t* q) { if (q) q->value.enable(); }
void ft_queue_disable(ft_queue_t* q) { if (q) q->value.disable(); }
bool ft_queue_in_queue(ft_queue_t* q, const ft_task_t* task) { return q && task && q->value.in_queue(task->value); }
void ft_queue_set_max_at_execution(ft_queue_t* q, size_t val) { if (q) q->value.set_max_at_execution(val); }
size_t ft_queue_get_max_at_execution(ft_queue_t* q) { return q ? q->value.get_max_at_execution() : 0; }
ft_status_t ft_queue_wait(ft_queue_t* q) {
    if (!q) return FT_STATUS_INVALID_ARGUMENT;
    try { q->value.wait(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_queue_wait_until(ft_queue_t* q, ft_time_point_ns deadline, bool* out_drained) {
    if (!q) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = q->value.wait_until(ns_to_tp(deadline));
        if (out_drained) *out_drained = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_queue_wait_for(ft_queue_t* q, int64_t duration_ns, bool* out_drained) {
    return ft_queue_wait_until(q, ft_deadline_after_ns(duration_ns), out_drained);
}
ft_status_t ft_queue_enter_wait(ft_queue_t* q, const ft_task_t* task, ft_enter_state_t* state, bool* out_ready) {
    if (!q || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = q->value.enter_wait(task->value, *as_cpp_enter(state));
        if (out_ready) *out_ready = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_queue_enter_wait_until(ft_queue_t* q, const ft_task_t* task, ft_enter_state_t* state, ft_time_point_ns deadline, bool* out_ready) {
    if (!q || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = q->value.enter_wait_until(task->value, *as_cpp_enter(state), ns_to_tp(deadline));
        if (out_ready) *out_ready = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}

ft_deadline_timer_t* ft_deadline_timer_create(void) {
    try { return new ft_deadline_timer(); } catch (...) { (void)translate_exception(); return nullptr; }
}
ft_deadline_timer_t* ft_deadline_timer_create_until(ft_time_point_ns deadline) {
    try { return new ft_deadline_timer(ns_to_tp(deadline)); } catch (...) { (void)translate_exception(); return nullptr; }
}
ft_deadline_timer_t* ft_deadline_timer_create_for(int64_t duration_ns) {
    return ft_deadline_timer_create_until(ft_deadline_after_ns(duration_ns));
}
void ft_deadline_timer_destroy(ft_deadline_timer_t* timer) { delete timer; }
size_t ft_deadline_timer_cancel(ft_deadline_timer_t* timer) { return timer ? timer->value.cancel() : 0; }
bool ft_deadline_timer_cancel_one(ft_deadline_timer_t* timer) { return timer && timer->value.cancel_one(); }
void ft_deadline_timer_async_wait_task(ft_deadline_timer_t* timer, const ft_task_t* task) {
    if (timer && task) timer->value.async_wait(task->value);
}
void ft_deadline_timer_async_wait_cb(ft_deadline_timer_t* timer, void (*cb)(ft_deadline_timer_status_t, void*), void* user_data) {
    if (timer) {
        timer->value.async_wait([cb, user_data](fast_task::deadline_timer::status st) {
            if (cb) cb(static_cast<ft_deadline_timer_status_t>(st), user_data);
        });
    }
}
size_t ft_deadline_timer_expires_at(ft_deadline_timer_t* timer, ft_time_point_ns deadline) {
    return timer ? timer->value.expires_at(ns_to_tp(deadline)) : 0;
}
size_t ft_deadline_timer_expires_from_now(ft_deadline_timer_t* timer, int64_t duration_ns) {
    return ft_deadline_timer_expires_at(timer, ft_deadline_after_ns(duration_ns));
}
ft_deadline_timer_status_t ft_deadline_timer_wait(ft_deadline_timer_t* timer) {
    return timer ? static_cast<ft_deadline_timer_status_t>(timer->value.wait()) : FT_TIMER_SHUTDOWN;
}
bool ft_deadline_timer_timed_out(ft_deadline_timer_t* timer) { return timer && timer->value.timed_out(); }
ft_status_t ft_deadline_timer_enter_wait(ft_deadline_timer_t* timer, const ft_task_t* task, ft_enter_state_t* state, ft_time_point_ns* out_deadline, bool* out_ready) {
    if (!timer || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        fast_task::time_point tp{};
        bool r = timer->value.enter_wait(task->value, *as_cpp_enter(state), tp);
        if (out_deadline) *out_deadline = tp_to_ns(tp);
        if (out_ready) *out_ready = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_deadline_timer_status_t ft_deadline_timer_get_status(ft_deadline_timer_t* timer, const ft_task_t* task, ft_time_point_ns timeout_time) {
    if (!timer || !task) return FT_TIMER_SHUTDOWN;
    return static_cast<ft_deadline_timer_status_t>(timer->value.get_status(task->value, ns_to_tp(timeout_time)));
}

ft_cancellation_source_t* ft_cancellation_source_create(void) {
    try { return new ft_cancellation_source{}; } catch (...) { (void)translate_exception(); return nullptr; }
}
void ft_cancellation_source_destroy(ft_cancellation_source_t* src) { delete src; }
bool ft_cancellation_source_request_cancel(ft_cancellation_source_t* src) { return src && src->value.cancel(); }
bool ft_cancellation_source_is_cancelled(const ft_cancellation_source_t* src) { return src && src->value.is_cancelled(); }
ft_cancellation_token_t* ft_cancellation_source_token(const ft_cancellation_source_t* src) {
    if (!src) return nullptr;
    try { return new ft_cancellation_token{src->value.token()}; } catch (...) { (void)translate_exception(); return nullptr; }
}
void ft_cancellation_token_destroy(ft_cancellation_token_t* tok) { delete tok; }
ft_cancellation_token_t* ft_cancellation_token_clone(const ft_cancellation_token_t* tok) {
    if (!tok) return nullptr;
    try { return new ft_cancellation_token{tok->value}; } catch (...) { (void)translate_exception(); return nullptr; }
}
bool ft_cancellation_token_can_be_cancelled(const ft_cancellation_token_t* tok) { return tok && tok->value.can_be_cancelled(); }
bool ft_cancellation_token_is_cancelled(const ft_cancellation_token_t* tok) { return tok && tok->value.is_cancelled(); }
ft_status_t ft_cancellation_token_wait(const ft_cancellation_token_t* tok) {
    if (!tok) return FT_STATUS_INVALID_ARGUMENT;
    try { tok->value.wait(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_cancellation_token_wait_until(const ft_cancellation_token_t* tok, ft_time_point_ns deadline, bool* out_cancelled) {
    if (!tok) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = tok->value.wait_until(ns_to_tp(deadline));
        if (out_cancelled) *out_cancelled = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_cancellation_token_wait_for(const ft_cancellation_token_t* tok, int64_t duration_ns, bool* out_cancelled) {
    return ft_cancellation_token_wait_until(tok, ft_deadline_after_ns(duration_ns), out_cancelled);
}
ft_status_t ft_cancellation_token_enter_wait(const ft_cancellation_token_t* tok, const ft_task_t* task, ft_enter_state_t* state, bool* out_ready) {
    if (!tok || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = tok->value.enter_wait(task->value, *as_cpp_enter(state));
        if (out_ready) *out_ready = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_cancellation_callback_t* ft_cancellation_callback_register(const ft_cancellation_token_t* tok, void (*fn)(void*), void* user_data) {
    if (!tok) return nullptr;
    try { return new ft_cancellation_callback(tok->value, ft_cancellation_callback::holder{fn, user_data}); } catch (...) { (void)translate_exception(); return nullptr; }
}
void ft_cancellation_callback_destroy(ft_cancellation_callback_t* cb) { delete cb; }

bool ft_once_flag_is_done(const ft_once_flag_t* flag) {
    static_assert(sizeof(ft_once_flag_t) == sizeof(fast_task::once_flag));
    static_assert(alignof(ft_once_flag_t) == alignof(fast_task::once_flag));
    if (!flag) return false;
    return reinterpret_cast<const fast_task::once_flag*>(flag)->is_done();
}
ft_status_t ft_call_once(ft_once_flag_t* flag, void (*fn)(void* user_data), void* user_data) {
    if (!flag || !fn) return FT_STATUS_INVALID_ARGUMENT;
    try {
        fast_task::call_once(*std::launder(reinterpret_cast<fast_task::once_flag*>(flag)), fn, user_data);
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}

ft_ticker_t* ft_ticker_create(int64_t period_ns, ft_missed_tick_policy_t policy, ft_status_t* out_status) {
    fast_task::missed_tick_policy cpp_pol = fast_task::missed_tick_policy::skip;
    switch (policy) {
    case FT_MISSED_TICK_SKIP:
        cpp_pol = fast_task::missed_tick_policy::skip;
        break;
    case FT_MISSED_TICK_BURST:
        cpp_pol = fast_task::missed_tick_policy::burst;
        break;
    case FT_MISSED_TICK_DELAY:
        cpp_pol = fast_task::missed_tick_policy::delay;
        break;
    default:
        set_last_error("Invalid missed_tick_policy");
        if (out_status) *out_status = FT_STATUS_INVALID_ARGUMENT;
        return nullptr;
    }
    try {
        auto* t = new ft_ticker(std::chrono::duration_cast<fast_task::duration>(std::chrono::nanoseconds(period_ns)),
                                cpp_pol);
        if (out_status) *out_status = FT_STATUS_OK;
        return t;
    } catch (...) {
        ft_status_t st = translate_exception();
        if (out_status) *out_status = st;
        return nullptr;
    }
}
void ft_ticker_destroy(ft_ticker_t* ticker) { delete ticker; }
void ft_ticker_reset(ft_ticker_t* ticker) { if (ticker) ticker->value.reset(); }
int64_t ft_ticker_period_ns(const ft_ticker_t* ticker) {
    return ticker ? std::chrono::duration_cast<std::chrono::nanoseconds>(ticker->value.period()).count() : 0;
}
ft_time_point_ns ft_ticker_next_tick_ns(const ft_ticker_t* ticker) {
    return ticker ? tp_to_ns(ticker->value.next_tick()) : FT_NO_DEADLINE;
}
ft_missed_tick_policy_t ft_ticker_policy(const ft_ticker_t* ticker) {
    if (!ticker)
        return FT_MISSED_TICK_SKIP;
    switch (ticker->value.policy()) {
    case fast_task::missed_tick_policy::burst:
        return FT_MISSED_TICK_BURST;
    case fast_task::missed_tick_policy::delay:
        return FT_MISSED_TICK_DELAY;
    case fast_task::missed_tick_policy::skip:
    default:
        return FT_MISSED_TICK_SKIP;
    }
}
ft_status_t ft_ticker_tick(ft_ticker_t* ticker) {
    if (!ticker) return FT_STATUS_INVALID_ARGUMENT;
    try { ticker->value.tick(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}

ft_rate_limiter_t* ft_rate_limiter_create(double rate_per_sec, uint32_t burst, ft_status_t* out_status) {
    try {
        auto* r = new ft_rate_limiter(rate_per_sec, burst);
        if (out_status) *out_status = FT_STATUS_OK;
        return r;
    } catch (...) {
        ft_status_t st = translate_exception();
        if (out_status) *out_status = st;
        return nullptr;
    }
}
void ft_rate_limiter_destroy(ft_rate_limiter_t* rl) { delete rl; }
bool ft_rate_limiter_try_acquire(ft_rate_limiter_t* rl, uint32_t permits) { return rl && rl->value.try_acquire(permits); }
int64_t ft_rate_limiter_reserve_wait_ns(ft_rate_limiter_t* rl, uint32_t permits) { return rl ? rl->value.reserve_wait_ns(permits) : 0; }
ft_status_t ft_rate_limiter_acquire(ft_rate_limiter_t* rl, uint32_t permits) {
    if (!rl) return FT_STATUS_INVALID_ARGUMENT;
    try { rl->value.acquire(permits); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_rate_limiter_acquire_until(ft_rate_limiter_t* rl, ft_time_point_ns deadline, uint32_t permits, bool* out_acquired) {
    if (!rl) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = rl->value.acquire_until(ns_to_tp(deadline), permits);
        if (out_acquired) *out_acquired = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_rate_limiter_acquire_for(ft_rate_limiter_t* rl, int64_t duration_ns, uint32_t permits, bool* out_acquired) {
    return ft_rate_limiter_acquire_until(rl, ft_deadline_after_ns(duration_ns), permits, out_acquired);
}

ft_task_group_t* ft_task_group_create(void) {
    try { return new ft_task_group{}; } catch (...) { (void)translate_exception(); return nullptr; }
}
void ft_task_group_destroy(ft_task_group_t* group) { delete group; }
ft_status_t ft_task_group_run(ft_task_group_t* group, void (*fn)(void*), void* user_data, void (*destroy_user_data)(void*), ft_task_priority_t priority) {
    if (!group || !fn) return FT_STATUS_INVALID_ARGUMENT;
    try {
        auto st = std::make_shared<c_callable_state>();
        st->fn = fn;
        st->user_data = user_data;
        st->destroy_user_data = destroy_user_data;
        group->value.run([st]() { st->run(); }, to_cpp_prio(priority));
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_task_group_run_on(ft_task_group_t* group, ft_worker_pool_t* pool, void (*fn)(void*), void* user_data, void (*destroy_user_data)(void*), ft_task_priority_t priority) {
    if (!group || !pool || !pool->ptr || !fn) return FT_STATUS_INVALID_ARGUMENT;
    try {
        auto st = std::make_shared<c_callable_state>();
        st->fn = fn;
        st->user_data = user_data;
        st->destroy_user_data = destroy_user_data;
        group->value.run(*pool->ptr, [st]() { st->run(); }, to_cpp_prio(priority));
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_task_group_add(ft_task_group_t* group, const ft_task_t* task) {
    if (!group || !task) return FT_STATUS_INVALID_ARGUMENT;
    try { group->value.add(task->value); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
void ft_task_group_cancel(ft_task_group_t* group) { if (group) group->value.cancel(); }
ft_status_t ft_task_group_wait(ft_task_group_t* group) {
    if (!group) return FT_STATUS_INVALID_ARGUMENT;
    try { group->value.wait(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
size_t ft_task_group_size(const ft_task_group_t* group) { return group ? group->value.size() : 0; }
bool ft_task_group_empty(const ft_task_group_t* group) { return !group || group->value.empty(); }

ft_status_t ft_parallel_for(
    size_t begin,
    size_t end,
    void (*fn)(size_t, size_t, void*),
    void* user_data,
    size_t min_grain,
    ft_worker_pool_t* pool
) {
    if (!fn && end > begin)
        return FT_STATUS_INVALID_ARGUMENT;
    try {
        fast_task::parallel_for(
            begin,
            end,
            [fn, user_data](size_t b, size_t e) { fn(b, e, user_data); },
            min_grain,
            pool ? pool->ptr : nullptr
        );
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}

/* Type-erased Futures, Channels, SPSC, Oneshot */
ft_future_t* ft_future_start(
    void* (*fn)(void* user_data, bool* out_failed),
    void* user_data,
    void (*destroy_user_data)(void*),
    void (*destroy_result)(void*),
    ft_worker_pool_t* pool
) {
    if (!fn)
        return nullptr;
    try {
        auto h = std::make_shared<c_owned_ptr>(user_data, destroy_user_data);
        auto f = fast_task::future<std::shared_ptr<c_owned_ptr>>::start(
            [fn, h, destroy_result]() -> std::shared_ptr<c_owned_ptr> {
                bool failed = false;
                void* res = fn(h->ptr, &failed);
                if (failed) {
                    if (res && destroy_result) destroy_result(res);
                    throw std::runtime_error("C future task failed");
                }
                return std::make_shared<c_owned_ptr>(res, destroy_result);
            },
            pool ? pool->ptr : nullptr
        );
        return new ft_future{std::move(f)};
    } catch (...) { (void)translate_exception(); return nullptr; }
}
ft_future_t* ft_future_make_ready(void* value, void (*destroy_result)(void*)) {
    try {
        return new ft_future{fast_task::future<std::shared_ptr<c_owned_ptr>>::make_ready(std::make_shared<c_owned_ptr>(value, destroy_result))};
    } catch (...) { (void)translate_exception(); return nullptr; }
}
void ft_future_destroy(ft_future_t* fut) { delete fut; }
void ft_future_callback(ft_future_t* fut, const ft_task_t* task) { if (fut && fut->ptr && task) fut->ptr->callback(task->value); }
bool ft_future_is_ready(ft_future_t* fut) { return fut && fut->ptr && fut->ptr->is_ready(); }
bool ft_future_has_exception(const ft_future_t* fut) { return fut && fut->ptr && fut->ptr->has_exception(); }
bool ft_future_is_canceled(const ft_future_t* fut) { return fut && fut->ptr && fut->ptr->is_canceled(); }
void ft_future_cancel(ft_future_t* fut) { if (fut && fut->ptr) fut->ptr->cancel(); }
ft_status_t ft_future_wait(ft_future_t* fut) {
    if (!fut || !fut->ptr) return FT_STATUS_INVALID_ARGUMENT;
    try { fut->ptr->wait(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_future_wait_until(ft_future_t* fut, ft_time_point_ns deadline, bool* out_ready) {
    if (!fut || !fut->ptr) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = fut->ptr->wait_until(ns_to_tp(deadline));
        if (out_ready) *out_ready = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_future_wait_for(ft_future_t* fut, int64_t duration_ns, bool* out_ready) {
    return ft_future_wait_until(fut, ft_deadline_after_ns(duration_ns), out_ready);
}
ft_status_t ft_future_get(ft_future_t* fut, void** out_value) {
    if (!fut || !fut->ptr || !out_value) return FT_STATUS_INVALID_ARGUMENT;
    try {
        auto v = fut->ptr->get();
        *out_value = v ? v->ptr : nullptr;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_future_take(ft_future_t* fut, void** out_value) {
    if (!fut || !fut->ptr || !out_value) return FT_STATUS_INVALID_ARGUMENT;
    try {
        auto v = fut->ptr->take();
        *out_value = v ? v->release() : nullptr;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_future_enter_wait(ft_future_t* fut, const ft_task_t* task, ft_enter_state_t* state, bool* out_ready) {
    if (!fut || !fut->ptr || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = fut->ptr->enter_wait(task->value, *as_cpp_enter(state));
        if (out_ready) *out_ready = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_future_enter_wait_until(ft_future_t* fut, const ft_task_t* task, ft_enter_state_t* state, ft_time_point_ns deadline, bool* out_ready) {
    if (!fut || !fut->ptr || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = fut->ptr->enter_wait_until(task->value, *as_cpp_enter(state), ns_to_tp(deadline));
        if (out_ready) *out_ready = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}

ft_channel_t* ft_channel_create(size_t capacity, void (*destroy_item)(void*)) {
    try {
        auto* ch = new ft_channel{};
        ch->destroy_item = destroy_item;
        if (capacity > 0) {
            ch->is_bounded = true;
            ch->bounded = new fast_task::bounded_channel<c_owned_ptr>(capacity);
        } else {
            ch->is_bounded = false;
            ch->unbounded = new fast_task::unbounded_channel<c_owned_ptr>();
        }
        return ch;
    } catch (...) { (void)translate_exception(); return nullptr; }
}
void ft_channel_destroy(ft_channel_t* ch) { delete ch; }
ft_status_t ft_channel_send(ft_channel_t* ch, void* item, bool* out_sent) {
    if (!ch) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool ok = ch->is_bounded ? ch->bounded->send(c_owned_ptr{item, ch->destroy_item})
                                 : ch->unbounded->send(c_owned_ptr{item, ch->destroy_item});
        if (out_sent) *out_sent = ok;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
bool ft_channel_try_send(ft_channel_t* ch, void* item) {
    if (!ch) return false;
    c_owned_ptr owned{item, ch->destroy_item};
    return ch->is_bounded ? ch->bounded->try_send(std::move(owned)) : ch->unbounded->try_send(std::move(owned));
}
ft_status_t ft_channel_recv(ft_channel_t* ch, void** out_item, bool* out_received) {
    if (!ch || !out_item) return FT_STATUS_INVALID_ARGUMENT;
    try {
        auto opt = ch->is_bounded ? ch->bounded->recv() : ch->unbounded->recv();
        if (opt.has_value()) {
            *out_item = opt->release();
            if (out_received) *out_received = true;
        } else {
            *out_item = nullptr;
            if (out_received) *out_received = false;
        }
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
bool ft_channel_try_recv(ft_channel_t* ch, void** out_item) {
    if (!ch || !out_item) return false;
    auto opt = ch->is_bounded ? ch->bounded->try_recv() : ch->unbounded->try_recv();
    if (!opt.has_value()) return false;
    *out_item = opt->release();
    return true;
}
ft_status_t ft_channel_recv_until(ft_channel_t* ch, ft_time_point_ns deadline, void** out_item, bool* out_received) {
    if (!ch || !out_item) return FT_STATUS_INVALID_ARGUMENT;
    try {
        auto opt = ch->is_bounded ? ch->bounded->recv_until(ns_to_tp(deadline))
                                  : ch->unbounded->recv_until(ns_to_tp(deadline));
        if (opt.has_value()) {
            *out_item = opt->release();
            if (out_received) *out_received = true;
        } else {
            *out_item = nullptr;
            if (out_received) *out_received = false;
        }
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
void ft_channel_close(ft_channel_t* ch) {
    if (!ch) return;
    if (ch->is_bounded) ch->bounded->close();
    else ch->unbounded->close();
}
bool ft_channel_is_closed(const ft_channel_t* ch) {
    if (!ch) return true;
    return ch->is_bounded ? ch->bounded->is_closed() : ch->unbounded->is_closed();
}
size_t ft_channel_size(const ft_channel_t* ch) {
    if (!ch) return 0;
    return ch->is_bounded ? ch->bounded->size() : ch->unbounded->size();
}

ft_spsc_channel_t* ft_spsc_channel_create(size_t capacity, void (*destroy_item)(void*)) {
    try { return new ft_spsc_channel(capacity, destroy_item); } catch (...) { (void)translate_exception(); return nullptr; }
}
void ft_spsc_channel_destroy(ft_spsc_channel_t* ch) { delete ch; }
bool ft_spsc_channel_try_push(ft_spsc_channel_t* ch, void* item) {
    return ch && ch->ch.try_send(c_owned_ptr{item, ch->destroy_item});
}
ft_status_t ft_spsc_channel_push(ft_spsc_channel_t* ch, void* item, bool* out_pushed) {
    if (!ch) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool ok = ch->ch.send(c_owned_ptr{item, ch->destroy_item});
        if (out_pushed) *out_pushed = ok;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
bool ft_spsc_channel_try_pop(ft_spsc_channel_t* ch, void** out_item) {
    if (!ch || !out_item) return false;
    auto opt = ch->ch.try_recv();
    if (!opt.has_value()) return false;
    *out_item = opt->release();
    return true;
}
ft_status_t ft_spsc_channel_pop(ft_spsc_channel_t* ch, void** out_item, bool* out_popped) {
    if (!ch || !out_item) return FT_STATUS_INVALID_ARGUMENT;
    try {
        auto opt = ch->ch.recv();
        if (opt.has_value()) {
            *out_item = opt->release();
            if (out_popped) *out_popped = true;
        } else {
            *out_item = nullptr;
            if (out_popped) *out_popped = false;
        }
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
void ft_spsc_channel_close(ft_spsc_channel_t* ch) { if (ch) ch->ch.close(); }
bool ft_spsc_channel_is_closed(const ft_spsc_channel_t* ch) { return !ch || ch->ch.is_closed(); }
size_t ft_spsc_channel_size(const ft_spsc_channel_t* ch) { return ch ? ch->ch.size() : 0; }
size_t ft_spsc_channel_capacity(const ft_spsc_channel_t* ch) { return ch ? ch->ch.capacity() : 0; }

ft_oneshot_t* ft_oneshot_create(void (*destroy_item)(void*)) {
    try { return new ft_oneshot(destroy_item); } catch (...) { (void)translate_exception(); return nullptr; }
}
void ft_oneshot_destroy(ft_oneshot_t* os) { delete os; }
bool ft_oneshot_send(ft_oneshot_t* os, void* value) {
    return os && os->pair.first.send(c_owned_ptr{value, os->destroy_item});
}
bool ft_oneshot_is_ready(const ft_oneshot_t* os) { return os && os->pair.second.is_ready(); }
void ft_oneshot_close(ft_oneshot_t* os) {
    if (os) os->pair.first.close();
}
ft_status_t ft_oneshot_get(ft_oneshot_t* os, void** out_value) {
    if (!os || !out_value) return FT_STATUS_INVALID_ARGUMENT;
    try {
        auto v = os->pair.second.get();
        *out_value = v.release();
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
bool ft_oneshot_try_get(ft_oneshot_t* os, void** out_value) {
    if (!os || !out_value) return false;
    auto opt = os->pair.second.try_recv();
    if (!opt.has_value()) return false;
    *out_value = opt->release();
    return true;
}
ft_status_t ft_oneshot_wait(ft_oneshot_t* os) {
    if (!os) return FT_STATUS_INVALID_ARGUMENT;
    try { (void)os->pair.second.recv(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_oneshot_wait_until(ft_oneshot_t* os, ft_time_point_ns deadline, bool* out_ready) {
    if (!os) return FT_STATUS_INVALID_ARGUMENT;
    try {
        (void)os->pair.second.recv_until(ns_to_tp(deadline));
        if (out_ready) *out_ready = os->pair.second.is_ready();
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}


/* Native Threading & Sync */
ft_native_spin_lock_t* ft_native_spin_lock_create(void) { try { return new ft_native_spin_lock{}; } catch (...) { return nullptr; } }
void ft_native_spin_lock_destroy(ft_native_spin_lock_t* lock) { delete lock; }
void ft_native_spin_lock_lock(ft_native_spin_lock_t* lock) { if (lock) lock->value.lock(); }
bool ft_native_spin_lock_try_lock(ft_native_spin_lock_t* lock) { return lock && lock->value.try_lock(); }
void ft_native_spin_lock_unlock(ft_native_spin_lock_t* lock) { if (lock) lock->value.unlock(); }
bool ft_native_spin_lock_is_locked(const ft_native_spin_lock_t* lock) { return lock && lock->value.is_locked(); }

ft_native_mutex_t* ft_native_mutex_create(void) { try { return new ft_native_mutex{}; } catch (...) { return nullptr; } }
void ft_native_mutex_destroy(ft_native_mutex_t* mtx) { delete mtx; }
ft_status_t ft_native_mutex_lock(ft_native_mutex_t* mtx) {
    if (!mtx) return FT_STATUS_INVALID_ARGUMENT;
    try { mtx->value.lock(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_native_mutex_try_lock(ft_native_mutex_t* mtx, bool* out_acquired) {
    if (!mtx) return FT_STATUS_INVALID_ARGUMENT;
    try { bool r = mtx->value.try_lock(); if (out_acquired) *out_acquired = r; return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_native_mutex_unlock(ft_native_mutex_t* mtx) {
    if (!mtx) return FT_STATUS_INVALID_ARGUMENT;
    try { mtx->value.unlock(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}

ft_native_rw_mutex_t* ft_native_rw_mutex_create(void) { try { return new ft_native_rw_mutex{}; } catch (...) { return nullptr; } }
void ft_native_rw_mutex_destroy(ft_native_rw_mutex_t* mtx) { delete mtx; }
ft_status_t ft_native_rw_mutex_lock(ft_native_rw_mutex_t* mtx) {
    if (!mtx) return FT_STATUS_INVALID_ARGUMENT;
    try { mtx->value.lock(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_native_rw_mutex_unlock(ft_native_rw_mutex_t* mtx) {
    if (!mtx) return FT_STATUS_INVALID_ARGUMENT;
    try { mtx->value.unlock(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_native_rw_mutex_lock_shared(ft_native_rw_mutex_t* mtx) {
    if (!mtx) return FT_STATUS_INVALID_ARGUMENT;
    try { mtx->value.lock_shared(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_native_rw_mutex_unlock_shared(ft_native_rw_mutex_t* mtx) {
    if (!mtx) return FT_STATUS_INVALID_ARGUMENT;
    try { mtx->value.unlock_shared(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}

ft_native_recursive_mutex_t* ft_native_recursive_mutex_create(void) { try { return new ft_native_recursive_mutex{}; } catch (...) { return nullptr; } }
void ft_native_recursive_mutex_destroy(ft_native_recursive_mutex_t* mtx) { delete mtx; }
ft_status_t ft_native_recursive_mutex_lock(ft_native_recursive_mutex_t* mtx) {
    if (!mtx) return FT_STATUS_INVALID_ARGUMENT;
    try { mtx->value.lock(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_native_recursive_mutex_try_lock(ft_native_recursive_mutex_t* mtx, bool* out_acquired) {
    if (!mtx) return FT_STATUS_INVALID_ARGUMENT;
    try { bool r = mtx->value.try_lock(); if (out_acquired) *out_acquired = r; return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_native_recursive_mutex_unlock(ft_native_recursive_mutex_t* mtx) {
    if (!mtx) return FT_STATUS_INVALID_ARGUMENT;
    try { mtx->value.unlock(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}

ft_native_timed_mutex_t* ft_native_timed_mutex_create(void) { try { return new ft_native_timed_mutex{}; } catch (...) { return nullptr; } }
void ft_native_timed_mutex_destroy(ft_native_timed_mutex_t* mtx) { delete mtx; }
ft_status_t ft_native_timed_mutex_lock(ft_native_timed_mutex_t* mtx) {
    if (!mtx) return FT_STATUS_INVALID_ARGUMENT;
    try { mtx->value.lock(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_native_timed_mutex_try_lock_until(ft_native_timed_mutex_t* mtx, ft_time_point_ns deadline, bool* out_acquired) {
    if (!mtx) return FT_STATUS_INVALID_ARGUMENT;
    try { bool r = mtx->value.try_lock_until(ns_to_tp(deadline)); if (out_acquired) *out_acquired = r; return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_native_timed_mutex_unlock(ft_native_timed_mutex_t* mtx) {
    if (!mtx) return FT_STATUS_INVALID_ARGUMENT;
    try { mtx->value.unlock(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}

ft_native_condvar_t* ft_native_condvar_create(void) { try { return new ft_native_condvar{}; } catch (...) { return nullptr; } }
void ft_native_condvar_destroy(ft_native_condvar_t* cv) { delete cv; }
ft_status_t ft_native_condvar_notify_one(ft_native_condvar_t* cv) {
    if (!cv) return FT_STATUS_INVALID_ARGUMENT;
    try { cv->value.notify_one(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_native_condvar_notify_all(ft_native_condvar_t* cv) {
    if (!cv) return FT_STATUS_INVALID_ARGUMENT;
    try { cv->value.notify_all(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_native_condvar_wait(ft_native_condvar_t* cv, ft_native_mutex_t* locked_mtx) {
    if (!cv || !locked_mtx) return FT_STATUS_INVALID_ARGUMENT;
    try { cv->value.wait(locked_mtx->value); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_native_condvar_wait_until(ft_native_condvar_t* cv, ft_native_mutex_t* locked_mtx, ft_time_point_ns deadline, bool* out_not_timed_out) {
    if (!cv || !locked_mtx) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = cv->value.wait_until(locked_mtx->value, ns_to_tp(deadline)) == fast_task::cv_status::no_timeout;
        if (out_not_timed_out) *out_not_timed_out = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}

ft_native_thread_t* ft_native_thread_create(
    void (*fn)(void* user_data),
    void* user_data,
    size_t stack_size,
    const uint32_t* affinity_cpus,
    size_t affinity_cpu_count,
    ft_status_t* out_status
) {
    if (!fn) { if (out_status) *out_status = FT_STATUS_INVALID_ARGUMENT; return nullptr; }
    try {
        ft_native_thread* th = nullptr;
        if (affinity_cpus && affinity_cpu_count > 0) {
            fast_task::native::cpu_affinity aff{};
            aff.cpus.assign(affinity_cpus, affinity_cpus + affinity_cpu_count);
            th = new ft_native_thread{fast_task::native::thread(aff, fn, user_data)};
        } else if (stack_size > 0) {
            th = new ft_native_thread{fast_task::native::thread(fast_task::native::thread::stack_size(stack_size), fn, user_data)};
        } else {
            th = new ft_native_thread{fast_task::native::thread(fn, user_data)};
        }
        if (out_status) *out_status = FT_STATUS_OK;
        return th;
    } catch (...) {
        ft_status_t st = translate_exception();
        if (out_status) *out_status = st;
        return nullptr;
    }
}
void ft_native_thread_destroy(ft_native_thread_t* thread) { delete thread; }
ft_status_t ft_native_thread_join(ft_native_thread_t* thread) {
    if (!thread) return FT_STATUS_INVALID_ARGUMENT;
    try { thread->value.join(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_native_thread_detach(ft_native_thread_t* thread) {
    if (!thread) return FT_STATUS_INVALID_ARGUMENT;
    try { thread->value.detach(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
bool ft_native_thread_joinable(const ft_native_thread_t* thread) { return thread && thread->value.joinable(); }
unsigned long ft_native_thread_id(const ft_native_thread_t* thread) {
    return thread ? static_cast<unsigned long>(static_cast<size_t>(thread->value.get_id())) : 0;
}
bool ft_native_thread_affinity_applied(const ft_native_thread_t* thread) { return thread && thread->value.affinity_applied(); }
unsigned int ft_native_thread_hardware_concurrency(void) { return fast_task::native::thread::hardware_concurrency(); }
unsigned long ft_native_this_thread_id(void) { return static_cast<unsigned long>(static_cast<size_t>(fast_task::native::this_thread::get_id())); }
void ft_native_this_thread_yield(void) { fast_task::native::this_thread::yield(); }
ft_status_t ft_native_this_thread_sleep_for_ms(uint64_t ms) {
    try { fast_task::native::this_thread::sleep_for(std::chrono::milliseconds(ms)); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}


} // extern "C"
