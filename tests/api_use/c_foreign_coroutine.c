// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

/*
 * Example: Foreign Coroutines in Pure C11 Using `fast_task`'s `enter_*` API
 * =========================================================================
 *
 * `fast_task` allows external C libraries and foreign language runtimes to
 * drive restartable, non-blocking stackless coroutines directly on worker pools:
 *
 *   1. Create the task with `ft_task_create_with_vtable(&vt, frame, true, true)`
 *      (or `ft_task_create_inplace` for small <= FT_TASK_SBO_SIZE frames).
 *      Setting `is_restartable = true, is_on_scheduler = true` puts the task
 *      into `as_coroutine` mode.
 *   2. Inside `vtable.on_start(void* state)`, call `ft_*_enter_*` with an
 *      `ft_enter_state_t` stored in the coroutine frame (or stack for `enter_yield`).
 *      - If `*out_ready == true`, the wait completed synchronously: keep executing.
 *      - If `*out_ready == false`, record the next resume point and return from
 *        `on_start`. The worker thread is NOT blocked; the scheduler resumes
 *        `on_start(state)` when the awaited event/timer/lock/IO is ready.
 *   3. Acquire `ft_task_t* self = ft_scheduler_current_context_task();` inside
 *      `on_start` and ALWAYS release `ft_task_release(self);` before returning
 *      (never leave a retained `ft_task_t*` inside the frame, or refcounts cycle).
 *   4. Before returning at completion, call `ft_this_task_the_coroutine_ended(self)`
 *      so the scheduler transitions the coroutine to `ended`.
 *   5. In `vtable.on_destruct(void* state)`, call `ft_enter_state_release(&frame->es)`
 *      (and `ft_net_state_release` if used). This runs cleanly even if the task
 *      is cancelled while suspended mid-coroutine.
 *
 * This file shows FOUR classic C coroutine state-machine idioms found in C codebases:
 *   Style 1: Protothreads / Duff's-device `__LINE__` `switch` macros (ISO C11)
 *   Style 2: Explicit `enum` state-machine `switch` macros + SBO zero-alloc frame (ISO C11)
 *   Style 3: Continuation-passing step function pointers (`next_fn`) + async TCP IO (ISO C11)
 *   Style 4: Computed-`goto` (`&&label`) dispatch (GCC/Clang extension, `-Wpedantic`-clean)
 */

#include <fast_task/c_api.h>

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FT_CHECK(cond)                                                                             \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            fprintf(stderr, "CHECK FAILED (%s:%d): %s\n", __FILE__, __LINE__, #cond);              \
            abort();                                                                               \
        }                                                                                          \
    } while (0)

/* ========================================================================= */
/*  Style 1: Protothreads / Duff's-device `__LINE__` `switch` macros         */
/* ========================================================================= */
/* Note: Like standard Protothreads, do not wrap `FT_PT_AWAIT_*` inside       */
/* nested `switch` statements in the same function, and store locals across  */
/* awaits inside the coroutine frame struct rather than C stack variables.   */

typedef struct ft_pt_header {
    unsigned pc;
    ft_enter_state_t es;
    ft_enter_state_t timer_es;
} ft_pt_header_t;

static void ft_pt_init(ft_pt_header_t* pt) {
    pt->pc = 0;
    ft_enter_state_init(&pt->es);
    ft_enter_state_init(&pt->timer_es);
}

static void ft_pt_destroy(ft_pt_header_t* pt) {
    ft_enter_state_release(&pt->es);
    ft_enter_state_release(&pt->timer_es);
}

#define FT_PT_BEGIN(pt_ptr, self_var)                                                              \
    ft_task_t* self_var = ft_scheduler_current_context_task();                                   \
    FT_CHECK((self_var) != NULL);                                                                  \
    switch ((pt_ptr)->pc) {                                                                        \
        case 0:;

#define FT_PT_AWAIT(pt_ptr, self_var, status_expr, ready_lval)                                     \
    do {                                                                                           \
        (ready_lval) = false;                                                                      \
        FT_CHECK((status_expr) == FT_STATUS_OK);                                                   \
        if (!(ready_lval)) {                                                                       \
            (pt_ptr)->pc = (unsigned)__LINE__;                                                     \
            ft_task_release(self_var);                                                             \
            return;                                                                                \
        }                                                                                          \
        if (0) {                                                                                   \
            case __LINE__:;                                                                        \
        }                                                                                          \
        ft_enter_state_release(&(pt_ptr)->es);                                                     \
    } while (0)

#define FT_PT_YIELD(pt_ptr, self_var)                                                              \
    do {                                                                                           \
        bool _ft_pt_r = false;                                                                     \
        FT_PT_AWAIT(pt_ptr, self_var, ft_this_task_enter_yield(&(pt_ptr)->es, &_ft_pt_r), _ft_pt_r); \
    } while (0)

#define FT_PT_SLEEP_NS(pt_ptr, self_var, duration_ns)                                              \
    do {                                                                                           \
        bool _ft_pt_r = false;                                                                     \
        FT_PT_AWAIT(                                                                               \
            pt_ptr,                                                                                \
            self_var,                                                                              \
            ft_this_task_enter_sleep_until(&(pt_ptr)->es, ft_deadline_after_ns(duration_ns), &_ft_pt_r), \
            _ft_pt_r                                                                               \
        );                                                                                         \
    } while (0)

#define FT_PT_END(pt_ptr, self_var)                                                                \
    }                                                                                              \
    (pt_ptr)->pc = (unsigned)-1;                                                                   \
    ft_enter_state_release(&(pt_ptr)->es);                                                         \
    ft_this_task_the_coroutine_ended(self_var);                                                    \
    ft_task_release(self_var);                                                                     \
    return

/* --- Scenario 1A: Protothread exercising yield, sleep, task_enter_wait, future_enter_wait --- */

struct pt_workflow_frame {
    ft_pt_header_t pt;
    ft_task_t* child_task;
    ft_future_t* child_future;
    int yield_resumes;
    int future_value;
    bool timed_out_sleep;
    atomic_int* out_done;
};

static void* double_work_fn(void* arg, bool* out_failed) {
    int* in = (int*)arg;
    int* res = (int*)malloc(sizeof(int));
    FT_CHECK(res != NULL);
    *res = (*in) * 2;
    *out_failed = false;
    return res;
}

static void child_increment_fn(void* arg) {
    atomic_int* v = (atomic_int*)arg;
    atomic_fetch_add(v, 10);
}

static void pt_workflow_on_start(void* state) {
    struct pt_workflow_frame* f = (struct pt_workflow_frame*)state;
    bool ready = false;
    void* val_ptr = NULL;

    FT_PT_BEGIN(&f->pt, self);

    /* 1) Cooperative yield */
    f->yield_resumes = 0;
    FT_PT_YIELD(&f->pt, self);
    f->yield_resumes += 1;

    /* 2) Timed sleep on the global timing wheel (does not block worker thread) */
    FT_PT_SLEEP_NS(&f->pt, self, 10LL * 1000LL * 1000LL);
    f->timed_out_sleep = ft_task_has_wait_timed_out(self);

    /* 3) Await another ft_task_t asynchronously */
    FT_PT_AWAIT(&f->pt, self, ft_task_enter_wait(f->child_task, self, &f->pt.es, &ready), ready);

    /* 4) Await an ft_future_t asynchronously */
    FT_PT_AWAIT(&f->pt, self, ft_future_enter_wait(f->child_future, self, &f->pt.es, &ready), ready);
    FT_CHECK(ft_future_get(f->child_future, &val_ptr) == FT_STATUS_OK && val_ptr != NULL);
    f->future_value = *(int*)val_ptr;

    atomic_store(f->out_done, f->future_value + f->yield_resumes);
    FT_PT_END(&f->pt, self);
}

static void pt_workflow_on_destruct(void* state) {
    struct pt_workflow_frame* f = (struct pt_workflow_frame*)state;
    ft_pt_destroy(&f->pt);
    ft_task_release(f->child_task);
    ft_future_destroy(f->child_future);
    free(f);
}

/* --- Scenario 1B: Protothread exercising mutex enter_wait, timed try-lock, and CV enter_wait --- */

struct pt_sync_frame {
    ft_pt_header_t pt;
    ft_mutex_t* mtx;
    ft_condition_variable_t* cv;
    bool* cond_ready;
    bool timed_lock_got;
    atomic_int* timed_wait_done;
    int* shared_sum;
    atomic_int* done;
};

static void pt_sync_on_start(void* state) {
    struct pt_sync_frame* f = (struct pt_sync_frame*)state;
    bool acquired = false;
    bool cv_ready = false;

    FT_PT_BEGIN(&f->pt, self);

    /* Timed mutex attempt against an already-locked mutex -> expected timeout */
    FT_PT_AWAIT(
        &f->pt,
        self,
        ft_mutex_enter_wait_until(
            f->mtx,
            self,
            &f->pt.es,
            &f->pt.timer_es,
            ft_deadline_after_ns(5LL * 1000LL * 1000LL),
            &acquired
        ),
        acquired
    );
    /* Recompute actual outcome on resume via ft_task_has_wait_timed_out(self) */
    f->timed_lock_got = acquired || !ft_task_has_wait_timed_out(self);
    FT_CHECK(!f->timed_lock_got);
    atomic_store(f->timed_wait_done, 1);

    /* Acquire mutex asynchronously (suspends until producer unlocks, resumes holding mtx) */
    FT_PT_AWAIT(&f->pt, self, ft_mutex_enter_wait(f->mtx, self, &f->pt.es, &acquired), acquired);

    /* Condition variable wait loop: scheduler unlocks mtx while parked and relocks before resume */
    while (!*(f->cond_ready)) {
        FT_PT_AWAIT(
            &f->pt,
            self,
            ft_condition_variable_enter_wait(f->cv, f->mtx, self, &f->pt.es, &cv_ready),
            cv_ready
        );
    }

    *(f->shared_sum) += 100;
    FT_CHECK(ft_mutex_unlock(f->mtx) == FT_STATUS_OK);
    atomic_store(f->done, 1);

    FT_PT_END(&f->pt, self);
}

static void pt_sync_on_destruct(void* state) {
    struct pt_sync_frame* f = (struct pt_sync_frame*)state;
    ft_pt_destroy(&f->pt);
    free(f);
}

/* ========================================================================= */
/*  Style 2: Explicit `enum` State-Machine + Zero-Alloc SBO Inplace Frame    */
/* ========================================================================= */
/* Strictly structured ISO C state machine without Duff's-device quirks:     */
/* safe inside nested loops/switches and easy to inspect in a debugger.      */
/*                                                                           */
/* Notice `ft_enter_state_t` is 128 bytes (> FT_TASK_SBO_SIZE == 64), so an  */
/* in-place SBO frame cannot embed `ft_enter_state_t`. Cooperative           */
/* `ft_this_task_enter_yield` does not retain anything in `enter_state`      */
/* across suspension, so a temporary stack `ft_enter_state_t` works cleanly  */
/* with a <= 64-byte zero-heap SBO coroutine frame!                          */

enum sm_sbo_step {
    SM_STEP_INIT = 0,
    SM_STEP_FIRST_YIELD = 1,
    SM_STEP_SECOND_YIELD = 2,
    SM_STEP_DONE = 3
};

struct sm_sbo_frame {
    enum sm_sbo_step step;
    int sum;
    atomic_int* out_sum;
};

#define FT_SM_BEGIN(frame_ptr, self_var)                                                           \
    ft_task_t* self_var = ft_scheduler_current_context_task();                                   \
    FT_CHECK((self_var) != NULL);                                                                  \
    switch ((frame_ptr)->step)

#define FT_SM_TRANSITION_RETURN(frame_ptr, next_step_val, self_var)                                \
    do {                                                                                           \
        (frame_ptr)->step = (next_step_val);                                                       \
        ft_task_release(self_var);                                                                 \
        return;                                                                                    \
    } while (0)

#define FT_SM_FINISH(frame_ptr, done_step_val, self_var)                                           \
    do {                                                                                           \
        (frame_ptr)->step = (done_step_val);                                                       \
        ft_this_task_the_coroutine_ended(self_var);                                                \
        ft_task_release(self_var);                                                                 \
        return;                                                                                    \
    } while (0)

static void sm_sbo_on_start(void* state) {
    struct sm_sbo_frame* f = (struct sm_sbo_frame*)state;

    FT_SM_BEGIN(f, self) {
        case SM_STEP_INIT: {
            ft_enter_state_t local_es;
            bool ready = false;
            ft_enter_state_init(&local_es);
            f->sum = 10;
            FT_CHECK(ft_this_task_enter_yield(&local_es, &ready) == FT_STATUS_OK);
            ft_enter_state_release(&local_es);
            if (!ready)
                FT_SM_TRANSITION_RETURN(f, SM_STEP_FIRST_YIELD, self);
            /* fallthrough when immediately ready */
        }
        /* fall through */
        case SM_STEP_FIRST_YIELD: {
            ft_enter_state_t local_es;
            bool ready = false;
            ft_enter_state_init(&local_es);
            f->sum += 20;
            FT_CHECK(ft_this_task_enter_yield(&local_es, &ready) == FT_STATUS_OK);
            ft_enter_state_release(&local_es);
            if (!ready)
                FT_SM_TRANSITION_RETURN(f, SM_STEP_SECOND_YIELD, self);
        }
        /* fall through */
        case SM_STEP_SECOND_YIELD: {
            f->sum += 12;
            atomic_store(f->out_sum, f->sum);
            FT_SM_FINISH(f, SM_STEP_DONE, self);
        }
        default: {
            FT_SM_FINISH(f, SM_STEP_DONE, self);
        }
    }
}

static void sm_sbo_on_destruct(void* state) {
    /* In-place SBO storage lives inside task_object::sbo_buffer: NEVER call free(state)! */
    (void)state;
}

/* ========================================================================= */
/*  Style 3: Continuation-Passing Step Pointers (`next_fn`) + Cancellation   */
/* ========================================================================= */
/* Common in C async I/O / kernel frameworks: each step sets `next_fn` and   */
/* delegates cleanly instead of maintaining one large switch body.           */

struct cps_frame;
typedef void (*cps_step_fn)(struct cps_frame* f, ft_task_t* self);

struct cps_frame {
    cps_step_fn next;
    ft_enter_state_t es;
    ft_mutex_t* blocked_mtx;
    atomic_int* entered_wait;
    atomic_int* on_cancel_calls;
    atomic_int* on_destruct_calls;
};

static void cps_dispatcher_on_start(void* state) {
    struct cps_frame* f = (struct cps_frame*)state;
    ft_task_t* self = ft_scheduler_current_context_task();
    FT_CHECK(self != NULL);
    f->next(f, self);
    ft_task_release(self);
}

static void cps_step_after_lock(struct cps_frame* f, ft_task_t* self) {
    /* If resumed after lock was released instead of cancelled, unlock & end cleanly. */
    FT_CHECK(ft_mutex_unlock(f->blocked_mtx) == FT_STATUS_OK);
    ft_enter_state_release(&f->es);
    ft_this_task_the_coroutine_ended(self);
}

static void cps_step_acquire(struct cps_frame* f, ft_task_t* self) {
    bool acquired = false;
    FT_CHECK(ft_mutex_enter_wait(f->blocked_mtx, self, &f->es, &acquired) == FT_STATUS_OK);
    if (!acquired) {
        f->next = cps_step_after_lock;
        atomic_store(f->entered_wait, 1);
        return; /* Wait cleanly until woken or cancelled */
    }
    cps_step_after_lock(f, self);
}

static void cps_on_cancel(void* state) {
    struct cps_frame* f = (struct cps_frame*)state;
    atomic_fetch_add(f->on_cancel_calls, 1);
}

static void cps_on_destruct(void* state) {
    struct cps_frame* f = (struct cps_frame*)state;
    ft_enter_state_release(&f->es);
    atomic_fetch_add(f->on_destruct_calls, 1);
    free(f);
}

#ifdef FT_TEST_ENABLE_IO
/* --- Style 3B: Continuation-passing foreign coroutine doing async TCP IO (`ft_net_state_t`) --- */

struct tcp_cps_frame;
typedef void (*tcp_cps_fn)(struct tcp_cps_frame* f, ft_task_t* self);

struct tcp_cps_frame {
    tcp_cps_fn next;
    ft_net_state_t net_es;
    const ft_net_address_t* addr;
    ft_tcp_configuration_t cfg;
    ft_tcp_socket_t* sock;
    int32_t io_bytes;
    uint8_t recv_buf[32];
    atomic_int* ok;
};

static void tcp_cps_on_start(void* state) {
    struct tcp_cps_frame* f = (struct tcp_cps_frame*)state;
    ft_task_t* self = ft_scheduler_current_context_task();
    FT_CHECK(self != NULL);
    f->next(f, self);
    ft_task_release(self);
}

static void tcp_cps_on_close(struct tcp_cps_frame* f, ft_task_t* self) {
    FT_CHECK(ft_net_state_get_error(&f->net_es) == FT_TCP_ERR_NONE);
    ft_net_state_release(&f->net_es);
    ft_tcp_socket_destroy(f->sock);
    f->sock = NULL;
    atomic_store(f->ok, 1);
    ft_this_task_the_coroutine_ended(self);
}

static void tcp_cps_on_recv(struct tcp_cps_frame* f, ft_task_t* self) {
    bool ready = false;
    FT_CHECK(ft_net_state_get_error(&f->net_es) == FT_TCP_ERR_NONE);
    FT_CHECK(f->io_bytes == 4 && memcmp(f->recv_buf, "pong", 4) == 0);
    f->next = tcp_cps_on_close;
    FT_CHECK(ft_tcp_socket_enter_close(f->sock, self, &f->net_es, &ready) == FT_STATUS_OK);
    if (ready)
        tcp_cps_on_close(f, self);
}

static void tcp_cps_on_send(struct tcp_cps_frame* f, ft_task_t* self) {
    bool ready = false;
    FT_CHECK(ft_net_state_get_error(&f->net_es) == FT_TCP_ERR_NONE);
    FT_CHECK(f->io_bytes == 4);
    f->io_bytes = 0;
    f->next = tcp_cps_on_recv;
    FT_CHECK(
        ft_tcp_socket_enter_recv(
            f->sock, self, &f->net_es, &f->io_bytes, f->recv_buf, sizeof(f->recv_buf), &ready
        ) == FT_STATUS_OK
    );
    if (ready)
        tcp_cps_on_recv(f, self);
}

static void tcp_cps_on_connect(struct tcp_cps_frame* f, ft_task_t* self) {
    bool ready = false;
    FT_CHECK(ft_net_state_get_error(&f->net_es) == FT_TCP_ERR_NONE);
    FT_CHECK(ft_tcp_socket_has_value(f->sock));
    f->io_bytes = 0;
    f->next = tcp_cps_on_send;
    FT_CHECK(
        ft_tcp_socket_enter_send(
            f->sock, self, &f->net_es, &f->io_bytes, (const uint8_t*)"ping", 4, &ready
        ) == FT_STATUS_OK
    );
    if (ready)
        tcp_cps_on_send(f, self);
}

static void tcp_cps_begin(struct tcp_cps_frame* f, ft_task_t* self) {
    bool ready = false;
    f->next = tcp_cps_on_connect;
    FT_CHECK(
        ft_tcp_socket_enter_connect(self, &f->net_es, f->sock, f->addr, &f->cfg, &ready) == FT_STATUS_OK
    );
    if (ready)
        tcp_cps_on_connect(f, self);
}

static void tcp_cps_on_destruct(void* state) {
    struct tcp_cps_frame* f = (struct tcp_cps_frame*)state;
    ft_net_state_release(&f->net_es);
    if (f->sock)
        ft_tcp_socket_destroy(f->sock);
    free(f);
}

static void tcp_ping_server_fn(void* ud) {
    ft_tcp_listener_t* listener = (ft_tcp_listener_t*)ud;
    ft_status_t st = FT_STATUS_OK;
    ft_tcp_socket_t* peer = ft_tcp_listener_accept(listener, &st);
    FT_CHECK(st == FT_STATUS_OK && peer != NULL);

    uint8_t buf[16];
    int32_t rn = 0;
    FT_CHECK(ft_tcp_socket_recv(peer, buf, sizeof(buf), &rn) == FT_STATUS_OK && rn == 4);
    FT_CHECK(memcmp(buf, "ping", 4) == 0);

    int32_t wn = 0;
    FT_CHECK(ft_tcp_socket_send(peer, (const uint8_t*)"pong", 4, &wn) == FT_STATUS_OK && wn == 4);
    FT_CHECK(ft_tcp_socket_close(peer) == FT_STATUS_OK);
    ft_tcp_socket_destroy(peer);
}
#endif /* FT_TEST_ENABLE_IO */

/* ========================================================================= */
/*  Style 4: Computed-`goto` / Labels-as-Values (`&&label`) — GCC / Clang     */
/* ========================================================================= */
/* Direct-threaded state machine popular in high-performance C interpreters. */
/* Wrapped with `__extension__` so `-Wall -Wextra -Wpedantic` stays clean.   */

#if (defined(__GNUC__) || defined(__clang__)) && !defined(_MSC_VER)
struct cg_frame {
    void* label;
    ft_enter_state_t es;
    int value;
    atomic_int* out_value;
};

#define FT_CG_BEGIN(f_ptr, self_var)                                                               \
    ft_task_t* self_var = ft_scheduler_current_context_task();                                   \
    FT_CHECK((self_var) != NULL);                                                                  \
    if ((f_ptr)->label != NULL) {                                                                  \
        _Pragma("GCC diagnostic push")                                                             \
        _Pragma("GCC diagnostic ignored \"-Wpedantic\"")                                           \
        goto *(f_ptr)->label;                                                                      \
        _Pragma("GCC diagnostic pop")                                                              \
    }

#define FT_CG_CONCAT2(a, b) a##b
#define FT_CG_CONCAT(a, b) FT_CG_CONCAT2(a, b)

#define FT_CG_AWAIT(f_ptr, self_var, status_expr, ready_lval)                                      \
    do {                                                                                           \
        (ready_lval) = false;                                                                      \
        FT_CHECK((status_expr) == FT_STATUS_OK);                                                   \
        if (!(ready_lval)) {                                                                       \
            (f_ptr)->label = __extension__ &&FT_CG_CONCAT(_ft_cg_resume_, __LINE__);               \
            ft_task_release(self_var);                                                             \
            return;                                                                                \
        }                                                                                          \
    FT_CG_CONCAT(_ft_cg_resume_, __LINE__):;                                                       \
        ft_enter_state_release(&(f_ptr)->es);                                                      \
    } while (0)

#define FT_CG_END(f_ptr, self_var)                                                                 \
    do {                                                                                           \
        ft_enter_state_release(&(f_ptr)->es);                                                      \
        ft_this_task_the_coroutine_ended(self_var);                                                \
        ft_task_release(self_var);                                                                 \
        return;                                                                                    \
    } while (0)

static void cg_coro_on_start(void* state) {
    struct cg_frame* f = (struct cg_frame*)state;
    bool ready = false;

    FT_CG_BEGIN(f, self);
    f->value = 5;
    FT_CG_AWAIT(f, self, ft_this_task_enter_yield(&f->es, &ready), ready);
    f->value *= 7;
    FT_CG_AWAIT(
        f,
        self,
        ft_this_task_enter_sleep_until(&f->es, ft_deadline_after_ns(5LL * 1000LL * 1000LL), &ready),
        ready
    );
    f->value += 7;
    atomic_store(f->out_value, f->value);
    FT_CG_END(f, self);
}

static void cg_coro_on_destruct(void* state) {
    struct cg_frame* f = (struct cg_frame*)state;
    ft_enter_state_release(&f->es);
    free(f);
}
#endif

/* ========================================================================= */
/*  Test Runner                                                              */
/* ========================================================================= */

int main(void) {
    ft_worker_pool_options_t opts;
    ft_worker_pool_options_init(&opts);
    opts.name = "c_foreign_coro_pool";
    opts.initial_workers = 2;
    opts.min_workers = 1;
    opts.max_workers = 4;
    opts.start_with_worker_per_core = false;

    ft_status_t st = FT_STATUS_OK;
    ft_worker_pool_t* pool = ft_worker_pool_create(&opts, &st);
    FT_CHECK(st == FT_STATUS_OK && pool != NULL);

    /* ---- Style 1A: Protothreads workflow (yield, sleep, task, future) ---- */
    {
        atomic_int child_acc = 0;
        ft_task_t* child = ft_task_create(
            child_increment_fn, (void*)&child_acc, NULL, NULL, FT_PRIORITY_NORMAL, false
        );
        FT_CHECK(child != NULL);
        FT_CHECK(ft_worker_pool_post(pool, child) == FT_STATUS_OK);

        int* fut_arg = (int*)malloc(sizeof(int));
        FT_CHECK(fut_arg != NULL);
        *fut_arg = 21;
        ft_future_t* fut = ft_future_start(double_work_fn, fut_arg, free, free, pool);
        FT_CHECK(fut != NULL);

        atomic_int done = 0;
        struct pt_workflow_frame* f = (struct pt_workflow_frame*)calloc(1, sizeof(*f));
        FT_CHECK(f != NULL);
        ft_pt_init(&f->pt);
        f->child_task = ft_task_retain(child);
        f->child_future = fut;
        f->out_done = &done;

        ft_task_vtable_t vt = {
            .on_await = NULL,
            .on_cancel = NULL,
            .on_start = pt_workflow_on_start,
            .on_exception = NULL,
            .on_destruct = pt_workflow_on_destruct,
            .heap_allocated = false
        };
        ft_task_t* coro = ft_task_create_with_vtable(&vt, f, true, true);
        FT_CHECK(coro != NULL);
        FT_CHECK(ft_worker_pool_post(pool, coro) == FT_STATUS_OK);
        FT_CHECK(ft_task_await(coro) == FT_STATUS_OK);
        FT_CHECK(ft_task_is_ended(coro));
        FT_CHECK(atomic_load(&child_acc) == 10);
        FT_CHECK(atomic_load(&done) == 43); /* 21*2 + 1 yield resume */
        ft_task_release(coro);
        ft_task_release(child);
    }

    /* ---- Style 1B: Protothreads contended timed mutex + CV enter_wait ---- */
    {
        ft_mutex_t* mtx = ft_mutex_create();
        ft_condition_variable_t* cv = ft_condition_variable_create();
        bool cond_ready = false;
        int shared_sum = 0;
        atomic_int timed_wait_done = 0;
        atomic_int done = 0;

        /* Lock mutex on main thread so coroutine deterministically observes timeout */
        FT_CHECK(ft_mutex_lock(mtx) == FT_STATUS_OK);

        struct pt_sync_frame* f = (struct pt_sync_frame*)calloc(1, sizeof(*f));
        FT_CHECK(f != NULL);
        ft_pt_init(&f->pt);
        f->mtx = mtx;
        f->cv = cv;
        f->cond_ready = &cond_ready;
        f->timed_wait_done = &timed_wait_done;
        f->shared_sum = &shared_sum;
        f->done = &done;

        ft_task_vtable_t vt = {
            .on_await = NULL,
            .on_cancel = NULL,
            .on_start = pt_sync_on_start,
            .on_exception = NULL,
            .on_destruct = pt_sync_on_destruct,
            .heap_allocated = false
        };
        ft_task_t* coro = ft_task_create_with_vtable(&vt, f, true, true);
        FT_CHECK(ft_worker_pool_post(pool, coro) == FT_STATUS_OK);

        /* Wait until the 5 ms mutex wait timed out, then unlock so enter_wait acquires mtx */
        while (atomic_load(&timed_wait_done) == 0)
            ft_native_this_thread_yield();
        FT_CHECK(ft_mutex_unlock(mtx) == FT_STATUS_OK);

        /* Wait until coroutine parked on CV, then set predicate and notify under mutex */
        while (!ft_condition_variable_has_waiters(cv))
            ft_native_this_thread_yield();
        FT_CHECK(ft_mutex_lock(mtx) == FT_STATUS_OK);
        cond_ready = true;
        shared_sum += 5;
        ft_condition_variable_notify_one(cv);
        FT_CHECK(ft_mutex_unlock(mtx) == FT_STATUS_OK);

        FT_CHECK(ft_task_await(coro) == FT_STATUS_OK);
        FT_CHECK(atomic_load(&done) == 1);
        FT_CHECK(shared_sum == 105);

        ft_task_release(coro);
        ft_condition_variable_destroy(cv);
        ft_mutex_destroy(mtx);
    }

    /* ---- Style 2: Explicit enum state machine in zero-heap SBO storage ---- */
    {
        FT_CHECK(sizeof(struct sm_sbo_frame) <= FT_TASK_SBO_SIZE);
        atomic_int out_sum = 0;
        struct sm_sbo_frame init_s = {SM_STEP_INIT, 0, &out_sum};
        void* sbo_ptr = NULL;
        ft_task_vtable_t vt = {
            .on_await = NULL,
            .on_cancel = NULL,
            .on_start = sm_sbo_on_start,
            .on_exception = NULL,
            .on_destruct = sm_sbo_on_destruct,
            .heap_allocated = false
        };
        ft_task_t* coro = ft_task_create_inplace(&vt, &init_s, sizeof(init_s), true, true, &sbo_ptr);
        FT_CHECK(coro != NULL && sbo_ptr != NULL);
        FT_CHECK(ft_worker_pool_post(pool, coro) == FT_STATUS_OK);
        FT_CHECK(ft_task_await(coro) == FT_STATUS_OK);
        FT_CHECK(atomic_load(&out_sum) == 42);
        ft_task_release(coro);
    }

    /* ---- Style 3A: Continuation-passing step pointers + mid-wait cancellation ---- */
    {
        ft_mutex_t* mtx = ft_mutex_create();
        FT_CHECK(ft_mutex_lock(mtx) == FT_STATUS_OK);

        atomic_int entered_wait = 0;
        atomic_int on_cancel_calls = 0;
        atomic_int on_destruct_calls = 0;

        struct cps_frame* f = (struct cps_frame*)calloc(1, sizeof(*f));
        FT_CHECK(f != NULL);
        ft_enter_state_init(&f->es);
        f->next = cps_step_acquire;
        f->blocked_mtx = mtx;
        f->entered_wait = &entered_wait;
        f->on_cancel_calls = &on_cancel_calls;
        f->on_destruct_calls = &on_destruct_calls;

        ft_task_vtable_t vt = {
            .on_await = NULL,
            .on_cancel = cps_on_cancel,
            .on_start = cps_dispatcher_on_start,
            .on_exception = NULL,
            .on_destruct = cps_on_destruct,
            .heap_allocated = false
        };
        ft_task_t* coro = ft_task_create_with_vtable(&vt, f, true, true);
        FT_CHECK(ft_worker_pool_post(pool, coro) == FT_STATUS_OK);

        while (atomic_load(&entered_wait) == 0)
            ft_native_this_thread_yield();

        FT_CHECK(ft_task_await_notify_cancel(coro) == FT_STATUS_OK);
        FT_CHECK(ft_task_is_ended(coro));
        FT_CHECK(ft_task_is_cancellation_requested(coro));
        FT_CHECK(atomic_load(&on_cancel_calls) == 1);

        ft_task_release(coro);
        ft_worker_pool_wait_idle(pool, FT_TIME_POINT_MAX);
        FT_CHECK(atomic_load(&on_destruct_calls) == 1);

        FT_CHECK(ft_mutex_unlock(mtx) == FT_STATUS_OK);
        ft_mutex_destroy(mtx);
    }

#ifdef FT_TEST_ENABLE_IO
    /* ---- Style 3B: Continuation-passing TCP client coroutine (`ft_net_state_t`) ---- */
    {
        FT_CHECK(ft_init_networking() == 0);
        ft_net_address_t* bind_addr = ft_net_address_from_ip_port("127.0.0.1", 0, &st);
        FT_CHECK(st == FT_STATUS_OK && bind_addr != NULL);
        ft_tcp_configuration_t cfg;
        ft_tcp_configuration_init(&cfg);
        ft_tcp_listener_t* listener = ft_tcp_listener_bind(bind_addr, &cfg, &st);
        ft_net_address_destroy(bind_addr);
        FT_CHECK(st == FT_STATUS_OK && listener != NULL);

        ft_net_address_t* local_addr = ft_tcp_listener_local_address(listener);
        FT_CHECK(local_addr != NULL && ft_net_address_port(local_addr) != 0);

        ft_task_t* srv = ft_task_create(
            tcp_ping_server_fn, listener, NULL, NULL, FT_PRIORITY_HIGH, false
        );
        FT_CHECK(ft_worker_pool_post(pool, srv) == FT_STATUS_OK);

        atomic_int cli_ok = 0;
        struct tcp_cps_frame* tf = (struct tcp_cps_frame*)calloc(1, sizeof(*tf));
        FT_CHECK(tf != NULL);
        ft_net_state_init(&tf->net_es);
        tf->next = tcp_cps_begin;
        tf->addr = local_addr;
        ft_tcp_configuration_init(&tf->cfg);
        tf->sock = ft_tcp_socket_create_empty();
        FT_CHECK(tf->sock != NULL);
        tf->ok = &cli_ok;

        ft_task_vtable_t vt = {
            .on_await = NULL,
            .on_cancel = NULL,
            .on_start = tcp_cps_on_start,
            .on_exception = NULL,
            .on_destruct = tcp_cps_on_destruct,
            .heap_allocated = false
        };
        ft_task_t* cli_coro = ft_task_create_with_vtable(&vt, tf, true, true);
        FT_CHECK(ft_worker_pool_post(pool, cli_coro) == FT_STATUS_OK);

        FT_CHECK(ft_task_await(srv) == FT_STATUS_OK);
        FT_CHECK(ft_task_await(cli_coro) == FT_STATUS_OK);
        FT_CHECK(atomic_load(&cli_ok) == 1);

        ft_task_release(cli_coro);
        ft_task_release(srv);
        FT_CHECK(ft_tcp_listener_close(listener) == FT_STATUS_OK);
        ft_tcp_listener_destroy(listener);
        ft_net_address_destroy(local_addr);
        ft_deinit_networking();
    }
#endif

    /* ---- Style 4: Computed-goto / Labels-as-values (GCC / Clang) ---- */
#if (defined(__GNUC__) || defined(__clang__)) && !defined(_MSC_VER)
    {
        atomic_int out_val = 0;
        struct cg_frame* f = (struct cg_frame*)calloc(1, sizeof(*f));
        FT_CHECK(f != NULL);
        ft_enter_state_init(&f->es);
        f->out_value = &out_val;

        ft_task_vtable_t vt = {
            .on_await = NULL,
            .on_cancel = NULL,
            .on_start = cg_coro_on_start,
            .on_exception = NULL,
            .on_destruct = cg_coro_on_destruct,
            .heap_allocated = false
        };
        ft_task_t* coro = ft_task_create_with_vtable(&vt, f, true, true);
        FT_CHECK(ft_worker_pool_post(pool, coro) == FT_STATUS_OK);
        FT_CHECK(ft_task_await(coro) == FT_STATUS_OK);
        FT_CHECK(atomic_load(&out_val) == 42); /* (5 * 7) + 7 */
        ft_task_release(coro);
    }
#endif

    ft_worker_pool_wait_idle(pool, FT_TIME_POINT_MAX);
    ft_worker_pool_destroy(pool);
    ft_scheduler_shut_down();
    return 0;
}
