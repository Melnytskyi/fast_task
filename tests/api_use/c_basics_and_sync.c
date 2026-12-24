// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

/*
 * Example: Ergonomic C11 Quickstart (`worker_pool`, `task_group`, Sync, Channels)
 * ================================================================================
 *
 * Demonstrates everyday usage of `fast_task`'s C API without custom vtables:
 *   - Configuring and destroying a `ft_worker_pool_t*`
 *   - Submitting tasks, `ft_task_group_t*`, and `ft_parallel_for`
 *   - Channels (`ft_channel_t*`, `ft_spsc_channel_t*`, `ft_oneshot_t*`) & `ft_future_t*`
 *   - Mutex, latch, deadline timer, and cooperative cancellation source
 */

#include <fast_task/c_api.h>

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define FT_CHECK(cond)                                                                             \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            fprintf(stderr, "CHECK FAILED (%s:%d): %s\n", __FILE__, __LINE__, #cond);              \
            abort();                                                                               \
        }                                                                                          \
    } while (0)

struct range_sum_ctx {
    const int* items;
    atomic_int* total;
};

static void parallel_sum_chunk(size_t begin, size_t end, void* user_data) {
    struct range_sum_ctx* ctx = (struct range_sum_ctx*)user_data;
    int local = 0;
    for (size_t i = begin; i < end; ++i)
        local += ctx->items[i];
    atomic_fetch_add(ctx->total, local);
}

struct group_job_ctx {
    atomic_int* sum;
    int addend;
    ft_latch_t* latch;
};

static void group_job_fn(void* ud) {
    struct group_job_ctx* ctx = (struct group_job_ctx*)ud;
    atomic_fetch_add(ctx->sum, ctx->addend);
    ft_latch_count_down(ctx->latch, 1);
}

static void* compute_square_fn(void* ud, bool* out_failed) {
    int* arg = (int*)ud;
    int* out = (int*)malloc(sizeof(int));
    FT_CHECK(out != NULL);
    *out = (*arg) * (*arg);
    *out_failed = false;
    return out;
}

static void destroy_heap_int(void* p) {
    free(p);
}

struct cancel_worker_ctx {
    ft_cancellation_token_t* tok;
    atomic_int* observed_cancel;
};

static void cancellable_worker_fn(void* ud) {
    struct cancel_worker_ctx* ctx = (struct cancel_worker_ctx*)ud;
    FT_CHECK(ft_cancellation_token_wait(ctx->tok) == FT_STATUS_OK);
    if (ft_cancellation_token_is_cancelled(ctx->tok))
        atomic_store(ctx->observed_cancel, 1);
}

int main(void) {
    /* 1) Worker pool configuration */
    ft_worker_pool_options_t opts;
    ft_worker_pool_options_init(&opts);
    opts.name = "c_basics_pool";
    opts.initial_workers = 2;
    opts.min_workers = 1;
    opts.max_workers = 4;
    opts.start_with_worker_per_core = false;

    ft_status_t st = FT_STATUS_OK;
    ft_worker_pool_t* pool = ft_worker_pool_create(&opts, &st);
    FT_CHECK(st == FT_STATUS_OK && pool != NULL);

    /* 2) Structured task_group + latch */
    atomic_int group_sum = 0;
    ft_latch_t* latch = ft_latch_create(4, &st);
    FT_CHECK(st == FT_STATUS_OK && latch != NULL);

    ft_task_group_t* group = ft_task_group_create();
    FT_CHECK(group != NULL);

    struct group_job_ctx jobs[4];
    for (int i = 0; i < 4; ++i) {
        jobs[i].sum = &group_sum;
        jobs[i].addend = i + 1;
        jobs[i].latch = latch;
        FT_CHECK(
            ft_task_group_run_on(group, pool, group_job_fn, &jobs[i], NULL, FT_PRIORITY_NORMAL) ==
            FT_STATUS_OK
        );
    }
    FT_CHECK(ft_latch_wait(latch) == FT_STATUS_OK);
    FT_CHECK(ft_task_group_wait(group) == FT_STATUS_OK);
    FT_CHECK(atomic_load(&group_sum) == 10);
    ft_task_group_destroy(group);
    ft_latch_destroy(latch);

    /* 3) Parallel for */
    int values[64];
    int expected = 0;
    for (int i = 0; i < 64; ++i) {
        values[i] = i + 1;
        expected += values[i];
    }
    atomic_int pfor_sum = 0;
    struct range_sum_ctx pctx = {values, &pfor_sum};
    FT_CHECK(ft_parallel_for(0, 64, parallel_sum_chunk, &pctx, 8, pool) == FT_STATUS_OK);
    FT_CHECK(atomic_load(&pfor_sum) == expected);

    /* 4) Futures, MPMC channel, SPSC channel, and oneshot */
    int* farg = (int*)malloc(sizeof(int));
    *farg = 9;
    ft_future_t* fut = ft_future_start(compute_square_fn, farg, free, free, pool);
    void* fres = NULL;
    FT_CHECK(ft_future_take(fut, &fres) == FT_STATUS_OK && fres != NULL);
    FT_CHECK(*(int*)fres == 81);
    free(fres);
    ft_future_destroy(fut);

    ft_channel_t* ch = ft_channel_create(4, destroy_heap_int);
    int* msg = (int*)malloc(sizeof(int));
    *msg = 123;
    bool sent = false;
    FT_CHECK(ft_channel_send(ch, msg, &sent) == FT_STATUS_OK && sent);
    void* out_msg = NULL;
    bool recvd = false;
    FT_CHECK(ft_channel_recv(ch, &out_msg, &recvd) == FT_STATUS_OK && recvd);
    FT_CHECK(*(int*)out_msg == 123);
    free(out_msg);
    ft_channel_close(ch);
    ft_channel_destroy(ch);

    ft_spsc_channel_t* spsc = ft_spsc_channel_create(4, destroy_heap_int);
    int* sitem = (int*)malloc(sizeof(int));
    *sitem = 77;
    bool pushed = false, popped = false;
    void* sout = NULL;
    FT_CHECK(ft_spsc_channel_push(spsc, sitem, &pushed) == FT_STATUS_OK && pushed);
    FT_CHECK(ft_spsc_channel_pop(spsc, &sout, &popped) == FT_STATUS_OK && popped);
    FT_CHECK(*(int*)sout == 77);
    free(sout);
    ft_spsc_channel_close(spsc);
    ft_spsc_channel_destroy(spsc);

    ft_oneshot_t* os = ft_oneshot_create(destroy_heap_int);
    int* oitem = (int*)malloc(sizeof(int));
    *oitem = 55;
    FT_CHECK(ft_oneshot_send(os, oitem));
    void* oout = NULL;
    FT_CHECK(ft_oneshot_get(os, &oout) == FT_STATUS_OK && *(int*)oout == 55);
    free(oout);
    ft_oneshot_destroy(os);

    /* 5) Deadline timer + cancellation token */
    ft_deadline_timer_t* timer = ft_deadline_timer_create_for(5LL * 1000LL * 1000LL);
    FT_CHECK(ft_deadline_timer_wait(timer) == FT_TIMER_TIMEOUTED);
    ft_deadline_timer_destroy(timer);

    ft_cancellation_source_t* csrc = ft_cancellation_source_create();
    ft_cancellation_token_t* ctok = ft_cancellation_source_token(csrc);
    atomic_int seen_cancel = 0;
    struct cancel_worker_ctx cwctx = {ctok, &seen_cancel};
    ft_task_t* ctask = ft_task_create(
        cancellable_worker_fn, &cwctx, NULL, NULL, FT_NO_DEADLINE, FT_PRIORITY_NORMAL, false
    );
    FT_CHECK(ft_worker_pool_post(pool, ctask) == FT_STATUS_OK);
    FT_CHECK(ft_cancellation_source_request_cancel(csrc));
    FT_CHECK(ft_task_await(ctask) == FT_STATUS_OK);
    FT_CHECK(atomic_load(&seen_cancel) == 1);

    ft_task_release(ctask);
    ft_cancellation_token_destroy(ctok);
    ft_cancellation_source_destroy(csrc);

    ft_worker_pool_wait_idle(pool, FT_TIME_POINT_MAX);
    ft_worker_pool_destroy(pool);
    ft_scheduler_shut_down();
    return 0;
}
