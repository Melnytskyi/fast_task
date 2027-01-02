/* Copyright Danyil Melnytskyi 2026-Present
 *
 * Distributed under the Boost Software License, Version 1.0.
 * (See accompanying file LICENSE or copy at
 * http://www.boost.org/LICENSE_1_0.txt)
 */

#ifndef _WIN32
    #ifndef _POSIX_C_SOURCE
        #define _POSIX_C_SOURCE 200809L
    #endif
#endif

#include <fast_task/c_api.h>

#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
    #include <Windows.h>
#else
    #include <time.h>
#endif

static void ft_test_make_temp_path(char* out, size_t cap, const char* filename) {
    const size_t fname_len = strlen(filename);
#ifdef _WIN32
    char dir[MAX_PATH + 2];
    DWORD len = GetTempPathA(MAX_PATH, dir);
    if (len == 0 || len >= MAX_PATH) {
        fprintf(stderr, "GetTempPathA failed\n");
        abort();
    }
    if (dir[len - 1] != '\\' && dir[len - 1] != '/') {
        dir[len++] = '\\';
        dir[len] = '\0';
    }
    if (len + fname_len + 1 > cap) {
        fprintf(stderr, "temp path buffer too small\n");
        abort();
    }
    memcpy(out, dir, len);
    memcpy(out + len, filename, fname_len + 1);
#else
    static const char prefix[] = "/tmp/";
    const size_t prefix_len = sizeof(prefix) - 1;
    if (prefix_len + fname_len + 1 > cap) {
        fprintf(stderr, "temp path buffer too small\n");
        abort();
    }
    memcpy(out, prefix, prefix_len);
    memcpy(out + prefix_len, filename, fname_len + 1);
#endif
}

static int wait_atomic_eq(atomic_int* flag, int expected, int timeout_ms) {
    int64_t deadline_ns = ft_clock_now_ns() + (int64_t)timeout_ms * 1000000LL;
    for (;;) {
        if (atomic_load(flag) == expected)
            return 1;
        if (ft_clock_now_ns() >= deadline_ns)
            return atomic_load(flag) == expected;
#ifdef _WIN32
        Sleep(1);
#else
        struct timespec ts = {0, 1000000L};
        nanosleep(&ts, NULL);
#endif
    }
}

#define FT_CHECK(cond)                                                               \
    do {                                                                             \
        if (!(cond)) {                                                               \
            fprintf(stderr, "FT_CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            abort();                                                                 \
        }                                                                            \
    } while (0)

struct task_sum_ctx {
    atomic_int* counter;
    int delta;
    atomic_int* destroyed;
};

static void task_add_fn(void* ud) {
    struct task_sum_ctx* ctx = (struct task_sum_ctx*)ud;
    atomic_fetch_add(ctx->counter, ctx->delta);
}

static void current_pool_check_fn(void* ud) {
    atomic_int* ok = (atomic_int*)ud;
    ft_worker_pool_t* cur = ft_this_task_current_pool();
    FT_CHECK(cur != NULL);
    ft_worker_pool_destroy(cur);
    atomic_fetch_add(ok, 1);
}

static void task_ctx_destroy(void* ud) {
    struct task_sum_ctx* ctx = (struct task_sum_ctx*)ud;
    if (ctx->destroyed)
        atomic_fetch_add(ctx->destroyed, 1);
    free(ctx);
}

struct sbo_state {
    atomic_int* started;
    atomic_int* awaited;
    atomic_int* cancelled;
    atomic_int* destructed;
    int value;
};

static void sbo_on_start(void* state) {
    struct sbo_state* s = (struct sbo_state*)state;
    atomic_fetch_add(s->started, 1);
    atomic_fetch_add(s->awaited, s->value);
}

static void sbo_on_await(void* state) {
    struct sbo_state* s = (struct sbo_state*)state;
    atomic_fetch_add(s->awaited, 1);
}

static void sbo_on_cancel(void* state) {
    struct sbo_state* s = (struct sbo_state*)state;
    atomic_fetch_add(s->cancelled, 1);
}

static void sbo_on_destruct(void* state) {
    struct sbo_state* s = (struct sbo_state*)state;
    atomic_fetch_add(s->destructed, 1);
}

struct sync_ctx {
    ft_mutex_t* mtx;
    ft_condition_variable_t* cv;
    ft_semaphore_t* sem;
    ft_latch_t* latch;
    ft_barrier_t* bar;
    ft_manual_reset_event_t* mre;
    ft_auto_reset_event_t* are;
    int* shared_val;
    atomic_int* bar_steps;
};

static void sync_worker_fn(void* ud) {
    struct sync_ctx* c = (struct sync_ctx*)ud;
    FT_CHECK(ft_this_task_is_task());
    FT_CHECK(ft_this_task_yield() == FT_STATUS_OK);
    FT_CHECK(ft_this_task_sleep_for(1000000LL) == FT_STATUS_OK);

    FT_CHECK(ft_mutex_lock(c->mtx) == FT_STATUS_OK);
    *c->shared_val += 1;
    ft_condition_variable_notify_one(c->cv);
    FT_CHECK(ft_mutex_unlock(c->mtx) == FT_STATUS_OK);

    FT_CHECK(ft_semaphore_lock(c->sem) == FT_STATUS_OK);
    ft_semaphore_release(c->sem);

    FT_CHECK(ft_manual_reset_event_wait(c->mre) == FT_STATUS_OK);
    FT_CHECK(ft_auto_reset_event_wait(c->are) == FT_STATUS_OK);
    ft_auto_reset_event_set(c->are); /* hand off token so next waiter wakes cleanly */

    FT_CHECK(ft_barrier_arrive_and_wait(c->bar) == FT_STATUS_OK);
    atomic_fetch_add(c->bar_steps, 1);

    ft_latch_count_down(c->latch, 1);
}

static void barrier_complete_cb(void* ud) {
    atomic_int* completions = (atomic_int*)ud;
    atomic_fetch_add(completions, 1);
}

static void destroy_heap_int(void* p) {
    free(p);
}

static void* future_worker_fn(void* ud, bool* out_failed) {
    int* in = (int*)ud;
    int* out = (int*)malloc(sizeof(int));
    FT_CHECK(out != NULL);
    *out = (*in) * 2;
    *out_failed = false;
    return out;
}

static ft_once_flag_t g_once_flag = FT_ONCE_FLAG_INIT;
static void once_init_fn(void* ud) {
    atomic_int* cnt = (atomic_int*)ud;
    atomic_fetch_add(cnt, 1);
}

static void log_sink_fn(ft_log_level_t lvl, const char* comp, const char* msg, void* ud) {
    (void)lvl;
    (void)comp;
    (void)msg;
    atomic_int* seen = (atomic_int*)ud;
    atomic_fetch_add(seen, 1);
}

struct tcp_server_ctx {
    ft_tcp_listener_t* listener;
    atomic_int* done;
};

static void tcp_server_fn(void* ud) {
    struct tcp_server_ctx* ctx = (struct tcp_server_ctx*)ud;
    ft_status_t st = FT_STATUS_OK;
    ft_tcp_socket_t* peer = ft_tcp_listener_accept(ctx->listener, &st);
    FT_CHECK(st == FT_STATUS_OK && peer != NULL);

    uint8_t buf[32];
    int32_t n = 0;
    FT_CHECK(ft_tcp_socket_recv(peer, buf, sizeof(buf), &n) == FT_STATUS_OK);
    FT_CHECK(n == 5);
    FT_CHECK(memcmp(buf, "hello", 5) == 0);

    int32_t wn = 0;
    FT_CHECK(ft_tcp_socket_send(peer, (const uint8_t*)"world", 5, &wn) == FT_STATUS_OK);
    FT_CHECK(wn == 5);

    FT_CHECK(ft_tcp_socket_close(peer) == FT_STATUS_OK);
    ft_tcp_socket_destroy(peer);
    atomic_store(ctx->done, 1);
}

struct tcp_client_enter_ctx {
    ft_net_address_t* addr;
    atomic_int* ok;
};

static void tcp_client_enter_fn(void* ud) {
    struct tcp_client_enter_ctx* ctx = (struct tcp_client_enter_ctx*)ud;
    ft_net_state_t state;
    ft_net_state_init(&state);
    ft_tcp_socket_t* sock = ft_tcp_socket_create_empty();
    FT_CHECK(sock != NULL);

    ft_task_t* me = ft_task_create(NULL, NULL, NULL, FT_PRIORITY_NORMAL, false);
    FT_CHECK(me != NULL);
    FT_CHECK(!ft_tcp_socket_has_value(sock));
    ft_task_release(me);
    ft_tcp_socket_destroy(sock);
    ft_net_state_release(&state);

    ft_status_t st = FT_STATUS_OK;
    ft_tcp_configuration_t cfg;
    ft_tcp_configuration_init(&cfg);
    sock = ft_tcp_socket_connect(ctx->addr, &cfg, &st);
    FT_CHECK(st == FT_STATUS_OK && sock != NULL && ft_tcp_socket_has_value(sock));
    FT_CHECK(ft_tcp_socket_is_open(sock));

    int32_t wn = 0;
    FT_CHECK(ft_tcp_socket_send(sock, (const uint8_t*)"hello", 5, &wn) == FT_STATUS_OK);
    FT_CHECK(wn == 5);

    uint8_t buf[32];
    int32_t rn = 0;
    FT_CHECK(ft_tcp_socket_recv(sock, buf, sizeof(buf), &rn) == FT_STATUS_OK);
    FT_CHECK(rn == 5 && memcmp(buf, "world", 5) == 0);

    FT_CHECK(ft_tcp_socket_close(sock) == FT_STATUS_OK);
    ft_tcp_socket_destroy(sock);
    atomic_store(ctx->ok, 1);
}

int main(void) {
    FT_CHECK(ft_abi_version() >= 1);
    FT_CHECK(FAST_TASK_VERSION_STRING != NULL);

    atomic_int log_cnt = 0;
    ft_log_sink_t sink = {0};
    sink.callback = log_sink_fn;
    sink.user_data = (void*)&log_cnt;
    ft_log_sink_init(&sink);
    ft_set_log_sink(&sink);
    ft_reset_log_sink();

    int64_t now_ns = ft_clock_now_ns();
    int64_t sat_ns = ft_deadline_after_ns(INT64_MAX);
    FT_CHECK(sat_ns == FT_TIME_POINT_MAX);
    FT_CHECK(now_ns != 0 || sat_ns == FT_TIME_POINT_MAX);

    ft_worker_pool_options_t popts;
    ft_worker_pool_options_init(&popts);
    popts.name = "c_api_pool";
    popts.initial_workers = 2;
    popts.min_workers = 1;
    popts.max_workers = 4;
    popts.start_with_worker_per_core = false;
    popts.fixed_workers = false;
    popts.allow_driver_polling = true;

    ft_status_t st = FT_STATUS_OK;
    ft_worker_pool_t* pool = ft_worker_pool_create(&popts, &st);
    FT_CHECK(st == FT_STATUS_OK && pool != NULL);
    FT_CHECK(!ft_worker_pool_is_global(pool));

    /* Task run + SBO create_inplace */
    atomic_int counter = 0;
    atomic_int ctx_destroyed = 0;
    struct task_sum_ctx* tc = (struct task_sum_ctx*)malloc(sizeof(struct task_sum_ctx));
    tc->counter = &counter;
    tc->delta = 42;
    tc->destroyed = &ctx_destroyed;

    ft_task_t* t = ft_task_create(task_add_fn, tc, task_ctx_destroy, FT_PRIORITY_HIGH, false);
    FT_CHECK(t != NULL);
    FT_CHECK(ft_worker_pool_post(pool, t) == FT_STATUS_OK);
    FT_CHECK(ft_task_await(t) == FT_STATUS_OK);
    ft_task_release(t);
    FT_CHECK(atomic_load(&counter) == 42);
    /* Worker thread holds loc.curr_task briefly after publish_ended_and_notify wakes ft_task_await. */
    FT_CHECK(wait_atomic_eq(&ctx_destroyed, 1, 2000));
    FT_CHECK(atomic_load(&ctx_destroyed) == 1);

    /* SBO create_inplace (fits within FT_TASK_SBO_SIZE == 64 bytes) */
    FT_CHECK(sizeof(struct sbo_state) <= FT_TASK_SBO_SIZE);
    atomic_int sbo_started = 0, sbo_awaited = 0, sbo_cancelled = 0, sbo_destructed = 0;
    ft_task_vtable_t sbo_vt = {
        .on_await = sbo_on_await,
        .on_cancel = sbo_on_cancel,
        .on_start = sbo_on_start,
        .on_destruct = sbo_on_destruct,
        .heap_allocated = false
    };
    struct sbo_state init_s = {&sbo_started, &sbo_awaited, &sbo_cancelled, &sbo_destructed, 7};
    void* sbo_ptr = NULL;
    ft_task_t* sbo_task = ft_task_create_inplace(&sbo_vt, &init_s, sizeof(init_s), false, false, &sbo_ptr);
    FT_CHECK(sbo_task != NULL && sbo_ptr != NULL);
    FT_CHECK(ft_worker_pool_post(pool, sbo_task) == FT_STATUS_OK);
    FT_CHECK(ft_task_await(sbo_task) == FT_STATUS_OK);
    ft_task_release(sbo_task);
    FT_CHECK(atomic_load(&sbo_started) == 1);
    FT_CHECK(atomic_load(&sbo_awaited) >= 8);
    FT_CHECK(atomic_load(&sbo_cancelled) == 0);
    FT_CHECK(wait_atomic_eq(&sbo_destructed, 1, 2000));
    FT_CHECK(atomic_load(&sbo_destructed) == 1);

    /* Synchronization primitives + once + cancellation + deadline_timer */
    ft_mutex_t* mtx = ft_mutex_create();
    ft_condition_variable_t* cv = ft_condition_variable_create();
    ft_semaphore_t* sem = ft_semaphore_create();
    ft_semaphore_set_max_threshold(sem, 2);
    ft_latch_t* latch = ft_latch_create(3, &st);
    FT_CHECK(st == FT_STATUS_OK);
    atomic_int bar_completions = 0;
    atomic_int bar_steps = 0;
    ft_barrier_t* bar = ft_barrier_create(3, barrier_complete_cb, (void*)&bar_completions, &st);
    FT_CHECK(st == FT_STATUS_OK);
    ft_manual_reset_event_t* mre = ft_manual_reset_event_create(false);
    ft_auto_reset_event_t* are = ft_auto_reset_event_create(false);

    int shared_val = 0;
    struct sync_ctx sctx = {mtx, cv, sem, latch, bar, mre, are, &shared_val, &bar_steps};
    ft_task_t* wtasks[3];
    for (int i = 0; i < 3; ++i) {
        wtasks[i] = ft_task_create(sync_worker_fn, &sctx, NULL, FT_PRIORITY_NORMAL, false);
        FT_CHECK(ft_worker_pool_post(pool, wtasks[i]) == FT_STATUS_OK);
    }
    ft_manual_reset_event_set(mre);
    ft_auto_reset_event_set(are);
    FT_CHECK(ft_latch_wait(latch) == FT_STATUS_OK);
    FT_CHECK(shared_val == 3);
    FT_CHECK(atomic_load(&bar_steps) == 3);
    FT_CHECK(atomic_load(&bar_completions) == 1);
    for (int i = 0; i < 3; ++i) {
        FT_CHECK(ft_task_await(wtasks[i]) == FT_STATUS_OK);
        ft_task_release(wtasks[i]);
    }

    ft_auto_reset_event_destroy(are);
    ft_manual_reset_event_destroy(mre);
    ft_barrier_destroy(bar);
    ft_latch_destroy(latch);
    ft_semaphore_destroy(sem);
    ft_condition_variable_destroy(cv);
    ft_mutex_destroy(mtx);

    /* once_flag */
    atomic_int once_cnt = 0;
    FT_CHECK(ft_call_once(&g_once_flag, once_init_fn, (void*)&once_cnt) == FT_STATUS_OK);
    FT_CHECK(ft_call_once(&g_once_flag, once_init_fn, (void*)&once_cnt) == FT_STATUS_OK);
    FT_CHECK(ft_once_flag_is_done(&g_once_flag));
    FT_CHECK(atomic_load(&once_cnt) == 1);

    /* Future, Channel, SPSC, Oneshot */
    int* arg_in = (int*)malloc(sizeof(int));
    *arg_in = 21;
    ft_future_t* fut = ft_future_start(future_worker_fn, arg_in, free, free, pool);
    FT_CHECK(fut != NULL);
    void* borrowed = NULL;
    FT_CHECK(ft_future_get(fut, &borrowed) == FT_STATUS_OK);
    FT_CHECK(*(int*)borrowed == 42);
    void* taken = NULL;
    FT_CHECK(ft_future_take(fut, &taken) == FT_STATUS_OK);
    FT_CHECK(*(int*)taken == 42);
    free(taken);
    ft_future_destroy(fut);

    ft_channel_t* ch = ft_channel_create(4, destroy_heap_int);
    int* item1 = (int*)malloc(sizeof(int));
    *item1 = 99;
    bool sent = false;
    FT_CHECK(ft_channel_send(ch, item1, &sent) == FT_STATUS_OK && sent);
    void* popped = NULL;
    bool recvd = false;
    FT_CHECK(ft_channel_recv(ch, &popped, &recvd) == FT_STATUS_OK && recvd);
    FT_CHECK(*(int*)popped == 99);
    free(popped);
    ft_channel_close(ch);
    ft_channel_destroy(ch);

    ft_oneshot_t* os = ft_oneshot_create(destroy_heap_int);
    int* os_v = (int*)malloc(sizeof(int));
    *os_v = 123;
    FT_CHECK(ft_oneshot_send(os, os_v));
    void* os_out = NULL;
    FT_CHECK(ft_oneshot_get(os, &os_out) == FT_STATUS_OK);
    FT_CHECK(*(int*)os_out == 123);
    free(os_out);
    ft_oneshot_destroy(os);

    /* Networking + File I/O */
#ifdef FT_TEST_ENABLE_IO
    ft_file_flags_t fflags;
    ft_file_share_mode_t fshare;
    ft_file_flags_init(&fflags);
    fflags.delete_on_close = true;
    ft_file_share_mode_init(&fshare);
    char c_tmp_path[512];
    ft_test_make_temp_path(c_tmp_path, sizeof(c_tmp_path), "fast_task_c_api_test.bin");
    ft_file_t* fh = ft_file_open(c_tmp_path, FT_FILE_READ_WRITE, FT_FILE_ACTION_ALWAYS_NEW, &fflags, &fshare, FT_FILE_PTR_MODE_COMBINED, &st);
    FT_CHECK(st == FT_STATUS_OK && fh != NULL && ft_file_is_open(fh));
    FT_CHECK(ft_file_write(fh, (const uint8_t*)"c11io", 5) == FT_STATUS_OK);
    FT_CHECK(ft_file_seek_pos(fh, 0, FT_FILE_OFFSET_BEGIN, FT_FILE_PTR_READ));
    uint8_t fbuf[16];
    uint32_t fread_n = 0;
    FT_CHECK(ft_file_read(fh, fbuf, 5, &fread_n) == FT_STATUS_OK && fread_n == 5);
    FT_CHECK(memcmp(fbuf, "c11io", 5) == 0);
    ft_file_close(fh);
    ft_file_destroy(fh);

    FT_CHECK(ft_init_networking() == 0);
    ft_net_address_t* bind_addr = ft_net_address_from_ip_port("127.0.0.1", 0, &st);
    FT_CHECK(st == FT_STATUS_OK && bind_addr != NULL);
    ft_tcp_configuration_t tcfg;
    ft_tcp_configuration_init(&tcfg);
    ft_tcp_listener_t* listener = ft_tcp_listener_bind(bind_addr, &tcfg, &st);
    ft_net_address_destroy(bind_addr);
    FT_CHECK(st == FT_STATUS_OK && listener != NULL);
    ft_net_address_t* local_addr = ft_tcp_listener_local_address(listener);
    FT_CHECK(local_addr != NULL && ft_net_address_port(local_addr) != 0);

    atomic_int srv_done = 0, cli_ok = 0;
    struct tcp_server_ctx srv_ctx = {listener, &srv_done};
    struct tcp_client_enter_ctx cli_ctx = {local_addr, &cli_ok};
    ft_task_t* tsrv = ft_task_create(tcp_server_fn, &srv_ctx, NULL, FT_PRIORITY_HIGH, false);
    ft_task_t* tcli = ft_task_create(tcp_client_enter_fn, &cli_ctx, NULL, FT_PRIORITY_HIGH, false);
    FT_CHECK(ft_worker_pool_post(pool, tsrv) == FT_STATUS_OK);
    FT_CHECK(ft_worker_pool_post(pool, tcli) == FT_STATUS_OK);
    FT_CHECK(ft_task_await(tsrv) == FT_STATUS_OK);
    FT_CHECK(ft_task_await(tcli) == FT_STATUS_OK);
    FT_CHECK(atomic_load(&srv_done) == 1 && atomic_load(&cli_ok) == 1);
    ft_task_release(tsrv);
    ft_task_release(tcli);
    FT_CHECK(ft_tcp_listener_close(listener) == FT_STATUS_OK);
    ft_tcp_listener_destroy(listener);
    ft_net_address_destroy(local_addr);
    ft_deinit_networking();
#endif

    /* Native mutex + debug */
    ft_native_mutex_t* nm = ft_native_mutex_create();
    bool nm_locked = false;
    FT_CHECK(ft_native_mutex_try_lock(nm, &nm_locked) == FT_STATUS_OK && nm_locked);
    ft_native_mutex_unlock(nm);
    ft_native_mutex_destroy(nm);

    size_t live = 0;
    FT_CHECK(ft_debug_count_live_tasks(&live) == FT_STATUS_OK);

    ft_task_t* empty_t = ft_task_create_empty(false);
    FT_CHECK(empty_t != NULL);
    ft_task_set_priority(empty_t, (ft_task_priority_t)99);
    FT_CHECK(ft_task_get_priority(empty_t) == FT_PRIORITY_SEMI_REALTIME);
    ft_task_release(empty_t);

    /* G-11 regression: ft_tcp_configuration_t defaults, invalid enum validation,
     * and non-owning ft_this_task_current_pool() wrapper destroy without leak/UAF. */
    ft_tcp_configuration_t def_tcfg;
    ft_tcp_configuration_init(&def_tcfg);
    FT_CHECK(def_tcfg.buffer_size == 0);
    FT_CHECK(def_tcfg.recv_timeout_ms == 0);
    FT_CHECK(def_tcfg.send_timeout_ms == 0);
    FT_CHECK(def_tcfg.use_fast_open == true);

    ft_status_t bad_enum_st = FT_STATUS_OK;
    ft_ticker_t* bad_ticker = ft_ticker_create(1000000, (ft_missed_tick_policy_t)99, &bad_enum_st);
    FT_CHECK(bad_ticker == NULL && bad_enum_st == FT_STATUS_INVALID_ARGUMENT);

    atomic_int cur_pool_ok = 0;
    ft_task_t* cur_pool_t = ft_task_create(current_pool_check_fn, (void*)&cur_pool_ok, NULL, FT_PRIORITY_HIGH, false);
    FT_CHECK(cur_pool_t != NULL);
    FT_CHECK(ft_worker_pool_post(pool, cur_pool_t) == FT_STATUS_OK);
    FT_CHECK(ft_task_await(cur_pool_t) == FT_STATUS_OK);
    FT_CHECK(atomic_load(&cur_pool_ok) == 1);
    ft_task_release(cur_pool_t);

    /* Phase 5 C API helpers: simple task creation, FT_MISSED_TICK_DELAY, file shortcuts, disable_delay, IO config */
    FT_CHECK(def_tcfg.disable_delay == true);
    atomic_int simple_hits = 0;
    ft_task_t* simple_created = ft_task_create_simple(current_pool_check_fn, (void*)&simple_hits);
    FT_CHECK(simple_created != NULL);
    FT_CHECK(ft_scheduler_start(simple_created) == FT_STATUS_OK);
    FT_CHECK(ft_task_await(simple_created) == FT_STATUS_OK);
    ft_task_release(simple_created);
    ft_task_t* simple_ran = ft_task_run_simple(current_pool_check_fn, (void*)&simple_hits);
    FT_CHECK(simple_ran != NULL);
    FT_CHECK(ft_task_await(simple_ran) == FT_STATUS_OK);
    ft_task_release(simple_ran);
    FT_CHECK(atomic_load(&simple_hits) == 2);

    ft_ticker_t* delay_ticker = ft_ticker_create(1000000, FT_MISSED_TICK_DELAY, &st);
    FT_CHECK(delay_ticker != NULL && st == FT_STATUS_OK);
    FT_CHECK(ft_ticker_policy(delay_ticker) == FT_MISSED_TICK_DELAY);
    ft_ticker_destroy(delay_ticker);

#if defined(FT_TEST_ENABLE_IO)
    char c_simple_path[512];
    ft_test_make_temp_path(c_simple_path, sizeof(c_simple_path), "fast_task_c_api_simple.bin");
    ft_file_t* wf = ft_file_open_write(c_simple_path, FT_FILE_ACTION_ALWAYS_NEW, &st);
    FT_CHECK(st == FT_STATUS_OK && wf != NULL);
    FT_CHECK(ft_file_write(wf, (const uint8_t*)"simple", 6) == FT_STATUS_OK);
    ft_file_close(wf);
    ft_file_destroy(wf);

    ft_file_t* rf = ft_file_open_read(c_simple_path, &st);
    FT_CHECK(st == FT_STATUS_OK && rf != NULL);
    uint8_t sbuf[8] = {0};
    uint32_t sread = 0;
    FT_CHECK(ft_file_read(rf, sbuf, 6, &sread) == FT_STATUS_OK && sread == 6);
    FT_CHECK(memcmp(sbuf, "simple", 6) == 0);
    ft_file_close(rf);
    ft_file_destroy(rf);

    ft_io_uring_config_t ucfg;
    ft_io_uring_config_init(&ucfg);
    FT_CHECK(ucfg.worker_entries == 512);
    FT_CHECK(ucfg.park_spin_iters == 64);
    ft_io_epoll_config_t ecfg;
    ft_io_epoll_config_init(&ecfg);
    FT_CHECK(ecfg.fast_fd_table_limit == 4096);
    ft_io_iocp_config_t icfg;
    ft_io_iocp_config_init(&icfg);
    FT_CHECK(icfg.dequeue_batch_size == 64);
    FT_CHECK(ft_scheduler_io_configure_disabled() == FT_IO_CONFIG_ALREADY_IN_USE);
    FT_CHECK(ft_scheduler_io_current_backend() != FT_IO_BACKEND_DISABLED);

    /* Verify C API sets ft_last_error_message() on failed as_expected connect/accept. */
    FT_CHECK(ft_tcp_socket_connect(NULL, NULL, &st) == NULL && st == FT_STATUS_INVALID_ARGUMENT);
    FT_CHECK(ft_last_error_message()[0] != '\0');
    FT_CHECK(ft_tcp_listener_bind(NULL, NULL, &st) == NULL && st == FT_STATUS_INVALID_ARGUMENT);
    FT_CHECK(ft_last_error_message()[0] != '\0');
    FT_CHECK(ft_udp_socket_bind(NULL, NULL, &st) == NULL && st == FT_STATUS_INVALID_ARGUMENT);
    FT_CHECK(ft_last_error_message()[0] != '\0');
#endif

    /* Task-local storage C API (set + get + erase). */
    ft_task_local_key_t k1 = ft_task_local_key_create();
    ft_task_local_key_t k2 = ft_task_local_key_create();
    FT_CHECK(k1 != 0 && k2 != 0 && k1 != k2);
    ft_task_t* tls_task = ft_task_create_simple(current_pool_check_fn, (void*)&simple_hits);
    FT_CHECK(tls_task != NULL);
    int tls_marker = 123;
    FT_CHECK(ft_task_local_set(tls_task, k1, &tls_marker, NULL) == FT_STATUS_OK);
    FT_CHECK(ft_task_local_get(tls_task, k1) == &tls_marker);
    FT_CHECK(ft_task_local_erase(tls_task, k1));
    FT_CHECK(ft_task_local_get(tls_task, k1) == NULL);
    FT_CHECK(ft_scheduler_start(tls_task) == FT_STATUS_OK);
    FT_CHECK(ft_task_await(tls_task) == FT_STATUS_OK);
    ft_task_release(tls_task);

    /* Soundness checks: invalid enums, null+nonzero buffers, null initial_state. */
    ft_worker_context_options_t bad_ctx_opts;
    memset(&bad_ctx_opts, 0, sizeof(bad_ctx_opts));
    bad_ctx_opts.policy = (ft_preemption_policy_t)99;
    FT_CHECK(ft_worker_context_create(&bad_ctx_opts) == NULL);

    ft_io_uring_config_t bad_uring;
    ft_io_uring_config_init(&bad_uring);
    bad_uring.mode = (ft_io_uring_mode_t)99;
    FT_CHECK(ft_scheduler_io_configure_uring(&bad_uring) == FT_IO_CONFIG_INVALID_CONFIG);

    ft_io_posix_poll_config_t bad_poll;
    ft_io_posix_poll_config_init(&bad_poll);
    bad_poll.submit_batch_size = 0;
#ifdef _WIN32
    FT_CHECK(ft_scheduler_io_configure_posix_poll(&bad_poll) == FT_IO_CONFIG_INVALID_OS);
#else
    FT_CHECK(ft_scheduler_io_configure_posix_poll(&bad_poll) == FT_IO_CONFIG_INVALID_CONFIG);
#endif

    ft_io_thread_pool_config_t bad_tp;
    ft_io_thread_pool_config_init(&bad_tp);
    bad_tp.submit_batch_size = 99;
#ifdef _WIN32
    FT_CHECK(ft_scheduler_io_configure_thread_pool(&bad_tp) == FT_IO_CONFIG_INVALID_OS);
#else
    FT_CHECK(ft_scheduler_io_configure_thread_pool(&bad_tp) == FT_IO_CONFIG_INVALID_CONFIG);
#endif

    ft_io_custom_config_t bad_custom;
    ft_io_custom_config_init(&bad_custom);
    FT_CHECK(ft_scheduler_io_configure_custom(&bad_custom) == FT_IO_CONFIG_INVALID_CONFIG);

    ft_task_vtable_t dummy_vt;
    memset(&dummy_vt, 0, sizeof(dummy_vt));
    FT_CHECK(ft_task_create_inplace(&dummy_vt, NULL, 16, false, true, NULL) == NULL);

    ft_worker_pool_destroy(ft_worker_pool_global());
    ft_scheduler_clean_up();
    ft_scheduler_local_clean_up();

    ft_worker_pool_destroy(pool);
    ft_scheduler_shut_down();
    return 0;
}
