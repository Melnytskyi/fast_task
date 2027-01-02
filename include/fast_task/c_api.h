// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_C_API
#define FAST_TASK_INCLUDE_C_API

#include <fast_task/config.hpp>
#include <fast_task/version.hpp>

#ifdef FT_API_STATIC
    #ifndef FT_API
        #define FT_API
    #endif
    #ifndef FT_API_LOCAL
        #define FT_API_LOCAL
    #endif
#else
    #include <fast_task_export.h>
#endif

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef __cplusplus
    #include <stdalign.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* -------------------------------------------------------------------------- */
/*  ABI / Status / Error Handling                                             */
/*  Ownership & Error Contract:                                               */
/*   - Every ft_*_create / ft_*_open / ft_*_bind / ft_*_connect /             */
/*     ft_*_accept / ft_net_address_* / ft_this_task_current_pool call        */
/*     returns a handle that must be released with its matching destroy /     */
/*     release function (ft_worker_pool_destroy is a safe no-op on the        */
/*     global pool and frees the wrapper on ft_this_task_current_pool         */
/*     without destroying the underlying user pool).                          */
/*   - Functions returning NULL or a non-OK ft_status_t populate the          */
/*     thread-local message queried by ft_last_error_message().               */
/*   - Unscoped enums include an INT32_MAX sentinel so C/FFI out-of-range     */
/*     enum values remain well-defined under C++ UBSan (-fsanitize=enum).     */
/* -------------------------------------------------------------------------- */

typedef enum ft_status {
    FT_STATUS_OK = 0,
    FT_STATUS_CANCELED = 1,
    FT_STATUS_TIMED_OUT = 2,
    FT_STATUS_WOULD_BLOCK = 3,
    FT_STATUS_INVALID_ARGUMENT = 4,
    FT_STATUS_LOGIC_ERROR = 5,
    FT_STATUS_INVALID_SWITCH = 6,
    FT_STATUS_INVALID_CONTEXT = 7,
    FT_STATUS_INVALID_COROUTINE_ARGS = 8,
    FT_STATUS_INVALID_COROUTINE_CONTEXT = 9,
    FT_STATUS_INVALID_NATIVE_CONTEXT = 10,
    FT_STATUS_NO_ASSIGNABLE_WORKERS = 11,
    FT_STATUS_FILE_CLOSED = 12,
    FT_STATUS_NO_RETURN_VALUE = 13,
    FT_STATUS_IO_ERROR = 14,
    FT_STATUS_RUNTIME_ERROR = 15,
    FT_STATUS_OUT_OF_MEMORY = 16,
    FT_STATUS_BUFFER_TOO_SMALL = 17,
    FT_STATUS_UNKNOWN_ERROR = 255,
    FT_STATUS_MAX_ENUM = 0x7FFFFFFF
} ft_status_t;

FT_API uint32_t ft_abi_version(void);
FT_API const char* ft_last_error_message(void);
FT_API const char* ft_status_string(ft_status_t status);

/* -------------------------------------------------------------------------- */
/*  Monotonic Clock & Deadlines                                               */
/* -------------------------------------------------------------------------- */

typedef int64_t ft_time_point_ns;

#define FT_NO_DEADLINE INT64_MIN
#define FT_TIME_POINT_MAX INT64_MAX

FT_API ft_time_point_ns ft_clock_now_ns(void);
FT_API ft_time_point_ns ft_deadline_after_ns(int64_t duration_ns);

/* -------------------------------------------------------------------------- */
/*  Logging & Interrupt Guard                                                 */
/* -------------------------------------------------------------------------- */

typedef enum ft_log_level {
    FT_LOG_WARNING = 0,
    FT_LOG_ERROR = 1,
    FT_LOG_LEVEL_MAX_ENUM = 0x7FFFFFFF
} ft_log_level_t;

typedef void (*ft_log_callback_t)(ft_log_level_t level, const char* component, const char* message, void* user_data);

/* 24-byte (3 * sizeof(void*)) lock-free log sink storage.
 * Set callback and user_data, call ft_log_sink_init(sink) once, then pass it
 * to ft_set_log_sink(sink). Do not mutate fields while installed; keep sink
 * and user_data alive until in-flight log calls quiesce. */
typedef struct ft_log_sink {
    void* _vtable_storage;
    ft_log_callback_t callback;
    void* user_data;
} ft_log_sink_t;

FT_API void ft_log_sink_init(ft_log_sink_t* sink);
FT_API void ft_set_log_sink(ft_log_sink_t* sink);
FT_API void ft_reset_log_sink(void);

FT_API void ft_interrupt_unsafe_enter(void);
FT_API void ft_interrupt_unsafe_leave(void);
FT_API size_t ft_interrupt_unsafe_lock_swap(size_t next);

/* -------------------------------------------------------------------------- */
/*  Opaque Handles                                                            */
/* -------------------------------------------------------------------------- */

typedef struct ft_task ft_task_t;
typedef struct ft_worker_pool ft_worker_pool_t;
typedef struct ft_worker_context ft_worker_context_t;
typedef struct ft_mutex ft_mutex_t;
typedef struct ft_recursive_mutex ft_recursive_mutex_t;
typedef struct ft_rw_mutex ft_rw_mutex_t;
typedef struct ft_condition_variable ft_condition_variable_t;
typedef struct ft_condition_variable_any ft_condition_variable_any_t;
typedef struct ft_semaphore ft_semaphore_t;
typedef struct ft_limiter ft_limiter_t;
typedef struct ft_latch ft_latch_t;
typedef struct ft_barrier ft_barrier_t;
typedef struct ft_manual_reset_event ft_manual_reset_event_t;
typedef struct ft_auto_reset_event ft_auto_reset_event_t;
typedef struct ft_queue ft_queue_t;
typedef struct ft_deadline_timer ft_deadline_timer_t;
typedef struct ft_cancellation_source ft_cancellation_source_t;
typedef struct ft_cancellation_token ft_cancellation_token_t;
typedef struct ft_cancellation_callback ft_cancellation_callback_t;
typedef struct ft_ticker ft_ticker_t;
typedef struct ft_rate_limiter ft_rate_limiter_t;
typedef struct ft_task_group ft_task_group_t;
typedef struct ft_future ft_future_t;
typedef struct ft_channel ft_channel_t;
typedef struct ft_spsc_channel ft_spsc_channel_t;
typedef struct ft_oneshot ft_oneshot_t;
typedef struct ft_file ft_file_t;
typedef struct ft_file_io_op ft_file_io_op_t;
typedef struct ft_net_address ft_net_address_t;
typedef struct ft_tcp_socket ft_tcp_socket_t;
typedef struct ft_tcp_listener ft_tcp_listener_t;
typedef struct ft_udp_socket ft_udp_socket_t;
typedef struct ft_udp_peer ft_udp_peer_t;
typedef struct ft_native_spin_lock ft_native_spin_lock_t;
typedef struct ft_native_mutex ft_native_mutex_t;
typedef struct ft_native_rw_mutex ft_native_rw_mutex_t;
typedef struct ft_native_recursive_mutex ft_native_recursive_mutex_t;
typedef struct ft_native_timed_mutex ft_native_timed_mutex_t;
typedef struct ft_native_condvar ft_native_condvar_t;
typedef struct ft_native_thread ft_native_thread_t;

/* -------------------------------------------------------------------------- */
/*  Stack Inline States (Zero-Alloc Enter Protocol & Networking)              */
/* -------------------------------------------------------------------------- */

typedef struct ft_enter_state {
#ifdef __cplusplus
    alignas(max_align_t) unsigned char data[120];
#elif defined(_MSC_VER)
    _Alignas(double) unsigned char data[120];
#else
    _Alignas(max_align_t) unsigned char data[120];
#endif
    void (*destruct)(void*);
} ft_enter_state_t;

FT_API void ft_enter_state_init(ft_enter_state_t* state);
FT_API void ft_enter_state_release(ft_enter_state_t* state);

typedef struct ft_net_state {
#ifdef __cplusplus
    alignas(max_align_t) unsigned char data[248];
#elif defined(_MSC_VER)
    _Alignas(double) unsigned char data[248];
#else
    _Alignas(max_align_t) unsigned char data[248];
#endif
    void (*destruct)(void*);
} ft_net_state_t;

FT_API void ft_net_state_init(ft_net_state_t* state);
FT_API void ft_net_state_release(ft_net_state_t* state);

/* -------------------------------------------------------------------------- */
/*  Task & this_task API                                                      */
/* -------------------------------------------------------------------------- */

typedef enum ft_task_priority {
    FT_PRIORITY_BACKGROUND = 0,
    FT_PRIORITY_LOW = 1,
    FT_PRIORITY_LOWER = 2,
    FT_PRIORITY_NORMAL = 3,
    FT_PRIORITY_HIGHER = 4,
    FT_PRIORITY_HIGH = 5,
    FT_PRIORITY_SEMI_REALTIME = 6,
    FT_PRIORITY_MAX_ENUM = 0x7FFFFFFF
} ft_task_priority_t;

enum { FT_TASK_SBO_SIZE = 64 };

typedef struct ft_task_vtable {
    void (*on_await)(void* state);
    void (*on_cancel)(void* state);
    /* Must not throw user exceptions when compiled as C++; on POSIX, compile
       suspended stackful C tasks with -fasynchronous-unwind-tables (default on
       Linux/macOS/BSD) or exit cooperatively before task destruction. */
    void (*on_start)(void* state);
    void (*on_destruct)(void* state);
    bool heap_allocated;
} ft_task_vtable_t;

typedef struct ft_coro_resume_hook_token {
    void* handle;
    uint64_t id;
} ft_coro_resume_hook_token_t;

typedef void (*ft_unhandled_exception_handler_t)(const char* what, void* user_data);
FT_API void ft_set_unhandled_exception_handler(ft_unhandled_exception_handler_t handler, void* user_data);
FT_API void ft_reset_unhandled_exception_handler(void);

FT_API ft_task_t* ft_task_create(
    void (*fn)(void* user_data),
    void* user_data,
    void (*destroy_user_data)(void* user_data),
    ft_task_priority_t priority,
    bool is_on_scheduler
);
FT_API ft_task_t* ft_task_run(
    void (*fn)(void* user_data),
    void* user_data,
    void (*destroy_user_data)(void* user_data),
    ft_task_priority_t priority,
    bool is_on_scheduler
);
FT_API ft_task_t* ft_task_create_simple(void (*fn)(void* user_data), void* user_data);
FT_API ft_task_t* ft_task_run_simple(void (*fn)(void* user_data), void* user_data);
FT_API ft_task_t* ft_task_create_empty(bool is_on_scheduler);
FT_API ft_task_t* ft_task_create_with_vtable(const ft_task_vtable_t* vtable, void* state, bool is_restartable, bool is_on_scheduler);
FT_API ft_task_t* ft_task_create_inplace(
    const ft_task_vtable_t* vtable,
    const void* initial_state,
    size_t state_size,
    bool is_restartable,
    bool is_on_scheduler,
    void** out_state_ptr
);
FT_API ft_task_t* ft_task_retain(const ft_task_t* task);
FT_API void ft_task_release(ft_task_t* task);

FT_API void ft_task_set_priority(const ft_task_t* task, ft_task_priority_t priority);
FT_API ft_task_priority_t ft_task_get_priority(const ft_task_t* task);
FT_API size_t ft_task_counter_interrupt(const ft_task_t* task);
FT_API size_t ft_task_counter_context_switch(const ft_task_t* task);
FT_API bool ft_task_has_wait_timed_out(const ft_task_t* task);
FT_API bool ft_task_is_cancellation_requested(const ft_task_t* task);
FT_API bool ft_task_is_ended(const ft_task_t* task);
FT_API size_t ft_task_get_id(const ft_task_t* task);
FT_API void* ft_task_user_data(const ft_task_t* task);

FT_API ft_status_t ft_task_start(const ft_task_t* task);
FT_API ft_status_t ft_task_await(const ft_task_t* task);
FT_API ft_status_t ft_task_await_until(const ft_task_t* task, ft_time_point_ns deadline, bool* out_ended);
FT_API ft_status_t ft_task_await_for(const ft_task_t* task, int64_t duration_ns, bool* out_ended);
FT_API ft_status_t ft_task_await_multiple(const ft_task_t* const* tasks, size_t count, bool make_start);
FT_API ft_status_t ft_task_callback(const ft_task_t* task, const ft_task_t* cb_task);
FT_API ft_status_t ft_task_notify_cancel(const ft_task_t* task);
FT_API ft_status_t ft_task_await_notify_cancel(const ft_task_t* task);
FT_API ft_status_t ft_task_reset_awake(const ft_task_t* task);
FT_API ft_status_t ft_task_end_dummy(const ft_task_t* task, void (*fn)(void* user_data, void* ctx), void* ctx);

FT_API ft_status_t ft_task_enter_wait(const ft_task_t* awaited, const ft_task_t* waiter, ft_enter_state_t* state, bool* out_ready);
FT_API ft_status_t ft_task_enter_wait_until(const ft_task_t* awaited, const ft_task_t* waiter, ft_enter_state_t* state, ft_enter_state_t* timer_state, ft_time_point_ns deadline, bool* out_ready);
FT_API ft_status_t ft_task_enter_cancel(const ft_task_t* awaited, const ft_task_t* waiter, ft_enter_state_t* state, bool* out_ready);

FT_API ft_coro_resume_hook_token_t ft_install_coro_resume_hook(const ft_task_t* task, bool (*fn)(void*), void* ctx, ft_status_t* out_status);
FT_API void ft_uninstall_coro_resume_hook(const ft_task_t* task, ft_coro_resume_hook_token_t tok);

FT_API size_t ft_this_task_id(void);
FT_API bool ft_this_task_is_task(void);
FT_API ft_status_t ft_this_task_yield(void);
FT_API ft_status_t ft_this_task_sleep_until(ft_time_point_ns deadline);
FT_API ft_status_t ft_this_task_sleep_for(int64_t duration_ns);
FT_API ft_status_t ft_this_task_switch_to(ft_worker_pool_t* pool);
FT_API void ft_this_task_set_pool(ft_worker_pool_t* pool);
FT_API ft_worker_pool_t* ft_this_task_current_pool(void);
FT_API bool ft_this_task_check_cancellation(void);
FT_API bool ft_this_task_is_cancellation_requested(void);
FT_API void ft_this_task_self_cancel(void);
FT_API ft_status_t ft_this_task_transfer_to(const ft_task_t* target, bool* out_transferred);
FT_API void ft_this_task_the_coroutine_ended(const ft_task_t* task);
FT_API ft_status_t ft_this_task_enter_sleep_until(ft_enter_state_t* state, ft_time_point_ns deadline, bool* out_ready);
FT_API ft_status_t ft_this_task_enter_yield(ft_enter_state_t* state, bool* out_ready);

/* -------------------------------------------------------------------------- */
/*  Scheduler, Worker Pool & Worker Context                                   */
/* -------------------------------------------------------------------------- */

typedef enum ft_preemption_policy {
    FT_PREEMPT_ALLOW = 0,
    FT_PREEMPT_COOPERATIVE_ONLY = 1,
    FT_PREEMPT_MAX_ENUM = 0x7FFFFFFF
} ft_preemption_policy_t;

typedef enum ft_worker_balancer {
    FT_BALANCER_NONE = 0,
    FT_BALANCER_HILL_CLIMB = 1,
    FT_BALANCER_MAX_ENUM = 0x7FFFFFFF
} ft_worker_balancer_t;

typedef enum ft_queue_policy {
    FT_QUEUE_WORK_STEALING_LIFO = 0,
    FT_QUEUE_PRIORITY_FIFO = 1,
    FT_QUEUE_MAX_ENUM = 0x7FFFFFFF
} ft_queue_policy_t;

typedef enum ft_idle_policy {
    FT_IDLE_WAIT = 0,
    FT_IDLE_BUSY_SPIN = 1,
    FT_IDLE_MAX_ENUM = 0x7FFFFFFF
} ft_idle_policy_t;

typedef enum ft_pool_affinity_mode {
    FT_AFFINITY_MASK = 0,
    FT_AFFINITY_ROUND_ROBIN = 1,
    FT_AFFINITY_MAX_ENUM = 0x7FFFFFFF
} ft_pool_affinity_mode_t;

typedef struct ft_worker_hooks {
    void (*thread_initializer)(void (*back_callback)(void* callback_data), void* callback_data, void* user_state);
    void (*worker_body)(ft_worker_context_t* ctx, void* state);
    void* state;
} ft_worker_hooks_t;

typedef struct ft_worker_pool_options {
    const char* name;
    uint16_t min_workers;
    uint16_t max_workers;
    uint16_t initial_workers;
    bool start_with_worker_per_core;
    bool fixed_workers;
    ft_queue_policy_t queue;
    ft_idle_policy_t idle;
    ft_preemption_policy_t policy;
    ft_worker_balancer_t balancer;
    bool enable_counters;
    bool allow_driver_polling;
    bool abort_tasks_on_shutdown;
    bool allow_dormant_sharing;
    bool inherit_pool_on_spawn;
    bool allow_implicit_start;
    bool prevent_thread_naming;
    const uint32_t* affinity_cpus;
    size_t affinity_cpu_count;
    ft_pool_affinity_mode_t affinity_mode;
    ft_worker_hooks_t hooks;
} ft_worker_pool_options_t;

typedef struct ft_worker_pool_stats {
    char name[128];
    uint32_t ordinal;
    bool is_global;
    ft_queue_policy_t queue;
    ft_idle_policy_t idle;
    ft_worker_balancer_t balancer;
    uint16_t min_workers;
    uint16_t max_workers;
    uint16_t target_workers;
    uint16_t active_workers;
    uint16_t foreign_workers;
    uint16_t dormant_workers;
    uint16_t borrowed_in;
    uint16_t borrowed_out;
    uint16_t live_threads;
    size_t queued_tasks_approx;
    size_t executing_tasks;
    size_t in_run_tasks;
    uint64_t completed_tasks;
    uint64_t balance_samples;
    uint32_t affinity_failures;
    bool paused;
    bool shutting_down;
    bool fixed_workers;
    bool counters_enabled;
} ft_worker_pool_stats_t;

typedef struct ft_runtime_stats {
    size_t active_pools;
    size_t total_active_workers;
    size_t total_foreign_workers;
    size_t total_dormant_workers;
    size_t total_live_threads;
    size_t executing_tasks;
    size_t in_run_tasks;
    size_t timers_pending;
    bool shutting_down;
    ft_worker_pool_stats_t* pools;
    size_t pool_count;
} ft_runtime_stats_t;

typedef struct ft_worker_context_options {
    ft_preemption_policy_t policy;
    bool allow_driver_polling;
    bool prevent_thread_naming;
} ft_worker_context_options_t;

FT_API void ft_worker_pool_options_init(ft_worker_pool_options_t* opts);
FT_API void ft_worker_context_options_init(ft_worker_context_options_t* opts);

FT_API ft_worker_pool_t* ft_worker_pool_create(const ft_worker_pool_options_t* options, ft_status_t* out_status);
FT_API void ft_worker_pool_destroy(ft_worker_pool_t* pool);
FT_API ft_worker_pool_t* ft_worker_pool_global(void);
FT_API ft_status_t ft_worker_pool_configure_global(const ft_worker_pool_options_t* options);
FT_API bool ft_worker_pool_is_global(const ft_worker_pool_t* pool);

FT_API ft_status_t ft_worker_pool_join(ft_worker_pool_t* pool, ft_worker_context_t* ctx);
FT_API void ft_worker_pool_leave(ft_worker_pool_t* pool, ft_worker_context_t* ctx);
FT_API void ft_worker_pool_bind(ft_worker_pool_t* pool, const ft_task_t* task);
FT_API ft_status_t ft_worker_pool_post(ft_worker_pool_t* pool, const ft_task_t* task);
FT_API ft_status_t ft_worker_pool_post_batch(ft_worker_pool_t* pool, const ft_task_t* const* tasks, size_t count);
FT_API ft_status_t ft_worker_pool_schedule_until(ft_worker_pool_t* pool, const ft_task_t* task, ft_time_point_ns deadline);
FT_API ft_status_t ft_worker_pool_schedule_for(ft_worker_pool_t* pool, const ft_task_t* task, int64_t duration_ns);
FT_API ft_status_t ft_worker_pool_request_workers(ft_worker_pool_t* pool, uint16_t target);
FT_API ft_status_t ft_worker_pool_add_workers(ft_worker_pool_t* pool, uint16_t count);
FT_API ft_status_t ft_worker_pool_remove_workers(ft_worker_pool_t* pool, uint16_t count);
FT_API void ft_worker_pool_pause(ft_worker_pool_t* pool);
FT_API void ft_worker_pool_resume(ft_worker_pool_t* pool);
FT_API bool ft_worker_pool_is_paused(const ft_worker_pool_t* pool);
FT_API ft_status_t ft_worker_pool_set_min_workers(ft_worker_pool_t* pool, uint16_t min);
FT_API ft_status_t ft_worker_pool_set_max_workers(ft_worker_pool_t* pool, uint16_t max);
FT_API ft_worker_pool_stats_t ft_worker_pool_stats(const ft_worker_pool_t* pool);
FT_API bool ft_worker_pool_wait_idle(ft_worker_pool_t* pool, ft_time_point_ns deadline);

FT_API ft_worker_context_t* ft_worker_context_create(const ft_worker_context_options_t* options);
FT_API void ft_worker_context_destroy(ft_worker_context_t* ctx);
FT_API bool ft_worker_context_is_shut_down(const ft_worker_context_t* ctx);
FT_API bool ft_worker_context_is_joined(const ft_worker_context_t* ctx);
FT_API ft_status_t ft_worker_context_next(ft_worker_context_t* ctx, bool* out_ran);
FT_API ft_status_t ft_worker_context_next_until(ft_worker_context_t* ctx, ft_time_point_ns deadline, bool* out_ran);
FT_API ft_status_t ft_worker_context_next_for(ft_worker_context_t* ctx, int64_t duration_ns, bool* out_ran);
FT_API ft_status_t ft_worker_context_poll_all(ft_worker_context_t* ctx, size_t* out_ran);
FT_API ft_status_t ft_worker_context_poll_drained(ft_worker_context_t* ctx, size_t* out_ran);
FT_API ft_status_t ft_worker_context_poll(ft_worker_context_t* ctx, size_t count, size_t* out_ran);
FT_API ft_status_t ft_worker_context_poll_until(ft_worker_context_t* ctx, size_t count, ft_time_point_ns deadline, size_t* out_ran);
FT_API ft_status_t ft_worker_context_poll_for(ft_worker_context_t* ctx, size_t count, int64_t duration_ns, size_t* out_ran);

FT_API ft_status_t ft_scheduler_schedule_until(const ft_task_t* task, ft_time_point_ns deadline);
FT_API ft_status_t ft_scheduler_schedule_for(const ft_task_t* task, int64_t duration_ns);
FT_API ft_status_t ft_scheduler_start(const ft_task_t* task);
FT_API ft_status_t ft_scheduler_start_batch(const ft_task_t* const* tasks, size_t count);
FT_API ft_status_t ft_scheduler_become_task_executor(void);
FT_API ft_status_t ft_scheduler_await_no_tasks(bool be_worker);
FT_API ft_status_t ft_scheduler_await_end_tasks(bool be_worker);
FT_API void ft_scheduler_explicit_start_timer(void);
FT_API void ft_scheduler_shut_down(void);
FT_API ft_task_t* ft_scheduler_current_context_task(void);
FT_API ft_status_t ft_scheduler_request_stw(void (*fn)(void* user_data), void* user_data);
FT_API void ft_scheduler_clean_up(void);
FT_API void ft_scheduler_local_clean_up(void);
FT_API bool ft_scheduler_preemption_enabled(void);
FT_API ft_status_t ft_scheduler_get_runtime_stats(ft_runtime_stats_t* out_stats);
FT_API void ft_runtime_stats_free(ft_runtime_stats_t* stats);

typedef enum ft_io_polling_mode {
    FT_IO_POLLING_WORKERS = 0,
    FT_IO_POLLING_DEDICATED_THREADS = 1,
    FT_IO_POLLING_MAX_ENUM = 0x7FFFFFFF
} ft_io_polling_mode_t;

typedef enum ft_io_uring_mode {
    FT_IO_URING_PER_WORKER_WITH_SHARED_FALLBACK = 0,
    FT_IO_URING_SHARED_ONLY = 1,
    FT_IO_URING_MODE_MAX_ENUM = 0x7FFFFFFF
} ft_io_uring_mode_t;

typedef enum ft_io_epoll_file_mode {
    FT_IO_EPOLL_FILE_DEDICATED_POOL = 0,
    FT_IO_EPOLL_FILE_INLINE_ON_WORKER = 1,
    FT_IO_EPOLL_FILE_MODE_MAX_ENUM = 0x7FFFFFFF
} ft_io_epoll_file_mode_t;

typedef enum ft_io_active_backend {
    FT_IO_BACKEND_AUTOMATIC = 0,
    FT_IO_BACKEND_IO_URING = 1,
    FT_IO_BACKEND_EPOLL = 2,
    FT_IO_BACKEND_IOCP = 3,
    FT_IO_BACKEND_DISABLED = 4,
    FT_IO_BACKEND_POSIX_POLL = 5,
    FT_IO_BACKEND_KQUEUE = 6,
    FT_IO_BACKEND_THREAD_POOL = 7,
    FT_IO_BACKEND_CUSTOM = 8,
    FT_IO_BACKEND_MAX_ENUM = 0x7FFFFFFF
} ft_io_active_backend_t;

typedef enum ft_io_configure_result {
    FT_IO_CONFIG_OK = 0,
    FT_IO_CONFIG_INVALID_CONFIG = 1,
    FT_IO_CONFIG_INVALID_OS = 2,
    FT_IO_CONFIG_UNSUPPORTED_BACKEND = 3,
    FT_IO_CONFIG_ALREADY_IN_USE = 4,
    FT_IO_CONFIG_ALREADY_STOPPED = 5,
    FT_IO_CONFIG_REENTRANT = 6,
    FT_IO_CONFIG_MAX_ENUM = 0x7FFFFFFF
} ft_io_configure_result_t;

typedef struct ft_io_blocking_pool_options {
    uint16_t fast_threads;
    uint16_t slow_threads;
    uint32_t max_fast_queue;
    uint32_t max_slow_queue;
} ft_io_blocking_pool_options_t;

typedef struct ft_io_uring_config {
    ft_io_uring_mode_t mode;
    ft_io_polling_mode_t polling;
    uint32_t worker_entries;
    uint32_t shared_entries;
    uint32_t fixed_file_slots;
    uint8_t submit_batch_size;
    bool adaptive_ring_sizing;
    bool enable_sqpoll;
    uint32_t sqpoll_idle_ms;
    uint32_t park_spin_iters;
} ft_io_uring_config_t;

typedef struct ft_io_epoll_config {
    ft_io_polling_mode_t polling;
    uint16_t poller_threads;
    ft_io_epoll_file_mode_t file_mode;
    uint16_t file_pool_threads;
    uint32_t fast_fd_table_limit;
    uint8_t submit_batch_size;
    uint16_t max_events_per_wait;
    ft_io_blocking_pool_options_t blocking_pool;
} ft_io_epoll_config_t;

typedef struct ft_io_iocp_config {
    ft_io_polling_mode_t polling;
    uint16_t poller_threads;
    uint32_t concurrency_hint;
    uint16_t dequeue_batch_size;
    bool skip_completion_port_on_sync_success;
    uint32_t shutdown_drain_timeout_ms;
} ft_io_iocp_config_t;

typedef struct ft_io_kqueue_config {
    ft_io_polling_mode_t polling;
    uint16_t poller_threads;
    uint32_t fast_fd_table_limit;
    uint8_t submit_batch_size;
    uint16_t max_events_per_wait;
    ft_io_blocking_pool_options_t blocking_pool;
} ft_io_kqueue_config_t;

typedef struct ft_io_posix_poll_config {
    ft_io_polling_mode_t polling;
    uint16_t poller_threads;
    uint8_t submit_batch_size;
    ft_io_blocking_pool_options_t blocking_pool;
} ft_io_posix_poll_config_t;

typedef struct ft_io_thread_pool_config {
    uint8_t submit_batch_size;
    ft_io_blocking_pool_options_t blocking_pool;
} ft_io_thread_pool_config_t;

typedef struct ft_io_custom_request ft_io_custom_request_t;

typedef enum ft_io_custom_op {
    FT_IO_OP_CONNECT = 0,
    FT_IO_OP_FAST_CONNECT = 1,
    FT_IO_OP_ACCEPT = 2,
    FT_IO_OP_RECV = 3,
    FT_IO_OP_SEND = 4,
    FT_IO_OP_READV = 5,
    FT_IO_OP_RECVMSG = 6,
    FT_IO_OP_SENDMSG = 7,
    FT_IO_OP_READ = 8,
    FT_IO_OP_WRITE = 9,
    FT_IO_OP_FSYNC = 10,
    FT_IO_OP_CLOSE = 11,
    FT_IO_OP_POLL_ADD = 12,
    FT_IO_OP_SENDFILE = 13,
    FT_IO_OP_SENDV_FILE = 14,
    FT_IO_OP_MAX_ENUM = 0x7FFFFFFF
} ft_io_custom_op_t;

typedef enum ft_io_capability {
    FT_IO_CAP_NONE = 0,
    FT_IO_CAP_NATIVE_SOCKETS = 1u << 0,
    FT_IO_CAP_NATIVE_FILE_IO = 1u << 1,
    FT_IO_CAP_NATIVE_FSYNC = 1u << 2,
    FT_IO_CAP_NATIVE_CLOSE = 1u << 3,
    FT_IO_CAP_NATIVE_POLL_FD = 1u << 4,
    FT_IO_CAP_NATIVE_SENDFILE = 1u << 5,
    FT_IO_CAP_SENDFILE_PIPES = 1u << 6,
    FT_IO_CAP_ALL_NATIVE = 0x7fu
} ft_io_capability_t;

typedef struct ft_io_custom_op_desc {
    ft_io_custom_op_t op;
    intptr_t fd;
    void* buf;
    const void* cbuf;
    uint32_t len;
    uint64_t offset;
    int32_t flags;
    const void* target_addr;
    uint32_t target_len;
    void* peer_addr;
    uint32_t* peer_len;
    void* msg;
    void* iovs;
    intptr_t file_fd;
    intptr_t pipe_rfd;
    intptr_t pipe_wfd;
    void* splice_state;
    short events;
} ft_io_custom_op_desc_t;

typedef struct ft_io_custom_host_api {
    uint32_t struct_size;
    void (*complete)(ft_io_custom_request_t* req, int32_t res, uint32_t flags);
    int (*submit_blocking)(ft_io_custom_request_t* req, const ft_io_custom_op_desc_t* desc, uint8_t lane);
    void* (*get_scratch)(ft_io_custom_request_t* req);
    void (*set_scratch)(ft_io_custom_request_t* req, void* ptr);
    void (*notify_op_started)(void);
    void (*notify_op_finished)(void);
    void (*wake_drivers)(void);
} ft_io_custom_host_api_t;

typedef struct ft_io_custom_backend_vtable {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t capabilities;
    void* user_data;
    int (*init)(void* user_data, const ft_io_custom_host_api_t* host);
    void (*shutdown)(void* user_data);
    int (*submit)(void* user_data, ft_io_custom_request_t* req, const ft_io_custom_op_desc_t* desc);
    int (*submit_cancel)(void* user_data, ft_io_custom_request_t* target);
    void (*cleanup_fd)(void* user_data, intptr_t fd);
    bool (*has_ready_work)(void* user_data);
    bool (*poll)(void* user_data, int timeout_ms);
    bool (*poll_one_for_cancel)(void* user_data);
    void (*wake)(void* user_data);
    void (*on_poller_start)(void* user_data);
    void (*on_poller_stop)(void* user_data);
} ft_io_custom_backend_vtable_t;

typedef struct ft_io_custom_config {
    const ft_io_custom_backend_vtable_t* vtable;
    ft_io_polling_mode_t polling;
    uint16_t poller_threads;
    ft_io_blocking_pool_options_t blocking_pool;
} ft_io_custom_config_t;

FT_API void ft_io_uring_config_init(ft_io_uring_config_t* cfg);
FT_API void ft_io_epoll_config_init(ft_io_epoll_config_t* cfg);
FT_API void ft_io_iocp_config_init(ft_io_iocp_config_t* cfg);
FT_API void ft_io_kqueue_config_init(ft_io_kqueue_config_t* cfg);
FT_API void ft_io_posix_poll_config_init(ft_io_posix_poll_config_t* cfg);
FT_API void ft_io_thread_pool_config_init(ft_io_thread_pool_config_t* cfg);
FT_API void ft_io_custom_config_init(ft_io_custom_config_t* cfg);
FT_API ft_io_configure_result_t ft_scheduler_io_configure_uring(const ft_io_uring_config_t* cfg);
FT_API ft_io_configure_result_t ft_scheduler_io_configure_epoll(const ft_io_epoll_config_t* cfg);
FT_API ft_io_configure_result_t ft_scheduler_io_configure_iocp(const ft_io_iocp_config_t* cfg);
FT_API ft_io_configure_result_t ft_scheduler_io_configure_kqueue(const ft_io_kqueue_config_t* cfg);
FT_API ft_io_configure_result_t ft_scheduler_io_configure_posix_poll(const ft_io_posix_poll_config_t* cfg);
FT_API ft_io_configure_result_t ft_scheduler_io_configure_thread_pool(const ft_io_thread_pool_config_t* cfg);
FT_API ft_io_configure_result_t ft_scheduler_io_configure_custom(const ft_io_custom_config_t* cfg);
FT_API ft_io_configure_result_t ft_scheduler_io_configure_automatic(void);
FT_API ft_io_configure_result_t ft_scheduler_io_configure_disabled(void);
FT_API ft_io_active_backend_t ft_scheduler_io_current_backend(void);

/* -------------------------------------------------------------------------- */
/*  Synchronization Primitives                                                */
/* -------------------------------------------------------------------------- */

FT_API ft_mutex_t* ft_mutex_create(void);
FT_API void ft_mutex_destroy(ft_mutex_t* mtx);
FT_API ft_status_t ft_mutex_lock(ft_mutex_t* mtx);
FT_API bool ft_mutex_try_lock(ft_mutex_t* mtx);
FT_API bool ft_mutex_try_lock_until(ft_mutex_t* mtx, ft_time_point_ns deadline);
FT_API bool ft_mutex_try_lock_for(ft_mutex_t* mtx, int64_t duration_ns);
FT_API ft_status_t ft_mutex_unlock(ft_mutex_t* mtx);
FT_API bool ft_mutex_is_locked(ft_mutex_t* mtx);
FT_API bool ft_mutex_is_own(ft_mutex_t* mtx);
FT_API ft_status_t ft_mutex_lifecycle_lock(ft_mutex_t* mtx, const ft_task_t* task);
FT_API ft_status_t ft_mutex_enter_wait(ft_mutex_t* mtx, const ft_task_t* task, ft_enter_state_t* state, bool* out_acquired);
FT_API ft_status_t ft_mutex_enter_wait_until(ft_mutex_t* mtx, const ft_task_t* task, ft_enter_state_t* state, ft_enter_state_t* timer_state, ft_time_point_ns deadline, bool* out_acquired);

FT_API ft_recursive_mutex_t* ft_recursive_mutex_create(void);
FT_API void ft_recursive_mutex_destroy(ft_recursive_mutex_t* mtx);
FT_API ft_status_t ft_recursive_mutex_lock(ft_recursive_mutex_t* mtx);
FT_API bool ft_recursive_mutex_try_lock(ft_recursive_mutex_t* mtx);
FT_API bool ft_recursive_mutex_try_lock_until(ft_recursive_mutex_t* mtx, ft_time_point_ns deadline);
FT_API bool ft_recursive_mutex_try_lock_for(ft_recursive_mutex_t* mtx, int64_t duration_ns);
FT_API ft_status_t ft_recursive_mutex_unlock(ft_recursive_mutex_t* mtx);
FT_API bool ft_recursive_mutex_is_locked(ft_recursive_mutex_t* mtx);
FT_API bool ft_recursive_mutex_is_own(ft_recursive_mutex_t* mtx);
FT_API ft_status_t ft_recursive_mutex_lifecycle_lock(ft_recursive_mutex_t* mtx, const ft_task_t* task);
FT_API ft_status_t ft_recursive_mutex_enter_wait(ft_recursive_mutex_t* mtx, const ft_task_t* task, ft_enter_state_t* state, bool* out_acquired);
FT_API ft_status_t ft_recursive_mutex_enter_wait_until(ft_recursive_mutex_t* mtx, const ft_task_t* task, ft_enter_state_t* state, ft_enter_state_t* timer_state, ft_time_point_ns deadline, bool* out_acquired);

FT_API ft_rw_mutex_t* ft_rw_mutex_create(void);
FT_API void ft_rw_mutex_destroy(ft_rw_mutex_t* mtx);
FT_API ft_status_t ft_rw_mutex_read_lock(ft_rw_mutex_t* mtx);
FT_API bool ft_rw_mutex_try_read_lock(ft_rw_mutex_t* mtx);
FT_API bool ft_rw_mutex_try_read_lock_until(ft_rw_mutex_t* mtx, ft_time_point_ns deadline);
FT_API bool ft_rw_mutex_try_read_lock_for(ft_rw_mutex_t* mtx, int64_t duration_ns);
FT_API ft_status_t ft_rw_mutex_read_unlock(ft_rw_mutex_t* mtx);
FT_API ft_status_t ft_rw_mutex_write_lock(ft_rw_mutex_t* mtx);
FT_API bool ft_rw_mutex_try_write_lock(ft_rw_mutex_t* mtx);
FT_API bool ft_rw_mutex_try_write_lock_until(ft_rw_mutex_t* mtx, ft_time_point_ns deadline);
FT_API bool ft_rw_mutex_try_write_lock_for(ft_rw_mutex_t* mtx, int64_t duration_ns);
FT_API ft_status_t ft_rw_mutex_write_unlock(ft_rw_mutex_t* mtx);
FT_API ft_status_t ft_rw_mutex_enter_read_wait(ft_rw_mutex_t* mtx, const ft_task_t* task, ft_enter_state_t* state, bool* out_acquired);
FT_API ft_status_t ft_rw_mutex_enter_read_wait_until(ft_rw_mutex_t* mtx, const ft_task_t* task, ft_enter_state_t* state, ft_enter_state_t* timer_state, ft_time_point_ns deadline, bool* out_acquired);
FT_API ft_status_t ft_rw_mutex_enter_write_wait(ft_rw_mutex_t* mtx, const ft_task_t* task, ft_enter_state_t* state, bool* out_acquired);
FT_API ft_status_t ft_rw_mutex_enter_write_wait_until(ft_rw_mutex_t* mtx, const ft_task_t* task, ft_enter_state_t* state, ft_enter_state_t* timer_state, ft_time_point_ns deadline, bool* out_acquired);

FT_API ft_condition_variable_t* ft_condition_variable_create(void);
FT_API void ft_condition_variable_destroy(ft_condition_variable_t* cv);
FT_API void ft_condition_variable_notify_one(ft_condition_variable_t* cv);
FT_API void ft_condition_variable_notify_all(ft_condition_variable_t* cv);
FT_API bool ft_condition_variable_has_waiters(ft_condition_variable_t* cv);
FT_API ft_status_t ft_condition_variable_wait(ft_condition_variable_t* cv, ft_mutex_t* locked_mtx);
FT_API ft_status_t ft_condition_variable_wait_until(ft_condition_variable_t* cv, ft_mutex_t* locked_mtx, ft_time_point_ns deadline, bool* out_not_timed_out);
FT_API ft_status_t ft_condition_variable_wait_for(ft_condition_variable_t* cv, ft_mutex_t* locked_mtx, int64_t duration_ns, bool* out_not_timed_out);
FT_API ft_status_t ft_condition_variable_enter_wait(ft_condition_variable_t* cv, ft_mutex_t* locked_mtx, const ft_task_t* task, ft_enter_state_t* state, bool* out_ready);
FT_API ft_status_t ft_condition_variable_enter_wait_until(ft_condition_variable_t* cv, ft_mutex_t* locked_mtx, const ft_task_t* task, ft_enter_state_t* state, ft_enter_state_t* timer_state, ft_time_point_ns deadline, bool* out_ready);

FT_API ft_condition_variable_any_t* ft_condition_variable_any_create(void);
FT_API void ft_condition_variable_any_destroy(ft_condition_variable_any_t* cv);
FT_API void ft_condition_variable_any_notify_one(ft_condition_variable_any_t* cv);
FT_API void ft_condition_variable_any_notify_all(ft_condition_variable_any_t* cv);
FT_API bool ft_condition_variable_any_has_waiters(ft_condition_variable_any_t* cv);
FT_API ft_status_t ft_condition_variable_any_wait_recursive(ft_condition_variable_any_t* cv, ft_recursive_mutex_t* locked_mtx);
FT_API ft_status_t ft_condition_variable_any_wait_recursive_until(ft_condition_variable_any_t* cv, ft_recursive_mutex_t* locked_mtx, ft_time_point_ns deadline, bool* out_not_timed_out);

FT_API ft_semaphore_t* ft_semaphore_create(void);
FT_API void ft_semaphore_destroy(ft_semaphore_t* sem);
FT_API void ft_semaphore_set_max_threshold(ft_semaphore_t* sem, size_t val);
FT_API ft_status_t ft_semaphore_lock(ft_semaphore_t* sem);
FT_API bool ft_semaphore_try_lock(ft_semaphore_t* sem);
FT_API bool ft_semaphore_try_lock_until(ft_semaphore_t* sem, ft_time_point_ns deadline);
FT_API bool ft_semaphore_try_lock_for(ft_semaphore_t* sem, int64_t duration_ns);
FT_API void ft_semaphore_release(ft_semaphore_t* sem);
FT_API void ft_semaphore_release_all(ft_semaphore_t* sem);
FT_API bool ft_semaphore_is_locked(ft_semaphore_t* sem);
FT_API ft_status_t ft_semaphore_enter_wait(ft_semaphore_t* sem, const ft_task_t* task, ft_enter_state_t* state, bool* out_acquired);
FT_API ft_status_t ft_semaphore_enter_wait_until(ft_semaphore_t* sem, const ft_task_t* task, ft_enter_state_t* state, ft_enter_state_t* timer_state, ft_time_point_ns deadline, bool* out_acquired);

FT_API ft_limiter_t* ft_limiter_create(void);
FT_API void ft_limiter_destroy(ft_limiter_t* lim);
FT_API void ft_limiter_set_max_threshold(ft_limiter_t* lim, size_t val);
FT_API ft_status_t ft_limiter_lock(ft_limiter_t* lim);
FT_API bool ft_limiter_try_lock(ft_limiter_t* lim);
FT_API bool ft_limiter_try_lock_until(ft_limiter_t* lim, ft_time_point_ns deadline);
FT_API bool ft_limiter_try_lock_for(ft_limiter_t* lim, int64_t duration_ns);
FT_API ft_status_t ft_limiter_unlock(ft_limiter_t* lim);
FT_API bool ft_limiter_is_locked(ft_limiter_t* lim);
FT_API ft_status_t ft_limiter_enter_wait(ft_limiter_t* lim, const ft_task_t* task, ft_enter_state_t* state, bool* out_acquired);
FT_API ft_status_t ft_limiter_enter_wait_until(ft_limiter_t* lim, const ft_task_t* task, ft_enter_state_t* state, ft_enter_state_t* timer_state, ft_time_point_ns deadline, bool* out_acquired);

FT_API ft_latch_t* ft_latch_create(ptrdiff_t expected, ft_status_t* out_status);
FT_API void ft_latch_destroy(ft_latch_t* latch);
FT_API void ft_latch_count_down(ft_latch_t* latch, ptrdiff_t update);
FT_API bool ft_latch_try_wait(const ft_latch_t* latch);
FT_API ft_status_t ft_latch_wait(ft_latch_t* latch);
FT_API ft_status_t ft_latch_wait_until(ft_latch_t* latch, ft_time_point_ns deadline, bool* out_ready);
FT_API ft_status_t ft_latch_wait_for(ft_latch_t* latch, int64_t duration_ns, bool* out_ready);
FT_API ft_status_t ft_latch_enter_wait(ft_latch_t* latch, const ft_task_t* task, ft_enter_state_t* state, bool* out_ready);
FT_API ft_status_t ft_latch_enter_wait_until(ft_latch_t* latch, const ft_task_t* task, ft_enter_state_t* state, ft_enter_state_t* timer_state, ft_time_point_ns deadline, bool* out_ready);

FT_API ft_barrier_t* ft_barrier_create(ptrdiff_t expected, void (*on_complete)(void* user_data), void* user_data, ft_status_t* out_status);
FT_API void ft_barrier_destroy(ft_barrier_t* bar);
FT_API uint32_t ft_barrier_arrive(ft_barrier_t* bar, ptrdiff_t update);
FT_API ft_status_t ft_barrier_wait(ft_barrier_t* bar, uint32_t token);
FT_API ft_status_t ft_barrier_arrive_and_wait(ft_barrier_t* bar);
FT_API void ft_barrier_arrive_and_drop(ft_barrier_t* bar);
FT_API ft_status_t ft_barrier_enter_wait(ft_barrier_t* bar, const ft_task_t* task, ft_enter_state_t* state, uint32_t token, bool* out_ready);

FT_API ft_manual_reset_event_t* ft_manual_reset_event_create(bool initially_set);
FT_API void ft_manual_reset_event_destroy(ft_manual_reset_event_t* ev);
FT_API void ft_manual_reset_event_set(ft_manual_reset_event_t* ev);
FT_API void ft_manual_reset_event_reset(ft_manual_reset_event_t* ev);
FT_API bool ft_manual_reset_event_is_set(const ft_manual_reset_event_t* ev);
FT_API ft_status_t ft_manual_reset_event_wait(ft_manual_reset_event_t* ev);
FT_API ft_status_t ft_manual_reset_event_wait_until(ft_manual_reset_event_t* ev, ft_time_point_ns deadline, bool* out_ready);
FT_API ft_status_t ft_manual_reset_event_wait_for(ft_manual_reset_event_t* ev, int64_t duration_ns, bool* out_ready);
FT_API ft_status_t ft_manual_reset_event_enter_wait(ft_manual_reset_event_t* ev, const ft_task_t* task, ft_enter_state_t* state, bool* out_ready);

FT_API ft_auto_reset_event_t* ft_auto_reset_event_create(bool initially_set);
FT_API void ft_auto_reset_event_destroy(ft_auto_reset_event_t* ev);
FT_API void ft_auto_reset_event_set(ft_auto_reset_event_t* ev);
FT_API void ft_auto_reset_event_reset(ft_auto_reset_event_t* ev);
FT_API bool ft_auto_reset_event_try_wait(ft_auto_reset_event_t* ev);
FT_API bool ft_auto_reset_event_is_set(const ft_auto_reset_event_t* ev);
FT_API ft_status_t ft_auto_reset_event_wait(ft_auto_reset_event_t* ev);
FT_API ft_status_t ft_auto_reset_event_wait_until(ft_auto_reset_event_t* ev, ft_time_point_ns deadline, bool* out_ready);
FT_API ft_status_t ft_auto_reset_event_wait_for(ft_auto_reset_event_t* ev, int64_t duration_ns, bool* out_ready);
FT_API ft_status_t ft_auto_reset_event_enter_wait(ft_auto_reset_event_t* ev, const ft_task_t* task, ft_enter_state_t* state, bool* out_ready);

FT_API ft_queue_t* ft_queue_create(size_t at_execution_max);
FT_API void ft_queue_destroy(ft_queue_t* q);
FT_API void ft_queue_add(ft_queue_t* q, const ft_task_t* task);
FT_API void ft_queue_enable(ft_queue_t* q);
FT_API void ft_queue_disable(ft_queue_t* q);
FT_API bool ft_queue_in_queue(ft_queue_t* q, const ft_task_t* task);
FT_API void ft_queue_set_max_at_execution(ft_queue_t* q, size_t val);
FT_API size_t ft_queue_get_max_at_execution(ft_queue_t* q);
FT_API ft_status_t ft_queue_wait(ft_queue_t* q);
FT_API ft_status_t ft_queue_wait_until(ft_queue_t* q, ft_time_point_ns deadline, bool* out_drained);
FT_API ft_status_t ft_queue_wait_for(ft_queue_t* q, int64_t duration_ns, bool* out_drained);
FT_API ft_status_t ft_queue_enter_wait(ft_queue_t* q, const ft_task_t* task, ft_enter_state_t* state, bool* out_ready);
FT_API ft_status_t ft_queue_enter_wait_until(ft_queue_t* q, const ft_task_t* task, ft_enter_state_t* state, ft_enter_state_t* timer_state, ft_time_point_ns deadline, bool* out_ready);

typedef enum ft_deadline_timer_status {
    FT_TIMER_TIMED_OUT = 0,
    FT_TIMER_CANCELED = 1,
    FT_TIMER_SHUTDOWN = 2,
    FT_TIMER_STATUS_MAX_ENUM = 0x7FFFFFFF
} ft_deadline_timer_status_t;

FT_API ft_deadline_timer_t* ft_deadline_timer_create(void);
FT_API ft_deadline_timer_t* ft_deadline_timer_create_until(ft_time_point_ns deadline);
FT_API ft_deadline_timer_t* ft_deadline_timer_create_for(int64_t duration_ns);
FT_API void ft_deadline_timer_destroy(ft_deadline_timer_t* timer);
FT_API size_t ft_deadline_timer_cancel(ft_deadline_timer_t* timer);
FT_API bool ft_deadline_timer_cancel_one(ft_deadline_timer_t* timer);
FT_API void ft_deadline_timer_async_wait_task(ft_deadline_timer_t* timer, const ft_task_t* task);
FT_API void ft_deadline_timer_async_wait_cb(ft_deadline_timer_t* timer, void (*cb)(ft_deadline_timer_status_t status, void* user_data), void* user_data);
FT_API size_t ft_deadline_timer_expires_at(ft_deadline_timer_t* timer, ft_time_point_ns deadline);
FT_API size_t ft_deadline_timer_expires_from_now(ft_deadline_timer_t* timer, int64_t duration_ns);
FT_API ft_deadline_timer_status_t ft_deadline_timer_wait(ft_deadline_timer_t* timer);
FT_API bool ft_deadline_timer_timed_out(ft_deadline_timer_t* timer);
FT_API ft_status_t ft_deadline_timer_enter_wait(ft_deadline_timer_t* timer, const ft_task_t* task, ft_enter_state_t* state, ft_time_point_ns* out_deadline, bool* out_ready);
FT_API ft_deadline_timer_status_t ft_deadline_timer_get_status(ft_deadline_timer_t* timer, const ft_task_t* task, ft_time_point_ns timeout_time);

FT_API ft_cancellation_source_t* ft_cancellation_source_create(void);
FT_API ft_cancellation_source_t* ft_cancellation_source_create_child(const ft_cancellation_token_t* parent);
FT_API void ft_cancellation_source_destroy(ft_cancellation_source_t* src);
FT_API bool ft_cancellation_source_request_cancel(ft_cancellation_source_t* src);
FT_API void ft_cancellation_source_cancel_at(ft_cancellation_source_t* src, ft_time_point_ns deadline);
FT_API void ft_cancellation_source_cancel_after_ns(ft_cancellation_source_t* src, int64_t duration_ns);
FT_API bool ft_cancellation_source_is_canceled(const ft_cancellation_source_t* src);
FT_API ft_cancellation_token_t* ft_cancellation_source_token(const ft_cancellation_source_t* src);
FT_API void ft_cancellation_token_destroy(ft_cancellation_token_t* tok);
FT_API ft_cancellation_token_t* ft_cancellation_token_clone(const ft_cancellation_token_t* tok);
FT_API bool ft_cancellation_token_can_be_canceled(const ft_cancellation_token_t* tok);
FT_API bool ft_cancellation_token_is_canceled(const ft_cancellation_token_t* tok);
FT_API ft_status_t ft_cancellation_token_wait(const ft_cancellation_token_t* tok);
FT_API ft_status_t ft_cancellation_token_wait_until(const ft_cancellation_token_t* tok, ft_time_point_ns deadline, bool* out_canceled);
FT_API ft_status_t ft_cancellation_token_wait_for(const ft_cancellation_token_t* tok, int64_t duration_ns, bool* out_canceled);
FT_API ft_status_t ft_cancellation_token_enter_wait(const ft_cancellation_token_t* tok, const ft_task_t* task, ft_enter_state_t* state, bool* out_ready);
FT_API ft_cancellation_callback_t* ft_cancellation_callback_register(const ft_cancellation_token_t* tok, void (*fn)(void* user_data), void* user_data);
FT_API void ft_cancellation_callback_destroy(ft_cancellation_callback_t* cb);

typedef struct ft_once_flag {
#ifdef __cplusplus
    alignas(1) unsigned char state;
#else
    _Alignas(1) unsigned char state;
#endif
} ft_once_flag_t;

#define FT_ONCE_FLAG_INIT {0}

FT_API bool ft_once_flag_is_done(const ft_once_flag_t* flag);
FT_API ft_status_t ft_call_once(ft_once_flag_t* flag, void (*fn)(void* user_data), void* user_data);

typedef enum ft_missed_tick_policy {
    FT_MISSED_TICK_SKIP = 0,
    FT_MISSED_TICK_BURST = 1,
    FT_MISSED_TICK_DELAY = 2,
    FT_MISSED_TICK_MAX_ENUM = 0x7FFFFFFF
} ft_missed_tick_policy_t;

FT_API ft_ticker_t* ft_ticker_create(int64_t period_ns, ft_missed_tick_policy_t policy, ft_status_t* out_status);
FT_API void ft_ticker_destroy(ft_ticker_t* ticker);
FT_API void ft_ticker_reset(ft_ticker_t* ticker);
FT_API int64_t ft_ticker_period_ns(const ft_ticker_t* ticker);
FT_API ft_time_point_ns ft_ticker_next_tick_ns(const ft_ticker_t* ticker);
FT_API ft_missed_tick_policy_t ft_ticker_policy(const ft_ticker_t* ticker);
FT_API ft_status_t ft_ticker_tick(ft_ticker_t* ticker);

FT_API ft_rate_limiter_t* ft_rate_limiter_create(double rate_per_sec, uint32_t burst, ft_status_t* out_status);
FT_API void ft_rate_limiter_destroy(ft_rate_limiter_t* rl);
FT_API bool ft_rate_limiter_try_acquire(ft_rate_limiter_t* rl, uint32_t permits);
FT_API int64_t ft_rate_limiter_reserve_wait_ns(ft_rate_limiter_t* rl, uint32_t permits);
FT_API ft_status_t ft_rate_limiter_acquire(ft_rate_limiter_t* rl, uint32_t permits);
FT_API ft_status_t ft_rate_limiter_acquire_until(ft_rate_limiter_t* rl, ft_time_point_ns deadline, uint32_t permits, bool* out_acquired);
FT_API ft_status_t ft_rate_limiter_acquire_for(ft_rate_limiter_t* rl, int64_t duration_ns, uint32_t permits, bool* out_acquired);

FT_API ft_task_group_t* ft_task_group_create(void);
FT_API void ft_task_group_destroy(ft_task_group_t* group);
FT_API ft_status_t ft_task_group_run(ft_task_group_t* group, void (*fn)(void* user_data), void* user_data, void (*destroy_user_data)(void*), ft_task_priority_t priority);
FT_API ft_status_t ft_task_group_run_on(ft_task_group_t* group, ft_worker_pool_t* pool, void (*fn)(void* user_data), void* user_data, void (*destroy_user_data)(void*), ft_task_priority_t priority);
FT_API ft_status_t ft_task_group_add(ft_task_group_t* group, const ft_task_t* task);
FT_API void ft_task_group_cancel(ft_task_group_t* group);
FT_API ft_status_t ft_task_group_wait(ft_task_group_t* group);
FT_API size_t ft_task_group_size(const ft_task_group_t* group);
FT_API bool ft_task_group_empty(const ft_task_group_t* group);

FT_API ft_status_t ft_parallel_for(
    size_t begin,
    size_t end,
    void (*fn)(size_t chunk_begin, size_t chunk_end, void* user_data),
    void* user_data,
    size_t min_grain,
    ft_worker_pool_t* pool
);

/* -------------------------------------------------------------------------- */
/*  Type-Erased Futures, Channels, Oneshot & SPSC                             */
/* -------------------------------------------------------------------------- */

FT_API ft_future_t* ft_future_start(
    void* (*fn)(void* user_data, bool* out_failed),
    void* user_data,
    void (*destroy_user_data)(void*),
    void (*destroy_result)(void*),
    ft_worker_pool_t* pool
);
FT_API ft_future_t* ft_future_make_ready(void* value, void (*destroy_result)(void*));
FT_API void ft_future_destroy(ft_future_t* fut);
FT_API void ft_future_callback(ft_future_t* fut, const ft_task_t* task);
FT_API bool ft_future_is_ready(ft_future_t* fut);
FT_API bool ft_future_has_exception(const ft_future_t* fut);
FT_API bool ft_future_is_canceled(const ft_future_t* fut);
FT_API void ft_future_cancel(ft_future_t* fut);
FT_API ft_status_t ft_future_wait(ft_future_t* fut);
FT_API ft_status_t ft_future_wait_until(ft_future_t* fut, ft_time_point_ns deadline, bool* out_ready);
FT_API ft_status_t ft_future_wait_for(ft_future_t* fut, int64_t duration_ns, bool* out_ready);
FT_API ft_status_t ft_future_get(ft_future_t* fut, void** out_value);
FT_API ft_status_t ft_future_take(ft_future_t* fut, void** out_value);
FT_API ft_status_t ft_future_enter_wait(ft_future_t* fut, const ft_task_t* task, ft_enter_state_t* state, bool* out_ready);
FT_API ft_status_t ft_future_enter_wait_until(ft_future_t* fut, const ft_task_t* task, ft_enter_state_t* state, ft_enter_state_t* timer_state, ft_time_point_ns deadline, bool* out_ready);

FT_API ft_channel_t* ft_channel_create(size_t capacity, void (*destroy_item)(void*));
FT_API void ft_channel_destroy(ft_channel_t* ch);
FT_API ft_status_t ft_channel_send(ft_channel_t* ch, void* item, bool* out_sent);
FT_API bool ft_channel_try_send(ft_channel_t* ch, void* item);
FT_API ft_status_t ft_channel_recv(ft_channel_t* ch, void** out_item, bool* out_received);
FT_API bool ft_channel_try_recv(ft_channel_t* ch, void** out_item);
FT_API ft_status_t ft_channel_recv_until(ft_channel_t* ch, ft_time_point_ns deadline, void** out_item, bool* out_received);
FT_API void ft_channel_close(ft_channel_t* ch);
FT_API bool ft_channel_is_closed(const ft_channel_t* ch);
FT_API size_t ft_channel_size(const ft_channel_t* ch);

FT_API ft_spsc_channel_t* ft_spsc_channel_create(size_t capacity, void (*destroy_item)(void*));
FT_API void ft_spsc_channel_destroy(ft_spsc_channel_t* ch);
FT_API bool ft_spsc_channel_try_push(ft_spsc_channel_t* ch, void* item);
FT_API ft_status_t ft_spsc_channel_push(ft_spsc_channel_t* ch, void* item, bool* out_pushed);
FT_API bool ft_spsc_channel_try_pop(ft_spsc_channel_t* ch, void** out_item);
FT_API ft_status_t ft_spsc_channel_pop(ft_spsc_channel_t* ch, void** out_item, bool* out_popped);
FT_API void ft_spsc_channel_close(ft_spsc_channel_t* ch);
FT_API bool ft_spsc_channel_is_closed(const ft_spsc_channel_t* ch);
FT_API size_t ft_spsc_channel_size(const ft_spsc_channel_t* ch);
FT_API size_t ft_spsc_channel_capacity(const ft_spsc_channel_t* ch);

FT_API ft_oneshot_t* ft_oneshot_create(void (*destroy_item)(void*));
FT_API void ft_oneshot_destroy(ft_oneshot_t* os);
FT_API bool ft_oneshot_send(ft_oneshot_t* os, void* value);
FT_API bool ft_oneshot_is_ready(const ft_oneshot_t* os);
FT_API void ft_oneshot_close(ft_oneshot_t* os);
FT_API ft_status_t ft_oneshot_get(ft_oneshot_t* os, void** out_value);
FT_API bool ft_oneshot_try_get(ft_oneshot_t* os, void** out_value);
FT_API ft_status_t ft_oneshot_wait(ft_oneshot_t* os);
FT_API ft_status_t ft_oneshot_wait_until(ft_oneshot_t* os, ft_time_point_ns deadline, bool* out_ready);

/* -------------------------------------------------------------------------- */
/*  File I/O                                                                  */
/* -------------------------------------------------------------------------- */

typedef enum ft_file_open_mode {
    FT_FILE_READ = 0,
    FT_FILE_WRITE = 1,
    FT_FILE_READ_WRITE = 2,
    FT_FILE_APPEND = 3,
    FT_FILE_OPEN_MODE_MAX_ENUM = 0x7FFFFFFF
} ft_file_open_mode_t;

typedef struct ft_file_share_mode {
    bool read;
    bool write;
    bool del;
} ft_file_share_mode_t;

typedef enum ft_file_pointer {
    FT_FILE_PTR_READ = 0,
    FT_FILE_PTR_WRITE = 1,
    FT_FILE_PTR_MAX_ENUM = 0x7FFFFFFF
} ft_file_pointer_t;

typedef enum ft_file_pointer_offset {
    FT_FILE_OFFSET_BEGIN = 0,
    FT_FILE_OFFSET_CURRENT = 1,
    FT_FILE_OFFSET_END = 2,
    FT_FILE_OFFSET_MAX_ENUM = 0x7FFFFFFF
} ft_file_pointer_offset_t;

typedef enum ft_file_pointer_mode {
    FT_FILE_PTR_MODE_SEPARATED = 0,
    FT_FILE_PTR_MODE_COMBINED = 1,
    FT_FILE_PTR_MODE_MAX_ENUM = 0x7FFFFFFF
} ft_file_pointer_mode_t;

typedef enum ft_file_open_action {
    FT_FILE_ACTION_OPEN = 0,
    FT_FILE_ACTION_ALWAYS_NEW = 1,
    FT_FILE_ACTION_CREATE_NEW = 2,
    FT_FILE_ACTION_OPEN_EXISTS = 3,
    FT_FILE_ACTION_TRUNCATE_EXISTS = 4,
    FT_FILE_ACTION_MAX_ENUM = 0x7FFFFFFF
} ft_file_open_action_t;

typedef struct ft_file_flags {
    bool delete_on_close;
    bool posix_semantics;
    bool random_access;
    bool sequential_scan;
    bool no_buffering;
    bool write_through;
    bool at_end;
} ft_file_flags_t;

typedef enum ft_io_error {
    FT_IO_ERR_NONE = 0,
    FT_IO_ERR_EOF,
    FT_IO_ERR_NOT_FOUND,
    FT_IO_ERR_PERMISSION_DENIED,
    FT_IO_ERR_ALREADY_EXISTS,
    FT_IO_ERR_IS_DIRECTORY,
    FT_IO_ERR_NOT_A_DIRECTORY,
    FT_IO_ERR_INVALID_ARGUMENT,
    FT_IO_ERR_INVALID_HANDLE,
    FT_IO_ERR_INVALID_BUFFER,
    FT_IO_ERR_NO_MEMORY,
    FT_IO_ERR_NO_SPACE,
    FT_IO_ERR_QUOTA_EXCEEDED,
    FT_IO_ERR_WOULD_BLOCK,
    FT_IO_ERR_INTERRUPTED,
    FT_IO_ERR_TIMED_OUT,
    FT_IO_ERR_CANCELED,
    FT_IO_ERR_CONNECTION_REFUSED,
    FT_IO_ERR_CONNECTION_RESET,
    FT_IO_ERR_CONNECTION_ABORTED,
    FT_IO_ERR_BROKEN_PIPE,
    FT_IO_ERR_NOT_CONNECTED,
    FT_IO_ERR_ALREADY_CONNECTED,
    FT_IO_ERR_ADDRESS_IN_USE,
    FT_IO_ERR_ADDRESS_NOT_AVAILABLE,
    FT_IO_ERR_NETWORK_UNREACHABLE,
    FT_IO_ERR_HOST_UNREACHABLE,
    FT_IO_ERR_HOST_NOT_FOUND,
    FT_IO_ERR_DNS_FAILURE,
    FT_IO_ERR_MESSAGE_TOO_LARGE,
    FT_IO_ERR_ADDRESS_FAMILY_NOT_SUPPORTED,
    FT_IO_ERR_NOT_SUPPORTED,
    FT_IO_ERR_TOO_MANY_OPEN_FILES,
    FT_IO_ERR_UNKNOWN,
    FT_IO_ERR_MAX_ENUM = 0x7FFFFFFF
} ft_io_error_t;

FT_API const char* ft_io_error_string(ft_io_error_t err);

FT_API void ft_file_share_mode_init(ft_file_share_mode_t* share);
FT_API void ft_file_flags_init(ft_file_flags_t* flags);

FT_API ft_file_t* ft_file_open(
    const char* path,
    ft_file_open_mode_t mode,
    ft_file_open_action_t action,
    const ft_file_flags_t* flags,
    const ft_file_share_mode_t* share,
    ft_file_pointer_mode_t ptr_mode,
    ft_status_t* out_status
);
FT_API ft_file_t* ft_file_open_read(const char* path, ft_status_t* out_status);
FT_API ft_file_t* ft_file_open_write(const char* path, ft_file_open_action_t action, ft_status_t* out_status);
FT_API void ft_file_close(ft_file_t* file);
FT_API void ft_file_destroy(ft_file_t* file);
FT_API bool ft_file_is_open(const ft_file_t* file);
FT_API ft_status_t ft_file_read(ft_file_t* file, uint8_t* data, uint32_t size, uint32_t* out_read);
FT_API ft_status_t ft_file_read_at(ft_file_t* file, uint64_t offset, uint8_t* data, uint32_t size, uint32_t* out_read);
FT_API ft_status_t ft_file_read_fixed(ft_file_t* file, uint8_t* data, uint32_t size, uint32_t* out_read);
FT_API ft_status_t ft_file_read_fixed_at(ft_file_t* file, uint64_t offset, uint8_t* data, uint32_t size, uint32_t* out_read);
FT_API ft_status_t ft_file_write(ft_file_t* file, const uint8_t* data, uint32_t size);
FT_API ft_status_t ft_file_write_at(ft_file_t* file, uint64_t offset, const uint8_t* data, uint32_t size);
FT_API ft_status_t ft_file_append(ft_file_t* file, const uint8_t* data, uint32_t size);
FT_API bool ft_file_seek_pos(ft_file_t* file, int64_t offset, ft_file_pointer_offset_t whence, ft_file_pointer_t ptr);
FT_API int64_t ft_file_tell_pos(ft_file_t* file, ft_file_pointer_t ptr);
FT_API bool ft_file_flush(ft_file_t* file);
FT_API int64_t ft_file_size(ft_file_t* file);
FT_API size_t ft_file_get_path(const ft_file_t* file, char* buf, size_t buf_size);

/* Note: ft_file_make_write borrows caller-owned `data` until the returned
 * ft_file_io_op_t completes or is destroyed via ft_file_io_op_destroy. */
FT_API ft_file_io_op_t* ft_file_make_read(ft_file_t* file, uint32_t size, bool is_fixed, bool has_offset, uint64_t offset, ft_status_t* out_status);
FT_API ft_file_io_op_t* ft_file_make_write(ft_file_t* file, const uint8_t* data, uint32_t size, bool is_append, bool has_offset, uint64_t offset, ft_status_t* out_status);
FT_API void ft_file_io_op_destroy(ft_file_io_op_t* op);
FT_API bool ft_file_io_op_is_done(const ft_file_io_op_t* op);
FT_API bool ft_file_io_op_get_error(ft_file_io_op_t* op, ft_io_error_t* out_err);
FT_API ft_status_t ft_file_io_op_get_read(ft_file_io_op_t* op, uint8_t* dst, size_t dst_cap, size_t* out_len);
FT_API ft_status_t ft_file_io_op_get_write(ft_file_io_op_t* op);
FT_API ft_status_t ft_file_io_op_enter_wait(ft_file_io_op_t* op, const ft_task_t* task, ft_enter_state_t* state, bool* out_ready);
FT_API ft_status_t ft_file_io_op_enter_wait_until(ft_file_io_op_t* op, const ft_task_t* task, ft_enter_state_t* state, ft_enter_state_t* timer_state, ft_time_point_ns deadline, bool* out_ready);
FT_API ft_status_t ft_file_io_op_enter_cancel(ft_file_io_op_t* op, const ft_task_t* task, ft_enter_state_t* state, bool* out_ready);

/* -------------------------------------------------------------------------- */
/*  Networking                                                                */
/* -------------------------------------------------------------------------- */

typedef enum ft_address_family {
    FT_AF_NONE = 0,
    FT_AF_IPV4 = 1,
    FT_AF_IPV6 = 2,
    FT_AF_OTHER = 3,
    FT_AF_MAX_ENUM = 0x7FFFFFFF
} ft_address_family_t;

typedef enum ft_tcp_error {
    FT_TCP_ERR_NONE = 0,
    FT_TCP_ERR_REMOTE_CLOSE = 1,
    FT_TCP_ERR_LOCAL_CLOSE = 2,
    FT_TCP_ERR_LOCAL_RESET = 3,
    FT_TCP_ERR_READ_QUEUE_OVERFLOW = 4,
    FT_TCP_ERR_INVALID_STATE = 5,
    FT_TCP_ERR_UNDEFINED = 255,
    FT_TCP_ERR_MAX_ENUM = 0x7FFFFFFF
} ft_tcp_error_t;

typedef enum ft_net_shutdown_mode {
    FT_SHUTDOWN_READ = 0,
    FT_SHUTDOWN_WRITE = 1,
    FT_SHUTDOWN_READ_WRITE = 2,
    FT_SHUTDOWN_MAX_ENUM = 0x7FFFFFFF
} ft_net_shutdown_mode_t;

typedef struct ft_tcp_configuration {
    uint32_t recv_timeout_ms;
    uint32_t send_timeout_ms;
    uint32_t buffer_size;
    uint32_t connection_timeout_ms;
    bool use_fast_open;
    bool allow_ip4;
    bool disable_delay;
    bool enable_timestamps;
    bool enable_keep_alive;
    uint32_t keep_alive_idle_ms;
    uint32_t keep_alive_interval_ms;
    uint8_t keep_alive_retry_count;
    uint32_t keep_alive_user_timeout_ms;
} ft_tcp_configuration_t;

typedef struct ft_udp_configuration {
    uint32_t recv_timeout_ms;
    uint32_t send_timeout_ms;
    uint32_t recv_buffer_size;
    uint32_t send_buffer_size;
    bool allow_ip4;
    bool enable_broadcast;
    bool reuse_address;
    bool reuse_port;
    bool dont_fragment;
    bool multicast_loopback;
    uint8_t multicast_ttl;
} ft_udp_configuration_t;

typedef struct ft_iovec {
    uint8_t* data;
    size_t size;
} ft_iovec_t;

typedef struct ft_ciovec {
    const uint8_t* data;
    size_t size;
} ft_ciovec_t;

FT_API uint8_t ft_init_networking(void);
FT_API void ft_deinit_networking(void);
FT_API bool ft_ipv6_supported(void);

FT_API void ft_tcp_configuration_init(ft_tcp_configuration_t* cfg);
FT_API void ft_udp_configuration_init(ft_udp_configuration_t* cfg);
FT_API ft_tcp_error_t ft_net_state_get_error(const ft_net_state_t* state);
FT_API ft_io_error_t ft_net_state_get_error_code(const ft_net_state_t* state);

FT_API ft_net_address_t* ft_net_address_any(uint16_t port);
FT_API ft_net_address_t* ft_net_address_from_string(const char* ip_port, ft_status_t* out_status);
FT_API ft_net_address_t* ft_net_address_from_ip_port(const char* ip, uint16_t port, ft_status_t* out_status);
FT_API ft_net_address_t* ft_net_address_resolve(const char* host, const char* service, uint16_t port_override, bool has_port_override, ft_address_family_t preferred_family, ft_status_t* out_status);
FT_API ft_status_t ft_net_address_enter_resolve(const ft_task_t* task, ft_net_state_t* state, ft_net_address_t** out_addr, const char* host, const char* service, uint16_t port_override, bool has_port_override, ft_address_family_t preferred_family, bool* out_ready);
FT_API void ft_net_address_destroy(ft_net_address_t* addr);
FT_API ft_address_family_t ft_net_address_family(const ft_net_address_t* addr);
FT_API uint16_t ft_net_address_port(const ft_net_address_t* addr);
FT_API bool ft_net_address_is_loopback(const ft_net_address_t* addr);
FT_API bool ft_net_address_equals(const ft_net_address_t* a, const ft_net_address_t* b);
FT_API size_t ft_net_address_to_string(const ft_net_address_t* addr, char* buf, size_t buf_size);

FT_API ft_tcp_socket_t* ft_tcp_socket_create_empty(void);
FT_API bool ft_tcp_socket_has_value(const ft_tcp_socket_t* sock);
FT_API ft_tcp_socket_t* ft_tcp_socket_connect(const ft_net_address_t* addr, const ft_tcp_configuration_t* config, ft_status_t* out_status);
FT_API ft_tcp_socket_t* ft_tcp_socket_connect_fast(const ft_net_address_t* addr, uint8_t* data, int32_t* in_out_size, const ft_tcp_configuration_t* config, ft_status_t* out_status);
FT_API void ft_tcp_socket_destroy(ft_tcp_socket_t* sock);
FT_API ft_status_t ft_tcp_socket_recv(ft_tcp_socket_t* sock, uint8_t* buf, size_t len, int32_t* out_bytes);
FT_API ft_status_t ft_tcp_socket_send(ft_tcp_socket_t* sock, const uint8_t* buf, size_t len, int32_t* out_bytes);
FT_API ft_status_t ft_tcp_socket_recvv(ft_tcp_socket_t* sock, const ft_iovec_t* vecs, size_t vec_count, int32_t* out_bytes);
FT_API ft_status_t ft_tcp_socket_sendv(ft_tcp_socket_t* sock, const ft_ciovec_t* vecs, size_t vec_count, int32_t* out_bytes);
FT_API ft_status_t ft_tcp_socket_send_file(ft_tcp_socket_t* sock, ft_file_t* file, uint32_t data_len, uint64_t offset, uint32_t chunk_size, int32_t* out_bytes);
FT_API ft_status_t ft_tcp_socket_shutdown(ft_tcp_socket_t* sock, ft_net_shutdown_mode_t mode);
FT_API ft_status_t ft_tcp_socket_reset(ft_tcp_socket_t* sock);
FT_API ft_status_t ft_tcp_socket_close(ft_tcp_socket_t* sock);
FT_API ft_status_t ft_tcp_socket_set_configuration(ft_tcp_socket_t* sock, const ft_tcp_configuration_t* config);
FT_API uint32_t ft_tcp_socket_available_bytes(const ft_tcp_socket_t* sock);
FT_API bool ft_tcp_socket_is_open(const ft_tcp_socket_t* sock);
FT_API ft_net_address_t* ft_tcp_socket_local_address(const ft_tcp_socket_t* sock);
FT_API ft_net_address_t* ft_tcp_socket_remote_address(const ft_tcp_socket_t* sock);
FT_API ft_status_t ft_tcp_socket_enter_connect(const ft_task_t* task, ft_net_state_t* state, ft_tcp_socket_t* out_sock, const ft_net_address_t* addr, const ft_tcp_configuration_t* config, bool* out_ready);
FT_API ft_status_t ft_tcp_socket_enter_recv(ft_tcp_socket_t* sock, const ft_task_t* task, ft_net_state_t* state, int32_t* out_bytes, uint8_t* buf, size_t len, bool* out_ready);
FT_API ft_status_t ft_tcp_socket_enter_send(ft_tcp_socket_t* sock, const ft_task_t* task, ft_net_state_t* state, int32_t* out_bytes, const uint8_t* buf, size_t len, bool* out_ready);
FT_API ft_status_t ft_tcp_socket_enter_close(ft_tcp_socket_t* sock, const ft_task_t* task, ft_net_state_t* state, bool* out_ready);

FT_API ft_tcp_listener_t* ft_tcp_listener_bind(const ft_net_address_t* addr, const ft_tcp_configuration_t* config, ft_status_t* out_status);
FT_API void ft_tcp_listener_destroy(ft_tcp_listener_t* listener);
FT_API ft_tcp_socket_t* ft_tcp_listener_accept(ft_tcp_listener_t* listener, ft_status_t* out_status);
FT_API ft_status_t ft_tcp_listener_close(ft_tcp_listener_t* listener);
FT_API bool ft_tcp_listener_is_open(const ft_tcp_listener_t* listener);
FT_API ft_net_address_t* ft_tcp_listener_local_address(const ft_tcp_listener_t* listener);
FT_API ft_status_t ft_tcp_listener_enter_accept(ft_tcp_listener_t* listener, const ft_task_t* task, ft_net_state_t* state, ft_tcp_socket_t* out_sock, bool* out_ready);
FT_API ft_status_t ft_tcp_listener_enter_close(ft_tcp_listener_t* listener, const ft_task_t* task, ft_net_state_t* state, bool* out_ready);

FT_API ft_udp_socket_t* ft_udp_socket_bind(const ft_net_address_t* addr, const ft_udp_configuration_t* config, ft_status_t* out_status);
FT_API void ft_udp_socket_destroy(ft_udp_socket_t* sock);
FT_API bool ft_udp_socket_join_multicast_group(ft_udp_socket_t* sock, const ft_net_address_t* group);
FT_API bool ft_udp_socket_leave_multicast_group(ft_udp_socket_t* sock, const ft_net_address_t* group);
FT_API ft_status_t ft_udp_socket_recv(ft_udp_socket_t* sock, uint8_t* buf, size_t len, ft_net_address_t** out_sender, uint32_t* out_bytes);
FT_API ft_status_t ft_udp_socket_send(ft_udp_socket_t* sock, const uint8_t* buf, size_t len, const ft_net_address_t* to, uint32_t* out_bytes);
FT_API ft_status_t ft_udp_socket_close(ft_udp_socket_t* sock);
FT_API ft_net_address_t* ft_udp_socket_local_address(ft_udp_socket_t* sock);
FT_API ft_status_t ft_udp_socket_enter_recv(ft_udp_socket_t* sock, const ft_task_t* task, ft_net_state_t* state, uint32_t* out_bytes, uint8_t* buf, size_t len, ft_net_address_t* sender_out, bool* out_ready);
FT_API ft_status_t ft_udp_socket_enter_send(ft_udp_socket_t* sock, const ft_task_t* task, ft_net_state_t* state, uint32_t* out_bytes, const uint8_t* buf, size_t len, const ft_net_address_t* to, bool* out_ready);

FT_API ft_udp_peer_t* ft_udp_peer_connect(const ft_net_address_t* addr, const ft_udp_configuration_t* config, ft_status_t* out_status);
FT_API void ft_udp_peer_destroy(ft_udp_peer_t* peer);
FT_API ft_status_t ft_udp_peer_recv(ft_udp_peer_t* peer, uint8_t* buf, size_t len, uint32_t* out_bytes);
FT_API ft_status_t ft_udp_peer_send(ft_udp_peer_t* peer, const uint8_t* buf, size_t len, uint32_t* out_bytes);
FT_API ft_status_t ft_udp_peer_close(ft_udp_peer_t* peer);
FT_API ft_net_address_t* ft_udp_peer_local_address(ft_udp_peer_t* peer);
FT_API ft_net_address_t* ft_udp_peer_remote_address(ft_udp_peer_t* peer);

/* -------------------------------------------------------------------------- */
/*  Native Threading & OS Synchronization                                     */
/* -------------------------------------------------------------------------- */

FT_API ft_native_spin_lock_t* ft_native_spin_lock_create(void);
FT_API void ft_native_spin_lock_destroy(ft_native_spin_lock_t* lock);
FT_API void ft_native_spin_lock_lock(ft_native_spin_lock_t* lock);
FT_API bool ft_native_spin_lock_try_lock(ft_native_spin_lock_t* lock);
FT_API void ft_native_spin_lock_unlock(ft_native_spin_lock_t* lock);
FT_API bool ft_native_spin_lock_is_locked(const ft_native_spin_lock_t* lock);

FT_API ft_native_mutex_t* ft_native_mutex_create(void);
FT_API void ft_native_mutex_destroy(ft_native_mutex_t* mtx);
FT_API ft_status_t ft_native_mutex_lock(ft_native_mutex_t* mtx);
FT_API ft_status_t ft_native_mutex_try_lock(ft_native_mutex_t* mtx, bool* out_acquired);
FT_API ft_status_t ft_native_mutex_unlock(ft_native_mutex_t* mtx);

FT_API ft_native_rw_mutex_t* ft_native_rw_mutex_create(void);
FT_API void ft_native_rw_mutex_destroy(ft_native_rw_mutex_t* mtx);
FT_API ft_status_t ft_native_rw_mutex_lock(ft_native_rw_mutex_t* mtx);
FT_API ft_status_t ft_native_rw_mutex_unlock(ft_native_rw_mutex_t* mtx);
FT_API ft_status_t ft_native_rw_mutex_lock_shared(ft_native_rw_mutex_t* mtx);
FT_API ft_status_t ft_native_rw_mutex_unlock_shared(ft_native_rw_mutex_t* mtx);

FT_API ft_native_recursive_mutex_t* ft_native_recursive_mutex_create(void);
FT_API void ft_native_recursive_mutex_destroy(ft_native_recursive_mutex_t* mtx);
FT_API ft_status_t ft_native_recursive_mutex_lock(ft_native_recursive_mutex_t* mtx);
FT_API ft_status_t ft_native_recursive_mutex_try_lock(ft_native_recursive_mutex_t* mtx, bool* out_acquired);
FT_API ft_status_t ft_native_recursive_mutex_unlock(ft_native_recursive_mutex_t* mtx);

FT_API ft_native_timed_mutex_t* ft_native_timed_mutex_create(void);
FT_API void ft_native_timed_mutex_destroy(ft_native_timed_mutex_t* mtx);
FT_API ft_status_t ft_native_timed_mutex_lock(ft_native_timed_mutex_t* mtx);
FT_API ft_status_t ft_native_timed_mutex_try_lock_until(ft_native_timed_mutex_t* mtx, ft_time_point_ns deadline, bool* out_acquired);
FT_API ft_status_t ft_native_timed_mutex_unlock(ft_native_timed_mutex_t* mtx);

FT_API ft_native_condvar_t* ft_native_condvar_create(void);
FT_API void ft_native_condvar_destroy(ft_native_condvar_t* cv);
FT_API ft_status_t ft_native_condvar_notify_one(ft_native_condvar_t* cv);
FT_API ft_status_t ft_native_condvar_notify_all(ft_native_condvar_t* cv);
FT_API ft_status_t ft_native_condvar_wait(ft_native_condvar_t* cv, ft_native_mutex_t* locked_mtx);
FT_API ft_status_t ft_native_condvar_wait_until(ft_native_condvar_t* cv, ft_native_mutex_t* locked_mtx, ft_time_point_ns deadline, bool* out_not_timed_out);

FT_API ft_native_thread_t* ft_native_thread_create(
    void (*fn)(void* user_data),
    void* user_data,
    size_t stack_size,
    const uint32_t* affinity_cpus,
    size_t affinity_cpu_count,
    ft_status_t* out_status
);
FT_API void ft_native_thread_destroy(ft_native_thread_t* thread);
FT_API ft_status_t ft_native_thread_join(ft_native_thread_t* thread);
FT_API ft_status_t ft_native_thread_detach(ft_native_thread_t* thread);
FT_API bool ft_native_thread_joinable(const ft_native_thread_t* thread);
FT_API unsigned long ft_native_thread_id(const ft_native_thread_t* thread);
FT_API bool ft_native_thread_affinity_applied(const ft_native_thread_t* thread);
FT_API unsigned int ft_native_thread_hardware_concurrency(void);
FT_API unsigned long ft_native_this_thread_id(void);
FT_API void ft_native_this_thread_yield(void);
FT_API ft_status_t ft_native_this_thread_sleep_for_ms(uint64_t ms);

/* -------------------------------------------------------------------------- */
/*  Task-Local Storage                                                        */
/* -------------------------------------------------------------------------- */

typedef uint64_t ft_task_local_key_t;
typedef void (*ft_task_local_dtor_t)(void* value);

FT_API ft_task_local_key_t ft_task_local_key_create(void);
FT_API void* ft_task_local_get_current(ft_task_local_key_t key);
FT_API void* ft_task_local_get(const ft_task_t* task, ft_task_local_key_t key);
FT_API ft_status_t ft_task_local_set_current(ft_task_local_key_t key, void* value, ft_task_local_dtor_t dtor);
FT_API ft_status_t ft_task_local_set(const ft_task_t* task, ft_task_local_key_t key, void* value, ft_task_local_dtor_t dtor);
FT_API bool ft_task_local_erase_current(ft_task_local_key_t key);
FT_API bool ft_task_local_erase(const ft_task_t* task, ft_task_local_key_t key);

/* -------------------------------------------------------------------------- */
/*  Diagnostics / Debug                                                       */
/* -------------------------------------------------------------------------- */

FT_API ft_status_t ft_debug_save_program_state_dump(const char* path);
FT_API ft_status_t ft_debug_count_live_tasks(size_t* out_count);
FT_API ft_status_t ft_debug_iterate_live_tasks(void (*cb)(uintptr_t task_id, int status, bool is_ended, void* user_data), void* user_data);

#ifdef __cplusplus
}
#endif

#endif /* FAST_TASK_INCLUDE_C_API */
