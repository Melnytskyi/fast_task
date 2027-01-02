// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <c_api/c_api_internal.hpp>

namespace fast_task::c_api_detail {
    thread_local std::string tls_last_error;

    static std::vector<fast_task::task> build_task_vector(const ft_task_t* const* tasks, size_t count) {
        std::vector<fast_task::task> vec;
        vec.reserve(count);
        for (size_t i = 0; i < count; ++i) {
            if (tasks[i])
                vec.push_back(tasks[i]->value);
        }
        return vec;
    }

    void set_last_error(const char* msg) noexcept {
        try {
            tls_last_error = msg ? msg : "";
        } catch (...) {
        }
    }

    ft_status_t translate_exception() noexcept {
        try {
            throw;
        } catch (const fast_task::invalid_switch& e) {
            set_last_error(e.what());
            return FT_STATUS_INVALID_SWITCH;
        } catch (const fast_task::invalid_coroutine_context_arguments& e) {
            set_last_error(e.what());
            return FT_STATUS_INVALID_COROUTINE_ARGS;
        } catch (const fast_task::invalid_coroutine_context& e) {
            set_last_error(e.what());
            return FT_STATUS_INVALID_COROUTINE_CONTEXT;
        } catch (const fast_task::invalid_native_context& e) {
            set_last_error(e.what());
            return FT_STATUS_INVALID_NATIVE_CONTEXT;
        } catch (const fast_task::invalid_context& e) {
            set_last_error(e.what());
            return FT_STATUS_INVALID_CONTEXT;
        } catch (const fast_task::no_assignable_workers& e) {
            set_last_error(e.what());
            return FT_STATUS_NO_ASSIGNABLE_WORKERS;
        } catch (const fast_task::file_closed& e) {
            set_last_error(e.what());
            return FT_STATUS_FILE_CLOSED;
        } catch (const fast_task::no_return_value& e) {
            set_last_error(e.what());
            return FT_STATUS_NO_RETURN_VALUE;
        } catch (const std::invalid_argument& e) {
            set_last_error(e.what());
            return FT_STATUS_INVALID_ARGUMENT;
        } catch (const std::logic_error& e) {
            set_last_error(e.what());
            return FT_STATUS_LOGIC_ERROR;
        } catch (const fast_task::io_exception& e) {
            set_last_error(e.what());
            return FT_STATUS_IO_ERROR;
        } catch (const std::system_error& e) {
            set_last_error(e.what());
            return FT_STATUS_IO_ERROR;
        } catch (const std::bad_alloc& e) {
            set_last_error(e.what());
            return FT_STATUS_OUT_OF_MEMORY;
        } catch (const std::runtime_error& e) {
            set_last_error(e.what());
            return FT_STATUS_RUNTIME_ERROR;
        } catch (const std::exception& e) {
            set_last_error(e.what());
            return FT_STATUS_UNKNOWN_ERROR;
        } catch (...) {
            set_last_error("Unknown exception");
            return FT_STATUS_UNKNOWN_ERROR;
        }
    }

    void c_worker_initializer_thunk(void (*back_cb)(void*), void* cb_data, void* raw_state) {
        auto* s = static_cast<c_worker_hook_state*>(raw_state);
        if (s && s->thread_initializer)
            s->thread_initializer(back_cb, cb_data, s->user_state);
        else if (back_cb)
            back_cb(cb_data);
    }

    void c_worker_body_thunk(fast_task::scheduler::worker_context& ctx, void* raw_state) {
        auto* s = static_cast<c_worker_hook_state*>(raw_state);
        if (s && s->worker_body) {
            ft_worker_context ctx_adapter(&ctx);
            s->worker_body(&ctx_adapter, s->user_state);
        }
    }

    fast_task::scheduler::worker_pool_options to_cpp_pool_opts(const ft_worker_pool_options_t* o, std::unique_ptr<c_worker_hook_state>& out_hook_state) {
        fast_task::scheduler::worker_pool_options res{};
        if (!o)
            return res;
        if (o->name)
            res.name = o->name;
#define FT_COPY_POOL_OPT(field, default_val) res.field = o->field;
        FT_POOL_OPTION_SCALAR_FIELDS(FT_COPY_POOL_OPT)
#undef FT_COPY_POOL_OPT
        res.queue = clamp_enum_2(
            static_cast<int>(o->queue),
            fast_task::scheduler::queue_policy::work_stealing_lifo,
            fast_task::scheduler::queue_policy::priority_fifo
        );
        res.idle = clamp_enum_2(
            static_cast<int>(o->idle),
            fast_task::scheduler::idle_policy::wait,
            fast_task::scheduler::idle_policy::busy_spin
        );
        res.policy = clamp_enum_2(
            static_cast<int>(o->policy),
            fast_task::scheduler::preemption_policy::default_policy,
            fast_task::scheduler::preemption_policy::cooperative_only
        );
        res.balancer = clamp_enum_2(
            static_cast<int>(o->balancer),
            fast_task::scheduler::worker_balancer::none,
            fast_task::scheduler::worker_balancer::hill_climb
        );
        if (o->affinity_cpus && o->affinity_cpu_count > 0)
            res.affinity.cpus.assign(o->affinity_cpus, o->affinity_cpus + o->affinity_cpu_count);
        res.affinity.mode = clamp_enum_2(
            static_cast<int>(o->affinity_mode),
            fast_task::scheduler::pool_affinity_mode::mask,
            fast_task::scheduler::pool_affinity_mode::round_robin
        );
        if (o->hooks.worker_body) {
            out_hook_state = std::make_unique<c_worker_hook_state>();
            out_hook_state->thread_initializer = o->hooks.thread_initializer;
            out_hook_state->worker_body = o->hooks.worker_body;
            out_hook_state->user_state = o->hooks.state;
            res.hooks.thread_initializer = o->hooks.thread_initializer ? &c_worker_initializer_thunk : nullptr;
            res.hooks.worker_body = &c_worker_body_thunk;
            res.hooks.state = out_hook_state.get();
        } else {
            res.hooks.thread_initializer = o->hooks.thread_initializer;
            res.hooks.state = o->hooks.state;
        }
        return res;
    }

    ft_worker_pool_stats_t from_cpp_stats(const fast_task::scheduler::worker_pool_stats& s) noexcept {
        ft_worker_pool_stats_t out{};
        const size_t copy_len = s.name.size() < sizeof(out.name) - 1 ? s.name.size() : sizeof(out.name) - 1;
        if (copy_len > 0)
            std::memcpy(out.name, s.name.data(), copy_len);
        out.name[copy_len] = '\0';
        out.ordinal = s.ordinal;
        out.is_global = s.is_global;
        out.queue = static_cast<ft_queue_policy_t>(s.queue);
        out.idle = static_cast<ft_idle_policy_t>(s.idle);
        out.balancer = static_cast<ft_worker_balancer_t>(s.balancer);
        out.min_workers = s.min_workers;
        out.max_workers = s.max_workers;
        out.target_workers = s.target_workers;
        out.active_workers = s.active_workers;
        out.foreign_workers = s.foreign_workers;
        out.dormant_workers = s.dormant_workers;
        out.borrowed_in = s.borrowed_in;
        out.borrowed_out = s.borrowed_out;
        out.live_threads = s.live_threads;
        out.queued_tasks_approx = s.queued_tasks_approx;
        out.executing_tasks = s.executing_tasks;
        out.in_run_tasks = s.in_run_tasks;
        out.completed_tasks = s.completed_tasks;
        out.balance_samples = s.balance_samples;
        out.affinity_failures = s.affinity_failures;
        out.paused = s.paused;
        out.shutting_down = s.shutting_down;
        out.fixed_workers = s.fixed_workers;
        out.counters_enabled = s.counters_enabled;
        return out;
    }

    const char* last_error_cstr() noexcept {
        return tls_last_error.c_str();
    }
    struct FT_API_LOCAL c_log_sink_adapter final : fast_task::log_sink {
        ft_log_callback_t callback;
        void* user_data;

        c_log_sink_adapter(ft_log_callback_t cb, void* ud) noexcept
            : callback(cb), user_data(ud) {}

        void operator()(fast_task::log_level lvl, const char* comp, const char* msg) noexcept override {
            if (callback)
                callback(static_cast<ft_log_level_t>(lvl), comp, msg, user_data);
        }
    };
    static_assert(sizeof(c_log_sink_adapter) == sizeof(ft_log_sink_t), "ft_log_sink_t size mismatch");
    static_assert(alignof(c_log_sink_adapter) == alignof(ft_log_sink_t), "ft_log_sink_t alignment mismatch");

    struct FT_API_LOCAL c_vtable_wrap_sbo {
        void* user_state = nullptr;
        ft_task_vtable_t c_vt{};
    };
    static_assert(sizeof(c_vtable_wrap_sbo) <= FT_TASK_SBO_SIZE, "c_vtable_wrap_sbo must fit inside FT_TASK_SBO_SIZE");

    struct FT_API_LOCAL c_vtable_inplace_heap {
        alignas(std::max_align_t) unsigned char bytes[FT_TASK_SBO_SIZE]{};
        ft_task_vtable_t c_vt{};
    };

    template <typename WrapT>
    void* unwrap_c_vtable_state(void* ptr) noexcept {
        if constexpr (std::is_same_v<WrapT, c_vtable_wrap_sbo>)
            return static_cast<WrapT*>(ptr)->user_state;
        else
            return static_cast<WrapT*>(ptr)->bytes;
    }

    template <typename WrapT>
    void c_vtable_on_await_thunk(void* ptr) noexcept {
        auto* w = static_cast<WrapT*>(ptr);
        if (w->c_vt.on_await)
            w->c_vt.on_await(unwrap_c_vtable_state<WrapT>(ptr));
    }

    template <typename WrapT>
    void c_vtable_on_cancel_thunk(void* ptr) noexcept {
        auto* w = static_cast<WrapT*>(ptr);
        if (w->c_vt.on_cancel)
            w->c_vt.on_cancel(unwrap_c_vtable_state<WrapT>(ptr));
    }

    template <typename WrapT>
    void c_vtable_on_start_thunk(void* ptr) {
        auto* w = static_cast<WrapT*>(ptr);
        if (w->c_vt.on_start)
            w->c_vt.on_start(unwrap_c_vtable_state<WrapT>(ptr));
    }

    void c_vtable_sbo_destruct_thunk(void* ptr) noexcept {
        auto* w = static_cast<c_vtable_wrap_sbo*>(ptr);
        if (w->c_vt.on_destruct)
            w->c_vt.on_destruct(w->user_state);
        w->~c_vtable_wrap_sbo();
    }

    void c_vtable_heap_destruct_thunk(void* ptr) noexcept {
        auto* w = static_cast<c_vtable_inplace_heap*>(ptr);
        if (w->c_vt.on_destruct)
            w->c_vt.on_destruct(w->bytes);
        delete w;
    }

    template <typename WrapT>
    constexpr fast_task::task_vtable make_static_c_vtable(uint8_t mask) noexcept {
        fast_task::task_vtable vt{};
        vt.on_await = (mask & 1u) ? &c_vtable_on_await_thunk<WrapT> : nullptr;
        vt.on_cancel = (mask & 2u) ? &c_vtable_on_cancel_thunk<WrapT> : nullptr;
        vt.on_start = (mask & 4u) ? &c_vtable_on_start_thunk<WrapT> : nullptr;
        if constexpr (std::is_same_v<WrapT, c_vtable_wrap_sbo>)
            vt.on_destruct = &c_vtable_sbo_destruct_thunk;
        else
            vt.on_destruct = &c_vtable_heap_destruct_thunk;
        vt.heap_allocated = false;
        return vt;
    }

    template <typename WrapT>
    const fast_task::task_vtable* select_static_c_vtable(const ft_task_vtable_t* vtable) noexcept {
        static constexpr fast_task::task_vtable table[8] = {
            make_static_c_vtable<WrapT>(0), make_static_c_vtable<WrapT>(1),
            make_static_c_vtable<WrapT>(2), make_static_c_vtable<WrapT>(3),
            make_static_c_vtable<WrapT>(4), make_static_c_vtable<WrapT>(5),
            make_static_c_vtable<WrapT>(6), make_static_c_vtable<WrapT>(7),
        };
        const uint8_t mask =
            (vtable->on_await ? 1u : 0u) |
            (vtable->on_cancel ? 2u : 0u) |
            (vtable->on_start ? 4u : 0u);
        return &table[mask];
    }

    struct unhandled_bridge_state {
        fast_task::native::spin_lock lock{};
        ft_unhandled_exception_handler_t cb = nullptr;
        void* user_data = nullptr;
    };

    unhandled_bridge_state& unhandled_bridge() noexcept {
        static unhandled_bridge_state state{};
        return state;
    }

    void c_unhandled_trampoline(std::exception_ptr ep, void*) noexcept {
        ft_unhandled_exception_handler_t cb = nullptr;
        void* ud = nullptr;
        {
            fast_task::interrupt_unsafe_region ir;
            std::lock_guard<fast_task::native::spin_lock> guard(unhandled_bridge().lock);
            cb = unhandled_bridge().cb;
            ud = unhandled_bridge().user_data;
        }
        if (!cb)
            std::terminate();
        const char* msg = "Unknown C++ exception";
        if (ep) {
            try {
                std::rethrow_exception(ep);
            } catch (const std::exception& e) {
                msg = e.what();
                cb(msg, ud);
                return;
            } catch (...) {
            }
        }
        cb(msg, ud);
    }

    fast_task::task make_c_task_impl(
        void (*fn)(void*),
        void* user_data,
        void (*destroy_user_data)(void*),
        ft_task_priority_t priority,
        bool is_on_scheduler
    ) {
        auto st = std::make_shared<c_callable_state>();
        st->fn = fn;
        st->user_data = user_data;
        st->destroy_user_data = destroy_user_data;
        return fast_task::task::create(
            [st]() { st->run(); },
            to_cpp_prio(priority),
            is_on_scheduler
        );
    }
}

using namespace fast_task::c_api_detail;

extern "C" {

/* ABI / Status / Clock / Logging / Interrupt */
uint32_t ft_abi_version(void) {
    return fast_task::abi_version();
}

const char* ft_last_error_message(void) {
    return last_error_cstr();
}

const char* ft_status_string(ft_status_t status) {
    switch (status) {
    case FT_STATUS_OK: return "ok";
    case FT_STATUS_CANCELED: return "canceled";
    case FT_STATUS_TIMED_OUT: return "timed_out";
    case FT_STATUS_WOULD_BLOCK: return "would_block";
    case FT_STATUS_INVALID_ARGUMENT: return "invalid_argument";
    case FT_STATUS_LOGIC_ERROR: return "logic_error";
    case FT_STATUS_INVALID_SWITCH: return "invalid_switch";
    case FT_STATUS_INVALID_CONTEXT: return "invalid_context";
    case FT_STATUS_INVALID_COROUTINE_ARGS: return "invalid_coroutine_arguments";
    case FT_STATUS_INVALID_COROUTINE_CONTEXT: return "invalid_coroutine_context";
    case FT_STATUS_INVALID_NATIVE_CONTEXT: return "invalid_native_context";
    case FT_STATUS_NO_ASSIGNABLE_WORKERS: return "no_assignable_workers";
    case FT_STATUS_FILE_CLOSED: return "file_closed";
    case FT_STATUS_NO_RETURN_VALUE: return "no_return_value";
    case FT_STATUS_IO_ERROR: return "io_error";
    case FT_STATUS_RUNTIME_ERROR: return "runtime_error";
    case FT_STATUS_OUT_OF_MEMORY: return "out_of_memory";
    case FT_STATUS_BUFFER_TOO_SMALL: return "buffer_too_small";
    default: return "unknown_error";
    }
}

ft_time_point_ns ft_clock_now_ns(void) {
    return tp_to_ns(fast_task::clock::now());
}

ft_time_point_ns ft_deadline_after_ns(int64_t duration_ns) {
    return tp_to_ns(fast_task::deadline_after(std::chrono::nanoseconds(duration_ns)));
}

void ft_log_sink_init(ft_log_sink_t* sink) {
    if (!sink)
        return;
    const ft_log_callback_t cb = sink->callback;
    void* const ud = cb ? sink->user_data : nullptr;
    ::new (static_cast<void*>(sink)) c_log_sink_adapter(cb, ud);
}

void ft_set_log_sink(ft_log_sink_t* sink) {
    fast_task::set_log_sink(sink ? std::launder(reinterpret_cast<fast_task::log_sink*>(sink)) : nullptr);
}

void ft_reset_log_sink(void) {
    fast_task::reset_log_sink();
}

void ft_interrupt_unsafe_enter(void) {
    fast_task::interrupt_unsafe_region::lock();
}

void ft_interrupt_unsafe_leave(void) {
    fast_task::interrupt_unsafe_region::unlock();
}

size_t ft_interrupt_unsafe_lock_swap(size_t next) {
    return fast_task::interrupt_unsafe_region::lock_swap(next);
}

void ft_enter_state_init(ft_enter_state_t* state) {
    if (state)
        new (state) fast_task::enter_state();
}

void ft_enter_state_release(ft_enter_state_t* state) {
    if (state)
        as_cpp_enter(state)->release();
}

void ft_net_state_init(ft_net_state_t* state) {
    if (state)
        new (state) fast_task::net::opaque_network_state();
}

void ft_net_state_release(ft_net_state_t* state) {
    if (state)
        as_cpp_net(state)->release();
}

/* Tasks & this_task */
void ft_set_unhandled_exception_handler(ft_unhandled_exception_handler_t handler, void* user_data) {
    {
        fast_task::interrupt_unsafe_region ir;
        std::lock_guard<fast_task::native::spin_lock> guard(unhandled_bridge().lock);
        unhandled_bridge().cb = handler;
        unhandled_bridge().user_data = handler ? user_data : nullptr;
    }
    if (handler)
        fast_task::set_unhandled_exception_handler(&c_unhandled_trampoline, nullptr);
    else
        fast_task::reset_unhandled_exception_handler();
}

void ft_reset_unhandled_exception_handler(void) {
    {
        fast_task::interrupt_unsafe_region ir;
        std::lock_guard<fast_task::native::spin_lock> guard(unhandled_bridge().lock);
        unhandled_bridge().cb = nullptr;
        unhandled_bridge().user_data = nullptr;
    }
    fast_task::reset_unhandled_exception_handler();
}

ft_task_t* ft_task_create(
    void (*fn)(void* user_data),
    void* user_data,
    void (*destroy_user_data)(void* user_data),
    ft_task_priority_t priority,
    bool is_on_scheduler
) {
    try {
        return new ft_task{make_c_task_impl(fn, user_data, destroy_user_data, priority, is_on_scheduler)};
    } catch (...) {
        (void)translate_exception();
        return nullptr;
    }
}

ft_task_t* ft_task_run(
    void (*fn)(void* user_data),
    void* user_data,
    void (*destroy_user_data)(void* user_data),
    ft_task_priority_t priority,
    bool is_on_scheduler
) {
    try {
        auto t = make_c_task_impl(fn, user_data, destroy_user_data, priority, is_on_scheduler);
        t.start();
        return new ft_task{std::move(t)};
    } catch (...) {
        (void)translate_exception();
        return nullptr;
    }
}

ft_task_t* ft_task_create_simple(void (*fn)(void* user_data), void* user_data) {
    return ft_task_create(fn, user_data, nullptr, FT_PRIORITY_HIGH, true);
}

ft_task_t* ft_task_run_simple(void (*fn)(void* user_data), void* user_data) {
    return ft_task_run(fn, user_data, nullptr, FT_PRIORITY_HIGH, true);
}

ft_task_t* ft_task_create_empty(bool is_on_scheduler) {
    try {
        return new ft_task{fast_task::task::create(nullptr, fast_task::task_priority::high, is_on_scheduler)};
    } catch (...) {
        (void)translate_exception();
        return nullptr;
    }
}

ft_task_t* ft_task_create_with_vtable(const ft_task_vtable_t* vtable, void* state, bool is_restartable, bool is_on_scheduler) {
    if (!vtable) {
        set_last_error("Invalid vtable");
        return nullptr;
    }
    try {
        const auto* cpp_vt = select_static_c_vtable<c_vtable_wrap_sbo>(vtable);
        auto [t, _] = fast_task::task::create_inplace<c_vtable_wrap_sbo>(cpp_vt, is_restartable, is_on_scheduler, state, *vtable);
        return new ft_task{std::move(t)};
    } catch (...) {
        (void)translate_exception();
        return nullptr;
    }
}

ft_task_t* ft_task_create_inplace(
    const ft_task_vtable_t* vtable,
    const void* initial_state,
    size_t state_size,
    bool is_restartable,
    bool is_on_scheduler,
    void** out_state_ptr
) {
    if (!vtable || state_size > FT_TASK_SBO_SIZE || (!initial_state && state_size > 0)) {
        set_last_error(!vtable ? "Invalid vtable" : (!initial_state && state_size > 0 ? "initial_state is NULL with non-zero state_size" : "Inplace task state exceeds FT_TASK_SBO_SIZE"));
        return nullptr;
    }
    try {
        const auto* cpp_vt = select_static_c_vtable<c_vtable_inplace_heap>(vtable);
        auto wrap = std::make_unique<c_vtable_inplace_heap>();
        wrap->c_vt = *vtable;
        if (initial_state && state_size > 0)
            std::memcpy(wrap->bytes, initial_state, state_size);
        void* raw_state = wrap->bytes;
        fast_task::task t(wrap.get(), cpp_vt, is_restartable, is_on_scheduler);
        wrap.release();
        if (out_state_ptr)
            *out_state_ptr = raw_state;
        return new ft_task{std::move(t)};
    } catch (...) {
        (void)translate_exception();
        return nullptr;
    }
}

ft_task_t* ft_task_retain(const ft_task_t* task) {
    try {
        return new ft_task{task ? task->value : fast_task::task{}};
    } catch (...) {
        (void)translate_exception();
        return nullptr;
    }
}

void ft_task_release(ft_task_t* task) {
    delete task;
}

void ft_task_set_priority(const ft_task_t* task, ft_task_priority_t priority) {
    if (task)
        task->value.set_priority(to_cpp_prio(priority));
}

ft_task_priority_t ft_task_get_priority(const ft_task_t* task) {
    return task ? static_cast<ft_task_priority_t>(task->value.get_priority()) : FT_PRIORITY_HIGH;
}

size_t ft_task_counter_interrupt(const ft_task_t* task) {
    return task ? task->value.get_counter_interrupt() : 0;
}

size_t ft_task_counter_context_switch(const ft_task_t* task) {
    return task ? task->value.get_counter_context_switch() : 0;
}

bool ft_task_has_wait_timed_out(const ft_task_t* task) {
    return task ? task->value.has_wait_timed_out() : false;
}

bool ft_task_is_cancellation_requested(const ft_task_t* task) {
    return task ? task->value.is_cancellation_requested() : false;
}

bool ft_task_is_ended(const ft_task_t* task) {
    return task ? task->value.is_ended() : true;
}

size_t ft_task_get_id(const ft_task_t* task) {
    return task ? task->value.get_id() : 0;
}

void* ft_task_user_data(const ft_task_t* task) {
    if (!task)
        return nullptr;
    void* res = nullptr;
    task->value.access_dummy([&](void* p) { res = p; });
    return res;
}

ft_status_t ft_task_start(const ft_task_t* task) {
    if (!task)
        return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(task->value.start());
}

ft_status_t ft_task_await(const ft_task_t* task) {
    if (!task)
        return FT_STATUS_OK;
    FT_TRY_STATUS(task->value.await_task());
}

ft_status_t ft_task_await_until(const ft_task_t* task, ft_time_point_ns deadline, bool* out_ended) {
    if (!task) {
        if (out_ended)
            *out_ended = true;
        return FT_STATUS_OK;
    }
    return ft_try_status([&]() {
        bool ended = task->value.await_task_until(ns_to_tp(deadline));
        if (out_ended)
            *out_ended = ended;
    });
}

ft_status_t ft_task_await_for(const ft_task_t* task, int64_t duration_ns, bool* out_ended) {
    return ft_task_await_until(task, ft_deadline_after_ns(duration_ns), out_ended);
}

ft_status_t ft_task_await_multiple(const ft_task_t* const* tasks, size_t count, bool make_start) {
    if (!tasks || count == 0)
        return FT_STATUS_OK;
    return ft_try_status([&]() {
        auto vec = fast_task::c_api_detail::build_task_vector(tasks, count);
        fast_task::task::await_multiple(vec, make_start);
    });
}

ft_status_t ft_task_callback(const ft_task_t* task, const ft_task_t* cb_task) {
    if (!task || !cb_task)
        return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(task->value.callback(cb_task->value));
}

ft_status_t ft_task_notify_cancel(const ft_task_t* task) {
    if (!task)
        return FT_STATUS_OK;
    FT_TRY_STATUS(task->value.notify_cancel());
}

ft_status_t ft_task_await_notify_cancel(const ft_task_t* task) {
    if (!task)
        return FT_STATUS_OK;
    FT_TRY_STATUS(task->value.await_notify_cancel());
}

ft_status_t ft_task_reset_awake(const ft_task_t* task) {
    if (!task)
        return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(task->value.reset_awake());
}

ft_status_t ft_task_end_dummy(const ft_task_t* task, void (*fn)(void*, void*), void* ctx) {
    if (!task)
        return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        task->value.end_dummy([fn, ctx](void* p) {
            if (fn)
                fn(p, ctx);
        });
    });
}

ft_status_t ft_task_enter_wait(const ft_task_t* awaited, const ft_task_t* waiter, ft_enter_state_t* state, bool* out_ready) {
    if (!awaited || !waiter || !state)
        return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        bool ready = awaited->value.enter_wait(waiter->value, *as_cpp_enter(state));
        if (out_ready)
            *out_ready = ready;
    });
}

ft_status_t ft_task_enter_wait_until(const ft_task_t* awaited, const ft_task_t* waiter, ft_enter_state_t* state, ft_enter_state_t* timer_state, ft_time_point_ns deadline, bool* out_ready) {
    if (!awaited || !waiter || !state || !timer_state)
        return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        bool ready = awaited->value.enter_wait_until(waiter->value, *as_cpp_enter(state), *as_cpp_enter(timer_state), ns_to_tp(deadline));
        if (out_ready)
            *out_ready = ready;
    });
}

ft_status_t ft_task_enter_cancel(const ft_task_t* awaited, const ft_task_t* waiter, ft_enter_state_t* state, bool* out_ready) {
    if (!awaited || !waiter || !state)
        return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        bool ready = awaited->value.enter_cancel(waiter->value, *as_cpp_enter(state));
        if (out_ready)
            *out_ready = ready;
    });
}

ft_coro_resume_hook_token_t ft_install_coro_resume_hook(const ft_task_t* task, bool (*fn)(void*), void* ctx, ft_status_t* out_status) {
    if (!task) {
        if (out_status)
            *out_status = FT_STATUS_INVALID_ARGUMENT;
        return ft_coro_resume_hook_token_t{nullptr, 0};
    }
    try {
        auto tok = fast_task::install_coro_resume_hook(task->value, fn, ctx);
        if (out_status)
            *out_status = FT_STATUS_OK;
        return ft_coro_resume_hook_token_t{tok.handle, tok.id};
    } catch (...) {
        ft_status_t st = translate_exception();
        if (out_status)
            *out_status = st;
        return ft_coro_resume_hook_token_t{nullptr, 0};
    }
}

void ft_uninstall_coro_resume_hook(const ft_task_t* task, ft_coro_resume_hook_token_t tok) {
    if (task)
        fast_task::uninstall_coro_resume_hook(task->value, fast_task::coro_resume_hook_token{tok.handle, tok.id});
}

size_t ft_this_task_id(void) {
    return fast_task::this_task::get_id();
}

bool ft_this_task_is_task(void) {
    return fast_task::this_task::is_task();
}

ft_status_t ft_this_task_yield(void) {
    FT_TRY_STATUS(fast_task::this_task::yield());
}

ft_status_t ft_this_task_sleep_until(ft_time_point_ns deadline) {
    FT_TRY_STATUS(fast_task::this_task::sleep_until(ns_to_tp(deadline)));
}

ft_status_t ft_this_task_sleep_for(int64_t duration_ns) {
    return ft_this_task_sleep_until(ft_deadline_after_ns(duration_ns));
}

ft_status_t ft_this_task_switch_to(ft_worker_pool_t* pool) {
    if (!pool || !pool->ptr)
        return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(fast_task::this_task::switch_to(*pool->ptr));
}

void ft_this_task_set_pool(ft_worker_pool_t* pool) {
    if (pool && pool->ptr)
        fast_task::this_task::set_pool(*pool->ptr);
}

ft_worker_pool_t* ft_this_task_current_pool(void) {
    try {
        auto& p = fast_task::this_task::current_pool();
        if (&p == &fast_task::scheduler::worker_pool::global())
            return ft_worker_pool_global();
        return new ft_worker_pool{false, true, &p, nullptr};
    } catch (...) {
        (void)translate_exception();
        return nullptr;
    }
}

bool ft_this_task_check_cancellation(void) {
    return fast_task::this_task::check_cancellation();
}

bool ft_this_task_is_cancellation_requested(void) {
    return fast_task::this_task::is_cancellation_requested();
}

void ft_this_task_self_cancel(void) {
    fast_task::this_task::self_cancel();
}

ft_status_t ft_this_task_transfer_to(const ft_task_t* target, bool* out_transferred) {
    if (!target)
        return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        bool res = fast_task::this_task::transfer_to(target->value);
        if (out_transferred)
            *out_transferred = res;
    });
}

void ft_this_task_the_coroutine_ended(const ft_task_t* task) {
    if (task) {
        fast_task::this_task::the_coroutine_ended(task->value);
    } else {
        auto curr = fast_task::scheduler::current_context_task();
        if (curr)
            fast_task::this_task::the_coroutine_ended(curr);
    }
}

ft_status_t ft_this_task_enter_sleep_until(ft_enter_state_t* state, ft_time_point_ns deadline, bool* out_ready) {
    if (!state)
        return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        bool res = fast_task::this_task::enter_sleep_until(*as_cpp_enter(state), ns_to_tp(deadline));
        if (out_ready)
            *out_ready = res;
    });
}

ft_status_t ft_this_task_enter_yield(ft_enter_state_t* state, bool* out_ready) {
    if (!state)
        return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        bool res = fast_task::this_task::enter_yield(*as_cpp_enter(state));
        if (out_ready)
            *out_ready = res;
    });
}

/* Scheduler, Worker Pools & Contexts */
void ft_worker_pool_options_init(ft_worker_pool_options_t* opts) {
    if (!opts)
        return;
    std::memset(opts, 0, sizeof(*opts));
#define FT_INIT_POOL_OPT(field, default_val) opts->field = (default_val);
    FT_POOL_OPTION_SCALAR_FIELDS(FT_INIT_POOL_OPT)
#undef FT_INIT_POOL_OPT
    opts->queue = FT_QUEUE_WORK_STEALING_LIFO;
    opts->idle = FT_IDLE_WAIT;
    opts->policy = FT_PREEMPT_ALLOW;
    opts->balancer = FT_BALANCER_NONE;
    opts->affinity_mode = FT_AFFINITY_MASK;
}

void ft_worker_context_options_init(ft_worker_context_options_t* opts) {
    if (!opts)
        return;
    opts->policy = FT_PREEMPT_ALLOW;
    opts->allow_driver_polling = true;
    opts->prevent_thread_naming = false;
}

ft_worker_pool_t* ft_worker_pool_create(const ft_worker_pool_options_t* options, ft_status_t* out_status) {
    try {
        std::unique_ptr<c_worker_hook_state> hook_state;
        auto cpp_opts = to_cpp_pool_opts(options, hook_state);
        auto* p = new fast_task::scheduler::worker_pool(std::move(cpp_opts));
        auto* wrapper = new ft_worker_pool{true, true, p, std::move(hook_state)};
        if (out_status)
            *out_status = FT_STATUS_OK;
        return wrapper;
    } catch (...) {
        ft_status_t st = translate_exception();
        if (out_status)
            *out_status = st;
        return nullptr;
    }
}

void ft_worker_pool_destroy(ft_worker_pool_t* pool) {
    if (!pool || !pool->heap_wrapper)
        return;
    delete pool;
}

ft_worker_pool_t* ft_worker_pool_global(void) {
    static ft_worker_pool global_wrapper{false, false, &fast_task::scheduler::worker_pool::global(), nullptr};
    return &global_wrapper;
}

ft_status_t ft_worker_pool_configure_global(const ft_worker_pool_options_t* options) {
    return ft_try_status([&]() {
        std::unique_ptr<c_worker_hook_state> hook_state;
        auto cpp_opts = to_cpp_pool_opts(options, hook_state);
        fast_task::scheduler::worker_pool::configure_global(std::move(cpp_opts));
        if (hook_state) {
            static auto* immortal_global_hooks_lock = new fast_task::native::mutex();
            static auto* immortal_global_hooks = new std::vector<std::unique_ptr<c_worker_hook_state>>();
            fast_task::lock_guard guard(*immortal_global_hooks_lock);
            immortal_global_hooks->push_back(std::move(hook_state));
        }
    });
}

bool ft_worker_pool_is_global(const ft_worker_pool_t* pool) {
    return pool && pool->ptr && pool->ptr->is_global();
}

ft_status_t ft_worker_pool_join(ft_worker_pool_t* pool, ft_worker_context_t* ctx) {
    if (!pool || !pool->ptr || !ctx)
        return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(pool->ptr->join_pool(ctx->ref()));
}

void ft_worker_pool_leave(ft_worker_pool_t* pool, ft_worker_context_t* ctx) {
    if (pool && pool->ptr && ctx)
        pool->ptr->leave_pool(ctx->ref());
}

void ft_worker_pool_bind(ft_worker_pool_t* pool, const ft_task_t* task) {
    if (pool && pool->ptr && task)
        pool->ptr->bind(task->value);
}

ft_status_t ft_worker_pool_post(ft_worker_pool_t* pool, const ft_task_t* task) {
    if (!pool || !pool->ptr || !task)
        return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(pool->ptr->post(task->value));
}

ft_status_t ft_worker_pool_post_batch(ft_worker_pool_t* pool, const ft_task_t* const* tasks, size_t count) {
    if (!pool || !pool->ptr)
        return FT_STATUS_INVALID_ARGUMENT;
    if (!tasks || count == 0)
        return FT_STATUS_OK;
    return ft_try_status([&]() {
        auto vec = fast_task::c_api_detail::build_task_vector(tasks, count);
        pool->ptr->post(std::span<const fast_task::task>(vec.data(), vec.size()));
    });
}

ft_status_t ft_worker_pool_schedule_until(ft_worker_pool_t* pool, const ft_task_t* task, ft_time_point_ns deadline) {
    if (!pool || !pool->ptr || !task)
        return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(pool->ptr->schedule_until(task->value, ns_to_tp(deadline)));
}

ft_status_t ft_worker_pool_schedule_for(ft_worker_pool_t* pool, const ft_task_t* task, int64_t duration_ns) {
    return ft_worker_pool_schedule_until(pool, task, ft_deadline_after_ns(duration_ns));
}

ft_status_t ft_worker_pool_request_workers(ft_worker_pool_t* pool, uint16_t target) {
    if (!pool || !pool->ptr)
        return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(pool->ptr->request_workers(target));
}

ft_status_t ft_worker_pool_add_workers(ft_worker_pool_t* pool, uint16_t count) {
    if (!pool || !pool->ptr)
        return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(pool->ptr->add_workers(count));
}

ft_status_t ft_worker_pool_remove_workers(ft_worker_pool_t* pool, uint16_t count) {
    if (!pool || !pool->ptr)
        return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(pool->ptr->remove_workers(count));
}

void ft_worker_pool_pause(ft_worker_pool_t* pool) {
    if (pool && pool->ptr)
        pool->ptr->pause();
}

void ft_worker_pool_resume(ft_worker_pool_t* pool) {
    if (pool && pool->ptr)
        pool->ptr->resume();
}

bool ft_worker_pool_is_paused(const ft_worker_pool_t* pool) {
    return pool && pool->ptr && pool->ptr->is_paused();
}

ft_status_t ft_worker_pool_set_min_workers(ft_worker_pool_t* pool, uint16_t min) {
    if (!pool || !pool->ptr)
        return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(pool->ptr->set_min_workers(min));
}

ft_status_t ft_worker_pool_set_max_workers(ft_worker_pool_t* pool, uint16_t max) {
    if (!pool || !pool->ptr)
        return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(pool->ptr->set_max_workers(max));
}

ft_worker_pool_stats_t ft_worker_pool_stats(const ft_worker_pool_t* pool) {
    if (!pool || !pool->ptr)
        return ft_worker_pool_stats_t{};
    try {
        return from_cpp_stats(pool->ptr->stats());
    } catch (...) {
        (void)translate_exception();
        return ft_worker_pool_stats_t{};
    }
}

bool ft_worker_pool_wait_idle(ft_worker_pool_t* pool, ft_time_point_ns deadline) {
    return pool && pool->ptr && pool->ptr->wait_idle(ns_to_tp(deadline));
}

ft_worker_context_t* ft_worker_context_create(const ft_worker_context_options_t* options) {
    try {
        fast_task::scheduler::worker_context_options opts{};
        if (options) {
            const int raw_policy = static_cast<int>(options->policy);
            if (raw_policy < static_cast<int>(FT_PREEMPT_ALLOW) || raw_policy > static_cast<int>(FT_PREEMPT_COOPERATIVE_ONLY)) {
                set_last_error("Invalid preemption_policy");
                return nullptr;
            }
            opts.policy = static_cast<fast_task::scheduler::preemption_policy>(raw_policy);
            opts.allow_driver_polling = options->allow_driver_polling;
            opts.prevent_thread_naming = options->prevent_thread_naming;
        }
        return new ft_worker_context(opts);
    } catch (...) {
        (void)translate_exception();
        return nullptr;
    }
}

void ft_worker_context_destroy(ft_worker_context_t* ctx) {
    delete ctx;
}

bool ft_worker_context_is_shut_down(const ft_worker_context_t* ctx) {
    return ctx ? ctx->ref().is_shut_down() : true;
}

bool ft_worker_context_is_joined(const ft_worker_context_t* ctx) {
    return ctx ? ctx->ref().is_joined() : false;
}

ft_status_t ft_worker_context_next(ft_worker_context_t* ctx, bool* out_ran) {
    if (!ctx)
        return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        bool r = ctx->ref().next();
        if (out_ran)
            *out_ran = r;
    });
}

ft_status_t ft_worker_context_next_until(ft_worker_context_t* ctx, ft_time_point_ns deadline, bool* out_ran) {
    if (!ctx)
        return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        bool r = ctx->ref().next_until(ns_to_tp(deadline));
        if (out_ran)
            *out_ran = r;
    });
}

ft_status_t ft_worker_context_next_for(ft_worker_context_t* ctx, int64_t duration_ns, bool* out_ran) {
    return ft_worker_context_next_until(ctx, ft_deadline_after_ns(duration_ns), out_ran);
}

ft_status_t ft_worker_context_poll_all(ft_worker_context_t* ctx, size_t* out_ran) {
    if (!ctx)
        return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        size_t r = ctx->ref().poll_all();
        if (out_ran)
            *out_ran = r;
    });
}

ft_status_t ft_worker_context_poll_drained(ft_worker_context_t* ctx, size_t* out_ran) {
    if (!ctx)
        return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        size_t r = ctx->ref().poll_drained();
        if (out_ran)
            *out_ran = r;
    });
}

ft_status_t ft_worker_context_poll(ft_worker_context_t* ctx, size_t count, size_t* out_ran) {
    if (!ctx)
        return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        size_t r = ctx->ref().poll(count);
        if (out_ran)
            *out_ran = r;
    });
}

ft_status_t ft_worker_context_poll_until(ft_worker_context_t* ctx, size_t count, ft_time_point_ns deadline, size_t* out_ran) {
    if (!ctx)
        return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        size_t r = ctx->ref().poll_until(count, ns_to_tp(deadline));
        if (out_ran)
            *out_ran = r;
    });
}

ft_status_t ft_worker_context_poll_for(ft_worker_context_t* ctx, size_t count, int64_t duration_ns, size_t* out_ran) {
    return ft_worker_context_poll_until(ctx, count, ft_deadline_after_ns(duration_ns), out_ran);
}

ft_status_t ft_scheduler_schedule_until(const ft_task_t* task, ft_time_point_ns deadline) {
    if (!task)
        return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(fast_task::scheduler::schedule_until(task->value, ns_to_tp(deadline)));
}

ft_status_t ft_scheduler_schedule_for(const ft_task_t* task, int64_t duration_ns) {
    return ft_scheduler_schedule_until(task, ft_deadline_after_ns(duration_ns));
}

ft_status_t ft_scheduler_start(const ft_task_t* task) {
    if (!task)
        return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(fast_task::scheduler::start(task->value));
}

ft_status_t ft_scheduler_start_batch(const ft_task_t* const* tasks, size_t count) {
    if (!tasks || count == 0)
        return FT_STATUS_OK;
    return ft_try_status([&]() {
        auto vec = fast_task::c_api_detail::build_task_vector(tasks, count);
        fast_task::scheduler::start(vec);
    });
}

ft_status_t ft_scheduler_become_task_executor(void) {
    FT_TRY_STATUS(fast_task::scheduler::become_task_executor());
}

ft_status_t ft_scheduler_await_no_tasks(bool be_worker) {
    FT_TRY_STATUS(fast_task::scheduler::await_no_tasks(be_worker));
}

ft_status_t ft_scheduler_await_end_tasks(bool be_worker) {
    FT_TRY_STATUS(fast_task::scheduler::await_end_tasks(be_worker));
}

void ft_scheduler_explicit_start_timer(void) {
    fast_task::scheduler::explicit_start_timer();
}

void ft_scheduler_shut_down(void) {
    fast_task::scheduler::shut_down();
}

ft_task_t* ft_scheduler_current_context_task(void) {
    try {
        return new ft_task{fast_task::scheduler::current_context_task()};
    } catch (...) {
        (void)translate_exception();
        return nullptr;
    }
}

ft_status_t ft_scheduler_request_stw(void (*fn)(void* user_data), void* user_data) {
    return ft_try_status([&]() {
        fast_task::scheduler::request_stw([fn, user_data]() {
            if (fn)
                fn(user_data);
        });
    });
}

void ft_scheduler_clean_up(void) {
    fast_task::scheduler::clean_up();
}

void ft_scheduler_local_clean_up(void) {
    fast_task::scheduler::local_clean_up();
}

bool ft_scheduler_preemption_enabled(void) {
    return fast_task::scheduler::preemption_enabled();
}

ft_status_t ft_scheduler_get_runtime_stats(ft_runtime_stats_t* out_stats) {
    if (!out_stats)
        return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        auto st = fast_task::scheduler::get_runtime_stats();
        out_stats->active_pools = st.active_pools;
        out_stats->total_active_workers = st.total_active_workers;
        out_stats->total_foreign_workers = st.total_foreign_workers;
        out_stats->total_dormant_workers = st.total_dormant_workers;
        out_stats->total_live_threads = st.total_live_threads;
        out_stats->executing_tasks = st.executing_tasks;
        out_stats->in_run_tasks = st.in_run_tasks;
        out_stats->timers_pending = st.timers_pending;
        out_stats->shutting_down = st.shutting_down;
        out_stats->pool_count = st.pools.size();
        if (!st.pools.empty()) {
            out_stats->pools = new ft_worker_pool_stats_t[st.pools.size()];
            for (size_t i = 0; i < st.pools.size(); ++i)
                out_stats->pools[i] = from_cpp_stats(st.pools[i]);
        } else {
            out_stats->pools = nullptr;
        }
    });
}

void ft_runtime_stats_free(ft_runtime_stats_t* stats) {
    if (!stats)
        return;
    delete[] stats->pools;
    stats->pools = nullptr;
    stats->pool_count = 0;
}

#define FT_IO_URING_SCALAR_FIELDS(X) \
    X(worker_entries)                \
    X(shared_entries)                \
    X(fixed_file_slots)              \
    X(submit_batch_size)             \
    X(adaptive_ring_sizing)          \
    X(enable_sqpoll)                 \
    X(sqpoll_idle_ms)                \
    X(park_spin_iters)

#define FT_IO_EPOLL_SCALAR_FIELDS(X) \
    X(poller_threads)                \
    X(file_pool_threads)             \
    X(fast_fd_table_limit)           \
    X(submit_batch_size)             \
    X(max_events_per_wait)

#define FT_IO_IOCP_SCALAR_FIELDS(X)          \
    X(poller_threads)                        \
    X(concurrency_hint)                      \
    X(dequeue_batch_size)                    \
    X(skip_completion_port_on_sync_success)  \
    X(shutdown_drain_timeout_ms)

void ft_io_uring_config_init(ft_io_uring_config_t* cfg) {
    if (!cfg) return;
    fast_task::scheduler::io::backend::io_uring def{};
    cfg->mode = static_cast<ft_io_uring_mode_t>(def.mode);
    cfg->polling = static_cast<ft_io_polling_mode_t>(def.polling);
#define FT_COPY(f) cfg->f = def.f;
    FT_IO_URING_SCALAR_FIELDS(FT_COPY)
#undef FT_COPY
}

void ft_io_epoll_config_init(ft_io_epoll_config_t* cfg) {
    if (!cfg) return;
    fast_task::scheduler::io::backend::epoll def{};
    cfg->polling = static_cast<ft_io_polling_mode_t>(def.polling);
    cfg->file_mode = static_cast<ft_io_epoll_file_mode_t>(def.file_mode);
#define FT_COPY(f) cfg->f = def.f;
    FT_IO_EPOLL_SCALAR_FIELDS(FT_COPY)
#undef FT_COPY
}

void ft_io_iocp_config_init(ft_io_iocp_config_t* cfg) {
    if (!cfg) return;
    fast_task::scheduler::io::backend::iocp def{};
    cfg->polling = static_cast<ft_io_polling_mode_t>(def.polling);
#define FT_COPY(f) cfg->f = def.f;
    FT_IO_IOCP_SCALAR_FIELDS(FT_COPY)
#undef FT_COPY
}

ft_io_configure_result_t ft_scheduler_io_configure_uring(const ft_io_uring_config_t* cfg) {
    if (!cfg) return FT_IO_CONFIG_INVALID_CONFIG;
    const int raw_mode = static_cast<int>(cfg->mode);
    const int raw_poll = static_cast<int>(cfg->polling);
    if (raw_mode < static_cast<int>(FT_IO_URING_PER_WORKER_WITH_SHARED_FALLBACK) ||
        raw_mode > static_cast<int>(FT_IO_URING_SHARED_ONLY) ||
        raw_poll < static_cast<int>(FT_IO_POLLING_WORKERS) ||
        raw_poll > static_cast<int>(FT_IO_POLLING_DEDICATED_THREADS))
        return FT_IO_CONFIG_INVALID_CONFIG;
    fast_task::scheduler::io::backend::io_uring cpp{};
    cpp.mode = static_cast<fast_task::scheduler::io::backend::uring_mode>(raw_mode);
    cpp.polling = static_cast<fast_task::scheduler::io::polling_mode>(raw_poll);
#define FT_COPY(f) cpp.f = cfg->f;
    FT_IO_URING_SCALAR_FIELDS(FT_COPY)
#undef FT_COPY
    return static_cast<ft_io_configure_result_t>(fast_task::scheduler::io::configure(cpp));
}

ft_io_configure_result_t ft_scheduler_io_configure_epoll(const ft_io_epoll_config_t* cfg) {
    if (!cfg) return FT_IO_CONFIG_INVALID_CONFIG;
    const int raw_poll = static_cast<int>(cfg->polling);
    const int raw_file = static_cast<int>(cfg->file_mode);
    if (raw_poll < static_cast<int>(FT_IO_POLLING_WORKERS) ||
        raw_poll > static_cast<int>(FT_IO_POLLING_DEDICATED_THREADS) ||
        raw_file < static_cast<int>(FT_IO_EPOLL_FILE_DEDICATED_POOL) ||
        raw_file > static_cast<int>(FT_IO_EPOLL_FILE_INLINE_ON_WORKER))
        return FT_IO_CONFIG_INVALID_CONFIG;
    fast_task::scheduler::io::backend::epoll cpp{};
    cpp.polling = static_cast<fast_task::scheduler::io::polling_mode>(raw_poll);
    cpp.file_mode = static_cast<fast_task::scheduler::io::backend::epoll_file_mode>(raw_file);
#define FT_COPY(f) cpp.f = cfg->f;
    FT_IO_EPOLL_SCALAR_FIELDS(FT_COPY)
#undef FT_COPY
    return static_cast<ft_io_configure_result_t>(fast_task::scheduler::io::configure(cpp));
}

ft_io_configure_result_t ft_scheduler_io_configure_iocp(const ft_io_iocp_config_t* cfg) {
    if (!cfg) return FT_IO_CONFIG_INVALID_CONFIG;
    const int raw_poll = static_cast<int>(cfg->polling);
    if (raw_poll < static_cast<int>(FT_IO_POLLING_WORKERS) ||
        raw_poll > static_cast<int>(FT_IO_POLLING_DEDICATED_THREADS))
        return FT_IO_CONFIG_INVALID_CONFIG;
    fast_task::scheduler::io::backend::iocp cpp{};
    cpp.polling = static_cast<fast_task::scheduler::io::polling_mode>(raw_poll);
#define FT_COPY(f) cpp.f = cfg->f;
    FT_IO_IOCP_SCALAR_FIELDS(FT_COPY)
#undef FT_COPY
    return static_cast<ft_io_configure_result_t>(fast_task::scheduler::io::configure(cpp));
}

#undef FT_IO_URING_SCALAR_FIELDS
#undef FT_IO_EPOLL_SCALAR_FIELDS
#undef FT_IO_IOCP_SCALAR_FIELDS

ft_io_configure_result_t ft_scheduler_io_configure_automatic(void) {
    return static_cast<ft_io_configure_result_t>(
        fast_task::scheduler::io::configure(fast_task::scheduler::io::backend::automatic{}));
}

ft_io_configure_result_t ft_scheduler_io_configure_disabled(void) {
    return static_cast<ft_io_configure_result_t>(
        fast_task::scheduler::io::configure(fast_task::scheduler::io::backend::disabled{}));
}

void ft_io_kqueue_config_init(ft_io_kqueue_config_t* cfg) {
    if (!cfg) return;
    fast_task::scheduler::io::backend::kqueue def{};
    cfg->polling = static_cast<ft_io_polling_mode_t>(def.polling);
    cfg->poller_threads = def.poller_threads;
    cfg->fast_fd_table_limit = def.fast_fd_table_limit;
    cfg->submit_batch_size = def.submit_batch_size;
    cfg->max_events_per_wait = def.max_events_per_wait;
    cfg->blocking_pool = {def.blocking_pool.fast_threads, def.blocking_pool.slow_threads,
                          def.blocking_pool.max_fast_queue, def.blocking_pool.max_slow_queue};
}

void ft_io_posix_poll_config_init(ft_io_posix_poll_config_t* cfg) {
    if (!cfg) return;
    fast_task::scheduler::io::backend::posix_poll def{};
    cfg->polling = static_cast<ft_io_polling_mode_t>(def.polling);
    cfg->poller_threads = def.poller_threads;
    cfg->submit_batch_size = def.submit_batch_size;
    cfg->blocking_pool = {def.blocking_pool.fast_threads, def.blocking_pool.slow_threads,
                          def.blocking_pool.max_fast_queue, def.blocking_pool.max_slow_queue};
}

void ft_io_thread_pool_config_init(ft_io_thread_pool_config_t* cfg) {
    if (!cfg) return;
    fast_task::scheduler::io::backend::thread_pool def{};
    cfg->submit_batch_size = def.submit_batch_size;
    cfg->blocking_pool = {def.blocking_pool.fast_threads, def.blocking_pool.slow_threads,
                          def.blocking_pool.max_fast_queue, def.blocking_pool.max_slow_queue};
}

void ft_io_custom_config_init(ft_io_custom_config_t* cfg) {
    if (!cfg) return;
    cfg->vtable = nullptr;
    cfg->polling = FT_IO_POLLING_WORKERS;
    cfg->poller_threads = 1;
    cfg->blocking_pool = {0, 0, 0, 0};
}

ft_io_configure_result_t ft_scheduler_io_configure_kqueue(const ft_io_kqueue_config_t* cfg) {
    if (!cfg) return FT_IO_CONFIG_INVALID_CONFIG;
    const int raw_poll = static_cast<int>(cfg->polling);
    if (raw_poll < static_cast<int>(FT_IO_POLLING_WORKERS) ||
        raw_poll > static_cast<int>(FT_IO_POLLING_DEDICATED_THREADS))
        return FT_IO_CONFIG_INVALID_CONFIG;
    fast_task::scheduler::io::backend::kqueue cpp{};
    cpp.polling = static_cast<fast_task::scheduler::io::polling_mode>(raw_poll);
    cpp.poller_threads = cfg->poller_threads;
    cpp.fast_fd_table_limit = cfg->fast_fd_table_limit;
    cpp.submit_batch_size = cfg->submit_batch_size;
    cpp.max_events_per_wait = cfg->max_events_per_wait;
    cpp.blocking_pool = {cfg->blocking_pool.fast_threads, cfg->blocking_pool.slow_threads,
                         cfg->blocking_pool.max_fast_queue, cfg->blocking_pool.max_slow_queue};
    return static_cast<ft_io_configure_result_t>(fast_task::scheduler::io::configure(cpp));
}

ft_io_configure_result_t ft_scheduler_io_configure_posix_poll(const ft_io_posix_poll_config_t* cfg) {
    if (!cfg) return FT_IO_CONFIG_INVALID_CONFIG;
    const int raw_poll = static_cast<int>(cfg->polling);
    if (raw_poll < static_cast<int>(FT_IO_POLLING_WORKERS) ||
        raw_poll > static_cast<int>(FT_IO_POLLING_DEDICATED_THREADS))
        return FT_IO_CONFIG_INVALID_CONFIG;
    fast_task::scheduler::io::backend::posix_poll cpp{};
    cpp.polling = static_cast<fast_task::scheduler::io::polling_mode>(raw_poll);
    cpp.poller_threads = cfg->poller_threads;
    cpp.submit_batch_size = cfg->submit_batch_size;
    cpp.blocking_pool = {cfg->blocking_pool.fast_threads, cfg->blocking_pool.slow_threads,
                         cfg->blocking_pool.max_fast_queue, cfg->blocking_pool.max_slow_queue};
    return static_cast<ft_io_configure_result_t>(fast_task::scheduler::io::configure(cpp));
}

ft_io_configure_result_t ft_scheduler_io_configure_thread_pool(const ft_io_thread_pool_config_t* cfg) {
    if (!cfg) return FT_IO_CONFIG_INVALID_CONFIG;
    fast_task::scheduler::io::backend::thread_pool cpp{};
    cpp.submit_batch_size = cfg->submit_batch_size;
    cpp.blocking_pool = {cfg->blocking_pool.fast_threads, cfg->blocking_pool.slow_threads,
                         cfg->blocking_pool.max_fast_queue, cfg->blocking_pool.max_slow_queue};
    return static_cast<ft_io_configure_result_t>(fast_task::scheduler::io::configure(cpp));
}

ft_io_configure_result_t ft_scheduler_io_configure_custom(const ft_io_custom_config_t* cfg) {
    if (!cfg || !cfg->vtable) return FT_IO_CONFIG_INVALID_CONFIG;
    const int raw_poll = static_cast<int>(cfg->polling);
    if (raw_poll < static_cast<int>(FT_IO_POLLING_WORKERS) ||
        raw_poll > static_cast<int>(FT_IO_POLLING_DEDICATED_THREADS))
        return FT_IO_CONFIG_INVALID_CONFIG;
    fast_task::scheduler::io::backend::custom cpp{};
    cpp.vtable = reinterpret_cast<const fast_task::scheduler::io::custom_backend_vtable*>(cfg->vtable);
    cpp.polling = static_cast<fast_task::scheduler::io::polling_mode>(raw_poll);
    cpp.poller_threads = cfg->poller_threads;
    cpp.blocking_pool = {cfg->blocking_pool.fast_threads, cfg->blocking_pool.slow_threads,
                         cfg->blocking_pool.max_fast_queue, cfg->blocking_pool.max_slow_queue};
    return static_cast<ft_io_configure_result_t>(fast_task::scheduler::io::configure(cpp));
}

ft_io_active_backend_t ft_scheduler_io_current_backend(void) {
    return static_cast<ft_io_active_backend_t>(fast_task::scheduler::io::current_backend());
}


/* Task-Local Storage */
ft_task_local_key_t ft_task_local_key_create(void) {
    return fast_task::detail::alloc_task_local_id();
}
void* ft_task_local_get_current(ft_task_local_key_t key) {
    return fast_task::detail::task_local_get_current(key, false);
}
void* ft_task_local_get(const ft_task_t* task, ft_task_local_key_t key) {
    return task ? fast_task::detail::task_local_get(task->value, key, false) : nullptr;
}
ft_status_t ft_task_local_set_current(ft_task_local_key_t key, void* value, ft_task_local_dtor_t dtor) {
    FT_TRY_STATUS(fast_task::detail::task_local_set_current(key, value, dtor, false));
}
ft_status_t ft_task_local_set(const ft_task_t* task, ft_task_local_key_t key, void* value, ft_task_local_dtor_t dtor) {
    if (!task) return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(fast_task::detail::task_local_set(task->value, key, value, dtor, false));
}
bool ft_task_local_erase_current(ft_task_local_key_t key) {
    return fast_task::detail::task_local_erase_current(key);
}
bool ft_task_local_erase(const ft_task_t* task, ft_task_local_key_t key) {
    return task && fast_task::detail::task_local_erase(task->value, key);
}

/* Diagnostics / Debug */
ft_status_t ft_debug_save_program_state_dump(const char* path) {
    if (!path) return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(fast_task::debug::save_program_state_dump(path));
}
ft_status_t ft_debug_count_live_tasks(size_t* out_count) {
    if (!out_count) return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        size_t count = 0;
        fast_task::debug::iterate_task_objects([](const fast_task::task_object&, void* ud) {
            ++(*static_cast<size_t*>(ud));
        }, &count);
        *out_count = count;
    });
}
ft_status_t ft_debug_iterate_live_tasks(void (*cb)(uintptr_t task_id, int status, bool is_ended, void* user_data), void* user_data) {
    if (!cb) return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        struct iter_ctx {
            void (*cb)(uintptr_t, int, bool, void*);
            void* ud;
        } ctx{cb, user_data};
        fast_task::debug::iterate_task_objects(
            [](const fast_task::task_object& obj, void* raw_ctx) {
                auto* c = static_cast<iter_ctx*>(raw_ctx);
                c->cb(obj.get_id(), static_cast<int>(obj.get_status()), obj.is_ended(), c->ud);
            },
            &ctx
        );
    });
}


} // extern "C"
