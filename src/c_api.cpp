// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <fast_task.hpp>
#include <fast_task/c_api.h>
#include <fast_task/internal/task_object.hpp>

#include <atomic>
#include <chrono>
#include <cstring>
#include <exception>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

struct ft_task {
    fast_task::task value;
};

struct ft_worker_pool {
    bool owned = false;
    fast_task::scheduler::worker_pool* ptr = nullptr;

    ~ft_worker_pool() {
        if (owned && ptr)
            delete ptr;
    }
};

struct ft_worker_context {
    fast_task::scheduler::worker_context value;

    explicit ft_worker_context(fast_task::scheduler::worker_context_options opts)
        : value(opts) {}
};

struct ft_mutex {
    fast_task::mutex value;
};

struct ft_recursive_mutex {
    fast_task::recursive_mutex value;
};

struct ft_rw_mutex {
    fast_task::rw_mutex value;
};

struct ft_condition_variable {
    fast_task::condition_variable value;
};

struct ft_condition_variable_any {
    fast_task::condition_variable_any value;
};

struct ft_semaphore {
    fast_task::semaphore value;
};

struct ft_limiter {
    fast_task::limiter value;
};

struct ft_latch {
    fast_task::latch value;

    explicit ft_latch(std::ptrdiff_t expected)
        : value(expected) {}
};

struct ft_barrier_cb {
    void (*fn)(void*) = nullptr;
    void* user_data = nullptr;

    void operator()() noexcept {
        if (fn)
            fn(user_data);
    }
};

struct ft_barrier {
    fast_task::barrier<ft_barrier_cb> value;

    ft_barrier(std::ptrdiff_t expected, ft_barrier_cb cb)
        : value(expected, cb) {}
};

struct ft_manual_reset_event {
    fast_task::manual_reset_event value;

    explicit ft_manual_reset_event(bool init)
        : value(init) {}
};

struct ft_auto_reset_event {
    fast_task::auto_reset_event value;

    explicit ft_auto_reset_event(bool init)
        : value(init) {}
};

struct ft_queue {
    fast_task::queue value;

    explicit ft_queue(size_t max_exec)
        : value(max_exec) {}
};

struct ft_deadline_timer {
    fast_task::deadline_timer value;

    ft_deadline_timer() = default;
    explicit ft_deadline_timer(fast_task::time_point tp)
        : value(tp) {}
    explicit ft_deadline_timer(fast_task::clock::duration d)
        : value(d) {}
};

struct ft_cancellation_source {
    fast_task::cancellation_source value;
};

struct ft_cancellation_token {
    fast_task::cancellation_token value;
};

struct ft_cancellation_callback {
    struct holder {
        void (*fn)(void*) = nullptr;
        void* user_data = nullptr;

        void operator()() noexcept {
            if (fn)
                fn(user_data);
        }
    };
    fast_task::cancellation_callback<holder> value;

    ft_cancellation_callback(const fast_task::cancellation_token& tok, holder h)
        : value(tok, h) {}
};

struct ft_ticker {
    fast_task::ticker value;

    ft_ticker(fast_task::duration period, fast_task::missed_tick_policy pol)
        : value(period, pol) {}
};

struct ft_rate_limiter {
    fast_task::rate_limiter value;

    ft_rate_limiter(double rate, uint32_t burst)
        : value(rate, burst) {}
};

struct ft_task_group {
    fast_task::task_group value;
};

namespace {
    struct FT_API_LOCAL c_owned_ptr {
        void* ptr = nullptr;
        void (*destroy)(void*) = nullptr;

        c_owned_ptr() noexcept = default;
        c_owned_ptr(void* p, void (*d)(void*)) noexcept : ptr(p), destroy(d) {}
        c_owned_ptr(const c_owned_ptr&) = delete;
        c_owned_ptr& operator=(const c_owned_ptr&) = delete;

        c_owned_ptr(c_owned_ptr&& other) noexcept
            : ptr(other.ptr), destroy(other.destroy) {
            other.ptr = nullptr;
            other.destroy = nullptr;
        }

        c_owned_ptr& operator=(c_owned_ptr&& other) noexcept {
            if (this != &other) {
                reset();
                ptr = other.ptr;
                destroy = other.destroy;
                other.ptr = nullptr;
                other.destroy = nullptr;
            }
            return *this;
        }

        ~c_owned_ptr() {
            reset();
        }

        void reset() noexcept {
            if (ptr && destroy)
                destroy(ptr);
            ptr = nullptr;
            destroy = nullptr;
        }

        void* release() noexcept {
            void* p = ptr;
            ptr = nullptr;
            destroy = nullptr;
            return p;
        }
    };
}

struct ft_future {
    fast_task::future_ptr<std::shared_ptr<c_owned_ptr>> ptr;
};

struct ft_channel {
    bool is_bounded = false;
    void (*destroy_item)(void*) = nullptr;
    fast_task::bounded_channel<c_owned_ptr>* bounded = nullptr;
    fast_task::unbounded_channel<c_owned_ptr>* unbounded = nullptr;

    ~ft_channel() {
        delete bounded;
        delete unbounded;
    }
};

struct ft_spsc_channel {
    fast_task::spsc_channel<c_owned_ptr> ch;
    void (*destroy_item)(void*) = nullptr;

    ft_spsc_channel(size_t cap, void (*d)(void*))
        : ch(cap), destroy_item(d) {}
};

struct ft_oneshot {
    std::pair<fast_task::oneshot_sender<c_owned_ptr>, fast_task::oneshot_receiver<c_owned_ptr>> pair;
    void (*destroy_item)(void*) = nullptr;

    explicit ft_oneshot(void (*d)(void*))
        : pair(fast_task::make_oneshot<c_owned_ptr>()), destroy_item(d) {}
};

struct ft_file {
    fast_task::file::file_handle value;
};

struct ft_file_io_op {
    bool is_read = false;
    std::optional<fast_task::file::io_operation<std::vector<uint8_t>>> read_op;
    std::optional<fast_task::file::io_operation<void>> write_op;
};

struct ft_net_address {
    fast_task::net::address value;
};

struct ft_tcp_socket {
    std::optional<fast_task::net::tcp_socket> value;
};

struct ft_tcp_listener {
    fast_task::net::tcp_listener value;
};

struct ft_udp_socket {
    fast_task::net::udp_socket value;
};

struct ft_udp_peer {
    fast_task::net::udp_peer value;
};

struct ft_native_spin_lock {
    fast_task::native::spin_lock value;
};

struct ft_native_mutex {
    fast_task::native::mutex value;
};

struct ft_native_rw_mutex {
    fast_task::native::rw_mutex value;
};

struct ft_native_recursive_mutex {
    fast_task::native::recursive_mutex value;
};

struct ft_native_timed_mutex {
    fast_task::native::timed_mutex value;
};

struct ft_native_condvar {
    fast_task::native::condition_variable value;
};

struct ft_native_thread {
    fast_task::native::thread value;
};

namespace {
    static_assert(sizeof(ft_enter_state_t) == sizeof(fast_task::enter_state), "ft_enter_state_t size mismatch");
    static_assert(alignof(ft_enter_state_t) == alignof(fast_task::enter_state), "ft_enter_state_t align mismatch");
    static_assert(offsetof(ft_enter_state_t, data) == offsetof(fast_task::enter_state, data), "ft_enter_state_t data offset mismatch");
    static_assert(offsetof(ft_enter_state_t, destruct) == offsetof(fast_task::enter_state, destruct), "ft_enter_state_t destruct offset mismatch");

    static_assert(sizeof(ft_net_state_t) == sizeof(fast_task::net::opaque_network_state), "ft_net_state_t size mismatch");
    static_assert(alignof(ft_net_state_t) == alignof(fast_task::net::opaque_network_state), "ft_net_state_t align mismatch");
    static_assert(offsetof(ft_net_state_t, data) == offsetof(fast_task::net::opaque_network_state, data), "ft_net_state_t data offset mismatch");
    static_assert(offsetof(ft_net_state_t, destruct) == offsetof(fast_task::net::opaque_network_state, destruct), "ft_net_state_t destruct offset mismatch");

    thread_local std::string tls_last_error;

    void set_last_error(const char* msg) noexcept {
        try {
            tls_last_error = msg ? msg : "";
        } catch (...) {
        }
    }

    ft_status_t translate_exception() noexcept {
        try {
            throw;
        } catch (const fast_task::task_cancellation&) {
            set_last_error("Task cancelled");
            return FT_STATUS_CANCELLED;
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

    fast_task::time_point ns_to_tp(ft_time_point_ns ns) noexcept {
        if (ns == FT_NO_DEADLINE)
            return fast_task::time_point::min();
        if (ns == FT_TIME_POINT_MAX)
            return fast_task::time_point::max();
        return fast_task::time_point(std::chrono::duration_cast<fast_task::duration>(std::chrono::nanoseconds(ns)));
    }

    ft_time_point_ns tp_to_ns(fast_task::time_point tp) noexcept {
        if (tp == fast_task::time_point::min())
            return FT_NO_DEADLINE;
        if (tp == fast_task::time_point::max())
            return FT_TIME_POINT_MAX;
        return std::chrono::duration_cast<std::chrono::nanoseconds>(tp.time_since_epoch()).count();
    }

    fast_task::enter_state* as_cpp_enter(ft_enter_state_t* s) noexcept {
        return std::launder(reinterpret_cast<fast_task::enter_state*>(s));
    }

    fast_task::net::opaque_network_state* as_cpp_net(ft_net_state_t* s) noexcept {
        return std::launder(reinterpret_cast<fast_task::net::opaque_network_state*>(s));
    }

    const fast_task::net::opaque_network_state* as_cpp_net(const ft_net_state_t* s) noexcept {
        return std::launder(reinterpret_cast<const fast_task::net::opaque_network_state*>(s));
    }

    fast_task::task_priority to_cpp_prio(ft_task_priority_t p) noexcept {
        const int raw = static_cast<int>(p);
        if (raw < static_cast<int>(fast_task::task_priority::background))
            return fast_task::task_priority::background;
        if (raw > static_cast<int>(fast_task::task_priority::semi_realtime))
            return fast_task::task_priority::semi_realtime;
        return static_cast<fast_task::task_priority>(raw);
    }

    template <typename EnumT>
    EnumT clamp_enum_2(int raw, EnumT v0, EnumT v1) noexcept {
        return raw == 1 ? v1 : v0;
    }

    fast_task::scheduler::worker_pool_options to_cpp_pool_opts(const ft_worker_pool_options_t* o) {
        fast_task::scheduler::worker_pool_options res{};
        if (!o)
            return res;
        if (o->name)
            res.name = o->name;
        res.min_workers = o->min_workers;
        res.max_workers = o->max_workers;
        res.initial_workers = o->initial_workers;
        res.start_with_worker_per_core = o->start_with_worker_per_core;
        res.fixed_workers = o->fixed_workers;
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
        res.enable_counters = o->enable_counters;
        res.allow_driver_polling = o->allow_driver_polling;
        res.abort_tasks_on_shutdown = o->abort_tasks_on_shutdown;
        res.allow_dormant_sharing = o->allow_dormant_sharing;
        res.inherit_pool_on_spawn = o->inherit_pool_on_spawn;
        res.allow_implicit_start = o->allow_implicit_start;
        res.prevent_thread_naming = o->prevent_thread_naming;
        if (o->affinity_cpus && o->affinity_cpu_count > 0)
            res.affinity.cpus.assign(o->affinity_cpus, o->affinity_cpus + o->affinity_cpu_count);
        res.affinity.mode = clamp_enum_2(
            static_cast<int>(o->affinity_mode),
            fast_task::scheduler::pool_affinity_mode::mask,
            fast_task::scheduler::pool_affinity_mode::round_robin
        );
        res.hooks.thread_initializer = o->hooks.thread_initializer;
        res.hooks.state = o->hooks.state;
        if (o->hooks.worker_body) {
            // Note: hooks.worker_body takes ft_worker_context_t* which wraps worker_context& identically
            static_assert(offsetof(ft_worker_context, value) == 0);
            res.hooks.worker_body = reinterpret_cast<void (*)(fast_task::scheduler::worker_context&, void*)>(o->hooks.worker_body);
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

    fast_task::net::tcp_configuration to_cpp_tcp_cfg(const ft_tcp_configuration_t* c) noexcept {
        fast_task::net::tcp_configuration res{};
        if (!c)
            return res;
        res.recv_timeout_ms = c->recv_timeout_ms;
        res.send_timeout_ms = c->send_timeout_ms;
        res.buffer_size = c->buffer_size;
        res.fast_open_queue = c->fast_open_queue;
        res.connection_timeout_ms = c->connection_timeout_ms;
        res.allow_ip4 = c->allow_ip4;
        res.enable_delay = c->enable_delay;
        res.enable_timestamps = c->enable_timestamps;
        res.enable_keep_alive = c->enable_keep_alive;
        res.keep_alive_settings.idle_ms = c->keep_alive_idle_ms;
        res.keep_alive_settings.interval_ms = c->keep_alive_interval_ms;
        res.keep_alive_settings.retry_count = c->keep_alive_retry_count;
        res.keep_alive_settings.user_timeout_ms = c->keep_alive_user_timeout_ms;
        return res;
    }

    fast_task::net::udp_configuration to_cpp_udp_cfg(const ft_udp_configuration_t* c) noexcept {
        fast_task::net::udp_configuration res{};
        if (!c)
            return res;
        res.recv_timeout_ms = c->recv_timeout_ms;
        res.send_timeout_ms = c->send_timeout_ms;
        res.recv_buffer_size = c->recv_buffer_size;
        res.send_buffer_size = c->send_buffer_size;
        res.allow_ip4 = c->allow_ip4;
        res.enable_broadcast = c->enable_broadcast;
        res.reuse_address = c->reuse_address;
        res.reuse_port = c->reuse_port;
        res.dont_fragment = c->dont_fragment;
        res.multicast_loopback = c->multicast_loopback;
        res.multicast_ttl = c->multicast_ttl;
        return res;
    }

    struct FT_API_LOCAL c_log_bridge {
        fast_task::native::spin_lock lock;
        ft_log_callback_t cb = nullptr;
        void* user_data = nullptr;
    };

    c_log_bridge& log_bridge() noexcept {
        static c_log_bridge b;
        return b;
    }

    void c_log_trampoline(fast_task::log_level lvl, const char* comp, const char* msg, void*) noexcept {
        ft_log_callback_t fn = nullptr;
        void* ud = nullptr;
        {
            fast_task::interrupt_unsafe_region ir;
            std::lock_guard<fast_task::native::spin_lock> guard(log_bridge().lock);
            fn = log_bridge().cb;
            ud = log_bridge().user_data;
        }
        if (fn)
            fn(static_cast<ft_log_level_t>(lvl), comp, msg, ud);
    }

    void invoke_c_vtable_exception(void (*fn)(void*, const char*), void* user_state, const std::exception_ptr& ep) noexcept {
        if (!fn)
            return;
        try {
            if (ep)
                std::rethrow_exception(ep);
        } catch (const std::exception& e) {
            fn(user_state, e.what());
        } catch (...) {
            fn(user_state, "Unknown C++ exception");
        }
    }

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
    void c_vtable_on_await_thunk(void* ptr) {
        auto* w = static_cast<WrapT*>(ptr);
        if (w->c_vt.on_await)
            w->c_vt.on_await(unwrap_c_vtable_state<WrapT>(ptr));
    }

    template <typename WrapT>
    void c_vtable_on_cancel_thunk(void* ptr) {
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

    template <typename WrapT>
    void c_vtable_on_exception_thunk(void* ptr, const std::exception_ptr& ep) {
        auto* w = static_cast<WrapT*>(ptr);
        invoke_c_vtable_exception(w->c_vt.on_exception, unwrap_c_vtable_state<WrapT>(ptr), ep);
    }

    void c_vtable_sbo_destruct_thunk(void* ptr) {
        auto* w = static_cast<c_vtable_wrap_sbo*>(ptr);
        if (w->c_vt.on_destruct)
            w->c_vt.on_destruct(w->user_state);
        w->~c_vtable_wrap_sbo();
    }

    void c_vtable_heap_destruct_thunk(void* ptr) {
        auto* w = static_cast<c_vtable_inplace_heap*>(ptr);
        if (w->c_vt.on_destruct)
            w->c_vt.on_destruct(w->bytes);
        delete w;
    }

    template <typename WrapT>
    std::unique_ptr<fast_task::task_vtable> make_wrapped_cpp_vtable(const ft_task_vtable_t* vtable) {
        auto cpp_vt = std::make_unique<fast_task::task_vtable>();
        cpp_vt->on_await = vtable->on_await ? &c_vtable_on_await_thunk<WrapT> : nullptr;
        cpp_vt->on_cancel = vtable->on_cancel ? &c_vtable_on_cancel_thunk<WrapT> : nullptr;
        cpp_vt->on_start = vtable->on_start ? &c_vtable_on_start_thunk<WrapT> : nullptr;
        cpp_vt->on_exception = &c_vtable_on_exception_thunk<WrapT>;
        if constexpr (std::is_same_v<WrapT, c_vtable_wrap_sbo>)
            cpp_vt->on_destruct = &c_vtable_sbo_destruct_thunk;
        else
            cpp_vt->on_destruct = &c_vtable_heap_destruct_thunk;
        cpp_vt->heap_allocated = false;
        return cpp_vt;
    }

    struct FT_API_LOCAL c_callable_state {
        void (*fn)(void*) = nullptr;
        void* user_data = nullptr;
        void (*destroy_user_data)(void*) = nullptr;
        void (*on_exception)(void*, const char*) = nullptr;

        ~c_callable_state() {
            if (user_data && destroy_user_data)
                destroy_user_data(user_data);
        }

        void run() {
            if (fn)
                fn(user_data);
        }

        void handle_ex(const std::exception_ptr& ep) {
            if (!on_exception)
                return;
            try {
                if (ep)
                    std::rethrow_exception(ep);
            } catch (const std::exception& e) {
                on_exception(user_data, e.what());
            } catch (...) {
                on_exception(user_data, "Unknown C++ exception");
            }
        }
    };

    fast_task::task make_c_task_impl(
        void (*fn)(void*),
        void* user_data,
        void (*destroy_user_data)(void*),
        void (*on_exception)(void*, const char*),
        ft_time_point_ns timeout,
        ft_task_priority_t priority,
        bool is_on_scheduler
    ) {
        auto st = std::make_shared<c_callable_state>();
        st->fn = fn;
        st->user_data = user_data;
        st->destroy_user_data = destroy_user_data;
        st->on_exception = on_exception;
        return fast_task::task::create(
            [st]() { st->run(); },
            [st](const std::exception_ptr& ep) { st->handle_ex(ep); },
            ns_to_tp(timeout),
            to_cpp_prio(priority),
            is_on_scheduler
        );
    }
} // namespace

extern "C" {

/* ABI / Status / Clock / Logging / Interrupt */
uint32_t ft_abi_version(void) {
    return fast_task::abi_version();
}

const char* ft_last_error_message(void) {
    return tls_last_error.c_str();
}

const char* ft_status_string(ft_status_t status) {
    switch (status) {
    case FT_STATUS_OK: return "ok";
    case FT_STATUS_CANCELLED: return "cancelled";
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
    default: return "unknown_error";
    }
}

ft_time_point_ns ft_clock_now_ns(void) {
    return tp_to_ns(fast_task::clock::now());
}

ft_time_point_ns ft_deadline_after_ns(int64_t duration_ns) {
    return tp_to_ns(fast_task::deadline_after(std::chrono::nanoseconds(duration_ns)));
}

void ft_set_log_callback(ft_log_callback_t cb, void* user_data) {
    {
        fast_task::interrupt_unsafe_region ir;
        std::lock_guard<fast_task::native::spin_lock> guard(log_bridge().lock);
        log_bridge().cb = cb;
        log_bridge().user_data = cb ? user_data : nullptr;
    }
    if (cb)
        fast_task::set_log_callback(&c_log_trampoline, nullptr);
    else
        fast_task::set_log_callback(nullptr, nullptr);
}

void ft_reset_log_callback(void) {
    {
        fast_task::interrupt_unsafe_region ir;
        std::lock_guard<fast_task::native::spin_lock> guard(log_bridge().lock);
        log_bridge().cb = nullptr;
        log_bridge().user_data = nullptr;
    }
    fast_task::reset_log_callback();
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
        as_cpp_enter(state)->~enter_state();
}

void ft_net_state_init(ft_net_state_t* state) {
    if (state)
        new (state) fast_task::net::opaque_network_state();
}

void ft_net_state_release(ft_net_state_t* state) {
    if (state)
        as_cpp_net(state)->~opaque_network_state();
}

/* Tasks & this_task */
ft_task_t* ft_task_create(
    void (*fn)(void* user_data),
    void* user_data,
    void (*destroy_user_data)(void* user_data),
    void (*on_exception)(void* user_data, const char* what),
    ft_time_point_ns timeout,
    ft_task_priority_t priority,
    bool is_on_scheduler
) {
    try {
        return new ft_task{make_c_task_impl(fn, user_data, destroy_user_data, on_exception, timeout, priority, is_on_scheduler)};
    } catch (...) {
        (void)translate_exception();
        return nullptr;
    }
}

ft_task_t* ft_task_run(
    void (*fn)(void* user_data),
    void* user_data,
    void (*destroy_user_data)(void* user_data),
    void (*on_exception)(void* user_data, const char* what),
    ft_time_point_ns timeout,
    ft_task_priority_t priority,
    bool is_on_scheduler
) {
    try {
        auto t = make_c_task_impl(fn, user_data, destroy_user_data, on_exception, timeout, priority, is_on_scheduler);
        t.start();
        return new ft_task{std::move(t)};
    } catch (...) {
        (void)translate_exception();
        return nullptr;
    }
}

ft_task_t* ft_task_create_empty(bool is_on_scheduler) {
    try {
        return new ft_task{fast_task::task::create(nullptr, nullptr, fast_task::no_deadline, fast_task::task_priority::high, is_on_scheduler)};
    } catch (...) {
        (void)translate_exception();
        return nullptr;
    }
}

ft_task_t* ft_task_create_with_vtable(const ft_task_vtable_t* vtable, void* state, bool is_restartable, bool is_on_scheduler) {
    if (!vtable)
        return nullptr;
    try {
        if (vtable->on_exception) {
            auto cpp_vt = make_wrapped_cpp_vtable<c_vtable_wrap_sbo>(vtable);
            auto [t, _] = fast_task::task::create_inplace<c_vtable_wrap_sbo>(cpp_vt.get(), is_restartable, is_on_scheduler, state, *vtable);
            cpp_vt->heap_allocated = true;
            cpp_vt.release();
            return new ft_task{std::move(t)};
        }
        auto cpp_vt = std::make_unique<fast_task::task_vtable>();
        cpp_vt->on_await = vtable->on_await;
        cpp_vt->on_cancel = vtable->on_cancel;
        cpp_vt->on_start = vtable->on_start;
        cpp_vt->on_destruct = vtable->on_destruct;
        cpp_vt->heap_allocated = false;
        fast_task::task t(state, cpp_vt.get(), is_restartable, is_on_scheduler);
        cpp_vt->heap_allocated = true;
        cpp_vt.release();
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
    if (!vtable || state_size > FT_TASK_SBO_SIZE)
        return nullptr;
    try {
        if (vtable->on_exception) {
            auto cpp_vt = make_wrapped_cpp_vtable<c_vtable_inplace_heap>(vtable);
            auto wrap = std::make_unique<c_vtable_inplace_heap>();
            wrap->c_vt = *vtable;
            if (initial_state && state_size > 0)
                std::memcpy(wrap->bytes, initial_state, state_size);
            void* raw_state = wrap->bytes;
            fast_task::task t(wrap.get(), cpp_vt.get(), is_restartable, is_on_scheduler);
            wrap.release();
            cpp_vt->heap_allocated = true;
            cpp_vt.release();
            if (out_state_ptr)
                *out_state_ptr = raw_state;
            return new ft_task{std::move(t)};
        }
        struct raw_sbo_buf {
            alignas(std::max_align_t) unsigned char bytes[FT_TASK_SBO_SIZE];
        };
        auto cpp_vt = std::make_unique<fast_task::task_vtable>();
        cpp_vt->on_await = vtable->on_await;
        cpp_vt->on_cancel = vtable->on_cancel;
        cpp_vt->on_start = vtable->on_start;
        cpp_vt->on_destruct = vtable->on_destruct;
        cpp_vt->heap_allocated = false;
        auto [t, ptr] = fast_task::task::create_inplace<raw_sbo_buf>(cpp_vt.get(), is_restartable, is_on_scheduler);
        cpp_vt->heap_allocated = true;
        cpp_vt.release();
        if (initial_state && state_size > 0)
            std::memcpy(ptr->bytes, initial_state, state_size);
        if (out_state_ptr)
            *out_state_ptr = ptr->bytes;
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

void ft_task_set_timeout(const ft_task_t* task, ft_time_point_ns timeout) {
    if (task)
        task->value.set_timeout(ns_to_tp(timeout));
}

ft_time_point_ns ft_task_get_timeout(const ft_task_t* task) {
    return task ? tp_to_ns(task->value.get_timeout()) : FT_NO_DEADLINE;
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
    try {
        task->value.start();
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_task_await(const ft_task_t* task) {
    if (!task)
        return FT_STATUS_OK;
    try {
        task->value.await_task();
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_task_await_until(const ft_task_t* task, ft_time_point_ns deadline, bool* out_ended) {
    if (!task) {
        if (out_ended)
            *out_ended = true;
        return FT_STATUS_OK;
    }
    try {
        bool ended = task->value.await_task_until(ns_to_tp(deadline));
        if (out_ended)
            *out_ended = ended;
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_task_await_for(const ft_task_t* task, int64_t duration_ns, bool* out_ended) {
    return ft_task_await_until(task, ft_deadline_after_ns(duration_ns), out_ended);
}

ft_status_t ft_task_await_multiple(const ft_task_t* const* tasks, size_t count, bool make_start) {
    if (!tasks || count == 0)
        return FT_STATUS_OK;
    try {
        std::vector<fast_task::task> vec;
        vec.reserve(count);
        for (size_t i = 0; i < count; ++i) {
            if (tasks[i])
                vec.push_back(tasks[i]->value);
        }
        fast_task::task::await_multiple(vec, make_start);
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_task_callback(const ft_task_t* task, const ft_task_t* cb_task) {
    if (!task || !cb_task)
        return FT_STATUS_INVALID_ARGUMENT;
    try {
        task->value.callback(cb_task->value);
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_task_notify_cancel(const ft_task_t* task) {
    if (!task)
        return FT_STATUS_OK;
    try {
        task->value.notify_cancel();
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_task_await_notify_cancel(const ft_task_t* task) {
    if (!task)
        return FT_STATUS_OK;
    try {
        task->value.await_notify_cancel();
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_task_reset_awake(const ft_task_t* task) {
    if (!task)
        return FT_STATUS_INVALID_ARGUMENT;
    try {
        task->value.reset_awake();
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_task_end_dummy(const ft_task_t* task, void (*fn)(void*, void*), void* ctx) {
    if (!task)
        return FT_STATUS_INVALID_ARGUMENT;
    try {
        task->value.end_dummy([fn, ctx](void* p) {
            if (fn)
                fn(p, ctx);
        });
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_task_enter_wait(const ft_task_t* awaited, const ft_task_t* waiter, ft_enter_state_t* state, bool* out_ready) {
    if (!awaited || !waiter || !state)
        return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool ready = awaited->value.enter_wait(waiter->value, *as_cpp_enter(state));
        if (out_ready)
            *out_ready = ready;
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_task_enter_wait_until(const ft_task_t* awaited, const ft_task_t* waiter, ft_enter_state_t* state, ft_time_point_ns deadline, bool* out_ready) {
    if (!awaited || !waiter || !state)
        return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool ready = awaited->value.enter_wait_until(waiter->value, *as_cpp_enter(state), ns_to_tp(deadline));
        if (out_ready)
            *out_ready = ready;
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_task_enter_cancel(const ft_task_t* awaited, const ft_task_t* waiter, ft_enter_state_t* state, bool* out_ready) {
    if (!awaited || !waiter || !state)
        return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool ready = awaited->value.enter_cancel(waiter->value, *as_cpp_enter(state));
        if (out_ready)
            *out_ready = ready;
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_coro_resume_hook_token_t ft_install_coro_resume_hook(const ft_task_t* task, bool (*fn)(void*), void* ctx, ft_status_t* out_status) {
    if (!task) {
        if (out_status)
            *out_status = FT_STATUS_INVALID_ARGUMENT;
        return ft_coro_resume_hook_token_t{nullptr};
    }
    try {
        auto tok = fast_task::install_coro_resume_hook(task->value, fn, ctx);
        if (out_status)
            *out_status = FT_STATUS_OK;
        return ft_coro_resume_hook_token_t{tok.handle};
    } catch (...) {
        ft_status_t st = translate_exception();
        if (out_status)
            *out_status = st;
        return ft_coro_resume_hook_token_t{nullptr};
    }
}

void ft_uninstall_coro_resume_hook(const ft_task_t* task, ft_coro_resume_hook_token_t tok) {
    if (task)
        fast_task::uninstall_coro_resume_hook(task->value, fast_task::coro_resume_hook_token{tok.handle});
}

size_t ft_this_task_id(void) {
    return fast_task::this_task::get_id();
}

bool ft_this_task_is_task(void) {
    return fast_task::this_task::is_task();
}

ft_status_t ft_this_task_yield(void) {
    try {
        fast_task::this_task::yield();
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_this_task_sleep_until(ft_time_point_ns deadline) {
    try {
        fast_task::this_task::sleep_until(ns_to_tp(deadline));
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_this_task_sleep_for(int64_t duration_ns) {
    return ft_this_task_sleep_until(ft_deadline_after_ns(duration_ns));
}

ft_status_t ft_this_task_switch_to(ft_worker_pool_t* pool) {
    if (!pool || !pool->ptr)
        return FT_STATUS_INVALID_ARGUMENT;
    try {
        fast_task::this_task::switch_to(*pool->ptr);
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

void ft_this_task_set_pool(ft_worker_pool_t* pool) {
    if (pool && pool->ptr)
        fast_task::this_task::set_pool(*pool->ptr);
}

ft_worker_pool_t* ft_this_task_current_pool(void) {
    auto& p = fast_task::this_task::current_pool();
    if (&p == &fast_task::scheduler::worker_pool::global())
        return ft_worker_pool_global();
    try {
        return new ft_worker_pool{false, &p};
    } catch (...) {
        return nullptr;
    }
}

ft_status_t ft_this_task_check_cancellation(void) {
    try {
        fast_task::this_task::check_cancellation();
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

bool ft_this_task_is_cancellation_requested(void) {
    return fast_task::this_task::is_cancellation_requested();
}

ft_status_t ft_this_task_self_cancel(void) {
    try {
        fast_task::this_task::self_cancel();
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_this_task_transfer_to(const ft_task_t* target, bool* out_transferred) {
    if (!target)
        return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool res = fast_task::this_task::transfer_to(target->value);
        if (out_transferred)
            *out_transferred = res;
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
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
    try {
        bool res = fast_task::this_task::enter_sleep_until(*as_cpp_enter(state), ns_to_tp(deadline));
        if (out_ready)
            *out_ready = res;
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_this_task_enter_yield(ft_enter_state_t* state, bool* out_ready) {
    if (!state)
        return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool res = fast_task::this_task::enter_yield(*as_cpp_enter(state));
        if (out_ready)
            *out_ready = res;
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

/* Scheduler, Worker Pools & Contexts */
void ft_worker_pool_options_init(ft_worker_pool_options_t* opts) {
    if (!opts)
        return;
    std::memset(opts, 0, sizeof(*opts));
    opts->min_workers = 1;
    opts->max_workers = UINT16_MAX;
    opts->initial_workers = 0;
    opts->start_with_worker_per_core = true;
    opts->fixed_workers = false;
    opts->queue = FT_QUEUE_WORK_STEALING_LIFO;
    opts->idle = FT_IDLE_WAIT;
    opts->policy = FT_PREEMPT_ALLOW;
    opts->balancer = FT_BALANCER_NONE;
    opts->enable_counters = true;
    opts->allow_driver_polling = true;
    opts->abort_tasks_on_shutdown = false;
    opts->allow_dormant_sharing = false;
    opts->inherit_pool_on_spawn = false;
    opts->allow_implicit_start = false;
    opts->prevent_thread_naming = false;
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
        auto* p = new fast_task::scheduler::worker_pool(to_cpp_pool_opts(options));
        if (out_status)
            *out_status = FT_STATUS_OK;
        return new ft_worker_pool{true, p};
    } catch (...) {
        ft_status_t st = translate_exception();
        if (out_status)
            *out_status = st;
        return nullptr;
    }
}

void ft_worker_pool_destroy(ft_worker_pool_t* pool) {
    if (!pool || !pool->owned)
        return;
    delete pool;
}

ft_worker_pool_t* ft_worker_pool_global(void) {
    static ft_worker_pool global_wrapper{false, &fast_task::scheduler::worker_pool::global()};
    global_wrapper.ptr = &fast_task::scheduler::worker_pool::global();
    return &global_wrapper;
}

ft_status_t ft_worker_pool_configure_global(const ft_worker_pool_options_t* options) {
    try {
        fast_task::scheduler::worker_pool::configure_global(to_cpp_pool_opts(options));
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

bool ft_worker_pool_is_global(const ft_worker_pool_t* pool) {
    return pool && pool->ptr && pool->ptr->is_global();
}

ft_status_t ft_worker_pool_join(ft_worker_pool_t* pool, ft_worker_context_t* ctx) {
    if (!pool || !pool->ptr || !ctx)
        return FT_STATUS_INVALID_ARGUMENT;
    try {
        pool->ptr->join_pool(ctx->value);
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

void ft_worker_pool_leave(ft_worker_pool_t* pool, ft_worker_context_t* ctx) {
    if (pool && pool->ptr && ctx)
        pool->ptr->leave_pool(ctx->value);
}

void ft_worker_pool_bind(ft_worker_pool_t* pool, const ft_task_t* task) {
    if (pool && pool->ptr && task)
        pool->ptr->bind(task->value);
}

ft_status_t ft_worker_pool_post(ft_worker_pool_t* pool, const ft_task_t* task) {
    if (!pool || !pool->ptr || !task)
        return FT_STATUS_INVALID_ARGUMENT;
    try {
        pool->ptr->post(task->value);
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_worker_pool_post_batch(ft_worker_pool_t* pool, const ft_task_t* const* tasks, size_t count) {
    if (!pool || !pool->ptr)
        return FT_STATUS_INVALID_ARGUMENT;
    if (!tasks || count == 0)
        return FT_STATUS_OK;
    try {
        std::vector<fast_task::task> vec;
        vec.reserve(count);
        for (size_t i = 0; i < count; ++i) {
            if (tasks[i])
                vec.push_back(tasks[i]->value);
        }
        pool->ptr->post(std::span<const fast_task::task>(vec.data(), vec.size()));
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_worker_pool_schedule_until(ft_worker_pool_t* pool, const ft_task_t* task, ft_time_point_ns deadline) {
    if (!pool || !pool->ptr || !task)
        return FT_STATUS_INVALID_ARGUMENT;
    try {
        pool->ptr->schedule_until(task->value, ns_to_tp(deadline));
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_worker_pool_schedule_for(ft_worker_pool_t* pool, const ft_task_t* task, int64_t duration_ns) {
    return ft_worker_pool_schedule_until(pool, task, ft_deadline_after_ns(duration_ns));
}

ft_status_t ft_worker_pool_request_workers(ft_worker_pool_t* pool, uint16_t target) {
    if (!pool || !pool->ptr)
        return FT_STATUS_INVALID_ARGUMENT;
    try {
        pool->ptr->request_workers(target);
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_worker_pool_add_workers(ft_worker_pool_t* pool, uint16_t count) {
    if (!pool || !pool->ptr)
        return FT_STATUS_INVALID_ARGUMENT;
    try {
        pool->ptr->add_workers(count);
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_worker_pool_remove_workers(ft_worker_pool_t* pool, uint16_t count) {
    if (!pool || !pool->ptr)
        return FT_STATUS_INVALID_ARGUMENT;
    try {
        pool->ptr->remove_workers(count);
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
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
    try {
        pool->ptr->set_min_workers(min);
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_worker_pool_set_max_workers(ft_worker_pool_t* pool, uint16_t max) {
    if (!pool || !pool->ptr)
        return FT_STATUS_INVALID_ARGUMENT;
    try {
        pool->ptr->set_max_workers(max);
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_worker_pool_stats_t ft_worker_pool_stats(const ft_worker_pool_t* pool) {
    if (!pool || !pool->ptr)
        return ft_worker_pool_stats_t{};
    return from_cpp_stats(pool->ptr->stats());
}

bool ft_worker_pool_wait_idle(ft_worker_pool_t* pool, ft_time_point_ns deadline) {
    return pool && pool->ptr && pool->ptr->wait_idle(ns_to_tp(deadline));
}

ft_worker_context_t* ft_worker_context_create(const ft_worker_context_options_t* options) {
    try {
        fast_task::scheduler::worker_context_options opts{};
        if (options) {
            opts.policy = static_cast<fast_task::scheduler::preemption_policy>(options->policy);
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
    return ctx ? ctx->value.is_shut_down() : true;
}

bool ft_worker_context_is_joined(const ft_worker_context_t* ctx) {
    return ctx ? ctx->value.is_joined() : false;
}

ft_status_t ft_worker_context_next(ft_worker_context_t* ctx, bool* out_ran) {
    if (!ctx)
        return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = ctx->value.next();
        if (out_ran)
            *out_ran = r;
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_worker_context_next_until(ft_worker_context_t* ctx, ft_time_point_ns deadline, bool* out_ran) {
    if (!ctx)
        return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = ctx->value.next_until(ns_to_tp(deadline));
        if (out_ran)
            *out_ran = r;
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_worker_context_next_for(ft_worker_context_t* ctx, int64_t duration_ns, bool* out_ran) {
    return ft_worker_context_next_until(ctx, ft_deadline_after_ns(duration_ns), out_ran);
}

ft_status_t ft_worker_context_poll_all(ft_worker_context_t* ctx, size_t* out_ran) {
    if (!ctx)
        return FT_STATUS_INVALID_ARGUMENT;
    try {
        size_t r = ctx->value.poll_all();
        if (out_ran)
            *out_ran = r;
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_worker_context_poll_drained(ft_worker_context_t* ctx, size_t* out_ran) {
    if (!ctx)
        return FT_STATUS_INVALID_ARGUMENT;
    try {
        size_t r = ctx->value.poll_drained();
        if (out_ran)
            *out_ran = r;
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_worker_context_poll(ft_worker_context_t* ctx, size_t count, size_t* out_ran) {
    if (!ctx)
        return FT_STATUS_INVALID_ARGUMENT;
    try {
        size_t r = ctx->value.poll(count);
        if (out_ran)
            *out_ran = r;
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_worker_context_poll_until(ft_worker_context_t* ctx, size_t count, ft_time_point_ns deadline, size_t* out_ran) {
    if (!ctx)
        return FT_STATUS_INVALID_ARGUMENT;
    try {
        size_t r = ctx->value.poll_until(count, ns_to_tp(deadline));
        if (out_ran)
            *out_ran = r;
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_worker_context_poll_for(ft_worker_context_t* ctx, size_t count, int64_t duration_ns, size_t* out_ran) {
    return ft_worker_context_poll_until(ctx, count, ft_deadline_after_ns(duration_ns), out_ran);
}

ft_status_t ft_scheduler_schedule_until(const ft_task_t* task, ft_time_point_ns deadline) {
    if (!task)
        return FT_STATUS_INVALID_ARGUMENT;
    try {
        fast_task::scheduler::schedule_until(task->value, ns_to_tp(deadline));
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_scheduler_schedule_for(const ft_task_t* task, int64_t duration_ns) {
    return ft_scheduler_schedule_until(task, ft_deadline_after_ns(duration_ns));
}

ft_status_t ft_scheduler_start(const ft_task_t* task) {
    if (!task)
        return FT_STATUS_INVALID_ARGUMENT;
    try {
        fast_task::scheduler::start(task->value);
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_scheduler_start_batch(const ft_task_t* const* tasks, size_t count) {
    if (!tasks || count == 0)
        return FT_STATUS_OK;
    try {
        std::vector<fast_task::task> vec;
        vec.reserve(count);
        for (size_t i = 0; i < count; ++i) {
            if (tasks[i])
                vec.push_back(tasks[i]->value);
        }
        fast_task::scheduler::start(vec);
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_scheduler_become_task_executor(void) {
    try {
        fast_task::scheduler::become_task_executor();
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_scheduler_await_no_tasks(bool be_worker) {
    try {
        fast_task::scheduler::await_no_tasks(be_worker);
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

ft_status_t ft_scheduler_await_end_tasks(bool be_worker) {
    try {
        fast_task::scheduler::await_end_tasks(be_worker);
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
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
    try {
        fast_task::scheduler::request_stw([fn, user_data]() {
            if (fn)
                fn(user_data);
        });
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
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
    try {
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
        return FT_STATUS_OK;
    } catch (...) {
        return translate_exception();
    }
}

void ft_runtime_stats_free(ft_runtime_stats_t* stats) {
    if (!stats)
        return;
    delete[] stats->pools;
    stats->pools = nullptr;
    stats->pool_count = 0;
}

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
    try {
        auto* t = new ft_ticker(std::chrono::duration_cast<fast_task::duration>(std::chrono::nanoseconds(period_ns)),
                                static_cast<fast_task::missed_tick_policy>(policy));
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
    return ticker ? static_cast<ft_missed_tick_policy_t>(ticker->value.policy()) : FT_MISSED_TICK_SKIP;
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

/* File I/O */
void ft_file_share_mode_init(ft_file_share_mode_t* share) {
    if (share) { share->read = true; share->write = true; share->del = false; }
}
void ft_file_flags_init(ft_file_flags_t* flags) {
    if (flags) std::memset(flags, 0, sizeof(*flags));
}
ft_file_t* ft_file_open(
    const char* path,
    ft_file_open_mode_t mode,
    ft_file_open_action_t action,
    const ft_file_flags_t* flags,
    const ft_file_share_mode_t* share,
    ft_file_pointer_mode_t ptr_mode,
    ft_status_t* out_status
) {
    if (!path) {
        if (out_status) *out_status = FT_STATUS_INVALID_ARGUMENT;
        return nullptr;
    }
    try {
        fast_task::file::file_flags ff{};
        if (flags) {
            ff.delete_on_close = flags->delete_on_close;
            ff.posix_semantics = flags->posix_semantics;
            ff.random_access = flags->random_access;
            ff.sequential_scan = flags->sequential_scan;
            ff.no_buffering = flags->no_buffering;
            ff.write_through = flags->write_through;
            ff.at_end = flags->at_end;
            ff.use_lock = flags->use_lock;
        }
        fast_task::file::share_mode sm{};
        if (share)
            sm = fast_task::file::share_mode(share->read, share->write, share->del);
        auto fh = fast_task::file::file_handle::open(
            path,
            static_cast<fast_task::file::open_mode>(mode),
            static_cast<fast_task::file::on_open_action>(action),
            ff,
            sm,
            static_cast<fast_task::file::pointer_mode>(ptr_mode)
        );
        if (!fh.is_open()) {
            if (out_status) *out_status = FT_STATUS_IO_ERROR;
            return nullptr;
        }
        if (out_status) *out_status = FT_STATUS_OK;
        return new ft_file{std::move(fh)};
    } catch (...) {
        ft_status_t st = translate_exception();
        if (out_status) *out_status = st;
        return nullptr;
    }
}
void ft_file_close(ft_file_t* file) { if (file) file->value.close(); }
void ft_file_destroy(ft_file_t* file) { delete file; }
bool ft_file_is_open(const ft_file_t* file) { return file && file->value.is_open(); }
ft_status_t ft_file_read(ft_file_t* file, uint8_t* data, uint32_t size, uint32_t* out_read) {
    if (!file) return FT_STATUS_INVALID_ARGUMENT;
    try { uint32_t r = file->value.read(data, size); if (out_read) *out_read = r; return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_file_read_at(ft_file_t* file, uint64_t offset, uint8_t* data, uint32_t size, uint32_t* out_read) {
    if (!file) return FT_STATUS_INVALID_ARGUMENT;
    try { uint32_t r = file->value.read_at(offset, data, size); if (out_read) *out_read = r; return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_file_read_fixed(ft_file_t* file, uint8_t* data, uint32_t size, uint32_t* out_read) {
    if (!file) return FT_STATUS_INVALID_ARGUMENT;
    try { uint32_t r = file->value.read_fixed(data, size); if (out_read) *out_read = r; return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_file_read_fixed_at(ft_file_t* file, uint64_t offset, uint8_t* data, uint32_t size, uint32_t* out_read) {
    if (!file) return FT_STATUS_INVALID_ARGUMENT;
    try { uint32_t r = file->value.read_fixed_at(offset, data, size); if (out_read) *out_read = r; return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_file_write(ft_file_t* file, const uint8_t* data, uint32_t size) {
    if (!file) return FT_STATUS_INVALID_ARGUMENT;
    try { file->value.write(data, size); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_file_write_at(ft_file_t* file, uint64_t offset, const uint8_t* data, uint32_t size) {
    if (!file) return FT_STATUS_INVALID_ARGUMENT;
    try { file->value.write_at(offset, data, size); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_file_append(ft_file_t* file, const uint8_t* data, uint32_t size) {
    if (!file) return FT_STATUS_INVALID_ARGUMENT;
    try { file->value.append(data, size); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
bool ft_file_seek_pos(ft_file_t* file, int64_t offset, ft_file_pointer_offset_t whence, ft_file_pointer_t ptr) {
    return file && file->value.seek_pos(offset, static_cast<fast_task::file::pointer_offset>(whence), static_cast<fast_task::file::pointer>(ptr));
}
int64_t ft_file_tell_pos(ft_file_t* file, ft_file_pointer_t ptr) {
    return file ? file->value.tell_pos(static_cast<fast_task::file::pointer>(ptr)) : -1;
}
bool ft_file_flush(ft_file_t* file) { return file && file->value.flush(); }
int64_t ft_file_size(ft_file_t* file) { return file ? file->value.size() : -1; }
size_t ft_file_get_path(const ft_file_t* file, char* buf, size_t buf_size) {
    if (!file) return 0;
    try {
        std::string s = file->value.get_path();
        if (buf && buf_size > 0) {
            const size_t n = s.size() < buf_size - 1 ? s.size() : buf_size - 1;
            std::memcpy(buf, s.data(), n);
            buf[n] = '\0';
        }
        return s.size();
    } catch (...) { return 0; }
}

ft_file_io_op_t* ft_file_make_read(ft_file_t* file, uint32_t size, bool is_fixed, bool has_offset, uint64_t offset, ft_status_t* out_status) {
    if (!file) { if (out_status) *out_status = FT_STATUS_INVALID_ARGUMENT; return nullptr; }
    try {
        auto* op = new ft_file_io_op{};
        op->is_read = true;
        if (is_fixed) {
            op->read_op.emplace(has_offset ? file->value.make_read_fixed_at(offset, size) : file->value.make_read_fixed(size));
        } else {
            op->read_op.emplace(has_offset ? file->value.make_read_at(offset, size) : file->value.make_read(size));
        }
        if (out_status) *out_status = FT_STATUS_OK;
        return op;
    } catch (...) {
        ft_status_t st = translate_exception();
        if (out_status) *out_status = st;
        return nullptr;
    }
}
ft_file_io_op_t* ft_file_make_write(ft_file_t* file, const uint8_t* data, uint32_t size, bool is_append, bool has_offset, uint64_t offset, ft_status_t* out_status) {
    if (!file) { if (out_status) *out_status = FT_STATUS_INVALID_ARGUMENT; return nullptr; }
    try {
        auto* op = new ft_file_io_op{};
        op->is_read = false;
        if (is_append) op->write_op.emplace(file->value.make_append(data, size));
        else if (has_offset) op->write_op.emplace(file->value.make_write_at(offset, data, size));
        else op->write_op.emplace(file->value.make_write(data, size));
        if (out_status) *out_status = FT_STATUS_OK;
        return op;
    } catch (...) {
        ft_status_t st = translate_exception();
        if (out_status) *out_status = st;
        return nullptr;
    }
}
void ft_file_io_op_destroy(ft_file_io_op_t* op) { delete op; }
bool ft_file_io_op_is_done(const ft_file_io_op_t* op) {
    if (!op) return true;
    return op->is_read ? op->read_op->is_done() : op->write_op->is_done();
}
bool ft_file_io_op_get_error(ft_file_io_op_t* op, ft_file_io_error_t* out_err) {
    if (!op) return false;
    auto err = op->is_read ? op->read_op->get_error() : op->write_op->get_error();
    if (!err.has_value()) return false;
    if (out_err) *out_err = static_cast<ft_file_io_error_t>(*err);
    return true;
}
ft_status_t ft_file_io_op_get_read(ft_file_io_op_t* op, uint8_t* dst, size_t dst_cap, size_t* out_len) {
    if (!op || !op->is_read) return FT_STATUS_INVALID_ARGUMENT;
    try {
        auto data = op->read_op->get();
        if (out_len) *out_len = data.size();
        if (dst && dst_cap > 0) {
            const size_t n = data.size() < dst_cap ? data.size() : dst_cap;
            std::memcpy(dst, data.data(), n);
        }
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_file_io_op_get_write(ft_file_io_op_t* op) {
    if (!op || op->is_read) return FT_STATUS_INVALID_ARGUMENT;
    try { op->write_op->get(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_file_io_op_enter_wait(ft_file_io_op_t* op, const ft_task_t* task, ft_enter_state_t* state, bool* out_ready) {
    if (!op || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = op->is_read ? op->read_op->enter_wait(task->value, *as_cpp_enter(state))
                             : op->write_op->enter_wait(task->value, *as_cpp_enter(state));
        if (out_ready) *out_ready = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_file_io_op_enter_wait_until(ft_file_io_op_t* op, const ft_task_t* task, ft_enter_state_t* state, ft_time_point_ns deadline, bool* out_ready) {
    if (!op || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = op->is_read ? op->read_op->enter_wait_until(task->value, *as_cpp_enter(state), ns_to_tp(deadline))
                             : op->write_op->enter_wait_until(task->value, *as_cpp_enter(state), ns_to_tp(deadline));
        if (out_ready) *out_ready = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_file_io_op_enter_cancel(ft_file_io_op_t* op, const ft_task_t* task, ft_enter_state_t* state, bool* out_ready) {
    if (!op || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = op->is_read ? op->read_op->enter_cancel(task->value, *as_cpp_enter(state))
                             : op->write_op->enter_cancel(task->value, *as_cpp_enter(state));
        if (out_ready) *out_ready = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}

/* Networking */
uint8_t ft_init_networking(void) { return fast_task::net::init_networking(); }
void ft_deinit_networking(void) { fast_task::net::deinit_networking(); }
bool ft_ipv6_supported(void) { return fast_task::net::ipv6_supported(); }

void ft_tcp_configuration_init(ft_tcp_configuration_t* cfg) {
    if (!cfg) return;
    fast_task::net::tcp_configuration def{};
    cfg->recv_timeout_ms = def.recv_timeout_ms;
    cfg->send_timeout_ms = def.send_timeout_ms;
    cfg->buffer_size = def.buffer_size;
    cfg->fast_open_queue = def.fast_open_queue;
    cfg->connection_timeout_ms = def.connection_timeout_ms;
    cfg->allow_ip4 = def.allow_ip4;
    cfg->enable_delay = def.enable_delay;
    cfg->enable_timestamps = def.enable_timestamps;
    cfg->enable_keep_alive = def.enable_keep_alive;
    cfg->keep_alive_idle_ms = def.keep_alive_settings.idle_ms;
    cfg->keep_alive_interval_ms = def.keep_alive_settings.interval_ms;
    cfg->keep_alive_retry_count = def.keep_alive_settings.retry_count;
    cfg->keep_alive_user_timeout_ms = def.keep_alive_settings.user_timeout_ms;
}
void ft_udp_configuration_init(ft_udp_configuration_t* cfg) {
    if (!cfg) return;
    fast_task::net::udp_configuration def{};
    cfg->recv_timeout_ms = def.recv_timeout_ms;
    cfg->send_timeout_ms = def.send_timeout_ms;
    cfg->recv_buffer_size = def.recv_buffer_size;
    cfg->send_buffer_size = def.send_buffer_size;
    cfg->allow_ip4 = def.allow_ip4;
    cfg->enable_broadcast = def.enable_broadcast;
    cfg->reuse_address = def.reuse_address;
    cfg->reuse_port = def.reuse_port;
    cfg->dont_fragment = def.dont_fragment;
    cfg->multicast_loopback = def.multicast_loopback;
    cfg->multicast_ttl = def.multicast_ttl;
}
ft_tcp_error_t ft_net_state_get_error(const ft_net_state_t* state) {
    return state ? static_cast<ft_tcp_error_t>(as_cpp_net(state)->get_error()) : FT_TCP_ERR_NONE;
}
int ft_net_state_get_error_code(const ft_net_state_t* state) {
    return state ? as_cpp_net(state)->get_error_code().value() : 0;
}

ft_net_address_t* ft_net_address_any(uint16_t port) {
    try { return new ft_net_address{fast_task::net::address::any(port)}; } catch (...) { (void)translate_exception(); return nullptr; }
}
ft_net_address_t* ft_net_address_from_string(const char* ip_port, ft_status_t* out_status) {
    if (!ip_port) { if (out_status) *out_status = FT_STATUS_INVALID_ARGUMENT; return nullptr; }
    try {
        auto* a = new ft_net_address{fast_task::net::address(ip_port)};
        if (out_status) *out_status = FT_STATUS_OK;
        return a;
    } catch (...) {
        ft_status_t st = translate_exception();
        if (out_status) *out_status = st;
        return nullptr;
    }
}
ft_net_address_t* ft_net_address_from_ip_port(const char* ip, uint16_t port, ft_status_t* out_status) {
    if (!ip) { if (out_status) *out_status = FT_STATUS_INVALID_ARGUMENT; return nullptr; }
    try {
        auto* a = new ft_net_address{fast_task::net::address(ip, port)};
        if (out_status) *out_status = FT_STATUS_OK;
        return a;
    } catch (...) {
        ft_status_t st = translate_exception();
        if (out_status) *out_status = st;
        return nullptr;
    }
}
ft_net_address_t* ft_net_address_resolve(const char* host, const char* service, uint16_t port_override, bool has_port_override, ft_address_family_t preferred_family, ft_status_t* out_status) {
    if (!host || !service) { if (out_status) *out_status = FT_STATUS_INVALID_ARGUMENT; return nullptr; }
    try {
        auto fam = static_cast<fast_task::net::address::family>(preferred_family);
        auto addr = has_port_override
            ? fast_task::net::address::resolve(host, service, port_override, fam)
            : fast_task::net::address::resolve(host, service, fam);
        if (out_status) *out_status = FT_STATUS_OK;
        return new ft_net_address{std::move(addr)};
    } catch (...) {
        ft_status_t st = translate_exception();
        if (out_status) *out_status = st;
        return nullptr;
    }
}
ft_status_t ft_net_address_enter_resolve(const ft_task_t* task, ft_net_state_t* state, ft_net_address_t** out_addr, const char* host, const char* service, uint16_t port_override, bool has_port_override, ft_address_family_t preferred_family, bool* out_ready) {
    if (!task || !state || !out_addr || !host || !service) return FT_STATUS_INVALID_ARGUMENT;
    *out_addr = nullptr;
    try {
        auto created = std::make_unique<ft_net_address>();
        auto fam = static_cast<fast_task::net::address::family>(preferred_family);
        bool r = has_port_override
            ? fast_task::net::address::enter_resolve(task->value, *as_cpp_net(state), created->value, host, service, port_override, fam)
            : fast_task::net::address::enter_resolve(task->value, *as_cpp_net(state), created->value, host, service, fam);
        *out_addr = created.release();
        if (out_ready) *out_ready = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
void ft_net_address_destroy(ft_net_address_t* addr) { delete addr; }
ft_address_family_t ft_net_address_family(const ft_net_address_t* addr) {
    return addr ? static_cast<ft_address_family_t>(addr->value.get_family()) : FT_AF_NONE;
}
uint16_t ft_net_address_port(const ft_net_address_t* addr) { return addr ? addr->value.port() : 0; }
bool ft_net_address_is_loopback(const ft_net_address_t* addr) { return addr && addr->value.is_loopback(); }
bool ft_net_address_equals(const ft_net_address_t* a, const ft_net_address_t* b) {
    return a && b && (a->value == b->value);
}
size_t ft_net_address_to_string(const ft_net_address_t* addr, char* buf, size_t buf_size) {
    if (!addr) return 0;
    try {
        std::string s = addr->value.to_string();
        if (buf && buf_size > 0) {
            const size_t n = s.size() < buf_size - 1 ? s.size() : buf_size - 1;
            std::memcpy(buf, s.data(), n);
            buf[n] = '\0';
        }
        return s.size();
    } catch (...) { return 0; }
}

ft_tcp_socket_t* ft_tcp_socket_create_empty(void) {
    try { return new ft_tcp_socket{}; } catch (...) { (void)translate_exception(); return nullptr; }
}
bool ft_tcp_socket_has_value(const ft_tcp_socket_t* sock) {
    return sock && sock->value.has_value();
}
ft_tcp_socket_t* ft_tcp_socket_connect(const ft_net_address_t* addr, const ft_tcp_configuration_t* config, ft_status_t* out_status) {
    if (!addr) { if (out_status) *out_status = FT_STATUS_INVALID_ARGUMENT; return nullptr; }
    try {
        auto sock = fast_task::net::tcp_socket::connect(addr->value, to_cpp_tcp_cfg(config));
        if (!sock.has_value()) {
            if (out_status) *out_status = FT_STATUS_IO_ERROR;
            return nullptr;
        }
        if (out_status) *out_status = FT_STATUS_OK;
        return new ft_tcp_socket{std::move(sock)};
    } catch (...) {
        ft_status_t st = translate_exception();
        if (out_status) *out_status = st;
        return nullptr;
    }
}
ft_tcp_socket_t* ft_tcp_socket_connect_fast(const ft_net_address_t* addr, uint8_t* data, int32_t* in_out_size, const ft_tcp_configuration_t* config, ft_status_t* out_status) {
    if (!addr || !in_out_size) { if (out_status) *out_status = FT_STATUS_INVALID_ARGUMENT; return nullptr; }
    try {
        auto sock = fast_task::net::tcp_socket::connect(addr->value, data, *in_out_size, to_cpp_tcp_cfg(config));
        if (!sock.has_value()) {
            if (out_status) *out_status = FT_STATUS_IO_ERROR;
            return nullptr;
        }
        if (out_status) *out_status = FT_STATUS_OK;
        return new ft_tcp_socket{std::move(sock)};
    } catch (...) {
        ft_status_t st = translate_exception();
        if (out_status) *out_status = st;
        return nullptr;
    }
}
void ft_tcp_socket_destroy(ft_tcp_socket_t* sock) { delete sock; }
ft_status_t ft_tcp_socket_recv(ft_tcp_socket_t* sock, uint8_t* buf, size_t len, int32_t* out_bytes) {
    if (!sock || !sock->value.has_value()) return FT_STATUS_INVALID_ARGUMENT;
    try {
        int32_t n = sock->value->recv(std::span<uint8_t>(buf, len));
        if (out_bytes) *out_bytes = n;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_tcp_socket_send(ft_tcp_socket_t* sock, const uint8_t* buf, size_t len, int32_t* out_bytes) {
    if (!sock || !sock->value.has_value()) return FT_STATUS_INVALID_ARGUMENT;
    try {
        int32_t n = sock->value->send(std::span<const uint8_t>(buf, len));
        if (out_bytes) *out_bytes = n;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_tcp_socket_recvv(ft_tcp_socket_t* sock, const ft_iovec_t* vecs, size_t vec_count, int32_t* out_bytes) {
    if (!sock || !sock->value.has_value()) return FT_STATUS_INVALID_ARGUMENT;
    try {
        std::vector<std::span<uint8_t>> spans;
        spans.reserve(vec_count);
        for (size_t i = 0; i < vec_count; ++i) spans.emplace_back(vecs[i].data, vecs[i].size);
        int32_t n = sock->value->recvv(std::span<std::span<uint8_t>>(spans.data(), spans.size()));
        if (out_bytes) *out_bytes = n;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_tcp_socket_sendv(ft_tcp_socket_t* sock, const ft_ciovec_t* vecs, size_t vec_count, int32_t* out_bytes) {
    if (!sock || !sock->value.has_value()) return FT_STATUS_INVALID_ARGUMENT;
    try {
        std::vector<std::span<const uint8_t>> spans;
        spans.reserve(vec_count);
        for (size_t i = 0; i < vec_count; ++i) spans.emplace_back(vecs[i].data, vecs[i].size);
        int32_t n = sock->value->sendv(std::span<const std::span<const uint8_t>>(spans.data(), spans.size()));
        if (out_bytes) *out_bytes = n;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_tcp_socket_send_file(ft_tcp_socket_t* sock, ft_file_t* file, uint32_t data_len, uint64_t offset, uint32_t chunk_size, int32_t* out_bytes) {
    if (!sock || !sock->value.has_value() || !file) return FT_STATUS_INVALID_ARGUMENT;
    try {
        int32_t n = sock->value->send_file(file->value, data_len, offset, chunk_size);
        if (out_bytes) *out_bytes = n;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_tcp_socket_shutdown(ft_tcp_socket_t* sock, ft_net_shutdown_mode_t mode) {
    if (!sock || !sock->value.has_value()) return FT_STATUS_INVALID_ARGUMENT;
    try { sock->value->shutdown(static_cast<fast_task::net::shutdown_mode>(mode)); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_tcp_socket_reset(ft_tcp_socket_t* sock) {
    if (!sock || !sock->value.has_value()) return FT_STATUS_INVALID_ARGUMENT;
    try { sock->value->reset(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_tcp_socket_close(ft_tcp_socket_t* sock) {
    if (!sock || !sock->value.has_value()) return FT_STATUS_INVALID_ARGUMENT;
    try { sock->value->close(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_tcp_socket_set_configuration(ft_tcp_socket_t* sock, const ft_tcp_configuration_t* config) {
    if (!sock || !sock->value.has_value()) return FT_STATUS_INVALID_ARGUMENT;
    try { sock->value->set_configuration(to_cpp_tcp_cfg(config)); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
uint32_t ft_tcp_socket_available_bytes(const ft_tcp_socket_t* sock) { return (sock && sock->value.has_value()) ? sock->value->available_bytes() : 0; }
bool ft_tcp_socket_is_open(const ft_tcp_socket_t* sock) { return sock && sock->value.has_value() && sock->value->is_open(); }
ft_net_address_t* ft_tcp_socket_local_address(const ft_tcp_socket_t* sock) {
    if (!sock || !sock->value.has_value()) return nullptr;
    try { return new ft_net_address{sock->value->local_address()}; } catch (...) { return nullptr; }
}
ft_net_address_t* ft_tcp_socket_remote_address(const ft_tcp_socket_t* sock) {
    if (!sock || !sock->value.has_value()) return nullptr;
    try { return new ft_net_address{sock->value->remote_address()}; } catch (...) { return nullptr; }
}
ft_status_t ft_tcp_socket_enter_connect(const ft_task_t* task, ft_net_state_t* state, ft_tcp_socket_t* out_sock, const ft_net_address_t* addr, const ft_tcp_configuration_t* config, bool* out_ready) {
    if (!task || !state || !out_sock || !addr) return FT_STATUS_INVALID_ARGUMENT;
    try {
        out_sock->value.reset();
        bool r = fast_task::net::tcp_socket::enter_connect(task->value, *as_cpp_net(state), out_sock->value, addr->value, to_cpp_tcp_cfg(config));
        if (out_ready) *out_ready = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_tcp_socket_enter_recv(ft_tcp_socket_t* sock, const ft_task_t* task, ft_net_state_t* state, int32_t* out_bytes, uint8_t* buf, size_t len, bool* out_ready) {
    if (!sock || !sock->value.has_value() || !task || !state || !out_bytes) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = sock->value->enter_recv(task->value, *as_cpp_net(state), *out_bytes, std::span<uint8_t>(buf, len));
        if (out_ready) *out_ready = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_tcp_socket_enter_send(ft_tcp_socket_t* sock, const ft_task_t* task, ft_net_state_t* state, int32_t* out_bytes, const uint8_t* buf, size_t len, bool* out_ready) {
    if (!sock || !sock->value.has_value() || !task || !state || !out_bytes) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = sock->value->enter_send(task->value, *as_cpp_net(state), *out_bytes, std::span<const uint8_t>(buf, len));
        if (out_ready) *out_ready = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_tcp_socket_enter_close(ft_tcp_socket_t* sock, const ft_task_t* task, ft_net_state_t* state, bool* out_ready) {
    if (!sock || !sock->value.has_value() || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = sock->value->enter_close(task->value, *as_cpp_net(state));
        if (out_ready) *out_ready = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}

ft_tcp_listener_t* ft_tcp_listener_bind(const ft_net_address_t* addr, const ft_tcp_configuration_t* config, ft_status_t* out_status) {
    if (!addr) { if (out_status) *out_status = FT_STATUS_INVALID_ARGUMENT; return nullptr; }
    try {
        auto l = fast_task::net::tcp_listener::bind(addr->value, to_cpp_tcp_cfg(config));
        if (!l.has_value()) {
            if (out_status) *out_status = FT_STATUS_IO_ERROR;
            return nullptr;
        }
        if (out_status) *out_status = FT_STATUS_OK;
        return new ft_tcp_listener{std::move(*l)};
    } catch (...) {
        ft_status_t st = translate_exception();
        if (out_status) *out_status = st;
        return nullptr;
    }
}
void ft_tcp_listener_destroy(ft_tcp_listener_t* listener) { delete listener; }
ft_tcp_socket_t* ft_tcp_listener_accept(ft_tcp_listener_t* listener, ft_status_t* out_status) {
    if (!listener) { if (out_status) *out_status = FT_STATUS_INVALID_ARGUMENT; return nullptr; }
    try {
        auto s = listener->value.accept();
        if (!s.has_value()) {
            if (out_status) *out_status = FT_STATUS_IO_ERROR;
            return nullptr;
        }
        if (out_status) *out_status = FT_STATUS_OK;
        return new ft_tcp_socket{std::move(s)};
    } catch (...) {
        ft_status_t st = translate_exception();
        if (out_status) *out_status = st;
        return nullptr;
    }
}
ft_status_t ft_tcp_listener_close(ft_tcp_listener_t* listener) {
    if (!listener) return FT_STATUS_INVALID_ARGUMENT;
    try { listener->value.close(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
bool ft_tcp_listener_is_open(const ft_tcp_listener_t* listener) { return listener && listener->value.is_open(); }
ft_net_address_t* ft_tcp_listener_local_address(const ft_tcp_listener_t* listener) {
    if (!listener) return nullptr;
    try { return new ft_net_address{listener->value.local_address()}; } catch (...) { return nullptr; }
}
ft_status_t ft_tcp_listener_enter_accept(ft_tcp_listener_t* listener, const ft_task_t* task, ft_net_state_t* state, ft_tcp_socket_t* out_sock, bool* out_ready) {
    if (!listener || !task || !state || !out_sock) return FT_STATUS_INVALID_ARGUMENT;
    try {
        out_sock->value.reset();
        bool r = listener->value.enter_accept(task->value, *as_cpp_net(state), out_sock->value);
        if (out_ready) *out_ready = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_tcp_listener_enter_close(ft_tcp_listener_t* listener, const ft_task_t* task, ft_net_state_t* state, bool* out_ready) {
    if (!listener || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = listener->value.enter_close(task->value, *as_cpp_net(state));
        if (out_ready) *out_ready = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}

ft_udp_socket_t* ft_udp_socket_bind(const ft_net_address_t* addr, const ft_udp_configuration_t* config, ft_status_t* out_status) {
    if (!addr) { if (out_status) *out_status = FT_STATUS_INVALID_ARGUMENT; return nullptr; }
    try {
        auto u = fast_task::net::udp_socket::bind(addr->value, to_cpp_udp_cfg(config));
        if (!u.has_value()) {
            if (out_status) *out_status = FT_STATUS_IO_ERROR;
            return nullptr;
        }
        if (out_status) *out_status = FT_STATUS_OK;
        return new ft_udp_socket{std::move(*u)};
    } catch (...) {
        ft_status_t st = translate_exception();
        if (out_status) *out_status = st;
        return nullptr;
    }
}
void ft_udp_socket_destroy(ft_udp_socket_t* sock) { delete sock; }
bool ft_udp_socket_join_multicast_group(ft_udp_socket_t* sock, const ft_net_address_t* group) {
    return sock && group && sock->value.join_multicast_group(group->value);
}
bool ft_udp_socket_leave_multicast_group(ft_udp_socket_t* sock, const ft_net_address_t* group) {
    return sock && group && sock->value.leave_multicast_group(group->value);
}
ft_status_t ft_udp_socket_recv(ft_udp_socket_t* sock, uint8_t* buf, size_t len, ft_net_address_t** out_sender, uint32_t* out_bytes) {
    if (!sock) return FT_STATUS_INVALID_ARGUMENT;
    try {
        fast_task::net::address sender;
        uint32_t n = sock->value.recv(std::span<uint8_t>(buf, len), sender);
        if (out_sender) *out_sender = new ft_net_address{std::move(sender)};
        if (out_bytes) *out_bytes = n;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_udp_socket_send(ft_udp_socket_t* sock, const uint8_t* buf, size_t len, const ft_net_address_t* to, uint32_t* out_bytes) {
    if (!sock || !to) return FT_STATUS_INVALID_ARGUMENT;
    try {
        uint32_t n = sock->value.send(std::span<const uint8_t>(buf, len), to->value);
        if (out_bytes) *out_bytes = n;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_udp_socket_close(ft_udp_socket_t* sock) {
    if (!sock) return FT_STATUS_INVALID_ARGUMENT;
    try { sock->value.close(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_net_address_t* ft_udp_socket_local_address(ft_udp_socket_t* sock) {
    if (!sock) return nullptr;
    try { return new ft_net_address{sock->value.local_address()}; } catch (...) { return nullptr; }
}
ft_status_t ft_udp_socket_enter_recv(ft_udp_socket_t* sock, const ft_task_t* task, ft_net_state_t* state, uint32_t* out_bytes, uint8_t* buf, size_t len, ft_net_address_t* sender_out, bool* out_ready) {
    if (!sock || !task || !state || !out_bytes || !sender_out) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = sock->value.enter_recv(task->value, *as_cpp_net(state), *out_bytes, std::span<uint8_t>(buf, len), sender_out->value);
        if (out_ready) *out_ready = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_udp_socket_enter_send(ft_udp_socket_t* sock, const ft_task_t* task, ft_net_state_t* state, uint32_t* out_bytes, const uint8_t* buf, size_t len, const ft_net_address_t* to, bool* out_ready) {
    if (!sock || !task || !state || !out_bytes || !to) return FT_STATUS_INVALID_ARGUMENT;
    try {
        bool r = sock->value.enter_send(task->value, *as_cpp_net(state), *out_bytes, std::span<const uint8_t>(buf, len), to->value);
        if (out_ready) *out_ready = r;
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}

ft_udp_peer_t* ft_udp_peer_connect(const ft_net_address_t* addr, const ft_udp_configuration_t* config, ft_status_t* out_status) {
    if (!addr) { if (out_status) *out_status = FT_STATUS_INVALID_ARGUMENT; return nullptr; }
    try {
        auto u = fast_task::net::udp_peer::connect(addr->value, to_cpp_udp_cfg(config));
        if (!u.has_value()) {
            if (out_status) *out_status = FT_STATUS_IO_ERROR;
            return nullptr;
        }
        if (out_status) *out_status = FT_STATUS_OK;
        return new ft_udp_peer{std::move(*u)};
    } catch (...) {
        ft_status_t st = translate_exception();
        if (out_status) *out_status = st;
        return nullptr;
    }
}
void ft_udp_peer_destroy(ft_udp_peer_t* peer) { delete peer; }
ft_status_t ft_udp_peer_recv(ft_udp_peer_t* peer, uint8_t* buf, size_t len, uint32_t* out_bytes) {
    if (!peer) return FT_STATUS_INVALID_ARGUMENT;
    try { uint32_t n = peer->value.recv(std::span<uint8_t>(buf, len)); if (out_bytes) *out_bytes = n; return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_udp_peer_send(ft_udp_peer_t* peer, const uint8_t* buf, size_t len, uint32_t* out_bytes) {
    if (!peer) return FT_STATUS_INVALID_ARGUMENT;
    try { uint32_t n = peer->value.send(std::span<const uint8_t>(buf, len)); if (out_bytes) *out_bytes = n; return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_udp_peer_close(ft_udp_peer_t* peer) {
    if (!peer) return FT_STATUS_INVALID_ARGUMENT;
    try { peer->value.close(); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_net_address_t* ft_udp_peer_local_address(ft_udp_peer_t* peer) {
    if (!peer) return nullptr;
    try { return new ft_net_address{peer->value.local_address()}; } catch (...) { return nullptr; }
}
ft_net_address_t* ft_udp_peer_remote_address(ft_udp_peer_t* peer) {
    if (!peer) return nullptr;
    try { return new ft_net_address{peer->value.remote_address()}; } catch (...) { return nullptr; }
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

/* Diagnostics / Debug */
ft_status_t ft_debug_save_program_state_dump(const char* path) {
    if (!path) return FT_STATUS_INVALID_ARGUMENT;
    try { fast_task::debug::save_program_state_dump(path); return FT_STATUS_OK; } catch (...) { return translate_exception(); }
}
ft_status_t ft_debug_count_live_tasks(size_t* out_count) {
    if (!out_count) return FT_STATUS_INVALID_ARGUMENT;
    try {
        auto vec = ::collect_task_objects();
        *out_count = vec.size();
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}
ft_status_t ft_debug_iterate_live_tasks(void (*cb)(uintptr_t task_id, int status, bool is_ended, void* user_data), void* user_data) {
    if (!cb) return FT_STATUS_INVALID_ARGUMENT;
    try {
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
        return FT_STATUS_OK;
    } catch (...) { return translate_exception(); }
}

} // extern "C"
