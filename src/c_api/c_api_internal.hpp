// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_SRC_C_API_INTERNAL
#define FAST_TASK_SRC_C_API_INTERNAL

#include <fast_task/allocator.hpp>
#include <fast_task/c_api.h>
#include <fast_task/clock.hpp>
#include <fast_task/debug.hpp>
#include <fast_task/exceptions.hpp>
#include <fast_task/file.hpp>
#include <fast_task/futex.hpp>
#include <fast_task/interrupt.hpp>
#include <fast_task/logging.hpp>
#include <fast_task/native.hpp>
#include <fast_task/net.hpp>
#include <fast_task/task.hpp>
#include <tasks/core/task_object.hpp>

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

#define FT_TCP_CONFIG_SCALAR_FIELDS(X) \
    X(recv_timeout_ms) \
    X(send_timeout_ms) \
    X(buffer_size) \
    X(connection_timeout_ms) \
    X(use_fast_open) \
    X(allow_ip4) \
    X(disable_delay) \
    X(enable_timestamps) \
    X(enable_keep_alive)

#define FT_UDP_CONFIG_FIELDS(X) \
    X(recv_timeout_ms) \
    X(send_timeout_ms) \
    X(recv_buffer_size) \
    X(send_buffer_size) \
    X(allow_ip4) \
    X(enable_broadcast) \
    X(reuse_address) \
    X(reuse_port) \
    X(dont_fragment) \
    X(multicast_loopback) \
    X(multicast_ttl)

namespace fast_task::c_api_detail {
    FT_API_LOCAL ft_status_t translate_exception() noexcept;
}

template <class Fn>
inline ft_status_t ft_try_status(Fn&& fn) noexcept {
    try {
        fn();
        return FT_STATUS_OK;
    } catch (...) {
        return fast_task::c_api_detail::translate_exception();
    }
}

template <class Fn>
inline auto ft_try_create(ft_status_t* out_status, Fn&& fn) noexcept -> decltype(fn()) {
    try {
        auto* ptr = fn();
        if (out_status)
            *out_status = ptr ? FT_STATUS_OK : FT_STATUS_IO_ERROR;
        return ptr;
    } catch (...) {
        ft_status_t st = fast_task::c_api_detail::translate_exception();
        if (out_status)
            *out_status = st;
        return nullptr;
    }
}

#define FT_TRY_STATUS(...)                                                       \
    return ft_try_status([&]() { __VA_ARGS__; })


struct ft_task {
    fast_task::task value;
};

struct FT_API_LOCAL c_worker_hook_state {
    void (*thread_initializer)(void (*)(void*), void*, void*) = nullptr;
    void (*worker_body)(ft_worker_context_t*, void*) = nullptr;
    void* user_state = nullptr;
};

struct ft_worker_pool {
    bool owns_pool = false;
    bool heap_wrapper = false;
    fast_task::scheduler::worker_pool* ptr = nullptr;
    std::unique_ptr<c_worker_hook_state> hook_state;

    ~ft_worker_pool() {
        if (owns_pool && ptr)
            delete ptr;
    }
};

struct ft_worker_context {
    std::optional<fast_task::scheduler::worker_context> owned;
    fast_task::scheduler::worker_context* ptr = nullptr;

    explicit ft_worker_context(fast_task::scheduler::worker_context_options opts)
        : owned(std::in_place, opts), ptr(&*owned) {}

    explicit ft_worker_context(fast_task::scheduler::worker_context* borrowed) noexcept
        : ptr(borrowed) {}

    fast_task::scheduler::worker_context& ref() noexcept {
        return *ptr;
    }

    const fast_task::scheduler::worker_context& ref() const noexcept {
        return *ptr;
    }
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

namespace fast_task::c_api_detail {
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

using fast_task::c_api_detail::c_owned_ptr;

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


namespace fast_task::c_api_detail {
    static_assert(sizeof(ft_enter_state_t) == sizeof(fast_task::enter_state), "ft_enter_state_t size mismatch");
    static_assert(alignof(ft_enter_state_t) == alignof(fast_task::enter_state), "ft_enter_state_t align mismatch");
    static_assert(offsetof(ft_enter_state_t, data) == offsetof(fast_task::enter_state, data), "ft_enter_state_t data offset mismatch");
    static_assert(offsetof(ft_enter_state_t, destruct) == offsetof(fast_task::enter_state, destruct), "ft_enter_state_t destruct offset mismatch");

    static_assert(sizeof(ft_net_state_t) == sizeof(fast_task::net::opaque_network_state), "ft_net_state_t size mismatch");
    static_assert(alignof(ft_net_state_t) == alignof(fast_task::net::opaque_network_state), "ft_net_state_t align mismatch");
    static_assert(offsetof(ft_net_state_t, data) == offsetof(fast_task::net::opaque_network_state, data), "ft_net_state_t data offset mismatch");
    static_assert(offsetof(ft_net_state_t, destruct) == offsetof(fast_task::net::opaque_network_state, destruct), "ft_net_state_t destruct offset mismatch");

    FT_API_LOCAL void set_last_error(const char* msg) noexcept;
    FT_API_LOCAL const char* last_error_cstr() noexcept;

    FT_API_LOCAL ft_status_t translate_exception() noexcept;

    inline fast_task::time_point ns_to_tp(ft_time_point_ns ns) noexcept {
        static_assert(std::ratio_equal_v<fast_task::clock::period, std::nano>, "fast_task::clock must use nanosecond period");
        static_assert(sizeof(fast_task::time_point) == sizeof(int64_t), "fast_task::time_point must be 64-bit");
        if (ns == FT_NO_DEADLINE)
            return fast_task::time_point::min();
        if (ns == FT_TIME_POINT_MAX)
            return fast_task::time_point::max();
        return fast_task::time_point(std::chrono::duration_cast<fast_task::duration>(std::chrono::nanoseconds(ns)));
    }

    inline ft_time_point_ns tp_to_ns(fast_task::time_point tp) noexcept {
        if (tp == fast_task::time_point::min())
            return FT_NO_DEADLINE;
        if (tp == fast_task::time_point::max())
            return FT_TIME_POINT_MAX;
        return std::chrono::duration_cast<std::chrono::nanoseconds>(tp.time_since_epoch()).count();
    }

    inline fast_task::enter_state* as_cpp_enter(ft_enter_state_t* s) noexcept {
        return std::launder(reinterpret_cast<fast_task::enter_state*>(s));
    }

    inline fast_task::net::opaque_network_state* as_cpp_net(ft_net_state_t* s) noexcept {
        return std::launder(reinterpret_cast<fast_task::net::opaque_network_state*>(s));
    }

    inline const fast_task::net::opaque_network_state* as_cpp_net(const ft_net_state_t* s) noexcept {
        return std::launder(reinterpret_cast<const fast_task::net::opaque_network_state*>(s));
    }

    inline fast_task::task_priority to_cpp_prio(ft_task_priority_t p) noexcept {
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

    // Single source of truth for scalar worker_pool_options fields shared between
    // to_cpp_pool_opts() and ft_worker_pool_options_init() (P-19).
#define FT_POOL_OPTION_SCALAR_FIELDS(X) \
    X(min_workers, 1) \
    X(max_workers, UINT16_MAX) \
    X(initial_workers, 0) \
    X(start_with_worker_per_core, true) \
    X(fixed_workers, false) \
    X(enable_counters, true) \
    X(allow_driver_polling, true) \
    X(abort_tasks_on_shutdown, false) \
    X(allow_dormant_sharing, false) \
    X(inherit_pool_on_spawn, false) \
    X(allow_implicit_start, false) \
    X(prevent_thread_naming, false)

    FT_API_LOCAL void c_worker_initializer_thunk(void (*back_cb)(void*), void* cb_data, void* raw_state);
    FT_API_LOCAL void c_worker_body_thunk(fast_task::scheduler::worker_context& ctx, void* raw_state);
    FT_API_LOCAL fast_task::scheduler::worker_pool_options to_cpp_pool_opts(const ft_worker_pool_options_t* o, std::unique_ptr<c_worker_hook_state>& out_hook_state);
    FT_API_LOCAL ft_worker_pool_stats_t from_cpp_stats(const fast_task::scheduler::worker_pool_stats& s) noexcept;

    inline fast_task::net::tcp_configuration to_cpp_tcp_cfg(const ft_tcp_configuration_t* c) noexcept {
        fast_task::net::tcp_configuration res{};
        if (!c)
            return res;
#define FT_COPY_TCP(field) res.field = c->field;
        FT_TCP_CONFIG_SCALAR_FIELDS(FT_COPY_TCP)
#undef FT_COPY_TCP
        res.keep_alive_settings.idle_ms = c->keep_alive_idle_ms;
        res.keep_alive_settings.interval_ms = c->keep_alive_interval_ms;
        res.keep_alive_settings.retry_count = c->keep_alive_retry_count;
        res.keep_alive_settings.user_timeout_ms = c->keep_alive_user_timeout_ms;
        return res;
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

    inline fast_task::net::udp_configuration to_cpp_udp_cfg(const ft_udp_configuration_t* c) noexcept {
        fast_task::net::udp_configuration res{};
        if (!c)
            return res;
#define FT_COPY_UDP(field) res.field = c->field;
        FT_UDP_CONFIG_FIELDS(FT_COPY_UDP)
#undef FT_COPY_UDP
        return res;
    }

}

#endif /* FAST_TASK_SRC_C_API_INTERNAL */
