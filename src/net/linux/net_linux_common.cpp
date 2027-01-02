// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include "net_linux_common.hpp"

#include <ares.h>
#include <tasks/util/macro.hpp>
#if defined(PLATFORM_LINUX)
    #include <sys/syscall.h>
#endif

namespace fast_task::net {
    std::atomic<bool> inited{false};
    static mutex net_init_mutex;
    thread_local native_waiter* tl_sync_waiter = nullptr;

    void wait_sync_net_op_erased(void* ctx, bool (*enter_fn)(void*, const task&)) {
        detail::wait_sync_net_op_impl(
            tl_sync_waiter,
            [](native_waiter& w) { wait_native_io(w); },
            [&](const task& t) { return enter_fn(ctx, t); }
        );
    }

    namespace {
        class ares_error_category_impl final : public std::error_category {
        public:
            const char* name() const noexcept override {
                return "c-ares";
            }

            std::string message(int ev) const override {
                const char* msg = ares_strerror(ev);
                return msg ? std::string(msg) : std::string("unknown c-ares error");
            }
        };

        const std::error_category& ares_error_category() noexcept {
            static const ares_error_category_impl cat;
            return cat;
        }
    } // namespace

    tcp_error opaque_network_state::get_error() const noexcept {
        if (!destruct)
            return tcp_error::none;
        const int err = (destruct == &detail::sync_net_state_noop_dtor)
                            ? std::launder(reinterpret_cast<const sync_net_header*>(data))->error
                            : std::launder(reinterpret_cast<const native_state*>(data))->error;
        if (err == 0)
            return tcp_error::none;
        if ((err & ARES_ERR_BIT) != 0)
            return tcp_error::undefined_error;
        switch (err) {
        case ECONNRESET:
            return tcp_error::remote_close;
        case ECONNABORTED:
        case ECANCELED:
        case ENETRESET:
            return tcp_error::local_close;
        case EAGAIN:
            return tcp_error::none;
        default:
            return tcp_error::undefined_error;
        }
    }

    std::error_code opaque_network_state::get_error_code() const noexcept {
        if (!destruct)
            return {};
        const int err = (destruct == &detail::sync_net_state_noop_dtor)
                            ? std::launder(reinterpret_cast<const sync_net_header*>(data))->error
                            : std::launder(reinterpret_cast<const native_state*>(data))->error;
        if (err == 0)
            return {};
        if ((err & ARES_ERR_BIT) != 0)
            return std::error_code(err & ~ARES_ERR_BIT, ares_error_category());
        return std::error_code(err, std::system_category());
    }

    namespace {
        // Under TSan, close_fd_sync() closes sockets via io_uring IORING_OP_CLOSE, which TSan
        // does not intercept. When the kernel reuses that FD number for an io_uring accept
        // completion and this callback closes the cancelled accepted FD via libc ::close(),
        // TSan reports a false-positive FD-reuse race against the prior socket() call (and
        // spawns symbolizer pipes that inflate count_open_fds()). Calling SYS_close bypasses
        // TSan's FD-table interceptor while keeping IORING_OP_CLOSE itself covered under TSan.
        void close_fd_untracked(int fd) noexcept {
#if defined(PLATFORM_LINUX)
    #if defined(__SANITIZE_THREAD__)
            (void)::syscall(SYS_close, fd);
    #elif defined(__has_feature)
        #if __has_feature(thread_sanitizer)
            (void)::syscall(SYS_close, fd);
        #else
            ::close(fd);
        #endif
    #else
            ::close(fd);
    #endif
#else
            ::close(fd);
#endif
        }

        template <bool RequireTaskForOutBytes>
        void net_iocp_callback(io::io_request* overlap, int32_t res, uint32_t) noexcept {
            interrupt_unsafe_region ir;
            auto* state = static_cast<native_state*>(overlap);
            if (state->cancelled_by_dtor.load(std::memory_order_acquire)) {
                if (state->is_accept() && res >= 0)
                    close_fd_untracked(res);
                state->awaiting_task = nullptr;
                auto* w = state->waiter;
                state->mark_completed();
                if (w)
                    w->notify();
                return;
            }
            state->error = res < 0 ? -res : 0;
            disarm_linux_net_deadline(*state);
            if constexpr (!RequireTaskForOutBytes) {
                if (state->out_processed_bytes)
                    *state->out_processed_bytes = res > -1 ? res : -1;
            }
            if (state->on_complete) {
                try {
                    state->on_complete(static_cast<void*>(state));
                } catch (...) {
                    state->error = ENOMEM;
                    res = -ENOMEM;
                    if constexpr (!RequireTaskForOutBytes) {
                        if (state->out_processed_bytes)
                            *state->out_processed_bytes = -1;
                    }
                }
            }
            task to_wake = std::move(state->awaiting_task);
            auto* w = state->waiter;
            if constexpr (RequireTaskForOutBytes) {
                if ((to_wake || w) && state->out_processed_bytes)
                    *state->out_processed_bytes = res > -1 ? res : -1;
            }
            state->mark_completed();
            if (to_wake) {
                try {
                    transfer_task(std::move(to_wake));
                } catch (...) {
                }
            } else if (w) {
                w->notify();
            }
        }
    }

    io::io_callback socket_completion_mgr() noexcept {
        return &net_iocp_callback<true>;
    }

    io::io_callback common_net_completion_mgr() noexcept {
        return &net_iocp_callback<false>;
    }

    namespace detail {
        static volatile uint8_t g_sync_net_state_tag = 0;

        FT_API_LOCAL void sync_net_state_noop_dtor(void*) noexcept {
            (void)g_sync_net_state_tag;
        }

        bool net_state_timed_out(const opaque_network_state& state) noexcept {
            if (!state.destruct || state.destruct == &sync_net_state_noop_dtor)
                return false;
            return std::launder(reinterpret_cast<const native_state*>(state.data))->awaiter_timed_out;
        }
    }

    uint8_t init_networking() {
        if (!inited.load(std::memory_order_acquire)) {
            std::lock_guard lock(net_init_mutex);
            if (!inited.load(std::memory_order_relaxed)) {
                ares_library_init(ARES_LIB_INIT_ALL);
                inited.store(true, std::memory_order_release);
            }
        }
        return 0;
    }

    void deinit_networking() {
        if (inited.load(std::memory_order_acquire)) {
            std::lock_guard lock(net_init_mutex);
            if (inited.load(std::memory_order_relaxed)) {
                ares_library_cleanup();
                inited.store(false, std::memory_order_release);
            }
        }
    }
}

#endif /* !_WIN32 */
