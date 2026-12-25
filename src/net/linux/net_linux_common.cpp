// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include "net_linux_common.hpp"

#include <ares.h>

namespace fast_task::net {
    std::atomic<bool> inited{false};
    static mutex net_init_mutex;
    thread_local native_waiter* tl_sync_waiter = nullptr;

    void wait_sync_net_op_erased(void* ctx, bool (*enter_fn)(void*, const task&)) {
        wait_sync_net_op([&](const task& t) {
            return enter_fn(ctx, t);
        });
    }

    void sync_net_noop_destruct(void*) noexcept {}

    tcp_error opaque_network_state::get_error() const noexcept {
        if (!destruct)
            return tcp_error::none;
        const int err = (destruct == &sync_net_noop_destruct)
                            ? reinterpret_cast<const sync_net_header*>(data)->error
                            : reinterpret_cast<const native_state*>(this)->error;
        if (err == 0)
            return tcp_error::none;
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
        const int err = (destruct == &sync_net_noop_destruct)
                            ? reinterpret_cast<const sync_net_header*>(data)->error
                            : reinterpret_cast<const native_state*>(this)->error;
        return std::error_code(err, std::system_category());
    }

    namespace {
        template <bool RequireTaskForOutBytes>
        void net_iocp_callback(io::io_request* overlap, int32_t res, uint32_t) noexcept {
            interrupt_unsafe_region ir;
            auto* state = static_cast<native_state*>(overlap);
            if (state->cancelled_by_dtor.load(std::memory_order_acquire)) {
                if (state->is_accept() && res >= 0)
                    ::close(res);
                state->awaiting_task = nullptr;
                auto* w = state->waiter;
                state->mark_completed();
                if (w)
                    w->notify();
                return;
            }
            state->error = res < 0 ? -res : 0;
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
