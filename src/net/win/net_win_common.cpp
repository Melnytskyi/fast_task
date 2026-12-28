// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifdef _WIN32

#include "net_win_common.hpp"

#include <mutex>

namespace fast_task::net {
    std::atomic<bool> inited{false};
    static std::mutex net_init_mutex;
    thread_local native_waiter* tl_sync_waiter = nullptr;

    ::LPFN_ACCEPTEX _AcceptEx = nullptr;
    ::LPFN_GETACCEPTEXSOCKADDRS _GetAcceptExSockaddrs = nullptr;
    ::LPFN_CONNECTEX _ConnectEx = nullptr;
    ::LPFN_TRANSMITFILE _TransmitFile = nullptr;
    ::LPFN_DISCONNECTEX _DisconnectEx = nullptr;
    ::WSADATA wsaData{};

    void wait_sync_net_op_erased(void* ctx, bool (*enter_fn)(void*, const task&)) {
        detail::wait_sync_net_op_impl(
            tl_sync_waiter,
            [](native_waiter& w) { wait_native_io_win(w); },
            [&](const task& t) { return enter_fn(ctx, t); }
        );
    }

    void init_win_fns(SOCKET sock) {
        static std::once_flag win_fns_flag;
        std::call_once(win_fns_flag, [sock] {
            ::GUID GuidAcceptEx = WSAID_ACCEPTEX;
            ::GUID GuidGetAcceptExSockaddrs = WSAID_GETACCEPTEXSOCKADDRS;
            ::GUID GuidConnectEx = WSAID_CONNECTEX;
            ::GUID GuidTransmitFile = WSAID_TRANSMITFILE;
            ::GUID GuidDisconnectEx = WSAID_DISCONNECTEX;
            ::DWORD dwBytes = 0;

            if (SOCKET_ERROR == ::WSAIoctl(sock, SIO_GET_EXTENSION_FUNCTION_POINTER, &GuidAcceptEx, sizeof(GuidAcceptEx), &_AcceptEx, sizeof(_AcceptEx), &dwBytes, NULL, NULL))
                throw std::runtime_error("WSAIoctl failed get AcceptEx");
            if (SOCKET_ERROR == ::WSAIoctl(sock, SIO_GET_EXTENSION_FUNCTION_POINTER, &GuidGetAcceptExSockaddrs, sizeof(GuidGetAcceptExSockaddrs), &_GetAcceptExSockaddrs, sizeof(_GetAcceptExSockaddrs), &dwBytes, NULL, NULL))
                throw std::runtime_error("WSAIoctl failed get GetAcceptExSockaddrs");
            if (SOCKET_ERROR == ::WSAIoctl(sock, SIO_GET_EXTENSION_FUNCTION_POINTER, &GuidConnectEx, sizeof(GuidConnectEx), &_ConnectEx, sizeof(_ConnectEx), &dwBytes, NULL, NULL))
                throw std::runtime_error("WSAIoctl failed get ConnectEx");
            if (SOCKET_ERROR == ::WSAIoctl(sock, SIO_GET_EXTENSION_FUNCTION_POINTER, &GuidTransmitFile, sizeof(GuidTransmitFile), &_TransmitFile, sizeof(_TransmitFile), &dwBytes, NULL, NULL))
                throw std::runtime_error("WSAIoctl failed get TransmitFile");
            if (SOCKET_ERROR == ::WSAIoctl(sock, SIO_GET_EXTENSION_FUNCTION_POINTER, &GuidDisconnectEx, sizeof(GuidDisconnectEx), &_DisconnectEx, sizeof(_DisconnectEx), &dwBytes, NULL, NULL))
                throw std::runtime_error("WSAIoctl failed get DisconnectEx");
        });
    }

    tcp_error opaque_network_state::get_error() const noexcept {
        if (state_kind == 0)
            return tcp_error::none;
        const auto& state = *std::launder(reinterpret_cast<const native_state*>(data));
        if (state.error == 0 || state.error == WSA_IO_PENDING || state.error == ERROR_IO_PENDING || state.error == WSAEWOULDBLOCK)
            return tcp_error::none;
        switch (state.error) {
        case WSAECONNRESET:
            return tcp_error::remote_close;
        case WSAECONNABORTED:
        case WSA_OPERATION_ABORTED:
        case ERROR_OPERATION_ABORTED:
        case WSAECANCELLED:
        case WSAENETRESET:
            return tcp_error::local_close;
        default:
            return tcp_error::undefined_error;
        }
    }

    std::error_code opaque_network_state::get_error_code() const noexcept {
        if (state_kind == 0)
            return {};
        const auto& state = *std::launder(reinterpret_cast<const native_state*>(data));
        if (state.error == 0 || state.error == WSA_IO_PENDING || state.error == ERROR_IO_PENDING || state.error == WSAEWOULDBLOCK)
            return {};
        return std::error_code(state.error, std::system_category());
    }

    void net_iocp_callback([[maybe_unused]] void*, io::io_request* overlap, unsigned long dwBytesTransferred) noexcept {
        auto* state = static_cast<native_state*>(overlap);
        uint8_t expected = 0;
        while (!state->cb_phase.compare_exchange_weak(expected, 1, std::memory_order_acq_rel, std::memory_order_acquire)) {
            if (expected == 2) {
                expected = 0;
                std::this_thread::yield();
                continue;
            }
            return;
        }
        interrupt_unsafe_region ir;
        state->disarm_cancel_handle_only();
        if (state->cancelled.load(std::memory_order_acquire)) {
            state->error = WSA_OPERATION_ABORTED;
            if (state->out_processed_bytes)
                *state->out_processed_bytes = -1;
            task dropped_task = std::move(state->awaiting_task);
            native_waiter* to_notify = state->waiter;
            if (to_notify)
                to_notify->notify();
            state->cb_phase.store(3, std::memory_order_release);
            state->signal_completed();
            (void)dropped_task;
            return;
        }
        if (static_cast<ULONG_PTR>(state->overlapped.Internal) == 0) {
            state->error = 0;
        } else if (state->io_sock != INVALID_SOCKET) {
            DWORD dwFlags = 0;
            DWORD cbTransfer = 0;
            if (!::WSAGetOverlappedResult(state->io_sock, &state->overlapped, &cbTransfer, FALSE, &dwFlags))
                state->error = ::WSAGetLastError();
            else
                state->error = 0;
        } else {
            state->error = WSA_OPERATION_ABORTED;
        }
        disarm_win_net_deadline(*state);

        if (state->out_processed_bytes) {
            if (state->error)
                *state->out_processed_bytes = -1;
            else
                *state->out_processed_bytes = static_cast<int32_t>(dwBytesTransferred);
        }
        if (state->on_complete) {
            try {
                state->on_complete(static_cast<void*>(state));
            } catch (...) {
                state->error = WSAENOBUFS;
                if (state->out_processed_bytes)
                    *state->out_processed_bytes = -1;
            }
        }
        task to_wake = std::move(state->awaiting_task);
        native_waiter* to_notify = state->waiter;
        state->cb_phase.store(3, std::memory_order_release);
        state->signal_completed();
        if (to_notify)
            to_notify->notify();
        if (to_wake) {
            try {
                transfer_task(std::move(to_wake));
            } catch (...) {
            }
        }
    }

    namespace detail {
        void set_next_net_deadline(fast_task::time_point tp) noexcept {
            fast_task::set_next_io_deadline(tp);
        }

        void clear_next_net_deadline() noexcept {
            fast_task::clear_next_io_deadline();
        }

        bool net_state_timed_out(const opaque_network_state& state) noexcept {
            if (state.state_kind != 1)
                return false;
            return std::launder(reinterpret_cast<const native_state*>(state.data))->awaiter_timed_out;
        }
    }

    uint8_t init_networking() {
        if (!inited.load(std::memory_order_acquire)) {
            std::lock_guard lock(net_init_mutex);
            if (!inited.load(std::memory_order_relaxed)) {
                if (WSAStartup(MAKEWORD(2, 2), &wsaData)) {
                    auto err = WSAGetLastError();
                    switch (err) {
                    case WSASYSNOTREADY:
                        return 1;
                    case WSAVERNOTSUPPORTED:
                        return 2;
                    case WSAEPROCLIM:
                        return 4;
                    case WSAEFAULT:
                        return 5;
                    default:
                        return 0xFF;
                    }
                }
                inited.store(true, std::memory_order_release);
            }
        }
        return 0;
    }

    void deinit_networking() {
        if (inited.load(std::memory_order_acquire)) {
            std::lock_guard lock(net_init_mutex);
            if (inited.load(std::memory_order_relaxed)) {
                WSACleanup();
                inited.store(false, std::memory_order_release);
            }
        }
    }
}

#endif /* _WIN32 */
