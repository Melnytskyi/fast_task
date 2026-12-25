// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_NET_WIN_COMMON
#define SRC_NET_WIN_COMMON

#ifdef _WIN32

#include "../net_address_internal.hpp"
#include "../net_shared_helpers.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <memory>
#include <span>
#include <stdexcept>
#include <thread>

#include <fast_task/internal/futex.hpp>
#include <fast_task/interrupt.hpp>
#include <fast_task/net.hpp>
#include <tasks/core/execution/worker.hpp>
#include <tasks/core/notify/driver.hpp>
#include <tasks/core/pool/router.hpp>
#include <tasks/core/runtime/allocators.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/io/io_reactor.hpp>
#include <tasks/io/win/win_io_cancel.hpp>
#include <tasks/io/win_io.hpp>

namespace fast_task::net {
    using native_waiter = io::detail::win_native_waiter;
    using io::detail::wait_native_io_win;

    extern ::LPFN_ACCEPTEX _AcceptEx;
    extern ::LPFN_GETACCEPTEXSOCKADDRS _GetAcceptExSockaddrs;
    extern ::LPFN_CONNECTEX _ConnectEx;
    extern ::LPFN_TRANSMITFILE _TransmitFile;
    extern ::LPFN_DISCONNECTEX _DisconnectEx;
    extern ::WSADATA wsaData;

    extern thread_local native_waiter* tl_sync_waiter;

    void init_win_fns(SOCKET sock);

    struct sync_waiter_scope : detail::sync_waiter_scope_impl<native_waiter> {
        explicit sync_waiter_scope(native_waiter* w) noexcept
            : detail::sync_waiter_scope_impl<native_waiter>(tl_sync_waiter, w) {}
    };

    template <class EnterFn>
    inline void wait_sync_net_op(EnterFn&& enter_fn) {
        detail::wait_sync_net_op_impl(
            tl_sync_waiter,
            [](native_waiter& w) { wait_native_io_win(w); },
            std::forward<EnterFn>(enter_fn)
        );
    }

    inline WSABUF* alloc_wsabufs(size_t count, size_t inline_cap, WSABUF* inline_buf, uint8_t& tier) {
        return detail::alloc_tier_array<WSABUF>(count, inline_cap, inline_buf, tier);
    }

    inline void free_wsabufs(WSABUF*& ptr, uint8_t& tier) noexcept {
        detail::free_tier_array<WSABUF>(ptr, tier);
    }

    struct FT_API_LOCAL native_state : public io::io_request {
        static constexpr uint8_t completed_done_bit = 1u;
        static constexpr uint8_t completed_waiter_bit = 2u;
        static constexpr uint8_t completed_armed_bit = 4u;

        task awaiting_task;
        int32_t* out_processed_bytes = nullptr;
        native_waiter* waiter = nullptr;
        int error = 0;
        void (*on_complete)(void*) = nullptr;
        SOCKET io_sock = INVALID_SOCKET;
        std::atomic<HANDLE> cancel_handle{INVALID_HANDLE_VALUE};
        std::atomic<uint8_t> cb_phase{0}; // 0=idle/armed, 1=callback_running, 2=dtor_cancelling, 3=done
        std::atomic<uint8_t> completed{0};
        std::atomic<bool> cancelled{false};

        explicit native_state(io::io_callback cb)
            : io::io_request(cb), waiter(tl_sync_waiter) {
        }

        static void release_completed_waiter_bit(void* addr, size_t, bool has_remaining) noexcept {
            auto& st = *reinterpret_cast<std::atomic<uint8_t>*>(addr);
            if (has_remaining)
                st.fetch_or(completed_waiter_bit, std::memory_order_release);
            else
                st.fetch_and(static_cast<uint8_t>(~completed_waiter_bit), std::memory_order_release);
        }

        static bool check_completed_done(void* addr, void*) noexcept {
            auto& st = *reinterpret_cast<std::atomic<uint8_t>*>(addr);
            uint8_t cur = st.load(std::memory_order_acquire);
            for (;;) {
                if ((cur & completed_done_bit) != 0)
                    return true;
                if ((cur & completed_waiter_bit) != 0)
                    return false;
                if (st.compare_exchange_weak(
                        cur,
                        static_cast<uint8_t>(cur | completed_waiter_bit),
                        std::memory_order_acq_rel,
                        std::memory_order_acquire
                    ))
                    return false;
            }
        }

        bool is_completed() const noexcept {
            return (completed.load(std::memory_order_acquire) & completed_done_bit) != 0;
        }

        void signal_completed() noexcept {
            const uint8_t prev = completed.fetch_or(completed_done_bit, std::memory_order_acq_rel);
            if ((prev & completed_waiter_bit) != 0)
                futex::wake_on_address(&completed, &release_completed_waiter_bit, SIZE_MAX);
        }

        void arm_cancel(HANDLE h) noexcept {
            io_sock = reinterpret_cast<SOCKET>(h);
            cb_phase.store(0, std::memory_order_release);
            cancel_handle.store(h, std::memory_order_release);
            completed.store(completed_armed_bit, std::memory_order_seq_cst);
        }

        void disarm_cancel_handle_only() noexcept {
            cancel_handle.store(INVALID_HANDLE_VALUE, std::memory_order_release);
        }

        void disarm_cancel() noexcept {
            cancel_handle.store(INVALID_HANDLE_VALUE, std::memory_order_release);
            signal_completed();
        }

        void cancel_and_wait() noexcept {
            const uint8_t st = completed.load(std::memory_order_acquire);
            if ((st & completed_done_bit) != 0 || (st & completed_armed_bit) == 0)
                return;

            cancelled.store(true, std::memory_order_release);

            uint8_t expected = 0;
            if (cb_phase.compare_exchange_strong(expected, 2, std::memory_order_acq_rel, std::memory_order_acquire)) {
                HANDLE ch = cancel_handle.load(std::memory_order_acquire);
                if (ch != INVALID_HANDLE_VALUE && !is_completed())
                    (void)::CancelIoEx(ch, &overlapped);
                cb_phase.store(0, std::memory_order_release);
            }

            io::detail::pump_cancel_drain_win(
                [this] { return is_completed(); },
                this,
                [this] {
                    futex::wait_on_address_until(
                        &completed,
                        &check_completed_done,
                        fast_task::clock::now() + std::chrono::milliseconds(1),
                        nullptr
                    );
                }
            );
        }

        ~native_state() {
            cancel_and_wait();
        }
    };

    void net_iocp_callback(void*, io::io_request* overlap, unsigned long dwBytesTransferred) noexcept;

    class FT_API_LOCAL tcp_socket::manager {
        SOCKET sock = INVALID_SOCKET;
        bool ops_inited = false;
        bool skip_iocp_on_success = false;

    public:
        static void* operator new(size_t size) {
            if (size <= small_64_allocator::block_size - sizeof(uint16_t))
                return alloc_pool_64();
            return ::operator new(size);
        }

        static void operator delete(void* p, size_t size) noexcept {
            if (!p)
                return;
            if (size <= small_64_allocator::block_size - sizeof(uint16_t))
                free_pool_64(p);
            else
                ::operator delete(p);
        }

        enum class connection_method : bool {
            connect,
            accept,
        };

        const connection_method method;

        manager(SOCKET s, connection_method m)
            : sock(s), method(m) {
            if (sock != INVALID_SOCKET) {
                init_win_fns(sock);
                HANDLE hSock = reinterpret_cast<HANDLE>(sock);
                io::register_handle(hSock, nullptr);
                if (io::iocp_skip_completion_on_sync_success())
                    skip_iocp_on_success = (::SetFileCompletionNotificationModes(hSock, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS | FILE_SKIP_SET_EVENT_ON_HANDLE) != FALSE);
            }
        }

        ~manager() {
            close_socket();
        }

        manager(const manager&) = delete;
        manager& operator=(const manager&) = delete;
        manager(manager&&) = delete;
        manager& operator=(manager&&) = delete;

        bool skips_iocp_on_success() const noexcept {
            return skip_iocp_on_success;
        }

        SOCKET get_socket() const noexcept {
            return sock;
        }

        void close_socket() noexcept {
            if (sock != INVALID_SOCKET) {
                HANDLE hSock = reinterpret_cast<HANDLE>(sock);
                ::CancelIoEx(hSock, nullptr);
                io::unregister_handle(hSock);
                closesocket(sock);
                sock = INVALID_SOCKET;
            }
        }

        SOCKET get_socket_for_ops() noexcept {
            if (ops_inited)
                return sock;
            if (sock != INVALID_SOCKET) {
                if (method == connection_method::connect)
                    if (auto res = setsockopt(sock, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, NULL, 0); res != NO_ERROR)
                        return INVALID_SOCKET;
            }
            ops_inited = true;
            return sock;
        }

        bool set_configuration(const tcp_configuration& config) {
            int cfg = !config.allow_ip4;

            if (setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == -1)
                return false;
            cfg = !config.enable_delay;
            if (setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == -1)
                return false;
            cfg = config.recv_timeout_ms;
            if (setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == -1)
                return false;
            cfg = config.send_timeout_ms;
            if (setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == -1)
                return false;
            cfg = config.enable_keep_alive;
            if (setsockopt(sock, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == -1)
                return false;
            if (config.enable_keep_alive) {
                cfg = static_cast<int>(std::max<uint32_t>(1, config.keep_alive_settings.idle_ms / 1000));
                if (setsockopt(sock, IPPROTO_TCP, TCP_KEEPIDLE, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == -1)
                    return false;
                cfg = static_cast<int>(std::max<uint32_t>(1, config.keep_alive_settings.interval_ms / 1000));
                if (setsockopt(sock, IPPROTO_TCP, TCP_KEEPINTVL, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == -1)
                    return false;
                cfg = config.keep_alive_settings.retry_count == 0 ? 3 : config.keep_alive_settings.retry_count;
                if (setsockopt(sock, IPPROTO_TCP, TCP_KEEPCNT, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == -1)
                    return false;
    #ifdef TCP_MAXRTMS
                cfg = static_cast<int>(config.keep_alive_settings.user_timeout_ms);
                if (setsockopt(sock, IPPROTO_TCP, TCP_MAXRTMS, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == -1)
                    return false;
    #else
                cfg = static_cast<int>(std::max<uint32_t>(1, config.keep_alive_settings.user_timeout_ms / 1000));
                if (setsockopt(sock, IPPROTO_TCP, TCP_MAXRT, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == -1)
                    return false;
    #endif
            }
            DWORD argp = 1;
            if (ioctlsocket(sock, FIONBIO, &argp) == SOCKET_ERROR)
                return false;

            return true;
        }
    };
}

#endif /* _WIN32 */

#endif /* SRC_NET_WIN_COMMON */
