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

#include <fast_task/futex.hpp>
#include <fast_task/interrupt.hpp>
#include <fast_task/net.hpp>
#include <tasks/core/execution/worker.hpp>
#include <tasks/core/notify/driver.hpp>
#include <tasks/core/notify/io_deadline.hpp>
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

    struct FT_API_LOCAL unique_socket {
        SOCKET sock = INVALID_SOCKET;

        unique_socket() noexcept = default;
        explicit unique_socket(SOCKET s) noexcept : sock(s) {}
        ~unique_socket() noexcept {
            if (sock != INVALID_SOCKET)
                ::closesocket(sock);
        }

        unique_socket(const unique_socket&) = delete;
        unique_socket& operator=(const unique_socket&) = delete;

        unique_socket(unique_socket&& o) noexcept : sock(o.sock) {
            o.sock = INVALID_SOCKET;
        }

        unique_socket& operator=(unique_socket&& o) noexcept {
            if (this != &o) {
                if (sock != INVALID_SOCKET)
                    ::closesocket(sock);
                sock = o.sock;
                o.sock = INVALID_SOCKET;
            }
            return *this;
        }

        SOCKET get() const noexcept {
            return sock;
        }

        SOCKET release() noexcept {
            SOCKET s = sock;
            sock = INVALID_SOCKET;
            return s;
        }

        explicit operator bool() const noexcept {
            return sock != INVALID_SOCKET;
        }
    };

    inline bool copy_sockaddr(const address& addr, sockaddr_storage& storage, int& out_len) noexcept {
        std::memset(&storage, 0, sizeof(storage));
        const size_t sz = addr.data_size();
        if (sz == 0 || sz > sizeof(storage) || !addr.get_data()) {
            out_len = 0;
            return false;
        }
        std::memcpy(&storage, addr.get_data(), sz);
        out_len = static_cast<int>(sz);
        return true;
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
        bool deadline_is_awaiter = false;
        bool awaiter_timed_out = false;
        fast_task::io_deadline_node* deadline = nullptr;

        explicit native_state(io::io_callback cb)
            : io::io_request(cb), waiter(tl_sync_waiter) {
        }

        static futex::check_result check_completed_done(void* addr, void*) noexcept {
            auto& st = *reinterpret_cast<std::atomic<uint8_t>*>(addr);
            uint8_t cur = st.load(std::memory_order_acquire);
            for (;;) {
                if ((cur & completed_done_bit) != 0)
                    return futex::check_result::ready;
                if ((cur & completed_waiter_bit) != 0)
                    return futex::check_result::park;
                if (st.compare_exchange_weak(
                        cur,
                        static_cast<uint8_t>(cur | completed_waiter_bit),
                        std::memory_order_acq_rel,
                        std::memory_order_acquire
                    ))
                    return futex::check_result::park;
            }
        }

        bool is_completed() const noexcept {
            return (completed.load(std::memory_order_acquire) & completed_done_bit) != 0;
        }

        void signal_completed() noexcept {
            uint8_t cur = completed.load(std::memory_order_relaxed);
            for (;;) {
                const uint8_t next = static_cast<uint8_t>((cur | completed_done_bit) & ~completed_waiter_bit);
                if (completed.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_relaxed))
                    break;
            }
            if ((cur & completed_waiter_bit) != 0)
                futex::wake_on_address(&completed, SIZE_MAX);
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
            fast_task::io_deadline_node::disarm(deadline);
        }
    };

    void net_iocp_callback(void*, io::io_request* overlap, unsigned long dwBytesTransferred) noexcept;

    inline void cancel_win_socket_op(void* raw) noexcept {
        auto* ns = static_cast<native_state*>(raw);
        if (!ns || ns->is_completed())
            return;
        HANDLE ch = ns->cancel_handle.load(std::memory_order_acquire);
        if (ch != INVALID_HANDLE_VALUE && !ns->is_completed())
            (void)::CancelIoEx(ch, &ns->overlapped);
    }

    inline bool arm_win_net_deadline(native_state& ns, fast_task::time_point awaiter_dl, uint32_t timeout_ms = 0) noexcept {
        fast_task::time_point effective_dl = awaiter_dl;
        bool is_awaiter = (awaiter_dl != fast_task::time_point::max());
        if (timeout_ms > 0) {
            const auto cfg_dl = fast_task::deadline_after(std::chrono::milliseconds(timeout_ms));
            if (cfg_dl < effective_dl) {
                effective_dl = cfg_dl;
                is_awaiter = false;
            }
        }
        if (effective_dl == fast_task::time_point::max())
            return true;
        ns.deadline_is_awaiter = is_awaiter;
        ns.deadline = fast_task::io_deadline_node::arm_at(effective_dl, &ns, &cancel_win_socket_op);
        if (ns.deadline == fast_task::io_deadline_node::already_expired_sentinel()) {
            ns.deadline = nullptr;
            if (is_awaiter)
                ns.awaiter_timed_out = true;
            ns.error = is_awaiter ? WSA_OPERATION_ABORTED : WSAETIMEDOUT;
            return false;
        }
        return true;
    }

    template <class StartFn, class SyncOkFn, class FailFn>
    inline bool submit_win_sock_op(
        native_state& ns,
        SOCKET sock,
        bool skip_iocp,
        fast_task::time_point awaiter_dl,
        uint32_t timeout_ms,
        const task& t,
        StartFn&& start_fn,
        SyncOkFn&& on_sync_ok,
        FailFn&& on_fail
    ) {
        if (!arm_win_net_deadline(ns, awaiter_dl, timeout_ms)) {
            on_fail(ns.error);
            return true;
        }
        ns.awaiting_task = t;
        ns.error = WSA_IO_PENDING;
        ns.arm_cancel(reinterpret_cast<HANDLE>(sock));
        io::on_win_op_started();
        if (start_fn()) {
            if (!skip_iocp)
                return false;
            ns.disarm_cancel();
            fast_task::io_deadline_node::disarm(ns.deadline);
            io::on_win_op_finished();
            ns.error = 0;
            on_sync_ok();
            return true;
        }
        const int err = ::WSAGetLastError();
        if (err == WSA_IO_PENDING || err == ERROR_IO_PENDING)
            return false;
        ns.disarm_cancel();
        fast_task::io_deadline_node::disarm(ns.deadline);
        io::on_win_op_finished();
        ns.error = err;
        ns.awaiting_task.reset();
        on_fail(err);
        return true;
    }

    inline void disarm_win_net_deadline(native_state& ns) noexcept {
        if (!ns.deadline)
            return;
        const bool fired = fast_task::io_deadline_node::disarm(ns.deadline);
        if (fired && (ns.error == WSA_OPERATION_ABORTED || ns.error == ERROR_OPERATION_ABORTED || ns.error == WSAECANCELLED || ns.error == WSAETIMEDOUT)) {
            if (ns.deadline_is_awaiter)
                ns.awaiter_timed_out = true;
            else
                ns.error = WSAETIMEDOUT;
        }
    }

    inline bool configure_win_tcp_socket_options(SOCKET sock, const tcp_configuration& config, uint32_t* recv_timeout_out = nullptr, uint32_t* send_timeout_out = nullptr) {
        if (sock == INVALID_SOCKET)
            return false;
        int cfg = !config.allow_ip4;
        if (setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == SOCKET_ERROR)
            return false;
        cfg = config.disable_delay ? 1 : 0;
        if (setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == SOCKET_ERROR)
            return false;
        if (recv_timeout_out)
            *recv_timeout_out = config.recv_timeout_ms;
        if (send_timeout_out)
            *send_timeout_out = config.send_timeout_ms;
        cfg = static_cast<int>(config.recv_timeout_ms);
        if (setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == SOCKET_ERROR)
            return false;
        cfg = static_cast<int>(config.send_timeout_ms);
        if (setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == SOCKET_ERROR)
            return false;
        if (config.buffer_size > 0) {
            cfg = static_cast<int>(config.buffer_size);
            if (setsockopt(sock, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == SOCKET_ERROR ||
                setsockopt(sock, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == SOCKET_ERROR)
                return false;
        }
        cfg = config.enable_keep_alive;
        if (setsockopt(sock, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == SOCKET_ERROR)
            return false;
        if (config.enable_keep_alive) {
            cfg = static_cast<int>(std::max<uint32_t>(1, config.keep_alive_settings.idle_ms / 1000));
            if (setsockopt(sock, IPPROTO_TCP, TCP_KEEPIDLE, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == SOCKET_ERROR)
                return false;
            cfg = static_cast<int>(std::max<uint32_t>(1, config.keep_alive_settings.interval_ms / 1000));
            if (setsockopt(sock, IPPROTO_TCP, TCP_KEEPINTVL, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == SOCKET_ERROR)
                return false;
            cfg = config.keep_alive_settings.retry_count == 0 ? 3 : config.keep_alive_settings.retry_count;
            if (setsockopt(sock, IPPROTO_TCP, TCP_KEEPCNT, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == SOCKET_ERROR)
                return false;
    #ifdef TCP_MAXRTMS
            cfg = static_cast<int>(config.keep_alive_settings.user_timeout_ms);
            if (setsockopt(sock, IPPROTO_TCP, TCP_MAXRTMS, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == SOCKET_ERROR)
                return false;
    #else
            cfg = static_cast<int>(std::max<uint32_t>(1, config.keep_alive_settings.user_timeout_ms / 1000));
            if (setsockopt(sock, IPPROTO_TCP, TCP_MAXRT, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == SOCKET_ERROR)
                return false;
    #endif
        }
        DWORD argp = 1;
        return ioctlsocket(sock, FIONBIO, &argp) != SOCKET_ERROR;
    }

    class FT_API_LOCAL tcp_socket::manager : public detail::small_64_pooled {
        SOCKET sock = INVALID_SOCKET;
        uint64_t iocp_epoch = 0;
        uint32_t recv_timeout_ms_ = 0;
        uint32_t send_timeout_ms_ = 0;
        bool ops_inited = false;
        bool skip_iocp_on_success = false;

    public:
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
                if (io::ensure_handle_registered(hSock, nullptr, iocp_epoch) && io::iocp_skip_completion_on_sync_success())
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

        bool ensure_registered() noexcept {
            if (sock == INVALID_SOCKET)
                return false;
            return io::ensure_handle_registered(reinterpret_cast<HANDLE>(sock), nullptr, iocp_epoch);
        }

        uint32_t recv_timeout_ms() const noexcept {
            return recv_timeout_ms_;
        }

        uint32_t send_timeout_ms() const noexcept {
            return send_timeout_ms_;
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
                iocp_epoch = 0;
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
            return configure_win_tcp_socket_options(sock, config, &recv_timeout_ms_, &send_timeout_ms_);
        }
    };
}

#endif /* _WIN32 */

#endif /* SRC_NET_WIN_COMMON */
