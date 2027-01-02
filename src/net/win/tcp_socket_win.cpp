// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifdef _WIN32

#include "net_win_common.hpp"

namespace fast_task::net {
    tcp_socket::tcp_socket() = default;
    tcp_socket::tcp_socket(tcp_socket&&) noexcept = default;
    tcp_socket& tcp_socket::operator=(tcp_socket&&) noexcept = default;
    tcp_socket::~tcp_socket() = default;

    template <class HandlePtr>
    static bool enter_close_impl(const HandlePtr& handle, const task& t, native_waiter* waiter, opaque_network_state& state, fast_task::time_point dl = fast_task::time_point::max()) {
        if (!handle || handle->get_socket() == INVALID_SOCKET)
            return true;
        if (!handle->ensure_registered()) {
            handle->close_socket();
            state.use<native_state>(nullptr)->error = WSAEOPNOTSUPP;
            return true;
        }

        auto& ns = *state.use<native_state>(&net_iocp_callback);
        ns.waiter = waiter;
        return submit_win_sock_op(
            ns,
            handle->get_socket(),
            handle->skips_iocp_on_success(),
            dl,
            0,
            t,
            [&] { return _DisconnectEx(handle->get_socket(), &ns.overlapped, 0, 0) == TRUE; },
            [&] { handle->close_socket(); },
            [&](int) { handle->close_socket(); }
        );
    }

    void tcp_socket::close() {
        opaque_network_state state;

        auto* loc = get_loc();
        if (loc && loc->is_task_thread) {
            if (!enter_close_impl(handle, loc->curr_task, nullptr, state)) {
                swapCtx();
            }
        } else {
            native_waiter w;
            if (!enter_close_impl(handle, {}, &w, state)) {
                wait_native_io_win(w);
            }
        }
        if (handle)
            handle->close_socket();
    }

    void tcp_socket::set_configuration(const tcp_configuration& config) {
        if (handle)
            handle->set_configuration(config);
    }

    uint32_t tcp_socket::available_bytes() const noexcept {
        const SOCKET sock = handle ? handle->get_socket() : INVALID_SOCKET;
        if (sock == INVALID_SOCKET)
            return 0;
        u_long bytes = 0;
        if (ioctlsocket(sock, FIONREAD, &bytes) == SOCKET_ERROR)
            return 0;
        return bytes;
    }

    bool tcp_socket::is_open() const noexcept {
        return handle && handle->get_socket() != INVALID_SOCKET;
    }

    address tcp_socket::local_address() const noexcept {
        if (!handle)
            return address();
        auto socket = handle->get_socket_for_ops();
        if (socket == INVALID_SOCKET)
            return address();

        sockaddr_storage addr{};
        socklen_t addr_len = sizeof(addr);
        if (getsockname(socket, reinterpret_cast<sockaddr*>(&addr), &addr_len) == -1)
            return address();
        return to_address(&addr);
    }

    address tcp_socket::remote_address() const noexcept {
        if (!handle)
            return address();
        auto socket = handle->get_socket_for_ops();
        if (socket == INVALID_SOCKET)
            return address();

        sockaddr_storage addr{};
        socklen_t addr_len = sizeof(addr);
        if (getpeername(socket, reinterpret_cast<sockaddr*>(&addr), &addr_len) == -1)
            return address();
        return to_address(&addr);
    }

    struct FT_API_LOCAL connect_state : public native_state {
        std::optional<tcp_socket>* out_socket = nullptr;
        tcp_socket pending_sock;

        connect_state(io::io_callback cb, std::optional<tcp_socket>* out, tcp_socket pending, SOCKET s)
            : native_state(cb), out_socket(out), pending_sock(std::move(pending)) {
            io_sock = s;
            on_complete = [](void* base) {
                auto* st = static_cast<connect_state*>(base);
                if (st->error != 0) {
                    if (st->out_socket)
                        *st->out_socket = std::nullopt;
                    st->pending_sock = tcp_socket{};
                } else if (st->pending_sock.is_open()) {
                    if (st->io_sock != INVALID_SOCKET)
                        ::setsockopt(st->io_sock, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, NULL, 0);
                    if (st->out_socket)
                        *st->out_socket = std::move(st->pending_sock);
                }
            };
        }

        ~connect_state() {
            cancel_and_wait();
            fast_task::io_deadline_node::disarm(deadline);
            pending_sock = tcp_socket{};
        }
    };
    static_assert(sizeof(connect_state) <= sizeof(opaque_network_state::data), "connect_state exceeded opaque_network_state::data");

    bool tcp_socket::enter_connect(const task& t, opaque_network_state& state, std::optional<tcp_socket>& res, const address& ip_port, const tcp_configuration& config, fast_task::time_point dl) {
        res = std::nullopt;
        sockaddr_storage target_addr{};
        int target_len = 0;
        if (!copy_sockaddr(ip_port, target_addr, target_len)) {
            state.use<native_state>(nullptr)->error = WSAEINVAL;
            return true;
        }

        unique_socket raw_sock(::WSASocketW(AF_INET6, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED));
        if (!raw_sock) {
            state.use<native_state>(nullptr)->error = ::WSAGetLastError();
            return true;
        }

        auto mgr = std::make_unique<manager>(raw_sock.release(), tcp_socket::manager::connection_method::connect);
        if (!mgr->ensure_registered()) {
            state.use<native_state>(nullptr)->error = WSAEOPNOTSUPP;
            return true;
        }
        if (!mgr->set_configuration(config)) {
            state.use<native_state>(nullptr)->error = ::WSAGetLastError();
            return true;
        }

        sockaddr_in6 bind_addr{};
        bind_addr.sin6_family = AF_INET6;
        bind_addr.sin6_addr = IN6ADDR_ANY_INIT;
        bind_addr.sin6_port = 0;
        if (::bind(mgr->get_socket(), reinterpret_cast<SOCKADDR*>(&bind_addr), sizeof(bind_addr)) == SOCKET_ERROR) {
            state.use<native_state>(nullptr)->error = ::WSAGetLastError();
            return true;
        }

        const SOCKET sock = mgr->get_socket();
        const bool skip_iocp = mgr->skips_iocp_on_success();
        tcp_socket pending_sock;
        pending_sock.handle = std::move(mgr);
        auto& n_state = *state.use<connect_state>(&net_iocp_callback, &res, std::move(pending_sock), sock);
        DWORD bytesSent = 0;
        return submit_win_sock_op(
            n_state,
            sock,
            skip_iocp,
            dl,
            config.connection_timeout_ms,
            t,
            [&] { return _ConnectEx(sock, reinterpret_cast<const sockaddr*>(&target_addr), target_len, nullptr, 0, &bytesSent, &n_state.overlapped) == TRUE; },
            [&] {
                ::setsockopt(sock, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, NULL, 0);
                if (n_state.pending_sock.is_open())
                    res = std::move(n_state.pending_sock);
            },
            [&](int) {
                res = std::nullopt;
                n_state.pending_sock = tcp_socket{};
            }
        );
    }

    bool tcp_socket::enter_connect(const task& t, opaque_network_state& state, std::optional<tcp_socket>& res, const address& ip_port, uint8_t* data, int32_t& size, const tcp_configuration& config, fast_task::time_point dl) {
        res = std::nullopt;
        sockaddr_storage target_addr{};
        int target_len = 0;
        if (!copy_sockaddr(ip_port, target_addr, target_len)) {
            state.use<native_state>(nullptr)->error = WSAEINVAL;
            size = -1;
            return true;
        }

        unique_socket raw_sock(::WSASocketW(AF_INET6, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED));
        if (!raw_sock) {
            state.use<native_state>(nullptr)->error = ::WSAGetLastError();
            size = -1;
            return true;
        }

        auto mgr = std::make_unique<manager>(raw_sock.release(), tcp_socket::manager::connection_method::connect);
        if (!mgr->ensure_registered()) {
            state.use<native_state>(nullptr)->error = WSAEOPNOTSUPP;
            size = -1;
            return true;
        }
        if (!mgr->set_configuration(config)) {
            state.use<native_state>(nullptr)->error = ::WSAGetLastError();
            size = -1;
            return true;
        }
#ifdef TCP_FASTOPEN
        if (config.use_fast_open) {
            DWORD enable_tfo = 1;
            (void)::setsockopt(mgr->get_socket(), IPPROTO_TCP, TCP_FASTOPEN, reinterpret_cast<const char*>(&enable_tfo), sizeof(enable_tfo));
        }
#endif

        sockaddr_in6 bind_addr{};
        bind_addr.sin6_family = AF_INET6;
        bind_addr.sin6_addr = IN6ADDR_ANY_INIT;
        bind_addr.sin6_port = 0;
        if (::bind(mgr->get_socket(), reinterpret_cast<SOCKADDR*>(&bind_addr), sizeof(bind_addr)) == SOCKET_ERROR) {
            state.use<native_state>(nullptr)->error = ::WSAGetLastError();
            size = -1;
            return true;
        }

        const SOCKET sock = mgr->get_socket();
        const bool skip_iocp = mgr->skips_iocp_on_success();
        tcp_socket pending_sock;
        pending_sock.handle = std::move(mgr);
        auto& n_state = *state.use<connect_state>(&net_iocp_callback, &res, std::move(pending_sock), sock);
        n_state.out_processed_bytes = &size;
        DWORD bytesSent = 0;
        DWORD sendLen = (data && size > 0) ? static_cast<DWORD>(size) : 0;
        return submit_win_sock_op(
            n_state,
            sock,
            skip_iocp,
            dl,
            config.connection_timeout_ms,
            t,
            [&] { return _ConnectEx(sock, reinterpret_cast<const sockaddr*>(&target_addr), target_len, data, sendLen, &bytesSent, &n_state.overlapped) == TRUE; },
            [&] {
                ::setsockopt(sock, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, NULL, 0);
                if (n_state.pending_sock.is_open())
                    res = std::move(n_state.pending_sock);
                size = static_cast<int32_t>(bytesSent);
            },
            [&](int) {
                res = std::nullopt;
                size = -1;
                n_state.pending_sock = tcp_socket{};
            }
        );
    }

    bool tcp_socket::enter_recv(const task& t, opaque_network_state& state, int32_t& bytes_read, std::span<uint8_t> data, fast_task::time_point dl) {
        struct FT_API_LOCAL recv_state : public native_state {
            WSABUF buf{};
            DWORD flags = 0;

            explicit recv_state(io::io_callback cb) : native_state(cb) {}

            ~recv_state() {
                cancel_and_wait();
                fast_task::io_deadline_node::disarm(deadline);
            }
        };
        static_assert(sizeof(recv_state) <= sizeof(opaque_network_state::data), "recv_state exceeded opaque_network_state::data");

        const SOCKET sock = handle ? handle->get_socket() : INVALID_SOCKET;
        if (sock == INVALID_SOCKET) {
            bytes_read = -1;
            state.use<native_state>(nullptr)->error = WSAENOTSOCK;
            return true;
        }
        if (!handle->ensure_registered()) {
            bytes_read = -1;
            state.use<native_state>(nullptr)->error = WSAEOPNOTSUPP;
            return true;
        }

        auto& n_state = *state.use<recv_state>(&net_iocp_callback);
        n_state.out_processed_bytes = &bytes_read;
        n_state.buf.buf = reinterpret_cast<CHAR*>(data.data());
        n_state.buf.len = static_cast<ULONG>(data.size());
        n_state.flags = 0;
        return submit_win_sock_op(
            n_state,
            sock,
            handle->skips_iocp_on_success(),
            dl,
            handle->recv_timeout_ms(),
            t,
            [&] { return ::WSARecv(sock, &n_state.buf, 1, NULL, &n_state.flags, &n_state.overlapped, NULL) != SOCKET_ERROR; },
            [&] {
                DWORD sync_bytes = 0, result_flags = 0;
                if (!::WSAGetOverlappedResult(sock, &n_state.overlapped, &sync_bytes, FALSE, &result_flags))
                    sync_bytes = static_cast<DWORD>(n_state.overlapped.InternalHigh);
                bytes_read = static_cast<int32_t>(sync_bytes);
            },
            [&](int) { bytes_read = -1; }
        );
    }

    bool tcp_socket::enter_recvv(const task& t, opaque_network_state& state, int32_t& bytes_read, std::span<std::span<uint8_t>> data, fast_task::time_point dl) {
        static constexpr size_t max_inline_buffers = (sizeof(opaque_network_state::data) - sizeof(native_state) - sizeof(WSABUF*) - sizeof(DWORD) - sizeof(uint8_t) - alignof(WSABUF)) / sizeof(WSABUF);

        struct FT_API_LOCAL recvv_state : public native_state {
            WSABUF inline_bufs[max_inline_buffers];
            WSABUF* bufs = nullptr;
            DWORD flags = 0;
            uint8_t alloc_tier = 0;

            explicit recvv_state(io::io_callback cb) : native_state(cb) {
                on_complete = [](void* base) {
                    auto* s = static_cast<recvv_state*>(base);
                    free_wsabufs(s->bufs, s->alloc_tier);
                };
            }

            ~recvv_state() {
                cancel_and_wait();
                fast_task::io_deadline_node::disarm(deadline);
                free_wsabufs(bufs, alloc_tier);
            }
        };
        static_assert(sizeof(recvv_state) <= sizeof(opaque_network_state::data), "recvv_state exceeded opaque_network_state::data");

        const SOCKET sock = handle ? handle->get_socket() : INVALID_SOCKET;
        if (sock == INVALID_SOCKET) {
            bytes_read = -1;
            state.use<native_state>(nullptr)->error = WSAENOTSOCK;
            return true;
        }
        if (!handle->ensure_registered()) {
            bytes_read = -1;
            state.use<native_state>(nullptr)->error = WSAEOPNOTSUPP;
            return true;
        }

        auto& ns = *state.use<recvv_state>(&net_iocp_callback);
        ns.io_sock = sock;
        ns.out_processed_bytes = &bytes_read;
        ns.bufs = alloc_wsabufs(data.size(), max_inline_buffers, ns.inline_bufs, ns.alloc_tier);

        DWORD buf_count = 0;
        for (const auto& span : data) {
            if (!span.empty()) {
                ns.bufs[buf_count].buf = reinterpret_cast<CHAR*>(span.data());
                ns.bufs[buf_count].len = static_cast<ULONG>(span.size());
                buf_count++;
            }
        }
        ns.flags = 0;
        return submit_win_sock_op(
            ns,
            sock,
            handle->skips_iocp_on_success(),
            dl,
            handle->recv_timeout_ms(),
            t,
            [&] { return ::WSARecv(sock, ns.bufs, buf_count, NULL, &ns.flags, &ns.overlapped, NULL) != SOCKET_ERROR; },
            [&] {
                DWORD sync_bytes = 0, result_flags = 0;
                if (!::WSAGetOverlappedResult(sock, &ns.overlapped, &sync_bytes, FALSE, &result_flags))
                    sync_bytes = static_cast<DWORD>(ns.overlapped.InternalHigh);
                free_wsabufs(ns.bufs, ns.alloc_tier);
                bytes_read = static_cast<int32_t>(sync_bytes);
            },
            [&](int) {
                free_wsabufs(ns.bufs, ns.alloc_tier);
                bytes_read = -1;
            }
        );
    }

    bool tcp_socket::enter_send(const task& t, opaque_network_state& state, int32_t& bytes_sent, std::span<const uint8_t> data, fast_task::time_point dl) {
        struct FT_API_LOCAL send_state : public native_state {
            WSABUF buf{};

            explicit send_state(io::io_callback cb) : native_state(cb) {}

            ~send_state() {
                cancel_and_wait();
                fast_task::io_deadline_node::disarm(deadline);
            }
        };
        static_assert(sizeof(send_state) <= sizeof(opaque_network_state::data), "send_state exceeded opaque_network_state::data");

        const SOCKET sock = handle ? handle->get_socket() : INVALID_SOCKET;
        if (sock == INVALID_SOCKET) {
            bytes_sent = -1;
            state.use<native_state>(nullptr)->error = WSAENOTSOCK;
            return true;
        }
        if (!handle->ensure_registered()) {
            bytes_sent = -1;
            state.use<native_state>(nullptr)->error = WSAEOPNOTSUPP;
            return true;
        }

        auto& ns = *state.use<send_state>(&net_iocp_callback);
        ns.out_processed_bytes = &bytes_sent;
        ns.buf.buf = const_cast<CHAR*>(reinterpret_cast<const CHAR*>(data.data()));
        ns.buf.len = static_cast<ULONG>(data.size());
        return submit_win_sock_op(
            ns,
            sock,
            handle->skips_iocp_on_success(),
            dl,
            handle->send_timeout_ms(),
            t,
            [&] { return ::WSASend(sock, &ns.buf, 1, NULL, 0, &ns.overlapped, NULL) == 0; },
            [&] {
                DWORD sync_bytes = 0, result_flags = 0;
                if (!::WSAGetOverlappedResult(sock, &ns.overlapped, &sync_bytes, FALSE, &result_flags))
                    sync_bytes = static_cast<DWORD>(ns.overlapped.InternalHigh);
                bytes_sent = static_cast<int32_t>(sync_bytes);
            },
            [&](int) { bytes_sent = -1; }
        );
    }

    bool tcp_socket::enter_sendv(const task& t, opaque_network_state& state, int32_t& bytes_sent, std::span<const std::span<const uint8_t>> data, fast_task::time_point dl) {
        static constexpr size_t max_inline_buffers = (sizeof(opaque_network_state::data) - sizeof(native_state) - sizeof(WSABUF*) - sizeof(uint8_t) - alignof(WSABUF)) / sizeof(WSABUF);

        struct FT_API_LOCAL sendv_state : public native_state {
            WSABUF inline_bufs[max_inline_buffers];
            WSABUF* bufs = nullptr;
            uint8_t alloc_tier = 0;

            explicit sendv_state(io::io_callback cb) : native_state(cb) {
                on_complete = [](void* base) {
                    auto* s = static_cast<sendv_state*>(base);
                    free_wsabufs(s->bufs, s->alloc_tier);
                };
            }

            ~sendv_state() {
                cancel_and_wait();
                fast_task::io_deadline_node::disarm(deadline);
                free_wsabufs(bufs, alloc_tier);
            }
        };
        static_assert(sizeof(sendv_state) <= sizeof(opaque_network_state::data), "sendv_state exceeded opaque_network_state::data");

        const SOCKET sock = handle ? handle->get_socket() : INVALID_SOCKET;
        if (sock == INVALID_SOCKET) {
            bytes_sent = -1;
            state.use<native_state>(nullptr)->error = WSAENOTSOCK;
            return true;
        }
        if (!handle->ensure_registered()) {
            bytes_sent = -1;
            state.use<native_state>(nullptr)->error = WSAEOPNOTSUPP;
            return true;
        }

        auto& ns = *state.use<sendv_state>(&net_iocp_callback);
        ns.io_sock = sock;
        ns.out_processed_bytes = &bytes_sent;
        ns.bufs = alloc_wsabufs(data.size(), max_inline_buffers, ns.inline_bufs, ns.alloc_tier);

        DWORD buf_count = 0;
        for (const auto& span : data) {
            if (!span.empty()) {
                ns.bufs[buf_count].buf = const_cast<CHAR*>(reinterpret_cast<const CHAR*>(span.data()));
                ns.bufs[buf_count].len = static_cast<ULONG>(span.size());
                buf_count++;
            }
        }
        return submit_win_sock_op(
            ns,
            sock,
            handle->skips_iocp_on_success(),
            dl,
            handle->send_timeout_ms(),
            t,
            [&] { return ::WSASend(sock, ns.bufs, buf_count, NULL, 0, &ns.overlapped, NULL) == 0; },
            [&] {
                DWORD sync_bytes = 0, result_flags = 0;
                if (!::WSAGetOverlappedResult(sock, &ns.overlapped, &sync_bytes, FALSE, &result_flags))
                    sync_bytes = static_cast<DWORD>(ns.overlapped.InternalHigh);
                free_wsabufs(ns.bufs, ns.alloc_tier);
                bytes_sent = static_cast<int32_t>(sync_bytes);
            },
            [&](int) {
                free_wsabufs(ns.bufs, ns.alloc_tier);
                bytes_sent = -1;
            }
        );
    }

    bool tcp_socket::enter_shutdown([[maybe_unused]] const task& t, opaque_network_state& state, shutdown_mode mode) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            state.use<native_state>(nullptr)->error = WSAENOTSOCK;
            return true;
        }

        int how = SD_BOTH;
        switch (mode) {
        case shutdown_mode::read:
            how = SD_RECEIVE;
            break;
        case shutdown_mode::write:
            how = SD_SEND;
            break;
        case shutdown_mode::read_write:
            how = SD_BOTH;
            break;
        }

        int res = ::shutdown(handle->get_socket_for_ops(), how);

        auto& ns = *state.use<native_state>(&net_iocp_callback);
        ns.awaiting_task = nullptr;

        if (res == SOCKET_ERROR)
            ns.error = ::WSAGetLastError();

        return true;
    }

    bool tcp_socket::enter_reset(const task&, opaque_network_state& state, fast_task::time_point) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            state.use<native_state>(nullptr)->error = WSAENOTSOCK;
            return true;
        }

        LINGER lingerStruct;
        lingerStruct.l_onoff = 1;
        lingerStruct.l_linger = 0;
        ::setsockopt(handle->get_socket(), SOL_SOCKET, SO_LINGER, reinterpret_cast<char*>(&lingerStruct), sizeof(lingerStruct));

        handle->close_socket();
        return true;
    }

    bool tcp_socket::enter_close(const task& t, opaque_network_state& state, fast_task::time_point deadline) {
        return enter_close_impl(handle, t, nullptr, state, deadline);
    }
}

#endif /* _WIN32 */
