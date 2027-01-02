// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifdef _WIN32

#include "net_win_common.hpp"
#include "../../io_error_internal.hpp"

namespace fast_task::net {
    class FT_API_LOCAL tcp_listener::manager : public detail::small_64_pooled {
        SOCKET sock = INVALID_SOCKET;
        uint64_t iocp_epoch = 0;
        bool skip_iocp_on_success = false;

    public:
        explicit manager(SOCKET s) : sock(s) {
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

        bool set_configuration(const tcp_configuration& config) {
            return configure_win_tcp_socket_options(sock, config);
        }
    };

    static constexpr DWORD accept_addr_buf_len = sizeof(SOCKADDR_IN6) + 16;

    struct FT_API_LOCAL accept_state : public native_state {
        SOCKET accept_socket = INVALID_SOCKET;
        SOCKET listen_socket = INVALID_SOCKET;
        std::optional<tcp_socket>* out_socket = nullptr;
        char addr_buf[accept_addr_buf_len * 2];

        accept_state(io::io_callback cb, SOCKET ls) : native_state(cb), listen_socket(ls) {
            io_sock = ls;
        }

        ~accept_state() {
            cancel_and_wait();
            if (accept_socket != INVALID_SOCKET) {
                closesocket(accept_socket);
                accept_socket = INVALID_SOCKET;
            }
        }
    };

    tcp_listener::tcp_listener() = default;
    tcp_listener::tcp_listener(tcp_listener&&) noexcept = default;
    tcp_listener& tcp_listener::operator=(tcp_listener&&) noexcept = default;
    tcp_listener::~tcp_listener() = default;

    tcp_listener tcp_listener::bind(const address& ip_port, const tcp_configuration& config) {
        auto res = bind(as_expected, ip_port, config);
        if (!res)
            throw io_exception(res.error());
        return std::move(*res);
    }

    polyfill::expected<tcp_listener, io_error> tcp_listener::bind(as_expected_t, const address& ip_port, const tcp_configuration& config) {
        sockaddr_storage bind_addr{};
        int bind_len = 0;
        if (!copy_sockaddr(ip_port, bind_addr, bind_len))
            return polyfill::unexpected(io_error::invalid_argument);
        unique_socket listenSocket(::WSASocketW(AF_INET6, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED));
        if (!listenSocket)
            return polyfill::unexpected(fast_task::detail::io_error_from_win32(static_cast<uint32_t>(::WSAGetLastError())));
        auto mgr = std::make_unique<manager>(listenSocket.release());
        if (!mgr->set_configuration(config))
            return polyfill::unexpected(fast_task::detail::io_error_from_win32(static_cast<uint32_t>(::WSAGetLastError())));
        const SOCKET sock = mgr->get_socket();
        if (::bind(sock, reinterpret_cast<const sockaddr*>(&bind_addr), bind_len) == SOCKET_ERROR)
            return polyfill::unexpected(fast_task::detail::io_error_from_win32(static_cast<uint32_t>(::WSAGetLastError())));
#ifdef TCP_FASTOPEN
        if (config.use_fast_open) {
            DWORD enable_tfo = 1;
            (void)::setsockopt(sock, IPPROTO_TCP, TCP_FASTOPEN, reinterpret_cast<const char*>(&enable_tfo), sizeof(enable_tfo));
        }
#endif
        if (::listen(sock, SOMAXCONN) == SOCKET_ERROR)
            return polyfill::unexpected(fast_task::detail::io_error_from_win32(static_cast<uint32_t>(::WSAGetLastError())));
        tcp_listener new_listener;
        new_listener.handle = std::move(mgr);
        return new_listener;
    }

    bool tcp_listener::is_open() const noexcept {
        return handle && handle->get_socket() != INVALID_SOCKET;
    }

    address tcp_listener::local_address() const noexcept {
        if (!handle || handle->get_socket() == INVALID_SOCKET)
            return address();
        sockaddr_storage addr{};
        socklen_t addr_len = sizeof(addr);
        if (getsockname(handle->get_socket(), reinterpret_cast<sockaddr*>(&addr), &addr_len) == SOCKET_ERROR)
            return address();
        return to_address(&addr);
    }

    bool tcp_listener::enter_close([[maybe_unused]] const task& t, [[maybe_unused]] opaque_network_state& state, fast_task::time_point) {
        if (!handle || handle->get_socket() == INVALID_SOCKET)
            return true;
        handle->close_socket();
        return true;
    }

    bool tcp_listener::enter_accept(const task& t, opaque_network_state& state, std::optional<tcp_socket>& res, fast_task::time_point dl) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            res = std::nullopt;
            state.use<native_state>(nullptr)->error = WSAENOTSOCK;
            return true;
        }
        if (!handle->ensure_registered()) {
            res = std::nullopt;
            state.use<native_state>(nullptr)->error = WSAEOPNOTSUPP;
            return true;
        }
        unique_socket accept_guard(::WSASocketW(AF_INET6, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED));
        if (!accept_guard) {
            res = std::nullopt;
            state.use<native_state>(nullptr)->error = ::WSAGetLastError();
            return true;
        }
        auto& ns = *state.use<accept_state>(&net_iocp_callback, handle->get_socket());
        ns.accept_socket = accept_guard.release();
        const SOCKET accept_sock = ns.accept_socket;
        ns.out_socket = &res;
        ns.on_complete = [](void* base) {
            auto* s = static_cast<accept_state*>(base);
            if (s->error == 0 && s->out_socket) {
                try {
                    ::setsockopt(s->accept_socket, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT, reinterpret_cast<char*>(&s->listen_socket), sizeof(s->listen_socket));
                    const SOCKET accepted = s->accept_socket;
                    s->accept_socket = INVALID_SOCKET;
                    tcp_socket new_sock;
                    new_sock.handle = std::make_unique<tcp_socket::manager>(accepted, tcp_socket::manager::connection_method::accept);
                    *s->out_socket = std::move(new_sock);
                } catch (...) {
                    if (s->accept_socket != INVALID_SOCKET) {
                        closesocket(s->accept_socket);
                        s->accept_socket = INVALID_SOCKET;
                    }
                    s->error = WSAENOBUFS;
                    if (s->out_socket)
                        *s->out_socket = std::nullopt;
                }
            } else {
                if (s->accept_socket != INVALID_SOCKET) {
                    closesocket(s->accept_socket);
                    s->accept_socket = INVALID_SOCKET;
                }
                if (s->out_socket)
                    *s->out_socket = std::nullopt;
            }
        };

        DWORD bytes_received = 0;
        return submit_win_sock_op(
            ns,
            handle->get_socket(),
            handle->skips_iocp_on_success(),
            dl,
            0,
            t,
            [&] { return _AcceptEx(handle->get_socket(), accept_sock, ns.addr_buf, 0, accept_addr_buf_len, accept_addr_buf_len, &bytes_received, &ns.overlapped) == TRUE; },
            [&] { ns.on_complete(static_cast<void*>(&ns)); },
            [&](int) {
                closesocket(accept_sock);
                ns.accept_socket = INVALID_SOCKET;
                res = std::nullopt;
            }
        );
    }
}

#endif /* _WIN32 */
