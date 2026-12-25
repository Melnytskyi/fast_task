// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifdef _WIN32

#include "net_win_common.hpp"

namespace fast_task::net {
    class FT_API_LOCAL tcp_listener::manager {
        SOCKET sock = INVALID_SOCKET;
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

        explicit manager(SOCKET s) : sock(s) {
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

        bool set_configuration(const tcp_configuration& config) {
            int cfg = !config.allow_ip4;
            if (setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == SOCKET_ERROR)
                return false;
            cfg = !config.enable_delay;
            if (setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == SOCKET_ERROR)
                return false;
            cfg = config.recv_timeout_ms;
            if (setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == SOCKET_ERROR)
                return false;
            cfg = config.send_timeout_ms;
            if (setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == SOCKET_ERROR)
                return false;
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
            if (ioctlsocket(sock, FIONBIO, &argp) == SOCKET_ERROR)
                return false;
            return true;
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
    tcp_listener::tcp_listener(tcp_listener&&) = default;
    tcp_listener& tcp_listener::operator=(tcp_listener&&) = default;
    tcp_listener::~tcp_listener() = default;

    std::optional<tcp_listener> tcp_listener::bind(const address& ip_port, const tcp_configuration& config) {
        SOCKET listenSocket = ::WSASocketW(AF_INET6, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
        if (listenSocket == INVALID_SOCKET)
            return std::nullopt;
        auto mgr = std::make_unique<manager>(listenSocket);
        if (!mgr->set_configuration(config))
            return std::nullopt;
        if (::bind(listenSocket, reinterpret_cast<sockaddr*>(ip_port.get_data()), static_cast<int>(ip_port.data_size())) == SOCKET_ERROR)
            return std::nullopt;
        if (::listen(listenSocket, SOMAXCONN) == SOCKET_ERROR)
            return std::nullopt;
        tcp_listener new_listener;
        new_listener.handle = std::move(mgr);
        return new_listener;
    }

    std::optional<tcp_socket> tcp_listener::accept() {
        std::optional<tcp_socket> res;
        opaque_network_state state;
        wait_sync_net_op([&](const task& t) {
            return enter_accept(t, state, res);
        });
        return res;
    }

    void tcp_listener::close() {
        opaque_network_state state;
        wait_sync_net_op([&](const task& t) {
            return enter_close(t, state);
        });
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

    address tcp_listener::remote_address() const noexcept {
        return address();
    }

    bool tcp_listener::enter_close([[maybe_unused]] const task& t, [[maybe_unused]] opaque_network_state& state) {
        if (!handle || handle->get_socket() == INVALID_SOCKET)
            return true;
        handle->close_socket();
        return true;
    }

    bool tcp_listener::enter_accept(const task& t, opaque_network_state& state, std::optional<tcp_socket>& res) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            res = std::nullopt;
            return true;
        }
        SOCKET accept_sock = ::WSASocketW(AF_INET6, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
        if (accept_sock == INVALID_SOCKET) {
            res = std::nullopt;
            return true;
        }
        auto& ns = *state.use<accept_state>(&net_iocp_callback, handle->get_socket());
        ns.awaiting_task = t;
        ns.accept_socket = accept_sock;
        ns.out_socket = &res;
        ns.on_complete = [](void* base) {
            auto* s = static_cast<accept_state*>(base);
            if (s->error == 0 && s->out_socket) {
                try {
                    ::setsockopt(s->accept_socket, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT, reinterpret_cast<char*>(&s->listen_socket), sizeof(s->listen_socket));
                    tcp_socket new_sock;
                    new_sock.handle = std::make_unique<tcp_socket::manager>(s->accept_socket, tcp_socket::manager::connection_method::accept);
                    *s->out_socket = std::move(new_sock);
                    s->accept_socket = INVALID_SOCKET;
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

        ns.error = WSA_IO_PENDING;
        ns.arm_cancel(reinterpret_cast<HANDLE>(handle->get_socket()));
        io::on_win_op_started();

        DWORD bytes_received = 0;
        if (!_AcceptEx(handle->get_socket(), accept_sock, ns.addr_buf, 0, accept_addr_buf_len, accept_addr_buf_len, &bytes_received, &ns.overlapped)) {
            int err = ::WSAGetLastError();
            if (err != ERROR_IO_PENDING && err != WSA_IO_PENDING) {
                ns.disarm_cancel();
                io::on_win_op_finished();
                closesocket(accept_sock);
                ns.accept_socket = INVALID_SOCKET;
                res = std::nullopt;
                ns.error = err;
                return true;
            }
            return false;
        }
        if (!handle->skips_iocp_on_success())
            return false;
        ns.disarm_cancel();
        io::on_win_op_finished();
        ns.error = 0;
        ns.on_complete(static_cast<void*>(&ns));
        return true;
    }
}

#endif /* _WIN32 */
