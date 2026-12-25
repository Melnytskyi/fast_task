// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifdef _WIN32

#include "net_win_common.hpp"

namespace fast_task::net {
    tcp_socket::tcp_socket() = default;
    tcp_socket::tcp_socket(tcp_socket&&) = default;
    tcp_socket& tcp_socket::operator=(tcp_socket&&) = default;
    tcp_socket::~tcp_socket() = default;

    std::optional<tcp_socket> tcp_socket::connect(const address& ip_port, const tcp_configuration& config) {
        std::optional<tcp_socket> res;
        opaque_network_state state;
        wait_sync_net_op([&](const task& t) {
            return tcp_socket::enter_connect(t, state, res, ip_port, config);
        });
        return res;
    }

    std::optional<tcp_socket> tcp_socket::connect(const address& ip_port, uint8_t* data, int32_t& size, const tcp_configuration& config) {
        std::optional<tcp_socket> res;
        opaque_network_state state;
        wait_sync_net_op([&](const task& t) {
            return tcp_socket::enter_connect(t, state, res, ip_port, data, size, config);
        });
        return res;
    }

    int32_t tcp_socket::recv(std::span<uint8_t> data) {
        opaque_network_state state;
        int32_t bytes_read = 0;
        wait_sync_net_op([&](const task& t) {
            return tcp_socket::enter_recv(t, state, bytes_read, data);
        });
        return bytes_read;
    }

    int32_t tcp_socket::recvv(std::span<std::span<uint8_t>> data) {
        opaque_network_state state;
        int32_t bytes_read = 0;
        wait_sync_net_op([&](const task& t) {
            return tcp_socket::enter_recvv(t, state, bytes_read, data);
        });
        return bytes_read;
    }

    int32_t tcp_socket::send(std::span<const uint8_t> data) {
        opaque_network_state state;
        int32_t res = 0;
        wait_sync_net_op([&](const task& t) {
            return tcp_socket::enter_send(t, state, res, data);
        });
        return res;
    }

    int32_t tcp_socket::sendv(std::span<const std::span<const uint8_t>> data) {
        opaque_network_state state;
        int32_t res = 0;
        wait_sync_net_op([&](const task& t) {
            return tcp_socket::enter_sendv(t, state, res, data);
        });
        return res;
    }

    void tcp_socket::shutdown(shutdown_mode mode) {
        opaque_network_state state;
        wait_sync_net_op([&](const task& t) {
            return tcp_socket::enter_shutdown(t, state, mode);
        });
    }

    void tcp_socket::reset() {
        opaque_network_state state;
        wait_sync_net_op([&](const task& t) {
            return tcp_socket::enter_reset(t, state);
        });
    }

    template <class HandlePtr>
    static bool enter_close_impl(const HandlePtr& handle, const task& t, native_waiter* waiter, opaque_network_state& state) {
        if (!handle || handle->get_socket() == INVALID_SOCKET)
            return true;

        auto& ns = *state.use<native_state>(&net_iocp_callback);
        ns.awaiting_task = t;
        ns.waiter = waiter;
        ns.error = WSA_IO_PENDING;
        ns.arm_cancel(reinterpret_cast<HANDLE>(handle->get_socket()));
        io::on_win_op_started();

        BOOL res = _DisconnectEx(handle->get_socket(), &ns.overlapped, 0, 0);

        if (res == TRUE) {
            if (handle->skips_iocp_on_success()) {
                ns.disarm_cancel();
                io::on_win_op_finished();
                ns.error = 0;
                handle->close_socket();
                return true;
            }
            return false;
        }

        int err = ::WSAGetLastError();
        if (err == WSA_IO_PENDING || err == ERROR_IO_PENDING) {
            return false;
        }

        ns.disarm_cancel();
        io::on_win_op_finished();
        handle->close_socket();
        ns.error = err;
        return true;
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
        if (!handle || handle->get_socket() == INVALID_SOCKET)
            return 0;
        u_long bytes = 0;
        if (ioctlsocket(handle->get_socket(), FIONREAD, &bytes) == SOCKET_ERROR)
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
        SOCKET sock = INVALID_SOCKET;

        connect_state(io::io_callback cb, std::optional<tcp_socket>* out, SOCKET s)
            : native_state(cb), out_socket(out), sock(s) {
            io_sock = s;
            on_complete = [](void* base) {
                auto* st = static_cast<connect_state*>(base);
                if (st->error != 0) {
                    if (st->out_socket)
                        *st->out_socket = std::nullopt;
                } else if (st->sock != INVALID_SOCKET) {
                    ::setsockopt(st->sock, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, NULL, 0);
                }
            };
        }
    };

    bool tcp_socket::enter_connect(const task& t, opaque_network_state& state, std::optional<tcp_socket>& res, const address& ip_port, const tcp_configuration& config) {
        SOCKET sock = ::WSASocketW(AF_INET6, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
        if (sock == INVALID_SOCKET)
            return true;

        auto mgr = std::make_unique<manager>(sock, tcp_socket::manager::connection_method::connect);
        if (!mgr->set_configuration(config))
            return true;

        sockaddr_in6 bind_addr{};
        bind_addr.sin6_family = AF_INET6;
        bind_addr.sin6_addr = IN6ADDR_ANY_INIT;
        bind_addr.sin6_port = 0;
        if (::bind(sock, reinterpret_cast<SOCKADDR*>(&bind_addr), sizeof(bind_addr)) == SOCKET_ERROR) {
            state.use<native_state>(nullptr)->error = ::WSAGetLastError();
            return true;
        }

        const bool skip_iocp = mgr->skips_iocp_on_success();
        auto& n_state = *state.use<connect_state>(&net_iocp_callback, &res, sock);
        n_state.awaiting_task = t;
        n_state.error = WSA_IO_PENDING;
        n_state.arm_cancel(reinterpret_cast<HANDLE>(sock));
        {
            tcp_socket new_sock;
            new_sock.handle = std::move(mgr);
            res = std::move(new_sock);
        }
        io::on_win_op_started();

        DWORD bytesSent = 0;
        if (!_ConnectEx(sock, reinterpret_cast<sockaddr*>(ip_port.get_data()), static_cast<int>(ip_port.data_size()), nullptr, 0, &bytesSent, &n_state.overlapped)) {
            int err = ::WSAGetLastError();
            if (err != ERROR_IO_PENDING && err != WSA_IO_PENDING) {
                n_state.disarm_cancel();
                io::on_win_op_finished();
                res = std::nullopt;
                n_state.error = err;
                return true;
            }
            return false;
        }

        if (!skip_iocp)
            return false;

        n_state.disarm_cancel();
        io::on_win_op_finished();
        ::setsockopt(sock, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, NULL, 0);
        n_state.error = 0;
        return true;
    }

    bool tcp_socket::enter_connect(const task& t, opaque_network_state& state, std::optional<tcp_socket>& res, const address& ip_port, uint8_t* data, int32_t& size, const tcp_configuration& config) {
        SOCKET sock = ::WSASocketW(AF_INET6, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
        if (sock == INVALID_SOCKET) {
            size = -1;
            return true;
        }

        auto mgr = std::make_unique<manager>(sock, tcp_socket::manager::connection_method::connect);
        if (!mgr->set_configuration(config)) {
            size = -1;
            return true;
        }

        sockaddr_in6 bind_addr{};
        bind_addr.sin6_family = AF_INET6;
        bind_addr.sin6_addr = IN6ADDR_ANY_INIT;
        bind_addr.sin6_port = 0;
        if (::bind(sock, reinterpret_cast<SOCKADDR*>(&bind_addr), sizeof(bind_addr)) == SOCKET_ERROR) {
            state.use<native_state>(nullptr)->error = ::WSAGetLastError();
            size = -1;
            return true;
        }

        const bool skip_iocp = mgr->skips_iocp_on_success();
        auto& n_state = *state.use<connect_state>(&net_iocp_callback, &res, sock);
        n_state.awaiting_task = t;
        n_state.out_processed_bytes = &size;
        n_state.error = WSA_IO_PENDING;
        n_state.arm_cancel(reinterpret_cast<HANDLE>(sock));
        {
            tcp_socket new_sock;
            new_sock.handle = std::move(mgr);
            res = std::move(new_sock);
        }
        io::on_win_op_started();

        DWORD bytesSent = 0;
        DWORD sendLen = (data && size > 0) ? static_cast<DWORD>(size) : 0;
        if (!_ConnectEx(sock, reinterpret_cast<sockaddr*>(ip_port.get_data()), static_cast<int>(ip_port.data_size()), data, sendLen, &bytesSent, &n_state.overlapped)) {
            int err = ::WSAGetLastError();
            if (err != ERROR_IO_PENDING && err != WSA_IO_PENDING) {
                n_state.disarm_cancel();
                io::on_win_op_finished();
                res = std::nullopt;
                size = -1;
                n_state.error = err;
                return true;
            }
            return false;
        }

        if (!skip_iocp)
            return false;

        n_state.disarm_cancel();
        io::on_win_op_finished();
        ::setsockopt(sock, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, NULL, 0);
        size = static_cast<int32_t>(bytesSent);
        n_state.error = 0;
        return true;
    }

    bool tcp_socket::enter_recv(const task& t, opaque_network_state& state, int32_t& bytes_read, std::span<uint8_t> data) {
        struct FT_API_LOCAL recv_state : public native_state {
            WSABUF buf{};
            DWORD flags = 0;

            explicit recv_state(io::io_callback cb) : native_state(cb) {}
        };

        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_read = -1;
            state.use<native_state>(nullptr)->error = WSAENOTSOCK;
            return true;
        }

        auto& n_state = *state.use<recv_state>(&net_iocp_callback);
        n_state.awaiting_task = t;
        n_state.out_processed_bytes = &bytes_read;
        n_state.error = WSA_IO_PENDING;
        n_state.arm_cancel(reinterpret_cast<HANDLE>(handle->get_socket()));
        n_state.buf.buf = reinterpret_cast<CHAR*>(data.data());
        n_state.buf.len = static_cast<ULONG>(data.size());
        n_state.flags = 0;
        io::on_win_op_started();

        if (::WSARecv(handle->get_socket(), &n_state.buf, 1, NULL, &n_state.flags, &n_state.overlapped, NULL) == SOCKET_ERROR) {
            int err = ::WSAGetLastError();
            if (err != WSA_IO_PENDING) {
                n_state.disarm_cancel();
                io::on_win_op_finished();
                n_state.error = err;
                bytes_read = -1;
                return true;
            }
            return false;
        }

        if (!handle->skips_iocp_on_success())
            return false;

        DWORD sync_bytes = 0;
        DWORD result_flags = 0;
        if (!::WSAGetOverlappedResult(handle->get_socket(), &n_state.overlapped, &sync_bytes, FALSE, &result_flags))
            sync_bytes = static_cast<DWORD>(n_state.overlapped.InternalHigh);
        n_state.disarm_cancel();
        io::on_win_op_finished();
        n_state.error = 0;
        bytes_read = static_cast<int32_t>(sync_bytes);
        return true;
    }

    bool tcp_socket::enter_recvv(const task& t, opaque_network_state& state, int32_t& bytes_read, std::span<std::span<uint8_t>> data) {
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
                free_wsabufs(bufs, alloc_tier);
            }
        };

        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_read = -1;
            state.use<native_state>(nullptr)->error = WSAENOTSOCK;
            return true;
        }

        auto& ns = *state.use<recvv_state>(&net_iocp_callback);
        ns.io_sock = handle->get_socket();
        ns.awaiting_task = t;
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
        ns.error = WSA_IO_PENDING;
        ns.arm_cancel(reinterpret_cast<HANDLE>(handle->get_socket()));
        io::on_win_op_started();
        if (::WSARecv(handle->get_socket(), ns.bufs, buf_count, NULL, &ns.flags, &ns.overlapped, NULL) == SOCKET_ERROR) {
            int err = ::WSAGetLastError();
            if (err != WSA_IO_PENDING) {
                ns.disarm_cancel();
                io::on_win_op_finished();
                ns.error = err;
                bytes_read = -1;
                return true;
            }
            return false;
        }

        if (!handle->skips_iocp_on_success())
            return false;

        DWORD sync_bytes = 0;
        DWORD result_flags = 0;
        if (!::WSAGetOverlappedResult(handle->get_socket(), &ns.overlapped, &sync_bytes, FALSE, &result_flags))
            sync_bytes = static_cast<DWORD>(ns.overlapped.InternalHigh);
        ns.disarm_cancel();
        io::on_win_op_finished();
        ns.error = 0;
        bytes_read = static_cast<int32_t>(sync_bytes);
        return true;
    }

    bool tcp_socket::enter_send(const task& t, opaque_network_state& state, int32_t& bytes_sent, std::span<const uint8_t> data) {
        struct FT_API_LOCAL send_state : public native_state {
            WSABUF buf{};

            explicit send_state(io::io_callback cb) : native_state(cb) {}
        };

        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_sent = -1;
            state.use<native_state>(nullptr)->error = WSAENOTSOCK;
            return true;
        }

        auto& ns = *state.use<send_state>(&net_iocp_callback);
        ns.awaiting_task = t;
        ns.out_processed_bytes = &bytes_sent;
        ns.error = WSA_IO_PENDING;
        ns.arm_cancel(reinterpret_cast<HANDLE>(handle->get_socket()));
        ns.buf.buf = const_cast<CHAR*>(reinterpret_cast<const CHAR*>(data.data()));
        ns.buf.len = static_cast<ULONG>(data.size());
        io::on_win_op_started();

        int res = ::WSASend(handle->get_socket(), &ns.buf, 1, NULL, 0, &ns.overlapped, NULL);

        if (res == 0) {
            if (!handle->skips_iocp_on_success())
                return false;
            DWORD sync_bytes = 0;
            DWORD result_flags = 0;
            if (!::WSAGetOverlappedResult(handle->get_socket(), &ns.overlapped, &sync_bytes, FALSE, &result_flags))
                sync_bytes = static_cast<DWORD>(ns.overlapped.InternalHigh);
            ns.disarm_cancel();
            io::on_win_op_finished();
            ns.error = 0;
            bytes_sent = static_cast<int32_t>(sync_bytes);
            return true;
        }

        int err = ::WSAGetLastError();
        if (err == WSA_IO_PENDING) {
            return false;
        }

        ns.disarm_cancel();
        io::on_win_op_finished();
        bytes_sent = -1;
        ns.error = err;
        return true;
    }

    bool tcp_socket::enter_sendv(const task& t, opaque_network_state& state, int32_t& bytes_sent, std::span<const std::span<const uint8_t>> data) {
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
                free_wsabufs(bufs, alloc_tier);
            }
        };

        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_sent = -1;
            state.use<native_state>(nullptr)->error = WSAENOTSOCK;
            return true;
        }

        auto& ns = *state.use<sendv_state>(&net_iocp_callback);
        ns.io_sock = handle->get_socket();
        ns.awaiting_task = t;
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

        ns.error = WSA_IO_PENDING;
        ns.arm_cancel(reinterpret_cast<HANDLE>(handle->get_socket()));
        io::on_win_op_started();

        int res = ::WSASend(handle->get_socket(), ns.bufs, buf_count, NULL, 0, &ns.overlapped, NULL);

        if (res == 0) {
            if (!handle->skips_iocp_on_success())
                return false;
            DWORD sync_bytes = 0;
            DWORD result_flags = 0;
            if (!::WSAGetOverlappedResult(handle->get_socket(), &ns.overlapped, &sync_bytes, FALSE, &result_flags))
                sync_bytes = static_cast<DWORD>(ns.overlapped.InternalHigh);
            ns.disarm_cancel();
            io::on_win_op_finished();
            ns.error = 0;
            bytes_sent = static_cast<int32_t>(sync_bytes);
            return true;
        }

        int err = ::WSAGetLastError();
        if (err == WSA_IO_PENDING) {
            return false;
        }

        ns.disarm_cancel();
        io::on_win_op_finished();
        bytes_sent = -1;
        ns.error = err;
        return true;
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

    bool tcp_socket::enter_reset(const task&, opaque_network_state& state) {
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

    bool tcp_socket::enter_close(const task& t, opaque_network_state& state) {
        return enter_close_impl(handle, t, nullptr, state);
    }
}

#endif /* _WIN32 */
