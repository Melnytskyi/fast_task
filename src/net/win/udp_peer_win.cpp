// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifdef _WIN32

#include "udp_win_internal.hpp"
#include "../../io_error_internal.hpp"

namespace fast_task::net {
    udp_peer::udp_peer() = default;
    udp_peer::udp_peer(udp_peer&&) noexcept = default;
    udp_peer& udp_peer::operator=(udp_peer&&) noexcept = default;
    udp_peer::~udp_peer() = default;

    udp_peer udp_peer::connect(const address& ip_port, const udp_configuration& config) {
        auto res = connect(as_expected, ip_port, config);
        if (!res)
            throw io_exception(res.error());
        return std::move(*res);
    }

    polyfill::expected<udp_peer, io_error> udp_peer::connect(as_expected_t, const address& ip_port, const udp_configuration& config) {
        sockaddr_storage peer_addr{};
        int peer_len = 0;
        if (!copy_sockaddr(ip_port, peer_addr, peer_len))
            return polyfill::unexpected(io_error::invalid_argument);
        unique_socket sock(WSASocketW(AF_INET6, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED));
        if (!sock)
            return polyfill::unexpected(fast_task::detail::io_error_from_win32(static_cast<uint32_t>(::WSAGetLastError())));
        udp_peer p;
        p.handle = std::make_unique<udp_handle>(sock.release());
        if (!p.handle->set_configuration(config))
            return polyfill::unexpected(fast_task::detail::io_error_from_win32(static_cast<uint32_t>(::WSAGetLastError())));
        if (::connect(p.handle->get_socket(), reinterpret_cast<const sockaddr*>(&peer_addr), peer_len) == SOCKET_ERROR)
            return polyfill::unexpected(fast_task::detail::io_error_from_win32(static_cast<uint32_t>(::WSAGetLastError())));
        return p;
    }

    address udp_peer::local_address() {
        if (!handle)
            return {};
        return handle->local_address();
    }

    address udp_peer::remote_address() {
        if (!handle)
            return {};
        return handle->remote_address();
    }

    void udp_peer::close() {
        opaque_network_state state;
        wait_sync_net_op([&](const task& t) {
            return enter_close(t, state);
        });
    }

    bool udp_peer::enter_recv(const task& t, opaque_network_state& state, uint32_t& bytes_read, std::span<uint8_t> data, fast_task::time_point dl) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_read = 0;
            state.use<native_state>(nullptr)->error = WSAENOTSOCK;
            return true;
        }
        if (!handle->ensure_registered()) {
            bytes_read = 0;
            state.use<native_state>(nullptr)->error = WSAEOPNOTSUPP;
            return true;
        }
        auto& ns = *state.use<udp_recv_state>(handle.get(), nullptr, &bytes_read, data.data(), static_cast<uint32_t>(data.size()));
        if (!arm_win_net_deadline(ns, dl, 0)) {
            bytes_read = 0;
            return true;
        }
        ns.awaiting_task = t;
        ns.error = WSA_IO_PENDING;
        ns.arm_cancel(reinterpret_cast<HANDLE>(handle->get_socket()));
        io::on_win_op_started();
        if (WSARecv(handle->get_socket(), &ns.buf, 1, nullptr, &ns.flags, &ns.overlapped, nullptr) == SOCKET_ERROR) {
            int err = ::WSAGetLastError();
            if (err != WSA_IO_PENDING) {
                ns.disarm_cancel();
                fast_task::io_deadline_node::disarm(ns.deadline);
                io::on_win_op_finished();
                ns.error = err;
                ns.awaiting_task.reset();
                bytes_read = 0;
                return true;
            }
        }
        return false;
    }

    bool udp_peer::enter_send(const task& t, opaque_network_state& state, uint32_t& bytes_sent, std::span<const uint8_t> data, fast_task::time_point dl) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_sent = 0;
            state.use<native_state>(nullptr)->error = WSAENOTSOCK;
            return true;
        }
        if (!handle->ensure_registered()) {
            bytes_sent = 0;
            state.use<native_state>(nullptr)->error = WSAEOPNOTSUPP;
            return true;
        }
        auto& ns = *state.use<udp_send_state>(handle.get(), &bytes_sent, data.data(), static_cast<uint32_t>(data.size()));
        if (!arm_win_net_deadline(ns, dl, 0)) {
            bytes_sent = 0;
            return true;
        }
        ns.awaiting_task = t;
        ns.error = WSA_IO_PENDING;
        ns.arm_cancel(reinterpret_cast<HANDLE>(handle->get_socket()));
        io::on_win_op_started();
        if (WSASend(handle->get_socket(), &ns.buf, 1, nullptr, 0, &ns.overlapped, nullptr) == SOCKET_ERROR) {
            int err = ::WSAGetLastError();
            if (err != WSA_IO_PENDING) {
                ns.disarm_cancel();
                fast_task::io_deadline_node::disarm(ns.deadline);
                io::on_win_op_finished();
                ns.error = err;
                ns.awaiting_task.reset();
                bytes_sent = 0;
                return true;
            }
        }
        return false;
    }

    bool udp_peer::enter_recvv(const task& t, opaque_network_state& state, uint32_t& bytes_read, std::span<std::span<uint8_t>> buffers, fast_task::time_point dl) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_read = 0;
            state.use<native_state>(nullptr)->error = WSAENOTSOCK;
            return true;
        }
        if (!handle->ensure_registered()) {
            bytes_read = 0;
            state.use<native_state>(nullptr)->error = WSAEOPNOTSUPP;
            return true;
        }
        auto& ns = *state.use<udp_peer_iov_state>(handle.get(), &bytes_read);
        ns.bufs = alloc_wsabufs(buffers.size(), udp_peer_iov_state::inline_cap, ns.inline_bufs, ns.alloc_tier);
        DWORD count = 0;
        for (const auto& span : buffers) {
            if (!span.empty()) {
                ns.bufs[count].buf = reinterpret_cast<CHAR*>(span.data());
                ns.bufs[count].len = static_cast<ULONG>(span.size());
                count++;
            }
        }
        if (!arm_win_net_deadline(ns, dl, 0)) {
            free_wsabufs(ns.bufs, ns.alloc_tier);
            bytes_read = 0;
            return true;
        }
        ns.awaiting_task = t;
        ns.error = WSA_IO_PENDING;
        ns.arm_cancel(reinterpret_cast<HANDLE>(handle->get_socket()));
        io::on_win_op_started();
        if (WSARecv(handle->get_socket(), ns.bufs, count, nullptr, &ns.flags, &ns.overlapped, nullptr) == SOCKET_ERROR) {
            int err = ::WSAGetLastError();
            if (err != WSA_IO_PENDING) {
                ns.disarm_cancel();
                fast_task::io_deadline_node::disarm(ns.deadline);
                io::on_win_op_finished();
                ns.error = err;
                free_wsabufs(ns.bufs, ns.alloc_tier);
                ns.awaiting_task.reset();
                bytes_read = 0;
                return true;
            }
        }
        return false;
    }

    bool udp_peer::enter_sendv(const task& t, opaque_network_state& state, uint32_t& bytes_sent, std::span<const std::span<const uint8_t>> data, fast_task::time_point dl) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_sent = 0;
            state.use<native_state>(nullptr)->error = WSAENOTSOCK;
            return true;
        }
        if (!handle->ensure_registered()) {
            bytes_sent = 0;
            state.use<native_state>(nullptr)->error = WSAEOPNOTSUPP;
            return true;
        }
        auto& ns = *state.use<udp_peer_iov_state>(handle.get(), &bytes_sent);
        ns.bufs = alloc_wsabufs(data.size(), udp_peer_iov_state::inline_cap, ns.inline_bufs, ns.alloc_tier);
        DWORD count = 0;
        for (const auto& span : data) {
            if (!span.empty()) {
                ns.bufs[count].buf = const_cast<CHAR*>(reinterpret_cast<const CHAR*>(span.data()));
                ns.bufs[count].len = static_cast<ULONG>(span.size());
                count++;
            }
        }
        if (!arm_win_net_deadline(ns, dl, 0)) {
            free_wsabufs(ns.bufs, ns.alloc_tier);
            bytes_sent = 0;
            return true;
        }
        ns.awaiting_task = t;
        ns.error = WSA_IO_PENDING;
        ns.arm_cancel(reinterpret_cast<HANDLE>(handle->get_socket()));
        io::on_win_op_started();
        if (WSASend(handle->get_socket(), ns.bufs, count, nullptr, 0, &ns.overlapped, nullptr) == SOCKET_ERROR) {
            int err = ::WSAGetLastError();
            if (err != WSA_IO_PENDING) {
                ns.disarm_cancel();
                fast_task::io_deadline_node::disarm(ns.deadline);
                io::on_win_op_finished();
                ns.error = err;
                free_wsabufs(ns.bufs, ns.alloc_tier);
                ns.awaiting_task.reset();
                bytes_sent = 0;
                return true;
            }
        }
        return false;
    }

    bool udp_peer::enter_close([[maybe_unused]] const task& t, [[maybe_unused]] opaque_network_state& state, fast_task::time_point) {
        if (!handle || handle->get_socket() == INVALID_SOCKET)
            return true;
        handle->close_socket();
        return true;
    }
}

#endif /* _WIN32 */
