// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifdef _WIN32

#include "udp_win_internal.hpp"

namespace fast_task::net {
    udp_peer::udp_peer() = default;
    udp_peer::udp_peer(udp_peer&&) = default;
    udp_peer& udp_peer::operator=(udp_peer&&) = default;
    udp_peer::~udp_peer() = default;

    std::optional<udp_peer> udp_peer::connect(const address& ip_port, const udp_configuration& config) {
        SOCKET sock = WSASocketW(AF_INET6, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
        if (sock == INVALID_SOCKET)
            return std::nullopt;
        udp_peer p;
        p.handle = std::make_unique<udp_handle>(sock);
        if (!p.handle->set_configuration(config))
            return std::nullopt;
        if (::connect(sock, reinterpret_cast<const sockaddr*>(ip_port.get_data()), static_cast<int>(ip_port.data_size())) == SOCKET_ERROR)
            return std::nullopt;
        return p;
    }

    uint32_t udp_peer::recv(std::span<uint8_t> data) {
        uint32_t bytes_read = 0;
        opaque_network_state state;
        wait_sync_net_op([&](const task& t) {
            return enter_recv(t, state, bytes_read, data);
        });
        return bytes_read;
    }

    uint32_t udp_peer::send(std::span<const uint8_t> data) {
        uint32_t bytes_sent = 0;
        opaque_network_state state;
        wait_sync_net_op([&](const task& t) {
            return enter_send(t, state, bytes_sent, data);
        });
        return bytes_sent;
    }

    int32_t udp_peer::recvv(std::span<const std::span<uint8_t>> buffers) {
        uint32_t bytes_read = 0;
        opaque_network_state state;
        std::span<std::span<uint8_t>> mbufs{const_cast<std::span<uint8_t>*>(buffers.data()), buffers.size()};
        wait_sync_net_op([&](const task& t) {
            return enter_recvv(t, state, bytes_read, mbufs);
        });
        return static_cast<int32_t>(bytes_read);
    }

    int32_t udp_peer::sendv(std::span<const std::span<const uint8_t>> data) {
        uint32_t bytes_sent = 0;
        opaque_network_state state;
        wait_sync_net_op([&](const task& t) {
            return enter_sendv(t, state, bytes_sent, data);
        });
        return static_cast<int32_t>(bytes_sent);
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

    bool udp_peer::enter_recv(const task& t, opaque_network_state& state, uint32_t& bytes_read, std::span<uint8_t> data) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_read = 0;
            state.use<native_state>(nullptr)->error = WSAENOTSOCK;
            return true;
        }
        auto& ns = *state.use<udp_recv_state>(handle.get(), nullptr, &bytes_read, data.data(), static_cast<uint32_t>(data.size()));
        ns.awaiting_task = t;
        ns.error = WSA_IO_PENDING;
        ns.arm_cancel(reinterpret_cast<HANDLE>(handle->get_socket()));
        io::on_win_op_started();
        if (WSARecv(handle->get_socket(), &ns.buf, 1, nullptr, &ns.flags, &ns.overlapped, nullptr) == SOCKET_ERROR) {
            int err = ::WSAGetLastError();
            if (err != WSA_IO_PENDING) {
                ns.disarm_cancel();
                io::on_win_op_finished();
                ns.error = err;
                ns.awaiting_task.reset();
                bytes_read = 0;
                return true;
            }
        }
        return false;
    }

    bool udp_peer::enter_send(const task& t, opaque_network_state& state, uint32_t& bytes_sent, std::span<const uint8_t> data) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_sent = 0;
            state.use<native_state>(nullptr)->error = WSAENOTSOCK;
            return true;
        }
        auto& ns = *state.use<udp_send_state>(handle.get(), &bytes_sent, data.data(), static_cast<uint32_t>(data.size()));
        ns.awaiting_task = t;
        ns.error = WSA_IO_PENDING;
        ns.arm_cancel(reinterpret_cast<HANDLE>(handle->get_socket()));
        io::on_win_op_started();
        if (WSASend(handle->get_socket(), &ns.buf, 1, nullptr, 0, &ns.overlapped, nullptr) == SOCKET_ERROR) {
            int err = ::WSAGetLastError();
            if (err != WSA_IO_PENDING) {
                ns.disarm_cancel();
                io::on_win_op_finished();
                ns.error = err;
                ns.awaiting_task.reset();
                bytes_sent = 0;
                return true;
            }
        }
        return false;
    }

    bool udp_peer::enter_recvv(const task& t, opaque_network_state& state, uint32_t& bytes_read, std::span<std::span<uint8_t>> buffers) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_read = 0;
            state.use<native_state>(nullptr)->error = WSAENOTSOCK;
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
        ns.awaiting_task = t;
        ns.error = WSA_IO_PENDING;
        ns.arm_cancel(reinterpret_cast<HANDLE>(handle->get_socket()));
        io::on_win_op_started();
        if (WSARecv(handle->get_socket(), ns.bufs, count, nullptr, &ns.flags, &ns.overlapped, nullptr) == SOCKET_ERROR) {
            int err = ::WSAGetLastError();
            if (err != WSA_IO_PENDING) {
                ns.disarm_cancel();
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

    bool udp_peer::enter_sendv(const task& t, opaque_network_state& state, uint32_t& bytes_sent, std::span<const std::span<const uint8_t>> data) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_sent = 0;
            state.use<native_state>(nullptr)->error = WSAENOTSOCK;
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
        ns.awaiting_task = t;
        ns.error = WSA_IO_PENDING;
        ns.arm_cancel(reinterpret_cast<HANDLE>(handle->get_socket()));
        io::on_win_op_started();
        if (WSASend(handle->get_socket(), ns.bufs, count, nullptr, 0, &ns.overlapped, nullptr) == SOCKET_ERROR) {
            int err = ::WSAGetLastError();
            if (err != WSA_IO_PENDING) {
                ns.disarm_cancel();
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

    bool udp_peer::enter_close([[maybe_unused]] const task& t, [[maybe_unused]] opaque_network_state& state) {
        if (!handle || handle->get_socket() == INVALID_SOCKET)
            return true;
        handle->close_socket();
        return true;
    }
}

#endif /* _WIN32 */
