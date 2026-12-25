// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifdef _WIN32

#include "udp_win_internal.hpp"

namespace fast_task::net {
    udp_socket::udp_socket() = default;
    udp_socket::udp_socket(udp_socket&&) = default;
    udp_socket& udp_socket::operator=(udp_socket&&) = default;
    udp_socket::~udp_socket() = default;

    std::optional<udp_socket> udp_socket::bind(const address& ip_port, const udp_configuration& config) {
        SOCKET sock = WSASocketW(AF_INET6, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
        if (sock == INVALID_SOCKET)
            return std::nullopt;
        udp_socket s;
        s.handle = std::make_unique<udp_handle>(sock);
        if (!s.handle->set_configuration(config))
            return std::nullopt;
        if (::bind(sock, reinterpret_cast<const sockaddr*>(ip_port.get_data()), static_cast<int>(ip_port.data_size())) == SOCKET_ERROR)
            return std::nullopt;
        return s;
    }

    uint32_t udp_socket::recv(std::span<uint8_t> data, address& sender) {
        uint32_t bytes_read = 0;
        opaque_network_state state;
        wait_sync_net_op([&](const task& t) {
            return enter_recv(t, state, bytes_read, data, sender);
        });
        return bytes_read;
    }

    uint32_t udp_socket::send(std::span<const uint8_t> data, const address& to) {
        uint32_t bytes_sent = 0;
        opaque_network_state state;
        wait_sync_net_op([&](const task& t) {
            return enter_send(t, state, bytes_sent, data, to);
        });
        return bytes_sent;
    }

    int32_t udp_socket::recvv(std::span<const std::span<uint8_t>> buffers, address& sender) {
        uint32_t bytes_read = 0;
        opaque_network_state state;
        std::span<std::span<uint8_t>> mbufs{const_cast<std::span<uint8_t>*>(buffers.data()), buffers.size()};
        wait_sync_net_op([&](const task& t) {
            return enter_recvv(t, state, bytes_read, mbufs, sender);
        });
        return static_cast<int32_t>(bytes_read);
    }

    int32_t udp_socket::sendv(std::span<const std::span<const uint8_t>> data, const address& to) {
        uint32_t bytes_sent = 0;
        opaque_network_state state;
        wait_sync_net_op([&](const task& t) {
            return enter_sendv(t, state, bytes_sent, data, to);
        });
        return static_cast<int32_t>(bytes_sent);
    }

    address udp_socket::local_address() {
        if (!handle)
            return {};
        return handle->local_address();
    }

    bool udp_socket::join_multicast_group(const address& multicast_group) {
        if (!handle)
            return false;
        const auto* addr = reinterpret_cast<const universal_address*>(multicast_group.get_data());
        auto family = multicast_group.get_family();
        if (family == address::family::ipv4) {
            struct ip_mreq mreq{};
            if (addr->ss_family == AF_INET6 && IN6_IS_ADDR_V4MAPPED(&reinterpret_cast<const sockaddr_in6*>(addr)->sin6_addr)) {
                memcpy(&mreq.imr_multiaddr, &reinterpret_cast<const sockaddr_in6*>(addr)->sin6_addr.s6_addr[12], sizeof(mreq.imr_multiaddr));
            } else {
                const auto* sin = reinterpret_cast<const sockaddr_in*>(addr);
                mreq.imr_multiaddr = sin->sin_addr;
            }
            mreq.imr_interface.s_addr = INADDR_ANY;
            return setsockopt(handle->get_socket(), IPPROTO_IP, IP_ADD_MEMBERSHIP, reinterpret_cast<char*>(&mreq), sizeof(mreq)) == 0;
        } else if (family == address::family::ipv6) {
            struct ipv6_mreq mreq{};
            const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(addr);
            mreq.ipv6mr_multiaddr = sin6->sin6_addr;
            mreq.ipv6mr_interface = 0;
            return setsockopt(handle->get_socket(), IPPROTO_IPV6, IPV6_JOIN_GROUP, reinterpret_cast<char*>(&mreq), sizeof(mreq)) == 0;
        }
        return false;
    }

    bool udp_socket::leave_multicast_group(const address& multicast_group) {
        if (!handle)
            return false;
        const auto* addr = reinterpret_cast<const universal_address*>(multicast_group.get_data());
        auto family = multicast_group.get_family();
        if (family == address::family::ipv4) {
            struct ip_mreq mreq{};
            if (addr->ss_family == AF_INET6 && IN6_IS_ADDR_V4MAPPED(&reinterpret_cast<const sockaddr_in6*>(addr)->sin6_addr)) {
                memcpy(&mreq.imr_multiaddr, &reinterpret_cast<const sockaddr_in6*>(addr)->sin6_addr.s6_addr[12], sizeof(mreq.imr_multiaddr));
            } else {
                const auto* sin = reinterpret_cast<const sockaddr_in*>(addr);
                mreq.imr_multiaddr = sin->sin_addr;
            }
            mreq.imr_interface.s_addr = INADDR_ANY;
            return setsockopt(handle->get_socket(), IPPROTO_IP, IP_DROP_MEMBERSHIP, reinterpret_cast<char*>(&mreq), sizeof(mreq)) == 0;
        } else if (family == address::family::ipv6) {
            struct ipv6_mreq mreq{};
            const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(addr);
            mreq.ipv6mr_multiaddr = sin6->sin6_addr;
            mreq.ipv6mr_interface = 0;
            return setsockopt(handle->get_socket(), IPPROTO_IPV6, IPV6_LEAVE_GROUP, reinterpret_cast<char*>(&mreq), sizeof(mreq)) == 0;
        }
        return false;
    }

    void udp_socket::close() {
        opaque_network_state state;
        wait_sync_net_op([&](const task& t) {
            return enter_close(t, state);
        });
    }

    bool udp_socket::enter_recv(const task& t, opaque_network_state& state, uint32_t& bytes_read, std::span<uint8_t> data, address& sender) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_read = 0;
            state.use<native_state>(nullptr)->error = WSAENOTSOCK;
            return true;
        }
        auto& ns = *state.use<udp_recv_state>(handle.get(), &sender, &bytes_read, data.data(), static_cast<uint32_t>(data.size()));
        ns.awaiting_task = t;
        ns.error = WSA_IO_PENDING;
        ns.arm_cancel(reinterpret_cast<HANDLE>(handle->get_socket()));
        io::on_win_op_started();
        if (WSARecvFrom(handle->get_socket(), &ns.buf, 1, nullptr, &ns.flags, reinterpret_cast<sockaddr*>(&ns.sender_addr), &ns.sender_len, &ns.overlapped, nullptr) == SOCKET_ERROR) {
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

    bool udp_socket::enter_send(const task& t, opaque_network_state& state, uint32_t& bytes_sent, std::span<const uint8_t> data, const address& to) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_sent = 0;
            state.use<native_state>(nullptr)->error = WSAENOTSOCK;
            return true;
        }
        auto& ns = *state.use<udp_send_state>(handle.get(), &bytes_sent, data.data(), static_cast<uint32_t>(data.size()), &to);
        ns.awaiting_task = t;
        ns.error = WSA_IO_PENDING;
        ns.arm_cancel(reinterpret_cast<HANDLE>(handle->get_socket()));
        io::on_win_op_started();
        if (WSASendTo(handle->get_socket(), &ns.buf, 1, nullptr, 0, reinterpret_cast<sockaddr*>(&ns.dest_addr), static_cast<int>(sizeof(ns.dest_addr)), &ns.overlapped, nullptr) == SOCKET_ERROR) {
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

    bool udp_socket::enter_recvv(const task& t, opaque_network_state& state, uint32_t& bytes_read, std::span<std::span<uint8_t>> buffers, address& sender) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_read = 0;
            state.use<native_state>(nullptr)->error = WSAENOTSOCK;
            return true;
        }
        auto& ns = *state.use<udp_recvv_state>(handle.get(), &sender, &bytes_read);
        ns.bufs = alloc_wsabufs(buffers.size(), udp_recvv_state::inline_cap, ns.inline_bufs, ns.alloc_tier);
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
        if (WSARecvFrom(handle->get_socket(), ns.bufs, count, nullptr, &ns.flags, reinterpret_cast<sockaddr*>(&ns.sender_addr), &ns.sender_len, &ns.overlapped, nullptr) == SOCKET_ERROR) {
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

    bool udp_socket::enter_sendv(const task& t, opaque_network_state& state, uint32_t& bytes_sent, std::span<const std::span<const uint8_t>> data, const address& to) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_sent = 0;
            state.use<native_state>(nullptr)->error = WSAENOTSOCK;
            return true;
        }
        auto& ns = *state.use<udp_sendv_state>(handle.get(), &bytes_sent, &to);
        ns.bufs = alloc_wsabufs(data.size(), udp_sendv_state::inline_cap, ns.inline_bufs, ns.alloc_tier);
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
        if (WSASendTo(handle->get_socket(), ns.bufs, count, nullptr, 0, reinterpret_cast<sockaddr*>(&ns.dest_addr), static_cast<int>(sizeof(ns.dest_addr)), &ns.overlapped, nullptr) == SOCKET_ERROR) {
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

    bool udp_socket::enter_close([[maybe_unused]] const task& t, [[maybe_unused]] opaque_network_state& state) {
        if (!handle || handle->get_socket() == INVALID_SOCKET)
            return true;
        handle->close_socket();
        return true;
    }
}

#endif /* _WIN32 */
