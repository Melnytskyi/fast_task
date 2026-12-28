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

    udp_socket udp_socket::bind(const address& ip_port, const udp_configuration& config) {
        auto res = bind(as_expected, ip_port, config);
        if (!res)
            throw std::system_error(res.error());
        return std::move(*res);
    }

#if __cplusplus >= 202002
    polyfill::expected<udp_socket, std::error_code> udp_socket::bind(as_expected_t, const address& ip_port, const udp_configuration& config) {
        sockaddr_storage bind_addr{};
        int bind_len = 0;
        if (!copy_sockaddr(ip_port, bind_addr, bind_len))
            return polyfill::unexpected(std::error_code(WSAEINVAL, std::system_category()));
        unique_socket sock(WSASocketW(AF_INET6, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED));
        if (!sock)
            return polyfill::unexpected(std::error_code(::WSAGetLastError(), std::system_category()));
        udp_socket s;
        s.handle = std::make_unique<udp_handle>(sock.release());
        if (!s.handle->set_configuration(config))
            return polyfill::unexpected(std::error_code(::WSAGetLastError(), std::system_category()));
        if (::bind(s.handle->get_socket(), reinterpret_cast<const sockaddr*>(&bind_addr), bind_len) == SOCKET_ERROR)
            return polyfill::unexpected(std::error_code(::WSAGetLastError(), std::system_category()));
        return s;
    }
#endif

    address udp_socket::local_address() {
        if (!handle)
            return {};
        return handle->local_address();
    }

    bool udp_socket::join_multicast_group(const address& multicast_group) {
        if (!handle)
            return false;
        sockaddr_storage addr_storage{};
        int addr_len = 0;
        if (!copy_sockaddr(multicast_group, addr_storage, addr_len))
            return false;
        auto family = multicast_group.get_family();
        if (family == address::family::ipv4) {
            struct ip_mreq mreq{};
            if (addr_storage.ss_family == AF_INET6 && IN6_IS_ADDR_V4MAPPED(&reinterpret_cast<const sockaddr_in6*>(&addr_storage)->sin6_addr)) {
                memcpy(&mreq.imr_multiaddr, &reinterpret_cast<const sockaddr_in6*>(&addr_storage)->sin6_addr.s6_addr[12], sizeof(mreq.imr_multiaddr));
            } else {
                const auto* sin = reinterpret_cast<const sockaddr_in*>(&addr_storage);
                mreq.imr_multiaddr = sin->sin_addr;
            }
            mreq.imr_interface.s_addr = INADDR_ANY;
            return setsockopt(handle->get_socket(), IPPROTO_IP, IP_ADD_MEMBERSHIP, reinterpret_cast<char*>(&mreq), sizeof(mreq)) == 0;
        } else if (family == address::family::ipv6) {
            struct ipv6_mreq mreq{};
            const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&addr_storage);
            mreq.ipv6mr_multiaddr = sin6->sin6_addr;
            mreq.ipv6mr_interface = 0;
            return setsockopt(handle->get_socket(), IPPROTO_IPV6, IPV6_JOIN_GROUP, reinterpret_cast<char*>(&mreq), sizeof(mreq)) == 0;
        }
        return false;
    }

    bool udp_socket::leave_multicast_group(const address& multicast_group) {
        if (!handle)
            return false;
        sockaddr_storage addr_storage{};
        int addr_len = 0;
        if (!copy_sockaddr(multicast_group, addr_storage, addr_len))
            return false;
        auto family = multicast_group.get_family();
        if (family == address::family::ipv4) {
            struct ip_mreq mreq{};
            if (addr_storage.ss_family == AF_INET6 && IN6_IS_ADDR_V4MAPPED(&reinterpret_cast<const sockaddr_in6*>(&addr_storage)->sin6_addr)) {
                memcpy(&mreq.imr_multiaddr, &reinterpret_cast<const sockaddr_in6*>(&addr_storage)->sin6_addr.s6_addr[12], sizeof(mreq.imr_multiaddr));
            } else {
                const auto* sin = reinterpret_cast<const sockaddr_in*>(&addr_storage);
                mreq.imr_multiaddr = sin->sin_addr;
            }
            mreq.imr_interface.s_addr = INADDR_ANY;
            return setsockopt(handle->get_socket(), IPPROTO_IP, IP_DROP_MEMBERSHIP, reinterpret_cast<char*>(&mreq), sizeof(mreq)) == 0;
        } else if (family == address::family::ipv6) {
            struct ipv6_mreq mreq{};
            const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&addr_storage);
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
        if (!handle->ensure_registered()) {
            bytes_read = 0;
            state.use<native_state>(nullptr)->error = WSAEOPNOTSUPP;
            return true;
        }
        auto& ns = *state.use<udp_recv_state>(handle.get(), &sender, &bytes_read, data.data(), static_cast<uint32_t>(data.size()));
        if (!arm_win_net_deadline(ns, 0)) {
            bytes_read = 0;
            return true;
        }
        ns.awaiting_task = t;
        ns.error = WSA_IO_PENDING;
        ns.arm_cancel(reinterpret_cast<HANDLE>(handle->get_socket()));
        io::on_win_op_started();
        if (WSARecvFrom(handle->get_socket(), &ns.buf, 1, nullptr, &ns.flags, reinterpret_cast<sockaddr*>(&ns.sender_addr), &ns.sender_len, &ns.overlapped, nullptr) == SOCKET_ERROR) {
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

    bool udp_socket::enter_send(const task& t, opaque_network_state& state, uint32_t& bytes_sent, std::span<const uint8_t> data, const address& to) {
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
        auto& ns = *state.use<udp_send_state>(handle.get(), &bytes_sent, data.data(), static_cast<uint32_t>(data.size()), &to);
        if (!arm_win_net_deadline(ns, 0)) {
            bytes_sent = 0;
            return true;
        }
        ns.awaiting_task = t;
        ns.error = WSA_IO_PENDING;
        ns.arm_cancel(reinterpret_cast<HANDLE>(handle->get_socket()));
        io::on_win_op_started();
        if (WSASendTo(handle->get_socket(), &ns.buf, 1, nullptr, 0, reinterpret_cast<sockaddr*>(&ns.dest_addr), static_cast<int>(sizeof(ns.dest_addr)), &ns.overlapped, nullptr) == SOCKET_ERROR) {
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

    bool udp_socket::enter_recvv(const task& t, opaque_network_state& state, uint32_t& bytes_read, std::span<std::span<uint8_t>> buffers, address& sender) {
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
        if (!arm_win_net_deadline(ns, 0)) {
            free_wsabufs(ns.bufs, ns.alloc_tier);
            bytes_read = 0;
            return true;
        }
        ns.awaiting_task = t;
        ns.error = WSA_IO_PENDING;
        ns.arm_cancel(reinterpret_cast<HANDLE>(handle->get_socket()));
        io::on_win_op_started();
        if (WSARecvFrom(handle->get_socket(), ns.bufs, count, nullptr, &ns.flags, reinterpret_cast<sockaddr*>(&ns.sender_addr), &ns.sender_len, &ns.overlapped, nullptr) == SOCKET_ERROR) {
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

    bool udp_socket::enter_sendv(const task& t, opaque_network_state& state, uint32_t& bytes_sent, std::span<const std::span<const uint8_t>> data, const address& to) {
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
        if (!arm_win_net_deadline(ns, 0)) {
            free_wsabufs(ns.bufs, ns.alloc_tier);
            bytes_sent = 0;
            return true;
        }
        ns.awaiting_task = t;
        ns.error = WSA_IO_PENDING;
        ns.arm_cancel(reinterpret_cast<HANDLE>(handle->get_socket()));
        io::on_win_op_started();
        if (WSASendTo(handle->get_socket(), ns.bufs, count, nullptr, 0, reinterpret_cast<sockaddr*>(&ns.dest_addr), static_cast<int>(sizeof(ns.dest_addr)), &ns.overlapped, nullptr) == SOCKET_ERROR) {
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

    bool udp_socket::enter_close([[maybe_unused]] const task& t, [[maybe_unused]] opaque_network_state& state) {
        if (!handle || handle->get_socket() == INVALID_SOCKET)
            return true;
        handle->close_socket();
        return true;
    }
}

#endif /* _WIN32 */
