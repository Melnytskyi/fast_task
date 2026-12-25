// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include "udp_linux_internal.hpp"

namespace fast_task::net {
    udp_socket::udp_socket() = default;
    udp_socket::udp_socket(udp_socket&&) = default;
    udp_socket& udp_socket::operator=(udp_socket&&) = default;
    udp_socket::~udp_socket() = default;

    std::optional<udp_socket> udp_socket::bind(const address& ip_port, const udp_configuration& config) {
        int sock = ::socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_UDP);
        if (sock == -1)
            return std::nullopt;
        udp_socket s;
        s.handle = std::make_unique<udp_handle>(sock);
        if (!s.handle->set_configuration(config))
            return std::nullopt;
        if (::bind(sock, reinterpret_cast<const sockaddr*>(ip_port.get_data()), static_cast<socklen_t>(ip_port.data_size())) == -1)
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
            return setsockopt(handle->get_socket(), IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) == 0;
        } else if (family == address::family::ipv6) {
            struct ipv6_mreq mreq{};
            const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(addr);
            mreq.ipv6mr_multiaddr = sin6->sin6_addr;
            mreq.ipv6mr_interface = 0;
            return setsockopt(handle->get_socket(), IPPROTO_IPV6, IPV6_JOIN_GROUP, &mreq, sizeof(mreq)) == 0;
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
            return setsockopt(handle->get_socket(), IPPROTO_IP, IP_DROP_MEMBERSHIP, &mreq, sizeof(mreq)) == 0;
        } else if (family == address::family::ipv6) {
            struct ipv6_mreq mreq{};
            const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(addr);
            mreq.ipv6mr_multiaddr = sin6->sin6_addr;
            mreq.ipv6mr_interface = 0;
            return setsockopt(handle->get_socket(), IPPROTO_IPV6, IPV6_LEAVE_GROUP, &mreq, sizeof(mreq)) == 0;
        }
        return false;
    }

    void udp_socket::close() {
        close_fd_sync(handle, common_net_completion_mgr(), [](int) {});
    }

    bool udp_socket::enter_recv(const task& t, opaque_network_state& state, uint32_t& bytes_read, std::span<uint8_t> data, address& sender) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_read = 0;
            store_sync_net_error(state, EBADF);
            return true;
        }
        const int fd = handle->get_socket();
        {
            sockaddr_in6 sender_addr{};
            struct iovec iov{data.data(), data.size()};
            struct msghdr msg{};
            msg.msg_name = &sender_addr;
            msg.msg_namelen = sizeof(sender_addr);
            msg.msg_iov = &iov;
            msg.msg_iovlen = 1;
            for (;;) {
                const ssize_t n = ::recvmsg(fd, &msg, MSG_DONTWAIT);
                if (n >= 0) {
                    bytes_read = static_cast<uint32_t>(n);
                    sender = to_address(static_cast<void*>(&sender_addr));
                    store_sync_net_error(state, 0);
                    return true;
                }
                const int err = errno;
                if (err == EINTR)
                    continue;
                if (err == EAGAIN || err == EWOULDBLOCK)
                    break;
                bytes_read = 0;
                store_sync_net_error(state, err);
                return true;
            }
        }
        auto& ns = *state.use<udp_recv_state>(common_net_completion_mgr(), &sender, &bytes_read, data.data(), data.size());
        ns.awaiting_task = t;
        io::post_recvmsg(&ns, fd, &ns.msg, 0);
        return false;
    }

    bool udp_socket::enter_send(const task& t, opaque_network_state& state, uint32_t& bytes_sent, std::span<const uint8_t> data, const address& to) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_sent = 0;
            store_sync_net_error(state, EBADF);
            return true;
        }
        const int fd = handle->get_socket();
        {
            sockaddr_in6 dest_addr{};
            memcpy(&dest_addr, to.get_data(), sizeof(dest_addr));
            struct iovec iov{const_cast<uint8_t*>(data.data()), data.size()};
            struct msghdr msg{};
            msg.msg_name = &dest_addr;
            msg.msg_namelen = sizeof(dest_addr);
            msg.msg_iov = &iov;
            msg.msg_iovlen = 1;
            for (;;) {
                const ssize_t n = ::sendmsg(fd, &msg, MSG_NOSIGNAL | MSG_DONTWAIT);
                if (n >= 0) {
                    bytes_sent = static_cast<uint32_t>(n);
                    store_sync_net_error(state, 0);
                    return true;
                }
                const int err = errno;
                if (err == EINTR)
                    continue;
                if (err == EAGAIN || err == EWOULDBLOCK)
                    break;
                bytes_sent = 0;
                store_sync_net_error(state, err);
                return true;
            }
        }
        auto& ns = *state.use<udp_send_state>(common_net_completion_mgr(), &bytes_sent, data.data(), data.size(), &to);
        ns.awaiting_task = t;
        io::post_sendmsg(&ns, fd, &ns.msg, 0);
        return false;
    }

    bool udp_socket::enter_recvv(const task& t, opaque_network_state& state, uint32_t& bytes_read, std::span<std::span<uint8_t>> buffers, address& sender) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_read = 0;
            store_sync_net_error(state, EBADF);
            return true;
        }
        const int fd = handle->get_socket();
        if (buffers.size() <= 16) {
            struct iovec stack_iov[16];
            size_t cnt = 0;
            for (const auto& span : buffers) {
                if (!span.empty()) {
                    stack_iov[cnt].iov_base = span.data();
                    stack_iov[cnt].iov_len = span.size();
                    ++cnt;
                }
            }
            sockaddr_in6 sender_addr{};
            struct msghdr msg{};
            msg.msg_name = &sender_addr;
            msg.msg_namelen = sizeof(sender_addr);
            msg.msg_iov = stack_iov;
            msg.msg_iovlen = cnt;
            for (;;) {
                const ssize_t n = ::recvmsg(fd, &msg, MSG_DONTWAIT);
                if (n >= 0) {
                    bytes_read = static_cast<uint32_t>(n);
                    sender = to_address(static_cast<void*>(&sender_addr));
                    store_sync_net_error(state, 0);
                    return true;
                }
                const int err = errno;
                if (err == EINTR)
                    continue;
                if (err == EAGAIN || err == EWOULDBLOCK)
                    break;
                bytes_read = 0;
                store_sync_net_error(state, err);
                return true;
            }
        }
        auto& ns = *state.use<udp_recvv_state>(common_net_completion_mgr(), &sender, &bytes_read);
        ns.bufs = alloc_iovecs(buffers.size(), udp_recvv_state::inline_cap, ns.inline_bufs, ns.alloc_tier);
        size_t count = 0;
        for (const auto& span : buffers) {
            if (!span.empty()) {
                ns.bufs[count].iov_base = span.data();
                ns.bufs[count].iov_len = span.size();
                count++;
            }
        }
        ns.msg.msg_iov = ns.bufs;
        ns.msg.msg_iovlen = count;
        ns.awaiting_task = t;
        io::post_recvmsg(&ns, fd, &ns.msg, 0);
        return false;
    }

    bool udp_socket::enter_sendv(const task& t, opaque_network_state& state, uint32_t& bytes_sent, std::span<const std::span<const uint8_t>> data, const address& to) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_sent = 0;
            store_sync_net_error(state, EBADF);
            return true;
        }
        const int fd = handle->get_socket();
        if (data.size() <= 16) {
            struct iovec stack_iov[16];
            size_t cnt = 0;
            for (const auto& span : data) {
                if (!span.empty()) {
                    stack_iov[cnt].iov_base = const_cast<uint8_t*>(span.data());
                    stack_iov[cnt].iov_len = span.size();
                    ++cnt;
                }
            }
            sockaddr_in6 dest_addr{};
            memcpy(&dest_addr, to.get_data(), sizeof(dest_addr));
            struct msghdr msg{};
            msg.msg_name = &dest_addr;
            msg.msg_namelen = sizeof(dest_addr);
            msg.msg_iov = stack_iov;
            msg.msg_iovlen = cnt;
            for (;;) {
                const ssize_t n = ::sendmsg(fd, &msg, MSG_NOSIGNAL | MSG_DONTWAIT);
                if (n >= 0) {
                    bytes_sent = static_cast<uint32_t>(n);
                    store_sync_net_error(state, 0);
                    return true;
                }
                const int err = errno;
                if (err == EINTR)
                    continue;
                if (err == EAGAIN || err == EWOULDBLOCK)
                    break;
                bytes_sent = 0;
                store_sync_net_error(state, err);
                return true;
            }
        }
        auto& ns = *state.use<udp_sendv_state>(common_net_completion_mgr(), &bytes_sent, &to);
        ns.bufs = alloc_iovecs(data.size(), udp_sendv_state::inline_cap, ns.inline_bufs, ns.alloc_tier);
        size_t count = 0;
        for (const auto& span : data) {
            if (!span.empty()) {
                ns.bufs[count].iov_base = const_cast<uint8_t*>(span.data());
                ns.bufs[count].iov_len = span.size();
                count++;
            }
        }
        ns.msg.msg_iov = ns.bufs;
        ns.msg.msg_iovlen = count;
        ns.awaiting_task = t;
        io::post_sendmsg(&ns, fd, &ns.msg, 0);
        return false;
    }

    bool udp_socket::enter_close(const task& t, opaque_network_state& state) {
        if (!handle)
            return true;
        int fd = handle->detach_socket();
        if (fd == INVALID_SOCKET)
            return true;
        auto& ns = *state.use<native_state>(common_net_completion_mgr());
        ns.awaiting_task = t;
        io::post_close(&ns, fd);
        return false;
    }
}

#endif /* !_WIN32 */
