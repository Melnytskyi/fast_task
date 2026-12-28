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

    udp_socket udp_socket::bind(const address& ip_port, const udp_configuration& config) {
        auto res = bind(as_expected, ip_port, config);
        if (!res)
            throw std::system_error(res.error());
        return std::move(*res);
    }

#if __cplusplus >= 202002
    polyfill::expected<udp_socket, std::error_code> udp_socket::bind(as_expected_t, const address& ip_port, const udp_configuration& config) {
        const bool use_ipv6 = ipv6_supported();
        if (!use_ipv6 && !config.allow_ip4)
            return polyfill::unexpected(std::error_code(EAFNOSUPPORT, std::system_category()));
        sockaddr_storage bind_addr{};
        socklen_t bind_len = 0;
        if (!copy_sockaddr_for_socket(ip_port, use_ipv6, bind_addr, bind_len))
            return polyfill::unexpected(std::error_code(EAFNOSUPPORT, std::system_category()));
        int sock = ::socket(use_ipv6 ? AF_INET6 : AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_UDP);
        if (sock == -1)
            return polyfill::unexpected(std::error_code(errno, std::system_category()));
        udp_socket s;
        s.handle = std::make_unique<udp_handle>(sock, use_ipv6);
        if (!s.handle->set_configuration(config))
            return polyfill::unexpected(std::error_code(errno, std::system_category()));
        if (::bind(sock, reinterpret_cast<const sockaddr*>(&bind_addr), bind_len) == -1)
            return polyfill::unexpected(std::error_code(errno, std::system_category()));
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
        socklen_t addr_len = 0;
        if (!copy_sockaddr_for_socket(multicast_group, true, addr_storage, addr_len))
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
            return setsockopt(handle->get_socket(), IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) == 0;
        } else if (family == address::family::ipv6) {
            struct ipv6_mreq mreq{};
            const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&addr_storage);
            mreq.ipv6mr_multiaddr = sin6->sin6_addr;
            mreq.ipv6mr_interface = 0;
            return setsockopt(handle->get_socket(), IPPROTO_IPV6, IPV6_JOIN_GROUP, &mreq, sizeof(mreq)) == 0;
        }
        return false;
    }

    bool udp_socket::leave_multicast_group(const address& multicast_group) {
        if (!handle)
            return false;
        sockaddr_storage addr_storage{};
        socklen_t addr_len = 0;
        if (!copy_sockaddr_for_socket(multicast_group, true, addr_storage, addr_len))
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
            return setsockopt(handle->get_socket(), IPPROTO_IP, IP_DROP_MEMBERSHIP, &mreq, sizeof(mreq)) == 0;
        } else if (family == address::family::ipv6) {
            struct ipv6_mreq mreq{};
            const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&addr_storage);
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
        const int fd = handle ? handle->get_socket() : INVALID_SOCKET;
        if (fd == INVALID_SOCKET) {
            bytes_read = 0;
            store_sync_net_error(state, EBADF);
            return true;
        }
        if (!io::worker_io::prefer_batched_submission()) {
            sockaddr_in6 sender_addr{};
            struct iovec iov{data.data(), data.size()};
            struct msghdr msg{};
            msg.msg_name = &sender_addr;
            msg.msg_namelen = sizeof(sender_addr);
            msg.msg_iov = &iov;
            msg.msg_iovlen = 1;
            if (try_speculative_sock_io(
                    [fd, &msg]() noexcept { return ::recvmsg(fd, &msg, MSG_DONTWAIT); },
                    [&](ssize_t n) noexcept {
                        bytes_read = static_cast<uint32_t>(n);
                        sender = to_address(static_cast<void*>(&sender_addr));
                        store_sync_net_error(state, 0);
                    },
                    [&](int err) noexcept {
                        bytes_read = 0;
                        store_sync_net_error(state, err);
                    })) {
                return true;
            }
        }
        auto& ns = *state.use<udp_recv_state>(common_net_completion_mgr(), &sender, &bytes_read, data.data(), data.size());
        if (!arm_linux_net_deadline(ns, 0)) {
            bytes_read = 0;
            return true;
        }
        ns.awaiting_task = t;
        try {
            io::post_op(&ns, {.op = io::io_op::recvmsg, .fd = fd, .msg = &ns.msg});
        } catch (...) {
            fast_task::io_deadline_node::disarm(ns.deadline);
            throw;
        }
        return false;
    }

    bool udp_socket::enter_send(const task& t, opaque_network_state& state, uint32_t& bytes_sent, std::span<const uint8_t> data, const address& to) {
        const int fd = handle ? handle->get_socket() : INVALID_SOCKET;
        if (fd == INVALID_SOCKET) {
            bytes_sent = 0;
            store_sync_net_error(state, EBADF);
            return true;
        }
        const bool is_ipv6 = handle->is_ipv6();
        if (!io::worker_io::prefer_batched_submission()) {
            udp_sockaddr_compact dest_addr{};
            socklen_t dest_len = 0;
            if (!copy_udp_sockaddr(to, is_ipv6, dest_addr, dest_len)) {
                bytes_sent = 0;
                store_sync_net_error(state, EAFNOSUPPORT);
                return true;
            }
            struct iovec iov{const_cast<uint8_t*>(data.data()), data.size()};
            struct msghdr msg{};
            msg.msg_name = &dest_addr;
            msg.msg_namelen = dest_len;
            msg.msg_iov = &iov;
            msg.msg_iovlen = 1;
            if (try_speculative_sock_io(
                    [fd, &msg]() noexcept { return ::sendmsg(fd, &msg, MSG_NOSIGNAL | MSG_DONTWAIT); },
                    [&](ssize_t n) noexcept {
                        bytes_sent = static_cast<uint32_t>(n);
                        store_sync_net_error(state, 0);
                    },
                    [&](int err) noexcept {
                        bytes_sent = 0;
                        store_sync_net_error(state, err);
                    })) {
                return true;
            }
        }
        auto& ns = *state.use<udp_send_state>(common_net_completion_mgr(), &bytes_sent, data.data(), data.size(), &to, is_ipv6);
        if (!ns.msg.msg_name) {
            bytes_sent = 0;
            store_sync_net_error(state, EAFNOSUPPORT);
            return true;
        }
        if (!arm_linux_net_deadline(ns, 0)) {
            bytes_sent = 0;
            return true;
        }
        ns.awaiting_task = t;
        try {
            io::post_op(&ns, {.op = io::io_op::sendmsg, .fd = fd, .flags = MSG_NOSIGNAL, .msg = &ns.msg});
        } catch (...) {
            fast_task::io_deadline_node::disarm(ns.deadline);
            throw;
        }
        return false;
    }

    bool udp_socket::enter_recvv(const task& t, opaque_network_state& state, uint32_t& bytes_read, std::span<std::span<uint8_t>> buffers, address& sender) {
        const int fd = handle ? handle->get_socket() : INVALID_SOCKET;
        if (fd == INVALID_SOCKET) {
            bytes_read = 0;
            store_sync_net_error(state, EBADF);
            return true;
        }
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
            if (try_speculative_sock_io(
                    [fd, &msg]() noexcept { return ::recvmsg(fd, &msg, MSG_DONTWAIT); },
                    [&](ssize_t n) noexcept {
                        bytes_read = static_cast<uint32_t>(n);
                        sender = to_address(static_cast<void*>(&sender_addr));
                        store_sync_net_error(state, 0);
                    },
                    [&](int err) noexcept {
                        bytes_read = 0;
                        store_sync_net_error(state, err);
                    })) {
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
        if (!arm_linux_net_deadline(ns, 0)) {
            bytes_read = 0;
            return true;
        }
        ns.awaiting_task = t;
        try {
            io::post_op(&ns, {.op = io::io_op::recvmsg, .fd = fd, .msg = &ns.msg});
        } catch (...) {
            fast_task::io_deadline_node::disarm(ns.deadline);
            throw;
        }
        return false;
    }

    bool udp_socket::enter_sendv(const task& t, opaque_network_state& state, uint32_t& bytes_sent, std::span<const std::span<const uint8_t>> data, const address& to) {
        const int fd = handle ? handle->get_socket() : INVALID_SOCKET;
        if (fd == INVALID_SOCKET) {
            bytes_sent = 0;
            store_sync_net_error(state, EBADF);
            return true;
        }
        const bool is_ipv6 = handle->is_ipv6();
        if (data.size() <= 16 && !io::worker_io::prefer_batched_submission()) {
            struct iovec stack_iov[16];
            size_t cnt = 0;
            for (const auto& span : data) {
                if (!span.empty()) {
                    stack_iov[cnt].iov_base = const_cast<uint8_t*>(span.data());
                    stack_iov[cnt].iov_len = span.size();
                    ++cnt;
                }
            }
            udp_sockaddr_compact dest_addr{};
            socklen_t dest_len = 0;
            if (!copy_udp_sockaddr(to, is_ipv6, dest_addr, dest_len)) {
                bytes_sent = 0;
                store_sync_net_error(state, EAFNOSUPPORT);
                return true;
            }
            struct msghdr msg{};
            msg.msg_name = &dest_addr;
            msg.msg_namelen = dest_len;
            msg.msg_iov = stack_iov;
            msg.msg_iovlen = cnt;
            if (try_speculative_sock_io(
                    [fd, &msg]() noexcept { return ::sendmsg(fd, &msg, MSG_NOSIGNAL | MSG_DONTWAIT); },
                    [&](ssize_t n) noexcept {
                        bytes_sent = static_cast<uint32_t>(n);
                        store_sync_net_error(state, 0);
                    },
                    [&](int err) noexcept {
                        bytes_sent = 0;
                        store_sync_net_error(state, err);
                    })) {
                return true;
            }
        }
        auto& ns = *state.use<udp_sendv_state>(common_net_completion_mgr(), &bytes_sent, &to, is_ipv6);
        if (!ns.msg.msg_name) {
            bytes_sent = 0;
            store_sync_net_error(state, EAFNOSUPPORT);
            return true;
        }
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
        if (!arm_linux_net_deadline(ns, 0)) {
            bytes_sent = 0;
            return true;
        }
        ns.awaiting_task = t;
        try {
            io::post_op(&ns, {.op = io::io_op::sendmsg, .fd = fd, .flags = MSG_NOSIGNAL, .msg = &ns.msg});
        } catch (...) {
            fast_task::io_deadline_node::disarm(ns.deadline);
            throw;
        }
        return false;
    }

    bool udp_socket::enter_close(const task& t, opaque_network_state& state) {
        if (!handle)
            return true;
        int fd = handle->detach_socket();
        if (fd == INVALID_SOCKET)
            return true;
        auto& ns = *state.use<native_state>(common_net_completion_mgr());
        if (!arm_linux_net_deadline(ns, 0)) {
            io::cleanup_fd(fd);
            ::close(fd);
            return true;
        }
        ns.awaiting_task = t;
        try {
            io::post_op(&ns, {.op = io::io_op::close, .fd = fd});
        } catch (...) {
            fast_task::io_deadline_node::disarm(ns.deadline);
            if (!ns.is_in_flight()) {
                io::cleanup_fd(fd);
                ::close(fd);
            }
            throw;
        }
        return false;
    }
}

#endif /* !_WIN32 */
