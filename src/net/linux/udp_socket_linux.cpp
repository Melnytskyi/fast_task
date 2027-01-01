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
        int sock = create_posix_socket(use_ipv6 ? AF_INET6 : AF_INET, SOCK_DGRAM, IPPROTO_UDP);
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
        return set_udp_multicast_group(handle.get(), multicast_group, true);
    }

    bool udp_socket::leave_multicast_group(const address& multicast_group) {
        return set_udp_multicast_group(handle.get(), multicast_group, false);
    }

    void udp_socket::close() {
        close_fd_sync(handle, common_net_completion_mgr(), [](int) {});
    }

    bool udp_socket::enter_recv(const task& t, opaque_network_state& state, uint32_t& bytes_read, std::span<uint8_t> data, address& sender, fast_task::time_point dl) {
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
        auto& ns = *state.use<udp_msg_state>(common_net_completion_mgr(), &sender, &bytes_read);
        ns.payload->set_single_iov(data.data(), data.size());
        if (!arm_linux_net_deadline(ns, dl, 0)) {
            bytes_read = 0;
            return true;
        }
        ns.awaiting_task = t;
        try {
            io::post_op(&ns, {.op = io::io_op::recvmsg, .fd = fd, .msg = &ns.payload->msg});
        } catch (...) {
            fast_task::io_deadline_node::disarm(ns.deadline);
            throw;
        }
        return false;
    }

    bool udp_socket::enter_send(const task& t, opaque_network_state& state, uint32_t& bytes_sent, std::span<const uint8_t> data, const address& to, fast_task::time_point dl) {
        const int fd = handle ? handle->get_socket() : INVALID_SOCKET;
        if (fd == INVALID_SOCKET) {
            bytes_sent = 0;
            store_sync_net_error(state, EBADF);
            return true;
        }
        const bool is_ipv6 = handle->is_ipv6();
        udp_sockaddr_compact dest_addr{};
        socklen_t dest_len = 0;
        if (!copy_udp_sockaddr(to, is_ipv6, dest_addr, dest_len)) {
            bytes_sent = 0;
            store_sync_net_error(state, EAFNOSUPPORT);
            return true;
        }
        if (!io::worker_io::prefer_batched_submission()) {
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
        auto& ns = *state.use<udp_msg_state>(common_net_completion_mgr(), nullptr, &bytes_sent);
        ns.payload->addr = dest_addr;
        ns.payload->msg.msg_name = &ns.payload->addr;
        ns.payload->msg.msg_namelen = dest_len;
        ns.payload->set_single_iov(data.data(), data.size());
        if (!arm_linux_net_deadline(ns, dl, 0)) {
            bytes_sent = 0;
            return true;
        }
        ns.awaiting_task = t;
        try {
            io::post_op(&ns, {.op = io::io_op::sendmsg, .fd = fd, .flags = MSG_NOSIGNAL, .msg = &ns.payload->msg});
        } catch (...) {
            fast_task::io_deadline_node::disarm(ns.deadline);
            throw;
        }
        return false;
    }

    bool udp_socket::enter_recvv(const task& t, opaque_network_state& state, uint32_t& bytes_read, std::span<std::span<uint8_t>> buffers, address& sender, fast_task::time_point dl) {
        const int fd = handle ? handle->get_socket() : INVALID_SOCKET;
        if (fd == INVALID_SOCKET) {
            bytes_read = 0;
            store_sync_net_error(state, EBADF);
            return true;
        }
        if (buffers.size() <= 16) {
            struct iovec stack_iov[16];
            const size_t cnt = fill_iovecs(stack_iov, buffers);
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
        auto& ns = *state.use<udp_msg_state>(common_net_completion_mgr(), &sender, &bytes_read);
        ns.payload->set_iovs(buffers);
        if (!arm_linux_net_deadline(ns, dl, 0)) {
            bytes_read = 0;
            return true;
        }
        ns.awaiting_task = t;
        try {
            io::post_op(&ns, {.op = io::io_op::recvmsg, .fd = fd, .msg = &ns.payload->msg});
        } catch (...) {
            fast_task::io_deadline_node::disarm(ns.deadline);
            throw;
        }
        return false;
    }

    bool udp_socket::enter_sendv(const task& t, opaque_network_state& state, uint32_t& bytes_sent, std::span<const std::span<const uint8_t>> data, const address& to, fast_task::time_point dl) {
        const int fd = handle ? handle->get_socket() : INVALID_SOCKET;
        if (fd == INVALID_SOCKET) {
            bytes_sent = 0;
            store_sync_net_error(state, EBADF);
            return true;
        }
        const bool is_ipv6 = handle->is_ipv6();
        udp_sockaddr_compact dest_addr{};
        socklen_t dest_len = 0;
        if (!copy_udp_sockaddr(to, is_ipv6, dest_addr, dest_len)) {
            bytes_sent = 0;
            store_sync_net_error(state, EAFNOSUPPORT);
            return true;
        }
        if (data.size() <= 16 && !io::worker_io::prefer_batched_submission()) {
            struct iovec stack_iov[16];
            const size_t cnt = fill_iovecs(stack_iov, data);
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
        auto& ns = *state.use<udp_msg_state>(common_net_completion_mgr(), nullptr, &bytes_sent);
        ns.payload->addr = dest_addr;
        ns.payload->msg.msg_name = &ns.payload->addr;
        ns.payload->msg.msg_namelen = dest_len;
        ns.payload->set_iovs(data);
        if (!arm_linux_net_deadline(ns, dl, 0)) {
            bytes_sent = 0;
            return true;
        }
        ns.awaiting_task = t;
        try {
            io::post_op(&ns, {.op = io::io_op::sendmsg, .fd = fd, .flags = MSG_NOSIGNAL, .msg = &ns.payload->msg});
        } catch (...) {
            fast_task::io_deadline_node::disarm(ns.deadline);
            throw;
        }
        return false;
    }

    bool udp_socket::enter_close(const task& t, opaque_network_state& state, fast_task::time_point deadline) {
        return enter_close_fd(handle, t, state, common_net_completion_mgr(), [](int) {}, deadline);
    }
}

#endif /* !_WIN32 */
