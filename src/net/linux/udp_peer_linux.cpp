// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include "udp_linux_internal.hpp"

namespace fast_task::net {
    udp_peer::udp_peer() = default;
    udp_peer::udp_peer(udp_peer&&) = default;
    udp_peer& udp_peer::operator=(udp_peer&&) = default;
    udp_peer::~udp_peer() = default;

    udp_peer udp_peer::connect(const address& ip_port, const udp_configuration& config) {
        auto res = connect(as_expected, ip_port, config);
        if (!res)
            throw std::system_error(res.error());
        return std::move(*res);
    }

#if __cplusplus >= 202002
    polyfill::expected<udp_peer, std::error_code> udp_peer::connect(as_expected_t, const address& ip_port, const udp_configuration& config) {
        const bool use_ipv6 = ipv6_supported();
        if (!use_ipv6 && !config.allow_ip4)
            return polyfill::unexpected(std::error_code(EAFNOSUPPORT, std::system_category()));
        sockaddr_storage peer_addr{};
        socklen_t peer_len = 0;
        if (!copy_sockaddr_for_socket(ip_port, use_ipv6, peer_addr, peer_len))
            return polyfill::unexpected(std::error_code(EAFNOSUPPORT, std::system_category()));
        int sock = create_posix_socket(use_ipv6 ? AF_INET6 : AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (sock == -1)
            return polyfill::unexpected(std::error_code(errno, std::system_category()));
        udp_peer p;
        p.handle = std::make_unique<udp_handle>(sock, use_ipv6);
        if (!p.handle->set_configuration(config))
            return polyfill::unexpected(std::error_code(errno, std::system_category()));
        if (::connect(sock, reinterpret_cast<const sockaddr*>(&peer_addr), peer_len) == -1)
            return polyfill::unexpected(std::error_code(errno, std::system_category()));
        return p;
    }
#endif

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
        close_fd_sync(handle, common_net_completion_mgr(), [](int) {});
    }

    bool udp_peer::enter_recv(const task& t, opaque_network_state& state, uint32_t& bytes_read, std::span<uint8_t> data, fast_task::time_point dl) {
        const int fd = handle ? handle->get_socket() : INVALID_SOCKET;
        if (fd == INVALID_SOCKET) {
            bytes_read = 0;
            store_sync_net_error(state, EBADF);
            return true;
        }
        if (try_speculative_sock_io(
                [fd, &data]() noexcept { return ::recv(fd, data.data(), data.size(), MSG_DONTWAIT); },
                [&](ssize_t n) noexcept {
                    bytes_read = static_cast<uint32_t>(n);
                    store_sync_net_error(state, 0);
                },
                [&](int err) noexcept {
                    bytes_read = 0;
                    store_sync_net_error(state, err);
                })) {
            return true;
        }
        auto& ns = *state.use<udp_msg_state>(common_net_completion_mgr(), nullptr, &bytes_read);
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

    bool udp_peer::enter_send(const task& t, opaque_network_state& state, uint32_t& bytes_sent, std::span<const uint8_t> data, fast_task::time_point dl) {
        const int fd = handle ? handle->get_socket() : INVALID_SOCKET;
        if (fd == INVALID_SOCKET) {
            bytes_sent = 0;
            store_sync_net_error(state, EBADF);
            return true;
        }
        if (try_speculative_sock_io(
                [fd, &data]() noexcept { return ::send(fd, data.data(), data.size(), MSG_NOSIGNAL | MSG_DONTWAIT); },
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
        auto& ns = *state.use<udp_msg_state>(common_net_completion_mgr(), nullptr, &bytes_sent);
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

    bool udp_peer::enter_recvv(const task& t, opaque_network_state& state, uint32_t& bytes_read, std::span<std::span<uint8_t>> buffers, fast_task::time_point dl) {
        const int fd = handle ? handle->get_socket() : INVALID_SOCKET;
        if (fd == INVALID_SOCKET) {
            bytes_read = 0;
            store_sync_net_error(state, EBADF);
            return true;
        }
        auto& ns = *state.use<udp_msg_state>(common_net_completion_mgr(), nullptr, &bytes_read);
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

    bool udp_peer::enter_sendv(const task& t, opaque_network_state& state, uint32_t& bytes_sent, std::span<const std::span<const uint8_t>> data, fast_task::time_point dl) {
        const int fd = handle ? handle->get_socket() : INVALID_SOCKET;
        if (fd == INVALID_SOCKET) {
            bytes_sent = 0;
            store_sync_net_error(state, EBADF);
            return true;
        }
        auto& ns = *state.use<udp_msg_state>(common_net_completion_mgr(), nullptr, &bytes_sent);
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

    bool udp_peer::enter_close(const task& t, opaque_network_state& state, fast_task::time_point deadline) {
        return enter_close_fd(handle, t, state, common_net_completion_mgr(), [](int) {}, deadline);
    }
}

#endif /* !_WIN32 */
