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

    std::optional<udp_peer> udp_peer::connect(const address& ip_port, const udp_configuration& config) {
        int sock = ::socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_UDP);
        if (sock == -1)
            return std::nullopt;
        udp_peer p;
        p.handle = std::make_unique<udp_handle>(sock);
        if (!p.handle->set_configuration(config))
            return std::nullopt;
        if (::connect(sock, reinterpret_cast<const sockaddr*>(ip_port.get_data()), static_cast<socklen_t>(ip_port.data_size())) == -1)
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
        close_fd_sync(handle, common_net_completion_mgr(), [](int) {});
    }

    bool udp_peer::enter_recv(const task& t, opaque_network_state& state, uint32_t& bytes_read, std::span<uint8_t> data) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_read = 0;
            store_sync_net_error(state, EBADF);
            return true;
        }
        const int fd = handle->get_socket();
        for (;;) {
            const ssize_t n = ::recv(fd, data.data(), data.size(), MSG_DONTWAIT);
            if (n >= 0) {
                bytes_read = static_cast<uint32_t>(n);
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
        auto& ns = *state.use<udp_recv_state>(common_net_completion_mgr(), nullptr, &bytes_read, data.data(), data.size());
        ns.awaiting_task = t;
        io::post_recvmsg(&ns, fd, &ns.msg, 0);
        return false;
    }

    bool udp_peer::enter_send(const task& t, opaque_network_state& state, uint32_t& bytes_sent, std::span<const uint8_t> data) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_sent = 0;
            store_sync_net_error(state, EBADF);
            return true;
        }
        const int fd = handle->get_socket();
        for (;;) {
            const ssize_t n = ::send(fd, data.data(), data.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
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
        auto& ns = *state.use<udp_send_state>(common_net_completion_mgr(), &bytes_sent, data.data(), data.size());
        ns.awaiting_task = t;
        io::post_sendmsg(&ns, fd, &ns.msg, 0);
        return false;
    }

    bool udp_peer::enter_recvv(const task& t, opaque_network_state& state, uint32_t& bytes_read, std::span<std::span<uint8_t>> buffers) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_read = 0;
            return true;
        }
        auto& ns = *state.use<udp_peer_iov_state>(common_net_completion_mgr(), &bytes_read);
        ns.bufs = alloc_iovecs(buffers.size(), udp_peer_iov_state::inline_cap, ns.inline_bufs, ns.alloc_tier);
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
        io::post_recvmsg(&ns, handle->get_socket(), &ns.msg, 0);
        return false;
    }

    bool udp_peer::enter_sendv(const task& t, opaque_network_state& state, uint32_t& bytes_sent, std::span<const std::span<const uint8_t>> data) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_sent = 0;
            return true;
        }
        auto& ns = *state.use<udp_peer_iov_state>(common_net_completion_mgr(), &bytes_sent);
        ns.bufs = alloc_iovecs(data.size(), udp_peer_iov_state::inline_cap, ns.inline_bufs, ns.alloc_tier);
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
        io::post_sendmsg(&ns, handle->get_socket(), &ns.msg, 0);
        return false;
    }

    bool udp_peer::enter_close(const task& t, opaque_network_state& state) {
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
