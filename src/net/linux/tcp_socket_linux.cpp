// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include "net_linux_common.hpp"

namespace fast_task::net {
    tcp_socket::tcp_socket() = default;
    tcp_socket::tcp_socket(tcp_socket&&) = default;
    tcp_socket& tcp_socket::operator=(tcp_socket&&) = default;
    tcp_socket::~tcp_socket() = default;

    void tcp_socket::close() {
        close_fd_sync(handle, socket_completion_mgr(), [](int) {});
    }

    void tcp_socket::set_configuration(const tcp_configuration& config) {
        if (handle)
            handle->set_configuration(config);
    }

    uint32_t tcp_socket::available_bytes() const noexcept {
        const int fd = handle ? handle->get_socket() : INVALID_SOCKET;
        if (fd == INVALID_SOCKET)
            return 0;
        int value = 0;
        int result = ::ioctl(fd, FIONREAD, &value);
        if (result == -1)
            return 0;
        return value;
    }

    bool tcp_socket::is_open() const noexcept {
        return handle && handle->get_socket() != INVALID_SOCKET;
    }

    address tcp_socket::local_address() const noexcept {
        const int fd = handle ? handle->get_socket() : INVALID_SOCKET;
        if (fd == INVALID_SOCKET)
            return address();

        sockaddr_storage addr{};
        socklen_t addr_len = sizeof(addr);
        if (getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &addr_len) == -1)
            return address();
        return to_address(&addr);
    }

    address tcp_socket::remote_address() const noexcept {
        const int fd = handle ? handle->get_socket() : INVALID_SOCKET;
        if (fd == INVALID_SOCKET)
            return address();

        sockaddr_storage addr{};
        socklen_t addr_len = sizeof(addr);
        if (getpeername(fd, reinterpret_cast<sockaddr*>(&addr), &addr_len) == -1)
            return address();
        return to_address(&addr);
    }

    struct FT_API_LOCAL connect_state : public native_state {
        std::optional<tcp_socket>* out_socket = nullptr;
        tcp_socket pending_sock;
        sockaddr_storage dest_addr{};
        socklen_t dest_len = 0;

        connect_state(
            io::io_callback mgr,
            std::optional<tcp_socket>* out,
            tcp_socket pending,
            const sockaddr_storage& addr,
            socklen_t addr_len
        )
            : native_state(mgr), out_socket(out), pending_sock(std::move(pending)), dest_addr(addr), dest_len(addr_len) {
            on_complete = [](void* base) {
                auto* s = static_cast<connect_state*>(base);
                if (s->error != 0) {
                    if (s->out_socket)
                        *s->out_socket = std::nullopt;
                    s->pending_sock = tcp_socket{};
                } else if (s->out_socket && s->pending_sock.is_open()) {
                    *s->out_socket = std::move(s->pending_sock);
                }
            };
        }

        ~connect_state() {
            cancel_and_wait();
            fast_task::io_deadline_node::disarm(deadline);
            pending_sock = tcp_socket{};
        }
    };
    static_assert(sizeof(connect_state) <= sizeof(opaque_network_state::data), "connect_state exceeded opaque_network_state::data");

    bool tcp_socket::enter_connect(const task& t, opaque_network_state& state, std::optional<tcp_socket>& res, const address& ip_port, const tcp_configuration& config) {
        res = std::nullopt;
        const bool use_ipv6 = ipv6_supported();
        if (!use_ipv6 && !config.allow_ip4) {
            store_sync_net_error(state, EAFNOSUPPORT);
            return true;
        }
        sockaddr_storage target_addr{};
        socklen_t target_len = 0;
        if (!copy_sockaddr_for_socket(ip_port, use_ipv6, target_addr, target_len)) {
            store_sync_net_error(state, EAFNOSUPPORT);
            return true;
        }
        SOCKET clientSocket = socket(use_ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_TCP);
        if (clientSocket == INVALID_SOCKET) {
            store_sync_net_error(state, errno);
            return true;
        }
        auto mgr = std::make_unique<manager>(clientSocket, use_ipv6);
        if (!mgr->set_configuration(config)) {
            store_sync_net_error(state, errno);
            return true;
        }

        tcp_socket pending_sock;
        pending_sock.handle = std::move(mgr);
        auto& n_state = *state.use<connect_state>(socket_completion_mgr(), &res, std::move(pending_sock), target_addr, target_len);
        if (!arm_linux_net_deadline(n_state, config.connection_timeout_ms)) {
            res = std::nullopt;
            n_state.pending_sock = tcp_socket{};
            return true;
        }
        n_state.awaiting_task = t;
        try {
            io::post_op(&n_state, {
                .op = io::io_op::connect,
                .fd = clientSocket,
                .target_addr = reinterpret_cast<const sockaddr*>(&n_state.dest_addr),
                .target_len = n_state.dest_len,
            });
        } catch (...) {
            fast_task::io_deadline_node::disarm(n_state.deadline);
            n_state.pending_sock = tcp_socket{};
            throw;
        }
        return false;
    }

    bool tcp_socket::enter_connect(const task& t, opaque_network_state& state, std::optional<tcp_socket>& res, const address& ip_port, uint8_t* data, int32_t& size, const tcp_configuration& config) {
        res = std::nullopt;
        const bool use_ipv6 = ipv6_supported();
        if (!use_ipv6 && !config.allow_ip4) {
            size = -1;
            store_sync_net_error(state, EAFNOSUPPORT);
            return true;
        }
        sockaddr_storage target_addr{};
        socklen_t target_len = 0;
        if (!copy_sockaddr_for_socket(ip_port, use_ipv6, target_addr, target_len)) {
            size = -1;
            store_sync_net_error(state, EAFNOSUPPORT);
            return true;
        }
        SOCKET clientSocket = socket(use_ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_TCP);
        if (clientSocket == INVALID_SOCKET) {
            size = -1;
            store_sync_net_error(state, errno);
            return true;
        }
        auto mgr = std::make_unique<manager>(clientSocket, use_ipv6);
        if (!mgr->set_configuration(config)) {
            size = -1;
            store_sync_net_error(state, errno);
            return true;
        }
#ifdef TCP_FASTOPEN_CONNECT
        if (config.use_fast_open) {
            int enable_tfo = 1;
            (void)::setsockopt(clientSocket, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, &enable_tfo, sizeof(enable_tfo));
        }
#endif

        tcp_socket pending_sock;
        pending_sock.handle = std::move(mgr);
        auto& n_state = *state.use<connect_state>(socket_completion_mgr(), &res, std::move(pending_sock), target_addr, target_len);
        n_state.out_processed_bytes = &size;
        if (!arm_linux_net_deadline(n_state, config.connection_timeout_ms)) {
            res = std::nullopt;
            size = -1;
            n_state.pending_sock = tcp_socket{};
            return true;
        }
        n_state.awaiting_task = t;
        try {
            io::post_op(&n_state, {
                .op = io::io_op::fast_connect,
                .fd = clientSocket,
                .buf = data,
                .len = static_cast<uint32_t>(size),
                .target_addr = reinterpret_cast<const sockaddr*>(&n_state.dest_addr),
                .target_len = n_state.dest_len,
            });
        } catch (...) {
            fast_task::io_deadline_node::disarm(n_state.deadline);
            n_state.pending_sock = tcp_socket{};
            throw;
        }
        return false;
    }

    template <class PostFn>
    static bool post_socket_op(
        const task& t,
        opaque_network_state& state,
        int32_t& out_bytes,
        uint32_t timeout_ms,
        PostFn&& post_fn
    ) {
        auto& ns = *state.use<native_state>(socket_completion_mgr());
        ns.out_processed_bytes = &out_bytes;
        if (!arm_linux_net_deadline(ns, timeout_ms)) {
            out_bytes = -1;
            return true;
        }
        ns.awaiting_task = t;
        try {
            post_fn(ns);
        } catch (...) {
            fast_task::io_deadline_node::disarm(ns.deadline);
            ns.awaiting_task = nullptr;
            throw;
        }
        return false;
    }

    bool tcp_socket::enter_recv(const task& t, opaque_network_state& state, int32_t& bytes_read, std::span<uint8_t> data) {
        const int fd = handle ? handle->get_socket() : INVALID_SOCKET;
        if (fd == INVALID_SOCKET) {
            bytes_read = -1;
            store_sync_net_error(state, EBADF);
            return true;
        }
        if (try_speculative_sock_io(
                [&] { return ::recv(fd, data.data(), data.size(), MSG_DONTWAIT); },
                [&](ssize_t n) {
                    bytes_read = static_cast<int32_t>(n);
                    store_sync_net_error(state, 0);
                },
                [&](int err) {
                    bytes_read = -1;
                    store_sync_net_error(state, err);
                }
            )) {
            return true;
        }
        return post_socket_op(t, state, bytes_read, handle->recv_timeout_ms(), [&](native_state& ns) {
            io::post_op(&ns, {.op = io::io_op::recv, .fd = fd, .buf = data.data(), .len = static_cast<uint32_t>(data.size())});
        });
    }

    bool tcp_socket::enter_recvv(const task& t, opaque_network_state& state, int32_t& bytes_read, std::span<std::span<uint8_t>> data) {
        static constexpr size_t max_inline_buffers = (sizeof(opaque_network_state::data) - sizeof(native_state) - sizeof(struct iovec*) - sizeof(uint8_t)) / sizeof(struct iovec);

        struct FT_API_LOCAL recvv_state : public native_state {
            struct iovec inline_bufs[max_inline_buffers];
            struct iovec* bufs = nullptr;
            uint8_t alloc_tier = 0;

            explicit recvv_state(io::io_callback mgr) : native_state(mgr) {
                on_complete = [](void* base) {
                    auto* s = static_cast<recvv_state*>(base);
                    free_iovecs(s->bufs, s->alloc_tier);
                };
            }

            ~recvv_state() {
                cancel_and_wait();
                fast_task::io_deadline_node::disarm(deadline);
                free_iovecs(bufs, alloc_tier);
            }
        };
        static_assert(sizeof(recvv_state) <= sizeof(opaque_network_state::data), "recvv_state exceeded opaque_network_state::data");

        const int fd = handle ? handle->get_socket() : INVALID_SOCKET;
        if (fd == INVALID_SOCKET) {
            bytes_read = -1;
            store_sync_net_error(state, EBADF);
            return true;
        }
        if (data.size() <= 16) {
            struct iovec stack_iov[16];
            size_t cnt = 0;
            for (const auto& span : data) {
                if (!span.empty()) {
                    stack_iov[cnt].iov_base = span.data();
                    stack_iov[cnt].iov_len = span.size();
                    ++cnt;
                }
            }
            if (cnt == 0) {
                bytes_read = 0;
                store_sync_net_error(state, 0);
                return true;
            }
            struct msghdr msg{};
            msg.msg_iov = stack_iov;
            msg.msg_iovlen = cnt;
            for (;;) {
                const ssize_t n = ::recvmsg(fd, &msg, MSG_DONTWAIT);
                if (n >= 0) {
                    bytes_read = static_cast<int32_t>(n);
                    store_sync_net_error(state, 0);
                    return true;
                }
                const int err = errno;
                if (err == EINTR)
                    continue;
                if (err == EAGAIN || err == EWOULDBLOCK)
                    break;
                bytes_read = -1;
                store_sync_net_error(state, err);
                return true;
            }
        }

        auto& n_state = *state.use<recvv_state>(socket_completion_mgr());
        n_state.bufs = alloc_iovecs(data.size(), max_inline_buffers, n_state.inline_bufs, n_state.alloc_tier);

        size_t buf_count = 0;
        for (const auto& span : data) {
            if (!span.empty()) {
                n_state.bufs[buf_count].iov_base = span.data();
                n_state.bufs[buf_count].iov_len = span.size();
                buf_count++;
            }
        }

        n_state.out_processed_bytes = &bytes_read;
        if (!arm_linux_net_deadline(n_state, handle->recv_timeout_ms())) {
            bytes_read = -1;
            return true;
        }
        n_state.awaiting_task = t;
        try {
            io::post_op(&n_state, {.op = io::io_op::readv, .fd = fd, .len = static_cast<uint32_t>(buf_count), .iovs = n_state.bufs});
        } catch (...) {
            fast_task::io_deadline_node::disarm(n_state.deadline);
            throw;
        }
        return false;
    }

    bool tcp_socket::enter_send(const task& t, opaque_network_state& state, int32_t& bytes_sent, std::span<const uint8_t> data) {
        const int fd = handle ? handle->get_socket() : INVALID_SOCKET;
        if (fd == INVALID_SOCKET) {
            bytes_sent = -1;
            store_sync_net_error(state, EBADF);
            return true;
        }
        if (try_speculative_sock_io(
                [&] { return ::send(fd, data.data(), data.size(), MSG_NOSIGNAL | MSG_DONTWAIT); },
                [&](ssize_t n) {
                    bytes_sent = static_cast<int32_t>(n);
                    store_sync_net_error(state, 0);
                },
                [&](int err) {
                    bytes_sent = -1;
                    store_sync_net_error(state, err);
                }
            )) {
            return true;
        }

        return post_socket_op(t, state, bytes_sent, handle->send_timeout_ms(), [&](native_state& ns) {
            io::post_op(&ns, {.op = io::io_op::send, .fd = fd, .cbuf = data.data(), .len = static_cast<uint32_t>(data.size()), .flags = MSG_NOSIGNAL});
        });
    }

    bool tcp_socket::enter_sendv(const task& t, opaque_network_state& state, int32_t& bytes_sent, std::span<const std::span<const uint8_t>> data) {
        static constexpr size_t max_inline_buffers = (sizeof(opaque_network_state::data) - sizeof(native_state) - sizeof(struct msghdr) - sizeof(struct iovec*) - sizeof(uint8_t)) / sizeof(struct iovec);

        struct FT_API_LOCAL sendv_state : public native_state {
            struct msghdr msg{};
            struct iovec inline_bufs[max_inline_buffers];
            struct iovec* bufs = nullptr;
            uint8_t alloc_tier = 0;

            explicit sendv_state(io::io_callback mgr) : native_state(mgr) {
                on_complete = [](void* base) {
                    auto* s = static_cast<sendv_state*>(base);
                    free_iovecs(s->bufs, s->alloc_tier);
                };
            }

            ~sendv_state() {
                cancel_and_wait();
                fast_task::io_deadline_node::disarm(deadline);
                free_iovecs(bufs, alloc_tier);
            }
        };
        static_assert(sizeof(sendv_state) <= sizeof(opaque_network_state::data), "sendv_state exceeded opaque_network_state::data");

        const int fd = handle ? handle->get_socket() : INVALID_SOCKET;
        if (fd == INVALID_SOCKET) {
            bytes_sent = -1;
            store_sync_net_error(state, EBADF);
            return true;
        }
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
            if (cnt == 0) {
                bytes_sent = 0;
                store_sync_net_error(state, 0);
                return true;
            }
            struct msghdr msg{};
            msg.msg_iov = stack_iov;
            msg.msg_iovlen = cnt;
            for (;;) {
                const ssize_t n = ::sendmsg(fd, &msg, MSG_NOSIGNAL | MSG_DONTWAIT);
                if (n >= 0) {
                    bytes_sent = static_cast<int32_t>(n);
                    store_sync_net_error(state, 0);
                    return true;
                }
                const int err = errno;
                if (err == EINTR)
                    continue;
                if (err == EAGAIN || err == EWOULDBLOCK)
                    break;
                bytes_sent = -1;
                store_sync_net_error(state, err);
                return true;
            }
        }

        auto& n_state = *state.use<sendv_state>(socket_completion_mgr());
        n_state.bufs = alloc_iovecs(data.size(), max_inline_buffers, n_state.inline_bufs, n_state.alloc_tier);

        size_t buf_count = 0;
        for (const auto& span : data) {
            if (!span.empty()) {
                n_state.bufs[buf_count].iov_base = const_cast<uint8_t*>(span.data());
                n_state.bufs[buf_count].iov_len = span.size();
                buf_count++;
            }
        }

        n_state.msg.msg_iov = n_state.bufs;
        n_state.msg.msg_iovlen = buf_count;
        n_state.out_processed_bytes = &bytes_sent;
        if (!arm_linux_net_deadline(n_state, handle->send_timeout_ms())) {
            bytes_sent = -1;
            return true;
        }
        n_state.awaiting_task = t;
        try {
            io::post_op(&n_state, {.op = io::io_op::sendmsg, .fd = fd, .flags = MSG_NOSIGNAL, .msg = &n_state.msg});
        } catch (...) {
            fast_task::io_deadline_node::disarm(n_state.deadline);
            throw;
        }
        return false;
    }

    bool tcp_socket::enter_shutdown(const task&, opaque_network_state& state, shutdown_mode mode) {
        const int fd = handle ? handle->get_socket() : INVALID_SOCKET;
        if (fd == INVALID_SOCKET) {
            store_sync_net_error(state, EBADF);
            return true;
        }

        int how = SHUT_RDWR;
        switch (mode) {
        case shutdown_mode::read:
            how = SHUT_RD;
            break;
        case shutdown_mode::write:
            how = SHUT_WR;
            break;
        case shutdown_mode::read_write:
            how = SHUT_RDWR;
            break;
        }

        int res = ::shutdown(fd, how);
        store_sync_net_error(state, res == -1 ? errno : 0);
        return true;
    }

    bool tcp_socket::enter_reset(const task& t, opaque_network_state& state) {
        if (!handle)
            return true;
        int fd = handle->detach_socket();
        if (fd == INVALID_SOCKET)
            return true;

        linger lingerStruct;
        lingerStruct.l_onoff = 1;
        lingerStruct.l_linger = 0;
        ::setsockopt(fd, SOL_SOCKET, SO_LINGER, &lingerStruct, sizeof(lingerStruct));

        auto& ns = *state.use<native_state>(socket_completion_mgr());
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

    bool tcp_socket::enter_close(const task& t, opaque_network_state& state) {
        if (!handle)
            return true;
        int fd = handle->detach_socket();
        if (fd == INVALID_SOCKET)
            return true;

        auto& ns = *state.use<native_state>(socket_completion_mgr());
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
