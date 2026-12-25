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

    std::optional<tcp_socket> tcp_socket::connect(const address& ip_port, const tcp_configuration& config) {
        std::optional<tcp_socket> res;
        opaque_network_state state;
        wait_sync_net_op([&](const task& t) {
            return tcp_socket::enter_connect(t, state, res, ip_port, config);
        });
        return res;
    }

    std::optional<tcp_socket> tcp_socket::connect(const address& ip_port, uint8_t* data, int32_t& size, const tcp_configuration& config) {
        std::optional<tcp_socket> res;
        opaque_network_state state;
        wait_sync_net_op([&](const task& t) {
            return tcp_socket::enter_connect(t, state, res, ip_port, data, size, config);
        });
        return res;
    }

    int32_t tcp_socket::recv(std::span<uint8_t> data) {
        opaque_network_state state;
        int32_t bytes_read = 0;
        wait_sync_net_op([&](const task& t) {
            return tcp_socket::enter_recv(t, state, bytes_read, data);
        });
        return bytes_read;
    }

    int32_t tcp_socket::recvv(std::span<std::span<uint8_t>> data) {
        opaque_network_state state;
        int32_t bytes_read = 0;
        wait_sync_net_op([&](const task& t) {
            return tcp_socket::enter_recvv(t, state, bytes_read, data);
        });
        return bytes_read;
    }

    int32_t tcp_socket::send(std::span<const uint8_t> data) {
        opaque_network_state state;
        int32_t res = 0;
        wait_sync_net_op([&](const task& t) {
            return tcp_socket::enter_send(t, state, res, data);
        });
        return res;
    }

    int32_t tcp_socket::sendv(std::span<const std::span<const uint8_t>> data) {
        opaque_network_state state;
        int32_t res = 0;
        wait_sync_net_op([&](const task& t) {
            return tcp_socket::enter_sendv(t, state, res, data);
        });
        return res;
    }

    void tcp_socket::shutdown(shutdown_mode mode) {
        opaque_network_state state;
        (void)enter_shutdown(task{}, state, mode);
    }

    void tcp_socket::reset() {
        close_fd_sync(handle, socket_completion_mgr(), [](int fd) {
            linger lingerStruct;
            lingerStruct.l_onoff = 1;
            lingerStruct.l_linger = 0;
            ::setsockopt(fd, SOL_SOCKET, SO_LINGER, &lingerStruct, sizeof(lingerStruct));
        });
    }

    void tcp_socket::close() {
        close_fd_sync(handle, socket_completion_mgr(), [](int) {});
    }

    void tcp_socket::set_configuration(const tcp_configuration& config) {
        if (handle)
            handle->set_configuration(config);
    }

    uint32_t tcp_socket::available_bytes() const noexcept {
        if (!handle || handle->get_socket() == INVALID_SOCKET)
            return 0;
        int value = 0;
        int result = ::ioctl(handle->get_socket(), FIONREAD, &value);
        if (result == -1)
            return 0;
        return value;
    }

    bool tcp_socket::is_open() const noexcept {
        return handle && handle->get_socket() != INVALID_SOCKET;
    }

    address tcp_socket::local_address() const noexcept {
        if (!handle || handle->get_socket() == INVALID_SOCKET)
            return address();

        sockaddr_storage addr{};
        socklen_t addr_len = sizeof(addr);
        if (getsockname(handle->get_socket(), reinterpret_cast<sockaddr*>(&addr), &addr_len) == -1)
            return address();
        return to_address(&addr);
    }

    address tcp_socket::remote_address() const noexcept {
        if (!handle || handle->get_socket() == INVALID_SOCKET)
            return address();

        sockaddr_storage addr{};
        socklen_t addr_len = sizeof(addr);
        if (getpeername(handle->get_socket(), reinterpret_cast<sockaddr*>(&addr), &addr_len) == -1)
            return address();
        return to_address(&addr);
    }

    struct FT_API_LOCAL connect_state : public native_state {
        std::optional<tcp_socket>* out_socket = nullptr;
        sockaddr_storage dest_addr{};

        connect_state(io::io_callback mgr, std::optional<tcp_socket>* out, const address& ip_port)
            : native_state(mgr), out_socket(out) {
            memcpy(&dest_addr, ip_port.get_data(), sizeof(dest_addr));
            on_complete = [](void* base) {
                auto* s = static_cast<connect_state*>(base);
                if (s->error != 0 && s->out_socket)
                    *s->out_socket = std::nullopt;
            };
        }
    };

    bool tcp_socket::enter_connect(const task& t, opaque_network_state& state, std::optional<tcp_socket>& res, const address& ip_port, const tcp_configuration& config) {
        SOCKET clientSocket = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_TCP);
        if (clientSocket == INVALID_SOCKET) {
            res = std::nullopt;
            return true;
        }
        auto mgr = std::make_unique<manager>(clientSocket);
        if (!mgr->set_configuration(config)) {
            res = std::nullopt;
            return true;
        }

        auto& n_state = *state.use<connect_state>(socket_completion_mgr(), &res, ip_port);
        n_state.awaiting_task = t;

        tcp_socket new_sock;
        new_sock.handle = std::move(mgr);
        res = std::move(new_sock);

        io::post_connect(&n_state, clientSocket, reinterpret_cast<sockaddr*>(&n_state.dest_addr), sizeof(n_state.dest_addr));
        return false;
    }

    bool tcp_socket::enter_connect(const task& t, opaque_network_state& state, std::optional<tcp_socket>& res, const address& ip_port, uint8_t* data, int32_t& size, const tcp_configuration& config) {
        SOCKET clientSocket = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_TCP);
        if (clientSocket == INVALID_SOCKET) {
            res = std::nullopt;
            return true;
        }
        auto mgr = std::make_unique<manager>(clientSocket);
        if (!mgr->set_configuration(config)) {
            res = std::nullopt;
            return true;
        }

        auto& n_state = *state.use<connect_state>(socket_completion_mgr(), &res, ip_port);
        n_state.awaiting_task = t;
        n_state.out_processed_bytes = &size;

        tcp_socket new_sock;
        new_sock.handle = std::move(mgr);
        res = std::move(new_sock);

        io::post_fast_connect(&n_state, clientSocket, reinterpret_cast<sockaddr*>(&n_state.dest_addr), sizeof(n_state.dest_addr), data, size);
        return false;
    }

    bool tcp_socket::enter_recv(const task& t, opaque_network_state& state, int32_t& bytes_read, std::span<uint8_t> data) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_read = -1;
            store_sync_net_error(state, EBADF);
            return true;
        }
        const int fd = handle->get_socket();
        for (;;) {
            const ssize_t n = ::recv(fd, data.data(), data.size(), MSG_DONTWAIT);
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

        auto& n_state = *state.use<native_state>(socket_completion_mgr());
        n_state.awaiting_task = t;
        n_state.out_processed_bytes = &bytes_read;
        io::post_recv(&n_state, fd, data.data(), data.size(), 0);
        return false;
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
                free_iovecs(bufs, alloc_tier);
            }
        };
        static_assert(sizeof(recvv_state) <= sizeof(opaque_network_state::data), "recvv_state exceeded opaque_network_state::data");

        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_read = -1;
            store_sync_net_error(state, EBADF);
            return true;
        }
        const int fd = handle->get_socket();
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

        n_state.awaiting_task = t;
        n_state.out_processed_bytes = &bytes_read;
        io::post_readv(&n_state, fd, n_state.bufs, buf_count, 0);
        return false;
    }

    bool tcp_socket::enter_send(const task& t, opaque_network_state& state, int32_t& bytes_sent, std::span<const uint8_t> data) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_sent = -1;
            store_sync_net_error(state, EBADF);
            return true;
        }
        const int fd = handle->get_socket();
        for (;;) {
            const ssize_t n = ::send(fd, data.data(), data.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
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

        auto& ns = *state.use<native_state>(socket_completion_mgr());
        ns.awaiting_task = t;
        ns.out_processed_bytes = &bytes_sent;
        io::post_send(&ns, fd, const_cast<char*>(reinterpret_cast<const char*>(data.data())), data.size(), MSG_NOSIGNAL);
        return false;
    }

    bool tcp_socket::enter_sendv(const task& t, opaque_network_state& state, int32_t& bytes_sent, std::span<const std::span<const uint8_t>> data) {
        static constexpr size_t max_inline_buffers = (sizeof(opaque_network_state::data) - sizeof(native_state) - sizeof(struct iovec*) - sizeof(uint8_t)) / sizeof(struct iovec);

        struct FT_API_LOCAL sendv_state : public native_state {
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
                free_iovecs(bufs, alloc_tier);
            }
        };
        static_assert(sizeof(sendv_state) <= sizeof(opaque_network_state::data), "sendv_state exceeded opaque_network_state::data");

        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_sent = -1;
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

        n_state.awaiting_task = t;
        n_state.out_processed_bytes = &bytes_sent;
        io::post_writev(&n_state, fd, n_state.bufs, buf_count, 0);
        return false;
    }

    bool tcp_socket::enter_shutdown(const task&, opaque_network_state& state, shutdown_mode mode) {
        if (!handle || handle->get_socket() == INVALID_SOCKET)
            return true;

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

        int res = ::shutdown(handle->get_socket(), how);

        auto& ns = *state.use<native_state>(socket_completion_mgr());
        ns.awaiting_task = nullptr;

        if (res == -1)
            ns.error = errno;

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
        ns.awaiting_task = t;
        io::post_close(&ns, fd);
        return false;
    }

    bool tcp_socket::enter_close(const task& t, opaque_network_state& state) {
        if (!handle)
            return true;
        int fd = handle->detach_socket();
        if (fd == INVALID_SOCKET)
            return true;

        auto& ns = *state.use<native_state>(socket_completion_mgr());
        ns.awaiting_task = t;
        io::post_close(&ns, fd);
        return false;
    }
}

#endif /* !_WIN32 */
