// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include "net_linux_common.hpp"

namespace fast_task::net {
    class tcp_listener::manager : public detail::small_64_pooled {
        std::atomic<int> sock{-1};
        uint32_t recv_timeout_ms_ = 0;
        uint32_t send_timeout_ms_ = 0;
        bool ipv6_socket_ = true;

    public:
        explicit manager(int s, bool ipv6 = true) : sock(s), ipv6_socket_(ipv6) {}

        ~manager() {
            int fd = sock.exchange(INVALID_SOCKET, std::memory_order_acq_rel);
            if (fd != INVALID_SOCKET) {
                io::cleanup_fd(fd);
                ::close(fd);
            }
        }

        manager(const manager&) = delete;
        manager& operator=(const manager&) = delete;
        manager(manager&&) = delete;
        manager& operator=(manager&&) = delete;

        bool is_ipv6() const noexcept {
            return ipv6_socket_;
        }

        uint32_t recv_timeout_ms() const noexcept {
            return recv_timeout_ms_;
        }

        uint32_t send_timeout_ms() const noexcept {
            return send_timeout_ms_;
        }

        int get_socket() const noexcept {
            return sock.load(std::memory_order_acquire);
        }

        int detach_socket() noexcept {
            return sock.exchange(INVALID_SOCKET, std::memory_order_acq_rel);
        }

        bool set_configuration(const tcp_configuration& config) {
            return configure_tcp_socket_options(get_socket(), ipv6_socket_, config, &recv_timeout_ms_, &send_timeout_ms_);
        }
    };

    struct FT_API_LOCAL accept_state : public native_state {
        std::optional<tcp_socket>* out_socket = nullptr;
        int32_t new_fd = -1;
        uint32_t recv_timeout_ms = 0;
        uint32_t send_timeout_ms = 0;
        bool ipv6_socket = true;

        accept_state(io::io_callback mgr, bool ipv6) : native_state(mgr), ipv6_socket(ipv6) {
            out_processed_bytes = &new_fd;
        }

        ~accept_state() {
            cancel_and_wait();
            if (new_fd >= 0) {
                ::close(new_fd);
                new_fd = -1;
            }
        }
    };

    tcp_listener::tcp_listener() = default;
    tcp_listener::tcp_listener(tcp_listener&&) = default;
    tcp_listener& tcp_listener::operator=(tcp_listener&&) = default;
    tcp_listener::~tcp_listener() = default;

    tcp_listener tcp_listener::bind(const address& ip_port, const tcp_configuration& config) {
        auto res = bind(as_expected, ip_port, config);
        if (!res)
            throw std::system_error(res.error());
        return std::move(*res);
    }

#if __cplusplus >= 202002
    polyfill::expected<tcp_listener, std::error_code> tcp_listener::bind(as_expected_t, const address& ip_port, const tcp_configuration& config) {
        const bool use_ipv6 = ipv6_supported();
        if (!use_ipv6 && !config.allow_ip4)
            return polyfill::unexpected(std::error_code(EAFNOSUPPORT, std::system_category()));
        sockaddr_storage bind_addr{};
        socklen_t bind_len = 0;
        if (!copy_sockaddr_for_socket(ip_port, use_ipv6, bind_addr, bind_len))
            return polyfill::unexpected(std::error_code(EAFNOSUPPORT, std::system_category()));

        int sock = ::socket(use_ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_TCP);
        if (sock == INVALID_SOCKET)
            return polyfill::unexpected(std::error_code(errno, std::system_category()));
        auto mgr = std::make_unique<manager>(sock, use_ipv6);
        if (!mgr->set_configuration(config))
            return polyfill::unexpected(std::error_code(errno, std::system_category()));
        if (::bind(sock, reinterpret_cast<const sockaddr*>(&bind_addr), bind_len) == -1)
            return polyfill::unexpected(std::error_code(errno, std::system_category()));
#ifdef TCP_FASTOPEN
        if (config.use_fast_open) {
            int qlen = 128;
            (void)::setsockopt(sock, IPPROTO_TCP, TCP_FASTOPEN, &qlen, sizeof(qlen));
        }
#endif
        if (::listen(sock, SOMAXCONN) == -1)
            return polyfill::unexpected(std::error_code(errno, std::system_category()));

        tcp_listener new_listener;
        new_listener.handle = std::move(mgr);
        return new_listener;
    }
#endif

    bool tcp_listener::is_open() const noexcept {
        return handle && handle->get_socket() != INVALID_SOCKET;
    }

    address tcp_listener::local_address() const noexcept {
        const int fd = handle ? handle->get_socket() : INVALID_SOCKET;
        if (fd == INVALID_SOCKET)
            return address();
        sockaddr_storage addr{};
        socklen_t addr_len = sizeof(addr);
        if (getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &addr_len) == -1)
            return address();
        return to_address(&addr);
    }

    bool tcp_listener::enter_close(const task& t, opaque_network_state& state) {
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

    bool tcp_listener::enter_accept(const task& t, opaque_network_state& state, std::optional<tcp_socket>& res) {
        const int fd = handle ? handle->get_socket() : INVALID_SOCKET;
        if (fd == INVALID_SOCKET) {
            res = std::nullopt;
            store_sync_net_error(state, EBADF);
            return true;
        }
        const bool ipv6 = handle->is_ipv6();
        const uint32_t recv_to = handle->recv_timeout_ms();
        const uint32_t send_to = handle->send_timeout_ms();
        if (try_speculative_sock_io(
                [&] { return ::accept4(fd, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK); },
                [&](int nfd) {
                    try {
                        tcp_socket new_sock;
                        auto smgr = std::make_unique<tcp_socket::manager>(nfd, ipv6);
                        smgr->set_inherited_timeouts(recv_to, send_to);
                        new_sock.handle = std::move(smgr);
                        res = std::move(new_sock);
                        store_sync_net_error(state, 0);
                    } catch (...) {
                        ::close(nfd);
                        res = std::nullopt;
                        store_sync_net_error(state, ENOMEM);
                    }
                },
                [&](int err) {
                    res = std::nullopt;
                    store_sync_net_error(state, err);
                }
            )) {
            return true;
        }
        auto& ns = *state.use<accept_state>(common_net_completion_mgr(), ipv6);
        ns.recv_timeout_ms = recv_to;
        ns.send_timeout_ms = send_to;
        ns.out_socket = &res;
        ns.on_complete = [](void* base) {
            auto* s = static_cast<accept_state*>(base);
            if (s->error == 0 && s->new_fd >= 0 && s->out_socket) {
                const int accepted_fd = s->new_fd;
                s->new_fd = -1;
                try {
                    tcp_socket new_sock;
                    auto smgr = std::make_unique<tcp_socket::manager>(accepted_fd, s->ipv6_socket);
                    smgr->set_inherited_timeouts(s->recv_timeout_ms, s->send_timeout_ms);
                    new_sock.handle = std::move(smgr);
                    *s->out_socket = std::move(new_sock);
                } catch (...) {
                    ::close(accepted_fd);
                    s->error = ENOMEM;
                    *s->out_socket = std::nullopt;
                }
            } else {
                if (s->new_fd >= 0) {
                    ::close(s->new_fd);
                    s->new_fd = -1;
                }
                if (s->out_socket)
                    *s->out_socket = std::nullopt;
            }
        };
        if (!arm_linux_net_deadline(ns, 0)) {
            res = std::nullopt;
            return true;
        }
        ns.awaiting_task = t;
        try {
            io::post_op(&ns, {.op = io::io_op::accept, .fd = fd, .flags = SOCK_CLOEXEC | SOCK_NONBLOCK});
        } catch (...) {
            fast_task::io_deadline_node::disarm(ns.deadline);
            throw;
        }
        return false;
    }
}

#endif /* !_WIN32 */
