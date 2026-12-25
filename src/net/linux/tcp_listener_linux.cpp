// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include "net_linux_common.hpp"

namespace fast_task::net {
    class tcp_listener::manager {
        std::atomic<int> sock{-1};

    public:
        static void* operator new(size_t size) {
            if (size <= small_64_allocator::block_size - sizeof(uint16_t))
                return alloc_pool_64();
            return ::operator new(size);
        }

        static void operator delete(void* p, size_t size) noexcept {
            if (!p)
                return;
            if (size <= small_64_allocator::block_size - sizeof(uint16_t))
                free_pool_64(p);
            else
                ::operator delete(p);
        }

        explicit manager(int s) : sock(s) {}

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

        int get_socket() const noexcept {
            return sock.load(std::memory_order_acquire);
        }

        int detach_socket() noexcept {
            return sock.exchange(INVALID_SOCKET, std::memory_order_acq_rel);
        }

        bool set_configuration(const tcp_configuration& config) {
            int fd = get_socket();
            if (fd == INVALID_SOCKET)
                return false;
            int cfg = !config.allow_ip4;
            if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &cfg, sizeof(cfg)) == -1)
                return false;

            cfg = !config.enable_delay;
            if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &cfg, sizeof(cfg)) == -1)
                return false;

            if (!set_socket_timeout(fd, SO_RCVTIMEO, config.recv_timeout_ms))
                return false;

            if (!set_socket_timeout(fd, SO_SNDTIMEO, config.send_timeout_ms))
                return false;

            cfg = config.enable_keep_alive;
            if (setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &cfg, sizeof(cfg)) == -1)
                return false;
            if (config.enable_keep_alive) {
                int kcfg = static_cast<int>(std::max<uint32_t>(1, config.keep_alive_settings.idle_ms / 1000));
                if (setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &kcfg, sizeof(kcfg)) == -1)
                    return false;
                kcfg = static_cast<int>(std::max<uint32_t>(1, config.keep_alive_settings.interval_ms / 1000));
                if (setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &kcfg, sizeof(kcfg)) == -1)
                    return false;
                kcfg = config.keep_alive_settings.retry_count == 0 ? 3 : config.keep_alive_settings.retry_count;
                if (setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &kcfg, sizeof(kcfg)) == -1)
                    return false;
                kcfg = static_cast<int>(config.keep_alive_settings.user_timeout_ms);
                if (setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &kcfg, sizeof(kcfg)) == -1)
                    return false;
            }
            return true;
        }
    };

    struct FT_API_LOCAL accept_state : public native_state {
        std::optional<tcp_socket>* out_socket = nullptr;
        int32_t new_fd = -1;

        explicit accept_state(io::io_callback mgr) : native_state(mgr) {
            out_processed_bytes = &new_fd;
        }
    };

    tcp_listener::tcp_listener() = default;
    tcp_listener::tcp_listener(tcp_listener&&) = default;
    tcp_listener& tcp_listener::operator=(tcp_listener&&) = default;
    tcp_listener::~tcp_listener() = default;

    std::optional<tcp_listener> tcp_listener::bind(const address& ip_port, const tcp_configuration& config) {
        int sock = ::socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_TCP);
        if (sock == INVALID_SOCKET)
            return std::nullopt;
        auto mgr = std::make_unique<manager>(sock);
        if (!mgr->set_configuration(config))
            return std::nullopt;
        if (::bind(sock, reinterpret_cast<sockaddr*>(ip_port.get_data()), ip_port.data_size()) == -1)
            return std::nullopt;
        if (::listen(sock, SOMAXCONN) == -1)
            return std::nullopt;

        tcp_listener new_listener;
        new_listener.handle = std::move(mgr);
        return new_listener;
    }

    std::optional<tcp_socket> tcp_listener::accept() {
        std::optional<tcp_socket> res;
        opaque_network_state state;
        wait_sync_net_op([&](const task& t) {
            return enter_accept(t, state, res);
        });
        return res;
    }

    void tcp_listener::close() {
        close_fd_sync(handle, common_net_completion_mgr(), [](int) {});
    }

    bool tcp_listener::is_open() const noexcept {
        return handle && handle->get_socket() != INVALID_SOCKET;
    }

    address tcp_listener::local_address() const noexcept {
        if (!handle || handle->get_socket() == INVALID_SOCKET)
            return address();
        sockaddr_storage addr{};
        socklen_t addr_len = sizeof(addr);
        if (getsockname(handle->get_socket(), reinterpret_cast<sockaddr*>(&addr), &addr_len) == -1)
            return address();
        return to_address(&addr);
    }

    address tcp_listener::remote_address() const noexcept {
        return address();
    }

    bool tcp_listener::enter_close(const task& t, opaque_network_state& state) {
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

    bool tcp_listener::enter_accept(const task& t, opaque_network_state& state, std::optional<tcp_socket>& res) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            res = std::nullopt;
            store_sync_net_error(state, EBADF);
            return true;
        }
        const int fd = handle->get_socket();
        for (;;) {
            const int nfd = ::accept4(fd, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
            if (nfd >= 0) {
                try {
                    tcp_socket new_sock;
                    new_sock.handle = std::make_unique<tcp_socket::manager>(nfd);
                    res = std::move(new_sock);
                    store_sync_net_error(state, 0);
                } catch (...) {
                    ::close(nfd);
                    res = std::nullopt;
                    store_sync_net_error(state, ENOMEM);
                }
                return true;
            }
            const int err = errno;
            if (err == EINTR)
                continue;
            if (err == EAGAIN || err == EWOULDBLOCK)
                break;
            res = std::nullopt;
            store_sync_net_error(state, err);
            return true;
        }
        auto& ns = *state.use<accept_state>(common_net_completion_mgr());
        ns.awaiting_task = t;
        ns.out_socket = &res;
        ns.on_complete = [](void* base) {
            auto* s = static_cast<accept_state*>(base);
            if (s->error == 0 && s->new_fd >= 0 && s->out_socket) {
                tcp_socket new_sock;
                new_sock.handle = std::make_unique<tcp_socket::manager>(s->new_fd);
                *s->out_socket = std::move(new_sock);
            } else if (s->out_socket) {
                *s->out_socket = std::nullopt;
            }
        };
        io::post_accept(&ns, fd, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
        return false;
    }
}

#endif /* !_WIN32 */
