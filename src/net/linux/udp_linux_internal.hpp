// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_NET_UDP_LINUX_INTERNAL
#define SRC_NET_UDP_LINUX_INTERNAL

#ifndef _WIN32

#include "net_linux_common.hpp"

namespace fast_task::net {
    union FT_API_LOCAL udp_sockaddr_compact {
        sockaddr_in6 v6;
        sockaddr_in v4;
    };

    inline bool copy_udp_sockaddr(const address& addr, bool is_ipv6_socket, udp_sockaddr_compact& out, socklen_t& out_len) noexcept {
        sockaddr_storage tmp{};
        if (!copy_sockaddr_for_socket(addr, is_ipv6_socket, tmp, out_len) || out_len > sizeof(out))
            return false;
        std::memset(&out, 0, sizeof(out));
        std::memcpy(&out, &tmp, static_cast<size_t>(out_len));
        return true;
    }

    class udp_handle : public detail::small_64_pooled {
        std::atomic<int> sock{-1};
        bool ipv6_socket_ = true;

    public:
        explicit udp_handle(int s, bool ipv6 = true) : sock(s), ipv6_socket_(ipv6) {}

        ~udp_handle() {
            int fd = sock.exchange(INVALID_SOCKET, std::memory_order_acq_rel);
            if (fd != INVALID_SOCKET) {
                io::cleanup_fd(fd);
                ::close(fd);
            }
        }

        udp_handle(const udp_handle&) = delete;
        udp_handle& operator=(const udp_handle&) = delete;

        bool is_ipv6() const noexcept {
            return ipv6_socket_;
        }

        int get_socket() const noexcept {
            return sock.load(std::memory_order_acquire);
        }

        int detach_socket() noexcept {
            return sock.exchange(INVALID_SOCKET, std::memory_order_acq_rel);
        }

        bool set_configuration(const udp_configuration& config) {
            int fd = get_socket();
            if (fd == INVALID_SOCKET)
                return false;
            int cfg = 0;
            if (ipv6_socket_) {
                cfg = !config.allow_ip4;
                if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &cfg, sizeof(cfg)) == -1)
                    return false;
            }

            cfg = config.reuse_address ? 1 : 0;
            if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &cfg, sizeof(cfg)) == -1)
                return false;

            cfg = config.reuse_port ? 1 : 0;
            if (setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &cfg, sizeof(cfg)) == -1)
                return false;

            cfg = config.enable_broadcast ? 1 : 0;
            if (setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &cfg, sizeof(cfg)) == -1)
                return false;

            if (!set_socket_timeout(fd, SO_RCVTIMEO, config.recv_timeout_ms))
                return false;

            if (!set_socket_timeout(fd, SO_SNDTIMEO, config.send_timeout_ms))
                return false;

            if (config.recv_buffer_size > 0) {
                cfg = static_cast<int>(config.recv_buffer_size);
                if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &cfg, sizeof(cfg)) == -1)
                    return false;
            }

            if (config.send_buffer_size > 0) {
                cfg = static_cast<int>(config.send_buffer_size);
                if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &cfg, sizeof(cfg)) == -1)
                    return false;
            }

            if (config.dont_fragment) {
                if (ipv6_socket_) {
                    cfg = IPV6_PMTUDISC_DO;
                    if (setsockopt(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &cfg, sizeof(cfg)) == -1)
                        return false;
                }
                if (config.allow_ip4 || !ipv6_socket_) {
                    cfg = IP_PMTUDISC_DO;
                    if (setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &cfg, sizeof(cfg)) == -1)
                        return false;
                }
            }

            cfg = config.multicast_loopback ? 1 : 0;
            if (ipv6_socket_) {
                if (setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &cfg, sizeof(cfg)) == -1)
                    return false;
            }
            if (config.allow_ip4 || !ipv6_socket_) {
                unsigned char loop_v4 = config.multicast_loopback ? 1 : 0;
                (void)setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop_v4, sizeof(loop_v4));
            }

            cfg = config.multicast_ttl;
            if (ipv6_socket_) {
                if (setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &cfg, sizeof(cfg)) == -1)
                    return false;
            }
            if (config.allow_ip4 || !ipv6_socket_) {
                unsigned char ttl_v4 = config.multicast_ttl;
                (void)setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl_v4, sizeof(ttl_v4));
            }

            return true;
        }

        address local_address() {
            int fd = get_socket();
            if (fd == INVALID_SOCKET)
                return {};
            universal_address addr{};
            socklen_t socklen = sizeof(universal_address);
            if (getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &socklen) == -1)
                return {};
            return to_address(addr);
        }

        address remote_address() {
            int fd = get_socket();
            if (fd == INVALID_SOCKET)
                return {};
            universal_address addr{};
            socklen_t socklen = sizeof(universal_address);
            if (getpeername(fd, reinterpret_cast<sockaddr*>(&addr), &socklen) == -1)
                return {};
            return to_address(addr);
        }
    };

    struct FT_API_LOCAL udp_recv_state : public native_state {
        address* out_sender;
        uint32_t* out_bytes;
        int32_t bytes_io = 0;
        struct iovec iov{};
        struct msghdr msg{};
        sockaddr_in6 sender_addr{};

        udp_recv_state(io::io_callback h, address* sender, uint32_t* bytes, uint8_t* data, size_t size)
            : native_state(h), out_sender(sender), out_bytes(bytes) {
            out_processed_bytes = &bytes_io;
            iov.iov_base = data;
            iov.iov_len = size;
            msg.msg_iov = &iov;
            msg.msg_iovlen = 1;
            if (sender) {
                msg.msg_name = &sender_addr;
                msg.msg_namelen = sizeof(sender_addr);
            }
            on_complete = [](void* base) {
                auto* s = static_cast<udp_recv_state*>(base);
                if (s->out_bytes)
                    *s->out_bytes = s->bytes_io >= 0 ? static_cast<uint32_t>(s->bytes_io) : 0;
                if (s->out_sender && s->error == 0)
                    *s->out_sender = to_address(static_cast<void*>(&s->sender_addr));
            };
        }
    };
    static_assert(sizeof(udp_recv_state) <= sizeof(opaque_network_state::data), "udp_recv_state exceeded opaque_network_state::data");

    struct FT_API_LOCAL udp_send_state : public native_state {
        uint32_t* out_bytes;
        int32_t bytes_io = 0;
        struct iovec iov{};
        struct msghdr msg{};
        udp_sockaddr_compact dest_addr{};

        udp_send_state(io::io_callback h, uint32_t* bytes, const uint8_t* data, size_t size, const address* to = nullptr, bool is_ipv6 = true)
            : native_state(h), out_bytes(bytes) {
            out_processed_bytes = &bytes_io;
            iov.iov_base = const_cast<uint8_t*>(data);
            iov.iov_len = size;
            msg.msg_iov = &iov;
            msg.msg_iovlen = 1;
            if (to) {
                socklen_t dlen = 0;
                if (copy_udp_sockaddr(*to, is_ipv6, dest_addr, dlen)) {
                    msg.msg_name = &dest_addr;
                    msg.msg_namelen = dlen;
                }
            }
            on_complete = [](void* base) {
                auto* s = static_cast<udp_send_state*>(base);
                if (s->out_bytes)
                    *s->out_bytes = s->bytes_io >= 0 ? static_cast<uint32_t>(s->bytes_io) : 0;
            };
        }
    };
    static_assert(sizeof(udp_send_state) <= sizeof(opaque_network_state::data), "udp_send_state exceeded opaque_network_state::data");

    struct FT_API_LOCAL udp_recvv_state : public native_state {
        static constexpr size_t inline_cap = 6;
        address* out_sender;
        uint32_t* out_bytes;
        struct iovec* bufs = nullptr;
        struct msghdr msg{};
        sockaddr_in6 sender_addr{};
        int32_t bytes_io = 0;
        uint8_t alloc_tier = 0;
        struct iovec inline_bufs[inline_cap];

        udp_recvv_state(io::io_callback h, address* sender, uint32_t* bytes)
            : native_state(h), out_sender(sender), out_bytes(bytes) {
            out_processed_bytes = &bytes_io;
            if (sender) {
                msg.msg_name = &sender_addr;
                msg.msg_namelen = sizeof(sender_addr);
            }
            on_complete = [](void* base) {
                auto* s = static_cast<udp_recvv_state*>(base);
                if (s->out_bytes)
                    *s->out_bytes = s->bytes_io >= 0 ? static_cast<uint32_t>(s->bytes_io) : 0;
                if (s->out_sender && s->error == 0)
                    *s->out_sender = to_address(static_cast<void*>(&s->sender_addr));
                free_iovecs(s->bufs, s->alloc_tier);
            };
        }

        ~udp_recvv_state() {
            cancel_and_wait();
            free_iovecs(bufs, alloc_tier);
        }
    };
    static_assert(sizeof(udp_recvv_state) <= sizeof(opaque_network_state::data), "udp_recvv_state exceeded opaque_network_state::data");

    struct FT_API_LOCAL udp_sendv_state : public native_state {
        static constexpr size_t inline_cap = 6;
        uint32_t* out_bytes;
        struct iovec* bufs = nullptr;
        struct msghdr msg{};
        udp_sockaddr_compact dest_addr{};
        int32_t bytes_io = 0;
        uint8_t alloc_tier = 0;
        struct iovec inline_bufs[inline_cap];

        udp_sendv_state(io::io_callback h, uint32_t* bytes, const address* to = nullptr, bool is_ipv6 = true)
            : native_state(h), out_bytes(bytes) {
            out_processed_bytes = &bytes_io;
            if (to) {
                socklen_t dlen = 0;
                if (copy_udp_sockaddr(*to, is_ipv6, dest_addr, dlen)) {
                    msg.msg_name = &dest_addr;
                    msg.msg_namelen = dlen;
                }
            }
            on_complete = [](void* base) {
                auto* s = static_cast<udp_sendv_state*>(base);
                if (s->out_bytes)
                    *s->out_bytes = s->bytes_io >= 0 ? static_cast<uint32_t>(s->bytes_io) : 0;
                free_iovecs(s->bufs, s->alloc_tier);
            };
        }

        ~udp_sendv_state() {
            cancel_and_wait();
            free_iovecs(bufs, alloc_tier);
        }
    };
    static_assert(sizeof(udp_sendv_state) <= sizeof(opaque_network_state::data), "udp_sendv_state exceeded opaque_network_state::data");

    struct FT_API_LOCAL udp_peer_iov_state : public native_state {
        static constexpr size_t inline_cap = 8;
        uint32_t* out_bytes;
        struct iovec* bufs = nullptr;
        struct msghdr msg{};
        int32_t bytes_io = 0;
        uint8_t alloc_tier = 0;
        struct iovec inline_bufs[inline_cap];

        udp_peer_iov_state(io::io_callback h, uint32_t* bytes)
            : native_state(h), out_bytes(bytes) {
            out_processed_bytes = &bytes_io;
            on_complete = [](void* base) {
                auto* s = static_cast<udp_peer_iov_state*>(base);
                if (s->out_bytes)
                    *s->out_bytes = s->bytes_io >= 0 ? static_cast<uint32_t>(s->bytes_io) : 0;
                free_iovecs(s->bufs, s->alloc_tier);
            };
        }

        ~udp_peer_iov_state() {
            cancel_and_wait();
            free_iovecs(bufs, alloc_tier);
        }
    };
    static_assert(sizeof(udp_peer_iov_state) <= sizeof(opaque_network_state::data), "udp_peer_iov_state exceeded opaque_network_state::data");
}

#endif /* !_WIN32 */

#endif /* SRC_NET_UDP_LINUX_INTERNAL */
