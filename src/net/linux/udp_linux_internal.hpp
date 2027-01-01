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
    using udp_sockaddr_compact = sockaddr_compact;

    inline bool copy_udp_sockaddr(const address& addr, bool is_ipv6_socket, udp_sockaddr_compact& out, socklen_t& out_len) noexcept {
        return copy_sockaddr_compact(addr, is_ipv6_socket, out, out_len);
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
    #if defined(IPV6_MTU_DISCOVER) && defined(IPV6_PMTUDISC_DO)
                    cfg = IPV6_PMTUDISC_DO;
                    if (setsockopt(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &cfg, sizeof(cfg)) == -1)
                        return false;
    #elif defined(IPV6_DONTFRAG)
                    cfg = 1;
                    if (setsockopt(fd, IPPROTO_IPV6, IPV6_DONTFRAG, &cfg, sizeof(cfg)) == -1)
                        return false;
    #endif
                }
                if (config.allow_ip4 || !ipv6_socket_) {
    #if defined(IP_MTU_DISCOVER) && defined(IP_PMTUDISC_DO)
                    cfg = IP_PMTUDISC_DO;
                    if (setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &cfg, sizeof(cfg)) == -1)
                        return false;
    #elif defined(IP_DONTFRAG)
                    cfg = 1;
                    if (setsockopt(fd, IPPROTO_IP, IP_DONTFRAG, &cfg, sizeof(cfg)) == -1)
                        return false;
    #endif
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

    inline bool set_udp_multicast_group(udp_handle* handle, const address& multicast_group, bool join) noexcept {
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
            return setsockopt(handle->get_socket(), IPPROTO_IP, join ? IP_ADD_MEMBERSHIP : IP_DROP_MEMBERSHIP, &mreq, sizeof(mreq)) == 0;
        } else if (family == address::family::ipv6) {
            struct ipv6_mreq mreq{};
            const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&addr_storage);
            mreq.ipv6mr_multiaddr = sin6->sin6_addr;
            mreq.ipv6mr_interface = 0;
            return setsockopt(handle->get_socket(), IPPROTO_IPV6, join ? IPV6_JOIN_GROUP : IPV6_LEAVE_GROUP, &mreq, sizeof(mreq)) == 0;
        }
        return false;
    }

    // Unified compact UDP async state (184 B <= 232 B) backed by pooled net_msg_payload.
    struct FT_API_LOCAL udp_msg_state : public native_state {
        net_msg_payload* payload = nullptr;
        address* out_sender = nullptr;
        uint32_t* out_bytes = nullptr;
        int32_t bytes_io = 0;

        udp_msg_state(io::io_callback h, address* sender, uint32_t* bytes)
            : native_state(h), payload(net_msg_payload::create()), out_sender(sender), out_bytes(bytes) {
            out_processed_bytes = &bytes_io;
            if (sender) {
                payload->msg.msg_name = &payload->addr.v6;
                payload->msg.msg_namelen = sizeof(payload->addr.v6);
            }
            on_complete = [](void* base) {
                auto* s = static_cast<udp_msg_state*>(base);
                if (s->out_bytes)
                    *s->out_bytes = s->bytes_io >= 0 ? static_cast<uint32_t>(s->bytes_io) : 0;
                if (s->out_sender && s->error == 0 && s->payload)
                    *s->out_sender = to_address(static_cast<void*>(&s->payload->addr.v6));
                net_msg_payload::destroy(s->payload);
            };
        }

        ~udp_msg_state() {
            cancel_and_wait();
            fast_task::io_deadline_node::disarm(deadline);
            net_msg_payload::destroy(payload);
        }
    };
    static_assert(sizeof(udp_msg_state) <= sizeof(opaque_network_state::data), "udp_msg_state exceeded opaque_network_state::data");
}

#endif /* !_WIN32 */

#endif /* SRC_NET_UDP_LINUX_INTERNAL */
