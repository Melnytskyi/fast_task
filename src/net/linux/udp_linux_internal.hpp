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
    class udp_handle {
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

        explicit udp_handle(int s) : sock(s) {}

        ~udp_handle() {
            int fd = sock.exchange(INVALID_SOCKET, std::memory_order_acq_rel);
            if (fd != INVALID_SOCKET) {
                io::cleanup_fd(fd);
                ::close(fd);
            }
        }

        udp_handle(const udp_handle&) = delete;
        udp_handle& operator=(const udp_handle&) = delete;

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
            int cfg = !config.allow_ip4;
            if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &cfg, sizeof(cfg)) == -1)
                return false;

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
                cfg = IPV6_PMTUDISC_DO;
                if (setsockopt(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &cfg, sizeof(cfg)) == -1)
                    return false;
                if (config.allow_ip4) {
                    cfg = IP_PMTUDISC_DO;
                    if (setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &cfg, sizeof(cfg)) == -1)
                        return false;
                }
            }

            cfg = config.multicast_loopback ? 1 : 0;
            if (setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &cfg, sizeof(cfg)) == -1)
                return false;

            cfg = config.multicast_ttl;
            if (setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &cfg, sizeof(cfg)) == -1)
                return false;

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
        sockaddr_in6 dest_addr{};

        udp_send_state(io::io_callback h, uint32_t* bytes, const uint8_t* data, size_t size, const address* to = nullptr)
            : native_state(h), out_bytes(bytes) {
            out_processed_bytes = &bytes_io;
            iov.iov_base = const_cast<uint8_t*>(data);
            iov.iov_len = size;
            msg.msg_iov = &iov;
            msg.msg_iovlen = 1;
            if (to) {
                memcpy(&dest_addr, to->get_data(), sizeof(dest_addr));
                msg.msg_name = &dest_addr;
                msg.msg_namelen = sizeof(dest_addr);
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
        sockaddr_in6 dest_addr{};
        int32_t bytes_io = 0;
        uint8_t alloc_tier = 0;
        struct iovec inline_bufs[inline_cap];

        udp_sendv_state(io::io_callback h, uint32_t* bytes, const address* to = nullptr)
            : native_state(h), out_bytes(bytes) {
            out_processed_bytes = &bytes_io;
            if (to) {
                memcpy(&dest_addr, to->get_data(), sizeof(dest_addr));
                msg.msg_name = &dest_addr;
                msg.msg_namelen = sizeof(dest_addr);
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
