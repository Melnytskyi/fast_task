// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_NET_UDP_WIN_INTERNAL
#define SRC_NET_UDP_WIN_INTERNAL

#ifdef _WIN32

#include "net_win_common.hpp"

namespace fast_task::net {
    class FT_API_LOCAL udp_handle : public detail::small_64_pooled {
        SOCKET sock = INVALID_SOCKET;
        uint64_t iocp_epoch = 0;

    public:
        explicit udp_handle(SOCKET s) : sock(s) {
            if (sock != INVALID_SOCKET)
                (void)io::ensure_handle_registered(reinterpret_cast<HANDLE>(sock), nullptr, iocp_epoch);
        }

        ~udp_handle() {
            close_socket();
        }

        udp_handle(const udp_handle&) = delete;
        udp_handle& operator=(const udp_handle&) = delete;

        bool ensure_registered() noexcept {
            if (sock == INVALID_SOCKET)
                return false;
            return io::ensure_handle_registered(reinterpret_cast<HANDLE>(sock), nullptr, iocp_epoch);
        }

        SOCKET get_socket() const noexcept {
            return sock;
        }

        bool set_configuration(const udp_configuration& config) {
            int cfg = !config.allow_ip4;
            if (setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == SOCKET_ERROR)
                return false;

            if (config.reuse_address || config.reuse_port) {
                cfg = 1;
                if (setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == SOCKET_ERROR)
                    return false;
            } else {
                cfg = 0;
                if (setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == SOCKET_ERROR)
                    return false;
#ifdef SO_EXCLUSIVEADDRUSE
                cfg = 1;
                (void)setsockopt(sock, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<char*>(&cfg), sizeof(cfg));
#endif
            }

            cfg = config.enable_broadcast ? 1 : 0;
            if (setsockopt(sock, SOL_SOCKET, SO_BROADCAST, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == SOCKET_ERROR)
                return false;

            cfg = static_cast<int>(config.recv_timeout_ms);
            if (setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == SOCKET_ERROR)
                return false;

            cfg = static_cast<int>(config.send_timeout_ms);
            if (setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == SOCKET_ERROR)
                return false;

            if (config.recv_buffer_size > 0) {
                cfg = static_cast<int>(config.recv_buffer_size);
                if (setsockopt(sock, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == SOCKET_ERROR)
                    return false;
            }

            if (config.send_buffer_size > 0) {
                cfg = static_cast<int>(config.send_buffer_size);
                if (setsockopt(sock, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == SOCKET_ERROR)
                    return false;
            }

            if (config.dont_fragment) {
                cfg = 1;
                if (setsockopt(sock, IPPROTO_IPV6, IPV6_DONTFRAG, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == SOCKET_ERROR)
                    return false;
                if (config.allow_ip4) {
                    if (setsockopt(sock, IPPROTO_IP, IP_DONTFRAGMENT, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == SOCKET_ERROR)
                        return false;
                }
            }

            cfg = config.multicast_loopback ? 1 : 0;
            if (setsockopt(sock, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == SOCKET_ERROR)
                return false;
            if (config.allow_ip4) {
                (void)setsockopt(sock, IPPROTO_IP, IP_MULTICAST_LOOP, reinterpret_cast<char*>(&cfg), sizeof(cfg));
            }

            cfg = config.multicast_ttl;
            if (setsockopt(sock, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, reinterpret_cast<char*>(&cfg), sizeof(cfg)) == SOCKET_ERROR)
                return false;
            if (config.allow_ip4) {
                (void)setsockopt(sock, IPPROTO_IP, IP_MULTICAST_TTL, reinterpret_cast<char*>(&cfg), sizeof(cfg));
            }

            DWORD argp = 1;
            if (ioctlsocket(sock, FIONBIO, &argp) == SOCKET_ERROR)
                return false;

            return true;
        }

        void close_socket() {
            if (sock != INVALID_SOCKET) {
                HANDLE hSock = reinterpret_cast<HANDLE>(sock);
                ::CancelIoEx(hSock, nullptr);
                io::unregister_handle(hSock);
                closesocket(sock);
                sock = INVALID_SOCKET;
                iocp_epoch = 0;
            }
        }

        address local_address() {
            if (sock == INVALID_SOCKET)
                return {};
            universal_address addr{};
            int socklen = sizeof(universal_address);
            if (::getsockname(sock, reinterpret_cast<sockaddr*>(&addr), &socklen) == SOCKET_ERROR)
                return {};
            return to_address(addr);
        }

        address remote_address() {
            if (sock == INVALID_SOCKET)
                return {};
            universal_address addr{};
            int socklen = sizeof(universal_address);
            if (::getpeername(sock, reinterpret_cast<sockaddr*>(&addr), &socklen) == SOCKET_ERROR)
                return {};
            return to_address(addr);
        }
    };

    inline bool set_udp_multicast_group(udp_handle* handle, const address& multicast_group, bool join) noexcept {
        if (!handle)
            return false;
        sockaddr_storage addr_storage{};
        int addr_len = 0;
        if (!copy_sockaddr(multicast_group, addr_storage, addr_len))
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
            return setsockopt(handle->get_socket(), IPPROTO_IP, join ? IP_ADD_MEMBERSHIP : IP_DROP_MEMBERSHIP, reinterpret_cast<char*>(&mreq), sizeof(mreq)) == 0;
        } else if (family == address::family::ipv6) {
            struct ipv6_mreq mreq{};
            const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&addr_storage);
            mreq.ipv6mr_multiaddr = sin6->sin6_addr;
            mreq.ipv6mr_interface = 0;
            return setsockopt(handle->get_socket(), IPPROTO_IPV6, join ? IPV6_JOIN_GROUP : IPV6_LEAVE_GROUP, reinterpret_cast<char*>(&mreq), sizeof(mreq)) == 0;
        }
        return false;
    }

    struct FT_API_LOCAL udp_recv_state : public native_state {
        address* out_sender;
        uint32_t* out_bytes;
        int32_t bytes_io = 0;
        DWORD flags = 0;
        WSABUF buf{};
        sockaddr_in6 sender_addr{};
        INT sender_len = sizeof(sockaddr_in6);

        udp_recv_state(udp_handle* h, address* sender, uint32_t* bytes, uint8_t* data, uint32_t size)
            : native_state(&net_iocp_callback), out_sender(sender), out_bytes(bytes) {
            io_sock = h ? h->get_socket() : INVALID_SOCKET;
            out_processed_bytes = &bytes_io;
            buf.buf = reinterpret_cast<char*>(data);
            buf.len = size;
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

    struct udp_send_state : public native_state {
        uint32_t* out_bytes;
        int32_t bytes_io = 0;
        WSABUF buf{};
        sockaddr_in6 dest_addr{};

        udp_send_state(udp_handle* h, uint32_t* bytes, const uint8_t* data, uint32_t size, const address* to = nullptr)
            : native_state(&net_iocp_callback), out_bytes(bytes) {
            io_sock = h ? h->get_socket() : INVALID_SOCKET;
            out_processed_bytes = &bytes_io;
            buf.buf = const_cast<char*>(reinterpret_cast<const char*>(data));
            buf.len = size;
            if (to && to->get_data() && to->data_size() > 0)
                std::memcpy(&dest_addr, to->get_data(), std::min(sizeof(dest_addr), to->data_size()));
            on_complete = [](void* base) {
                auto* s = static_cast<udp_send_state*>(base);
                if (s->out_bytes)
                    *s->out_bytes = s->bytes_io >= 0 ? static_cast<uint32_t>(s->bytes_io) : 0;
            };
        }
    };
    static_assert(sizeof(udp_send_state) <= sizeof(opaque_network_state::data), "udp_send_state exceeded opaque_network_state::data");

    struct udp_recvv_state : public native_state {
        static constexpr size_t inline_cap = 2;
        address* out_sender;
        uint32_t* out_bytes;
        int32_t bytes_io = 0;
        DWORD flags = 0;
        WSABUF* bufs = nullptr;
        sockaddr_in6 sender_addr{};
        INT sender_len = sizeof(sockaddr_in6);
        uint8_t alloc_tier = 0;
        WSABUF inline_bufs[inline_cap];

        udp_recvv_state(udp_handle* h, address* sender, uint32_t* bytes)
            : native_state(&net_iocp_callback), out_sender(sender), out_bytes(bytes) {
            io_sock = h ? h->get_socket() : INVALID_SOCKET;
            out_processed_bytes = &bytes_io;
            on_complete = [](void* base) {
                auto* s = static_cast<udp_recvv_state*>(base);
                if (s->out_bytes)
                    *s->out_bytes = s->bytes_io >= 0 ? static_cast<uint32_t>(s->bytes_io) : 0;
                if (s->out_sender && s->error == 0)
                    *s->out_sender = to_address(static_cast<void*>(&s->sender_addr));
                free_wsabufs(s->bufs, s->alloc_tier);
            };
        }

        ~udp_recvv_state() {
            cancel_and_wait();
            free_wsabufs(bufs, alloc_tier);
        }
    };
    static_assert(sizeof(udp_recvv_state) <= sizeof(opaque_network_state::data), "udp_recvv_state exceeded opaque_network_state::data");

    struct udp_sendv_state : public native_state {
        static constexpr size_t inline_cap = 2;
        uint32_t* out_bytes;
        int32_t bytes_io = 0;
        WSABUF* bufs = nullptr;
        sockaddr_in6 dest_addr{};
        uint8_t alloc_tier = 0;
        WSABUF inline_bufs[inline_cap];

        udp_sendv_state(udp_handle* h, uint32_t* bytes, const address* to = nullptr)
            : native_state(&net_iocp_callback), out_bytes(bytes) {
            io_sock = h ? h->get_socket() : INVALID_SOCKET;
            out_processed_bytes = &bytes_io;
            if (to && to->get_data() && to->data_size() > 0)
                std::memcpy(&dest_addr, to->get_data(), std::min(sizeof(dest_addr), to->data_size()));
            on_complete = [](void* base) {
                auto* s = static_cast<udp_sendv_state*>(base);
                if (s->out_bytes)
                    *s->out_bytes = s->bytes_io >= 0 ? static_cast<uint32_t>(s->bytes_io) : 0;
                free_wsabufs(s->bufs, s->alloc_tier);
            };
        }

        ~udp_sendv_state() {
            cancel_and_wait();
            free_wsabufs(bufs, alloc_tier);
        }
    };
    static_assert(sizeof(udp_sendv_state) <= sizeof(opaque_network_state::data), "udp_sendv_state exceeded opaque_network_state::data");

    struct udp_peer_iov_state : public native_state {
        static constexpr size_t inline_cap = 2;
        uint32_t* out_bytes;
        int32_t bytes_io = 0;
        DWORD flags = 0;
        WSABUF* bufs = nullptr;
        uint8_t alloc_tier = 0;
        WSABUF inline_bufs[inline_cap];

        udp_peer_iov_state(udp_handle* h, uint32_t* bytes)
            : native_state(&net_iocp_callback), out_bytes(bytes) {
            io_sock = h ? h->get_socket() : INVALID_SOCKET;
            out_processed_bytes = &bytes_io;
            on_complete = [](void* base) {
                auto* s = static_cast<udp_peer_iov_state*>(base);
                if (s->out_bytes)
                    *s->out_bytes = s->bytes_io >= 0 ? static_cast<uint32_t>(s->bytes_io) : 0;
                free_wsabufs(s->bufs, s->alloc_tier);
            };
        }

        ~udp_peer_iov_state() {
            cancel_and_wait();
            free_wsabufs(bufs, alloc_tier);
        }
    };
    static_assert(sizeof(udp_peer_iov_state) <= sizeof(opaque_network_state::data), "udp_peer_iov_state exceeded opaque_network_state::data");
}

#endif /* _WIN32 */

#endif /* SRC_NET_UDP_WIN_INTERNAL */
