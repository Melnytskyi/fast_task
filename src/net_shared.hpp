// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)
#ifndef SRC_NET_SHARED
#define SRC_NET_SHARED
#if _WIN64
    #define _WINSOCKAPI_
    #define WIN32_LEAN_AND_MEAN
    #ifndef NOMINMAX
        #define NOMINMAX
    #endif
    #include <winsock2.h>

    #include <ws2tcpip.h>

    #include <mswsock.h>

    #include <stdio.h>
    #pragma comment(lib, "Ws2_32.lib")
#else
    #include <arpa/inet.h>
    #include <netdb.h>
    #include <netinet/tcp.h>
    #include <sys/ioctl.h>
    #include <sys/mman.h>
    #include <sys/socket.h>
    #include <sys/types.h>

    #include <string.h>
#endif

#include <atomic>
#include <condition_variable>
#include <filesystem>
#include <functional>
#include <mutex>
#include <string>
#include <variant>

namespace fast_task::net {

    extern std::atomic<bool> inited;
    uint8_t init_networking();
    using universal_address = ::sockaddr_storage;

    static uint16_t parse_port(const char* str) {
        if (!str || *str == '\0')
            throw std::invalid_argument("Invalid port");
        uint32_t val = 0;
        for (const char* p = str; *p != '\0'; ++p) {
            if (*p < '0' || *p > '9')
                throw std::invalid_argument("Invalid port");
            val = val * 10 + static_cast<uint32_t>(*p - '0');
            if (val > 65535)
                throw std::invalid_argument("Port out of range");
        }
        return static_cast<uint16_t>(val);
    }

    void internal_makeIP4(universal_address& addr_storage, const char* ip, uint16_t port) {
        init_networking();
        sockaddr_in6 addr6;
        memset(&addr6, 0, sizeof(addr6));
        addr6.sin6_family = AF_INET6;
        addr6.sin6_port = htons(port);
        addr6.sin6_addr.s6_addr[10] = 0xFF;
        addr6.sin6_addr.s6_addr[11] = 0xFF;
        if (inet_pton(AF_INET, ip, &addr6.sin6_addr.s6_addr[12]) != 1)
            throw std::invalid_argument("Invalid ip4 address");

        memset(&addr_storage, 0, sizeof(addr_storage));
        memcpy(&addr_storage, &addr6, sizeof(addr6));
    }

    void internal_makeIP6(universal_address& addr_storage, const char* ip, uint16_t port) {
        init_networking();
        sockaddr_in6 addr6;
        memset(&addr6, 0, sizeof(addr6));
        addr6.sin6_family = AF_INET6;
        addr6.sin6_port = htons(port);
        if (inet_pton(AF_INET6, ip, &addr6.sin6_addr) != 1)
            throw std::invalid_argument("Invalid ip6 address");

        memset(&addr_storage, 0, sizeof(addr_storage));
        memcpy(&addr_storage, &addr6, sizeof(addr6));
    }

    void internal_makeIP(universal_address& addr_storage, const char* ip, uint16_t port) {
        init_networking();
        const char* actual_ip = ip;
        char localhost_buf[] = "127.0.0.1";
        if (strcmp(ip, "localhost") == 0)
            actual_ip = localhost_buf;
        sockaddr_in6 addr6;
        memset(&addr6, 0, sizeof(addr6));
        addr6.sin6_family = AF_INET6;
        addr6.sin6_port = htons(port);
        addr6.sin6_addr.s6_addr[10] = 0xFF;
        addr6.sin6_addr.s6_addr[11] = 0xFF;
        if (inet_pton(AF_INET, actual_ip, &addr6.sin6_addr.s6_addr[12]) == 1) {
            memset(&addr_storage, 0, sizeof(addr_storage));
            memcpy(&addr_storage, &addr6, sizeof(addr6));
            return;
        }
        memset(&addr6.sin6_addr, 0, sizeof(addr6.sin6_addr));
        if (inet_pton(AF_INET6, actual_ip, &addr6.sin6_addr) == 1) {
            memset(&addr_storage, 0, sizeof(addr_storage));
            memcpy(&addr_storage, &addr6, sizeof(addr6));
            return;
        }
        throw std::invalid_argument("Invalid ip address (only IP literals and localhost accepted; use address::resolve() for hostnames)");
    }

    void internal_makeIP4_port(universal_address& addr_storage, const char* ip_port) {
        init_networking();
        const char* port = strchr(ip_port, ':');
        if (!port)
            throw std::invalid_argument("Invalid ip4 address");
        uint16_t port_num = parse_port(port + 1);
        const size_t ip_len = static_cast<size_t>(port - ip_port);
        if (ip_len == 0 || ip_len >= 64)
            throw std::invalid_argument("Invalid ip4 address");
        char ip[64];
        memcpy(ip, ip_port, ip_len);
        ip[ip_len] = '\0';
        if (ip_len == 9 && memcmp(ip, "localhost", 9) == 0) {
            internal_makeIP4(addr_storage, "127.0.0.1", port_num);
            return;
        }
        if (!std::isdigit((unsigned char)ip[0]))
            throw std::invalid_argument("Invalid ip4 address (only IP literals and localhost accepted; use address::resolve() for hostnames)");
        internal_makeIP4(addr_storage, ip, port_num);
    }

    void internal_makeIP6_port(universal_address& addr_storage, const char* ip_port) {
        init_networking();
        if (ip_port[0] != '[')
            throw std::invalid_argument("Invalid ip6:port address");
        const char* port = strchr(ip_port, ']');
        if (!port)
            throw std::invalid_argument("Invalid ip6:port address");
        if (port[1] != ':')
            throw std::invalid_argument("Invalid ip6:port address");
        if (port[2] == 0)
            throw std::invalid_argument("Invalid ip6:port address");
        uint16_t port_num = parse_port(port + 2);


        if (ip_port == port - 1) {
            sockaddr_in6 addr6;
            memset(&addr6, 0, sizeof(addr6));
            addr6.sin6_family = AF_INET6;
            addr6.sin6_port = htons(port_num);
            memset(&addr_storage, 0, sizeof(addr_storage));
            memcpy(&addr_storage, &addr6, sizeof(addr6));
            return;
        }
        const size_t ip_len = static_cast<size_t>(port - (ip_port + 1));
        if (ip_len >= 64)
            throw std::invalid_argument("Invalid ip6:port address");
        char ip[64];
        memcpy(ip, ip_port + 1, ip_len);
        ip[ip_len] = '\0';
        internal_makeIP6(addr_storage, ip, port_num);
    }

    void internal_makeIP_port(universal_address& addr_storage, const char* ip_port) {
        if (ip_port[0] == '[')
            return internal_makeIP6_port(addr_storage, ip_port);
        else
            return internal_makeIP4_port(addr_storage, ip_port);
    }

    bool ipv6_supported() {
        if (!inited.load(std::memory_order_acquire))
            init_networking();
        static std::once_flag flag;
        static bool supported = false;
        std::call_once(flag, [] {
            SOCKET sock = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
            if (sock != INVALID_SOCKET) {
                supported = true;
#ifdef _WIN32
                closesocket(sock);
#else
                close(sock);
#endif
            }
        });
        return supported;
    }
}


#endif /* SRC_NET_SHARED */
