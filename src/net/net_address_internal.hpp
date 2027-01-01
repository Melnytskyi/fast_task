// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_NET_ADDRESS_INTERNAL
#define SRC_NET_ADDRESS_INTERNAL

#if defined(_WIN32)
    #define _WINSOCKAPI_
    #ifndef WIN32_LEAN_AND_MEAN
        #define WIN32_LEAN_AND_MEAN
    #endif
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
    #include <netinet/in.h>
    #include <netinet/tcp.h>
    #include <sys/ioctl.h>
    #include <sys/mman.h>
    #include <sys/socket.h>
    #include <sys/types.h>
    #include <unistd.h>
    #ifndef SOCKET
        #define SOCKET int
    #endif
    #ifndef INVALID_SOCKET
        #define INVALID_SOCKET (-1)
    #endif
#endif

#include <atomic>
#include <cstdint>

namespace fast_task {
    class task;
}

namespace fast_task::net {
    class address;
    extern std::atomic<bool> inited;
    uint8_t init_networking();
    using universal_address = ::sockaddr_storage;

    void internal_makeIP4(universal_address& addr_storage, const char* ip, uint16_t port);
    void internal_makeIP6(universal_address& addr_storage, const char* ip, uint16_t port);
    void internal_makeIP(universal_address& addr_storage, const char* ip, uint16_t port);
    void internal_makeIP4_port(universal_address& addr_storage, const char* ip_port);
    void internal_makeIP6_port(universal_address& addr_storage, const char* ip_port);
    void internal_makeIP_port(universal_address& addr_storage, const char* ip_port);
    bool ipv6_supported();

    address to_address(void* addr);
    address to_address(universal_address& addr);
    universal_address& from_address(const address& addr);

    void wait_sync_net_op_erased(void* ctx, bool (*enter_fn)(void*, const task&));
}

#endif /* SRC_NET_ADDRESS_INTERNAL */
