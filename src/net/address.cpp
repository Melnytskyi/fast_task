// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include "net_address_internal.hpp"

#include <cctype>
#include <cstring>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include <fast_task/net.hpp>

namespace fast_task::net {
    static_assert(sizeof(universal_address) <= sizeof(address), "address buffer is too small for universal_address!");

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
        if (!std::isdigit(static_cast<unsigned char>(ip[0])))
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

    static universal_address load_aligned(const char* raw) noexcept {
        universal_address ua{};
        memcpy(&ua, raw, sizeof(ua));
        return ua;
    }

    static void store_aligned(char* raw, const universal_address& ua) noexcept {
        memcpy(raw, &ua, sizeof(ua));
    }

    address address::any() {
        address res;
        universal_address ua{};
        internal_makeIP6(ua, "::", 0);
        store_aligned(res.data, ua);
        return res;
    }

    address address::any(uint16_t port) {
        address res;
        universal_address ua{};
        internal_makeIP6(ua, "::", port);
        store_aligned(res.data, ua);
        return res;
    }

    address::address(void* ip) {
        memset(data, 0, sizeof(data));
        if (!ip)
            return;
        const auto* sa = reinterpret_cast<const sockaddr*>(ip);
        if (sa->sa_family == AF_INET) {
            const auto* sin = reinterpret_cast<const sockaddr_in*>(ip);
            sockaddr_in6 sin6{};
            sin6.sin6_family = AF_INET6;
            sin6.sin6_port = sin->sin_port;
            sin6.sin6_addr.s6_addr[10] = 0xFF;
            sin6.sin6_addr.s6_addr[11] = 0xFF;
            memcpy(&sin6.sin6_addr.s6_addr[12], &sin->sin_addr, sizeof(sin->sin_addr));
            memcpy(data, &sin6, sizeof(sin6));
        } else if (sa->sa_family == AF_INET6) {
            memcpy(data, ip, sizeof(sockaddr_in6));
        } else {
            memcpy(data, ip, sizeof(sockaddr));
        }
    }

    address::address() {
    }

    address::address(std::string_view ip_port) {
        if (ip_port.empty())
            ip_port = "[::]:0";
        universal_address ua{};
        if (ip_port.size() < 64) {
            char buf[64];
            memcpy(buf, ip_port.data(), ip_port.size());
            buf[ip_port.size()] = '\0';
            internal_makeIP_port(ua, buf);
        } else {
            std::string ip_port_str(ip_port);
            internal_makeIP_port(ua, ip_port_str.c_str());
        }
        store_aligned(data, ua);
    }

    address::address(std::string_view ip, uint16_t port) {
        if (ip.empty())
            ip = "::";
        universal_address ua{};
        if (ip.size() < 64) {
            char buf[64];
            memcpy(buf, ip.data(), ip.size());
            buf[ip.size()] = '\0';
            internal_makeIP(ua, buf, port);
        } else {
            std::string ip_str(ip);
            internal_makeIP(ua, ip_str.c_str(), port);
        }
        store_aligned(data, ua);
    }

    address::address(const address& ip) {
        memcpy(data, ip.data, sizeof(universal_address));
    }

    address::address(address&& ip) noexcept {
        memcpy(data, ip.data, sizeof(universal_address));
        memset(ip.data, 0, sizeof(universal_address));
    }

    address::~address() {
    }

    address& address::operator=(const address& ip) {
        memcpy(data, ip.data, sizeof(universal_address));
        return *this;
    }

    address& address::operator=(address&& ip) noexcept {
        if (&ip == this)
            return *this;
        memcpy(data, ip.data, sizeof(universal_address));
        memset(ip.data, 0, sizeof(universal_address));
        return *this;
    }

    address::family address::get_family() const noexcept {
        bool all_zero = true;
        for (size_t i = 0; i < sizeof(universal_address); i++) {
            if (data[i] != 0) {
                all_zero = false;
                break;
            }
        }
        if (all_zero)
            return family::none;
        const universal_address addr = load_aligned(data);
        if (addr.ss_family == AF_INET)
            return family::ipv4;
        if (addr.ss_family == AF_INET6) {
            sockaddr_in6 sin6{};
            memcpy(&sin6, &addr, sizeof(sin6));
            if (IN6_IS_ADDR_V4MAPPED(&sin6.sin6_addr))
                return family::ipv4;
            return family::ipv6;
        }
        return family::other;
    }

    uint16_t address::port() const noexcept {
        const universal_address addr = load_aligned(data);
        if (addr.ss_family == AF_INET) {
            sockaddr_in sin{};
            memcpy(&sin, &addr, sizeof(sin));
            return ntohs(sin.sin_port);
        }
        if (addr.ss_family == AF_INET6) {
            sockaddr_in6 sin6{};
            memcpy(&sin6, &addr, sizeof(sin6));
            return ntohs(sin6.sin6_port);
        }
        return 0;
    }

    std::string address::to_string() const {
        const universal_address addr = load_aligned(data);
        static constexpr size_t addr_len = (INET6_ADDRSTRLEN > INET_ADDRSTRLEN ? INET6_ADDRSTRLEN : INET_ADDRSTRLEN) + 1;
        std::string res;
        char str[addr_len] = {'\0'};
        switch (addr.ss_family) {
        case AF_INET: {
            sockaddr_in addr_in{};
            memcpy(&addr_in, &addr, sizeof(addr_in));
            inet_ntop(AF_INET, &(addr_in.sin_addr), str, INET_ADDRSTRLEN);
            res = std::string(str) + ":" + std::to_string(ntohs(addr_in.sin_port));
            break;
        }
        case AF_INET6: {
            sockaddr_in6 addr_in6{};
            memcpy(&addr_in6, &addr, sizeof(addr_in6));
            inet_ntop(AF_INET6, &(addr_in6.sin6_addr), str, INET6_ADDRSTRLEN);
            res = "[" + std::string(str) + "]:" + std::to_string(ntohs(addr_in6.sin6_port));
            break;
        }
        default:
            break;
        }
        return res;
    }

    bool address::operator==(const address& other) const noexcept {
        return memcmp(data, other.data, sizeof(universal_address)) == 0;
    }

    bool address::operator!=(const address& other) const noexcept {
        return !(*this == other);
    }

    bool address::is_loopback() const noexcept {
        const universal_address addr = load_aligned(data);
        switch (addr.ss_family) {
        case AF_INET: {
            sockaddr_in sin{};
            memcpy(&sin, &addr, sizeof(sin));
            return sin.sin_addr.s_addr == htonl(INADDR_LOOPBACK);
        }
        case AF_INET6: {
            sockaddr_in6 sin6{};
            memcpy(&sin6, &addr, sizeof(sin6));
            const auto& tmp = sin6.sin6_addr;
            if (IN6_IS_ADDR_V4MAPPED(&tmp)) {
                const auto* p = reinterpret_cast<const char*>(&tmp);
                return p[12] == 127 && p[13] == 0 && p[14] == 0 && p[15] == 1;
            }
            return IN6_IS_ADDR_LOOPBACK(&tmp);
        }
        default:
            break;
        }
        return false;
    }

    size_t address::data_size() noexcept {
        return sizeof(universal_address);
    }

    address to_address(void* addr) {
        return address(addr);
    }

    address to_address(universal_address& addr) {
        return to_address(&addr);
    }

    universal_address& from_address(const address& addr) {
        return *reinterpret_cast<universal_address*>(addr.get_data());
    }

    namespace {
        template <class EnterFn>
        void call_wait_sync_resolve(EnterFn&& fn) {
            wait_sync_net_op_erased(&fn, [](void* ctx, const task& t) {
                return (*static_cast<EnterFn*>(ctx))(t);
            });
        }
    }

    address address::resolve(std::string_view host, std::string_view service, address::family preferred_family) {
        address res;
        opaque_network_state state;
        call_wait_sync_resolve([&](const task& t) {
            return enter_resolve(t, state, res, host, service, preferred_family);
        });
        if (auto err = state.get_io_error(); err != io_error::none)
            throw io_exception(err, "address::resolve failed");
        return res;
    }

    address address::resolve(std::string_view host, std::string_view service, uint16_t port, address::family preferred_family) {
        address res;
        opaque_network_state state;
        call_wait_sync_resolve([&](const task& t) {
            return enter_resolve(t, state, res, host, service, port, preferred_family);
        });
        if (auto err = state.get_io_error(); err != io_error::none)
            throw io_exception(err, "address::resolve failed");
        return res;
    }

    address address::resolve(std::string_view host, uint16_t port, address::family preferred_family) {
        return resolve(host, std::string_view{}, port, preferred_family);
    }

    std::vector<address> address::resolve_multiple(std::string_view host, std::string_view service, address::family preferred_family) {
        std::vector<address> res;
        opaque_network_state state;
        call_wait_sync_resolve([&](const task& t) {
            return enter_resolve_multiple(t, state, res, host, service, preferred_family);
        });
        if (auto err = state.get_io_error(); err != io_error::none)
            throw io_exception(err, "address::resolve_multiple failed");
        return res;
    }

    std::vector<address> address::resolve_multiple(std::string_view host, std::string_view service, uint16_t port, address::family preferred_family) {
        std::vector<address> res;
        opaque_network_state state;
        call_wait_sync_resolve([&](const task& t) {
            return enter_resolve_multiple(t, state, res, host, service, port, preferred_family);
        });
        if (auto err = state.get_io_error(); err != io_error::none)
            throw io_exception(err, "address::resolve_multiple failed");
        return res;
    }

    std::vector<address> address::resolve_multiple(std::string_view host, uint16_t port, address::family preferred_family) {
        return resolve_multiple(host, std::string_view{}, port, preferred_family);
    }
}
