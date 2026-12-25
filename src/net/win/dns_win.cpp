// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifdef _WIN32

#include "net_win_common.hpp"

#include <cwchar>
#include <vector>

namespace fast_task::net {
    struct FT_API_LOCAL resolve_state : public native_state {
        HANDLE cancel_handle = nullptr;
        address* out_single = nullptr;
        std::vector<address>* out_multi = nullptr;
        ADDRINFOEXW hints{};
        wchar_t* host_w = nullptr;
        wchar_t* service_w = nullptr;
        PADDRINFOEXW results = nullptr;
        wchar_t port_str[16]{};
        wchar_t host_inline[64]{};
        bool host_allocated = false;
        bool service_allocated = false;

        resolve_state() : native_state(nullptr) {}

        ~resolve_state() {
            if (host_allocated)
                delete[] host_w;
            if (service_allocated)
                delete[] service_w;
        }
    };
    static_assert(sizeof(resolve_state) <= sizeof(opaque_network_state::data), "resolve_state exceeded opaque_network_state::data");

    static void enter_resolve_callback(DWORD dwError, DWORD, LPWSAOVERLAPPED lpOverlapped) {
        auto* rs = reinterpret_cast<resolve_state*>(lpOverlapped);

        if (dwError == NO_ERROR && rs->results) {
            for (auto* ai = rs->results; ai; ai = ai->ai_next) {
                if (rs->hints.ai_family != 0)
                    if (ai->ai_family != rs->hints.ai_family)
                        continue;
                address addr = to_address(ai->ai_addr);
                if (rs->out_single) {
                    *rs->out_single = addr;
                    rs->out_single = nullptr;
                    break;
                } else if (rs->out_multi)
                    rs->out_multi->push_back(addr);
            }
        } else if (dwError != NO_ERROR)
            rs->error = dwError;

        if (rs->results) {
            FreeAddrInfoExW(rs->results);
            rs->results = nullptr;
        }

        auto to_resume = std::move(rs->awaiting_task);
        native_waiter* w = rs->waiter;
        rs->waiter = nullptr;
        if (to_resume) {
            transfer_task(std::move(to_resume));
        } else if (w) {
            w->notify();
        }
    }

    static bool enter_resolve_impl(
        const task& t,
        opaque_network_state& state,
        address* out_single,
        std::vector<address>* out_multi,
        std::string_view host,
        std::string_view service,
        uint16_t port_override,
        address::family preferred_family
    ) {
        init_networking();
        auto* rs = state.use<resolve_state>();
        rs->out_single = out_single;
        rs->out_multi = out_multi;
        rs->hints.ai_family = AF_UNSPEC;
        if (preferred_family == address::family::ipv4)
            rs->hints.ai_family = AF_INET;
        else if (preferred_family == address::family::ipv6)
            rs->hints.ai_family = AF_INET6;
        rs->hints.ai_socktype = SOCK_STREAM;
        rs->awaiting_task = t;

        int host_len = static_cast<int>(host.size());
        int wchar_host_len = MultiByteToWideChar(CP_UTF8, 0, host.data(), host_len, nullptr, 0);
        if (wchar_host_len < static_cast<int>(_countof(rs->host_inline))) {
            rs->host_w = rs->host_inline;
            rs->host_allocated = false;
        } else {
            rs->host_w = new wchar_t[wchar_host_len + 1];
            rs->host_allocated = true;
        }
        int host_zero_pos = MultiByteToWideChar(CP_UTF8, 0, host.data(), host_len, rs->host_w, wchar_host_len);
        rs->host_w[host_zero_pos] = 0;

        if (port_override != 0) {
            int pos = _snwprintf_s(rs->port_str, _countof(rs->port_str), L"%u", static_cast<unsigned>(port_override));
            rs->service_w = rs->port_str;
            if (pos >= 0 && pos < static_cast<int>(_countof(rs->port_str)))
                rs->service_w[pos] = 0;
        } else if (!service.empty()) {
            int svc_len = static_cast<int>(service.size());
            int wchar_svc_len = MultiByteToWideChar(CP_UTF8, 0, service.data(), svc_len, nullptr, 0);
            if (wchar_svc_len < static_cast<int>(_countof(rs->port_str))) {
                rs->service_w = rs->port_str;
                rs->service_allocated = false;
            } else {
                rs->service_allocated = true;
                rs->service_w = new wchar_t[wchar_svc_len + 1];
            }
            int pos = MultiByteToWideChar(CP_UTF8, 0, service.data(), svc_len, rs->service_w, wchar_svc_len);
            rs->service_w[pos] = 0;
        }

        int result = GetAddrInfoExW(
            rs->host_w,
            rs->service_w,
            NS_DNS,
            NULL,
            &rs->hints,
            &rs->results,
            NULL,
            &rs->overlapped,
            enter_resolve_callback,
            &rs->cancel_handle
        );
        if (result == WSA_IO_PENDING)
            return false;
        rs->awaiting_task = nullptr;
        rs->waiter = nullptr;
        enter_resolve_callback(result, 0, &rs->overlapped);
        return true;
    }

    bool address::enter_resolve(const task& t, opaque_network_state& state, address& res, std::string_view host, std::string_view service, address::family preferred_family) {
        return enter_resolve_impl(t, state, &res, nullptr, host, service, 0, preferred_family);
    }

    bool address::enter_resolve(const task& t, opaque_network_state& state, address& res, std::string_view host, std::string_view service, uint16_t port, address::family preferred_family) {
        return enter_resolve_impl(t, state, &res, nullptr, host, service, port, preferred_family);
    }

    bool address::enter_resolve_multiple(const task& t, opaque_network_state& state, std::vector<address>& res, std::string_view host, std::string_view service, address::family preferred_family) {
        return enter_resolve_impl(t, state, nullptr, &res, host, service, 0, preferred_family);
    }

    bool address::enter_resolve_multiple(const task& t, opaque_network_state& state, std::vector<address>& res, std::string_view host, std::string_view service, uint16_t port, address::family preferred_family) {
        return enter_resolve_impl(t, state, nullptr, &res, host, service, port, preferred_family);
    }
}

#endif /* _WIN32 */
