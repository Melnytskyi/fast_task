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
        HANDLE dns_cancel_handle = nullptr;
        address* out_single = nullptr;
        std::vector<address>* out_multi = nullptr;
        ADDRINFOEXW hints{};
        wchar_t* host_w = nullptr;
        wchar_t* service_w = nullptr;
        PADDRINFOEXW results = nullptr;
        wchar_t port_str[16]{};
        wchar_t host_inline[48]{};

        resolve_state() : native_state(nullptr) {}

        ~resolve_state() {
            const uint8_t st = completed.load(std::memory_order_acquire);
            if ((st & completed_done_bit) == 0 && (st & completed_armed_bit) != 0) {
                cancelled.store(true, std::memory_order_release);
                uint8_t expected = 0;
                if (cb_phase.compare_exchange_strong(expected, 2, std::memory_order_acq_rel, std::memory_order_acquire)) {
                    if (!is_completed())
                        (void)::GetAddrInfoExCancel(&dns_cancel_handle);
                    cb_phase.store(0, std::memory_order_release);
                }
                while (!is_completed()) {
                    futex::wait_on_address_until(
                        &completed,
                        &check_completed_done,
                        fast_task::clock::now() + std::chrono::milliseconds(1),
                        nullptr
                    );
                }
            }
            if (host_w && host_w != host_inline)
                delete[] host_w;
            if (service_w && service_w != port_str)
                delete[] service_w;
        }
    };
    static_assert(sizeof(resolve_state) <= sizeof(opaque_network_state::data), "resolve_state exceeded opaque_network_state::data");

    static void WINAPI enter_resolve_callback(DWORD dwError, DWORD, LPWSAOVERLAPPED lpOverlapped) noexcept {
        auto* rs = reinterpret_cast<resolve_state*>(lpOverlapped);
        uint8_t expected = 0;
        while (!rs->cb_phase.compare_exchange_weak(expected, 1, std::memory_order_acq_rel, std::memory_order_acquire)) {
            if (expected == 2) {
                expected = 0;
                std::this_thread::yield();
                continue;
            }
            return;
        }

        interrupt_unsafe_region ir;
        struct results_guard {
            PADDRINFOEXW& ptr;
            ~results_guard() noexcept {
                if (ptr) {
                    ::FreeAddrInfoExW(ptr);
                    ptr = nullptr;
                }
            }
        } rg{rs->results};

        if (rs->cancelled.load(std::memory_order_acquire)) {
            rs->error = WSA_E_CANCELLED;
            rs->awaiting_task.reset();
            native_waiter* w = rs->waiter;
            rs->waiter = nullptr;
            rs->cb_phase.store(3, std::memory_order_release);
            rs->signal_completed();
            if (w)
                w->notify();
            return;
        }

        if (dwError == NO_ERROR && rs->results) {
            bool matched = false;
            try {
                for (auto* ai = rs->results; ai; ai = ai->ai_next) {
                    if (rs->hints.ai_family != 0 && ai->ai_family != rs->hints.ai_family)
                        continue;
                    if (!ai->ai_addr)
                        continue;
                    address addr = to_address(ai->ai_addr);
                    matched = true;
                    if (rs->out_single) {
                        *rs->out_single = addr;
                        rs->out_single = nullptr;
                        break;
                    } else if (rs->out_multi) {
                        rs->out_multi->push_back(addr);
                    }
                }
                if (!matched)
                    rs->error = WSAHOST_NOT_FOUND;
            } catch (...) {
                rs->error = WSA_NOT_ENOUGH_MEMORY;
            }
        } else if (dwError != NO_ERROR) {
            rs->error = static_cast<int>(dwError);
        } else {
            rs->error = WSAHOST_NOT_FOUND;
        }

        auto to_resume = std::move(rs->awaiting_task);
        native_waiter* w = rs->waiter;
        rs->waiter = nullptr;
        rs->cb_phase.store(3, std::memory_order_release);
        rs->signal_completed();
        if (to_resume) {
            try {
                transfer_task(std::move(to_resume));
            } catch (...) {
            }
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
        if (host_len > 0) {
            int wchar_host_len = MultiByteToWideChar(CP_UTF8, 0, host.data(), host_len, nullptr, 0);
            if (wchar_host_len <= 0) {
                rs->awaiting_task.reset();
                rs->waiter = nullptr;
                rs->error = static_cast<int>(::GetLastError());
                return true;
            }
            if (wchar_host_len < static_cast<int>(_countof(rs->host_inline))) {
                rs->host_w = rs->host_inline;
            } else {
                rs->host_w = new wchar_t[static_cast<size_t>(wchar_host_len) + 1];
            }
            int host_zero_pos = MultiByteToWideChar(CP_UTF8, 0, host.data(), host_len, rs->host_w, wchar_host_len);
            rs->host_w[host_zero_pos] = 0;
        } else {
            rs->host_inline[0] = 0;
            rs->host_w = rs->host_inline;
        }

        if (port_override != 0) {
            int pos = _snwprintf_s(rs->port_str, _countof(rs->port_str), L"%u", static_cast<unsigned>(port_override));
            rs->service_w = rs->port_str;
            if (pos >= 0 && pos < static_cast<int>(_countof(rs->port_str)))
                rs->service_w[pos] = 0;
        } else if (!service.empty()) {
            int svc_len = static_cast<int>(service.size());
            int wchar_svc_len = MultiByteToWideChar(CP_UTF8, 0, service.data(), svc_len, nullptr, 0);
            if (wchar_svc_len <= 0) {
                rs->awaiting_task.reset();
                rs->waiter = nullptr;
                rs->error = static_cast<int>(::GetLastError());
                return true;
            }
            if (wchar_svc_len < static_cast<int>(_countof(rs->port_str))) {
                rs->service_w = rs->port_str;
            } else {
                rs->service_w = new wchar_t[static_cast<size_t>(wchar_svc_len) + 1];
            }
            int pos = MultiByteToWideChar(CP_UTF8, 0, service.data(), svc_len, rs->service_w, wchar_svc_len);
            rs->service_w[pos] = 0;
        }

        rs->cb_phase.store(0, std::memory_order_release);
        rs->completed.store(native_state::completed_armed_bit, std::memory_order_seq_cst);

        int result = GetAddrInfoExW(
            rs->host_w,
            rs->service_w,
            NS_DNS,
            NULL,
            &rs->hints,
            &rs->results,
            NULL,
            &rs->overlapped,
            &enter_resolve_callback,
            &rs->dns_cancel_handle
        );
        if (result == WSA_IO_PENDING)
            return false;
        rs->awaiting_task.reset();
        rs->waiter = nullptr;
        enter_resolve_callback(static_cast<DWORD>(result), 0, &rs->overlapped);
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
