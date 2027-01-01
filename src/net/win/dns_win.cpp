// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifdef _WIN32

#include "net_win_common.hpp"

#include <cstddef>
#include <cwchar>
#include <vector>

#include <fast_task/native/spin_lock.hpp>

namespace fast_task::net {
    struct resolve_state;

    // Ref-counted pooled DNS operation (medium_256_allocator, 64 B aligned, zero malloc).
    // Owns OVERLAPPED and all kernel-referenced buffers so ~resolve_state() can cancel
    // asynchronously without blocking on Windows DNS or risking post-return UAF.
    struct FT_API_LOCAL resolve_op {
        static constexpr uint8_t flag_armed = 1u;
        static constexpr uint8_t flag_cancel_requested = 2u;

        OVERLAPPED overlapped{};                    //   0..31  (32 B, offset 0)
        HANDLE dns_cancel_handle = nullptr;         //  32..39  (8 B)
        PADDRINFOEXW results = nullptr;             //  40..47  (8 B)
        ADDRINFOEXW hints{};                        //  48..119 (72 B)
        wchar_t* host_w = nullptr;                  // 120..127 (8 B)
        wchar_t* service_w = nullptr;               // 128..135 (8 B)
        struct timeval timeout_tv{};                // 136..143 (8 B)
        fast_task::native::spin_lock lock;          // 144..151 (8 B)
        std::atomic<uint32_t> refs{1};              // 152..155 (4 B)
        std::atomic<uint8_t> flags{0};              // 156      (1 B)
        uint8_t cb_active = 0;                      // 157      (1 B)
        // 2 bytes pad                              // 158..159 (2 B)
        resolve_state* owner = nullptr;             // 160..167 (8 B, guarded by lock)
        wchar_t port_str[12]{};                     // 168..191 (24 B)
        wchar_t host_inline[24]{};                  // 192..239 (48 B)

        ~resolve_op() noexcept {
            if (results) {
                ::FreeAddrInfoExW(results);
                results = nullptr;
            }
            if (host_w && host_w != host_inline)
                delete[] host_w;
            if (service_w && service_w != port_str)
                delete[] service_w;
        }

        void release_ref() noexcept {
            if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1)
                pool_delete_medium(this);
        }
    };
#if defined(__GNUC__) || defined(__clang__)
    #pragma GCC diagnostic push
    #pragma GCC diagnostic ignored "-Winvalid-offsetof"
#endif
    static_assert(offsetof(resolve_op, overlapped) == 0, "OVERLAPPED must be at offset 0 of resolve_op");
#if defined(__GNUC__) || defined(__clang__)
    #pragma GCC diagnostic pop
#endif
    static_assert(sizeof(resolve_op) <= medium_256_allocator::block_size - sizeof(uint16_t),
                  "resolve_op must fit in medium_256_allocator");

    struct FT_API_LOCAL resolve_state : public native_state {
        address* out_single = nullptr;
        std::vector<address>* out_multi = nullptr;
        resolve_op* op = nullptr;

        resolve_state() : native_state(nullptr) {}

        ~resolve_state() {
            (void)fast_task::io_deadline_node::disarm(deadline);
            if (op) {
                bool need_cancel = false;
                for (;;) {
                    op->lock.lock();
                    if (op->cb_active) {
                        op->lock.unlock();
                        std::this_thread::yield();
                        continue;
                    }
                    const bool was_owner = (op->owner == this);
                    if (was_owner)
                        op->owner = nullptr;
                    need_cancel = was_owner && !is_completed() &&
                                  (op->flags.load(std::memory_order_acquire) & resolve_op::flag_armed) != 0 &&
                                  op->dns_cancel_handle != nullptr;
                    op->lock.unlock();
                    break;
                }
                if (need_cancel) {
                    op->flags.fetch_or(resolve_op::flag_cancel_requested, std::memory_order_acq_rel);
                    (void)::GetAddrInfoExCancel(&op->dns_cancel_handle);
                }
                op->release_ref();
                op = nullptr;
            }
            // Mark done so ~native_state() does not enter cancel_and_wait().
            completed.store(completed_done_bit, std::memory_order_release);
        }
    };
    static_assert(sizeof(resolve_state) <= sizeof(opaque_network_state::data), "resolve_state exceeded opaque_network_state::data");

    static void cancel_win_dns_op(void* raw) noexcept {
        auto* rs = static_cast<resolve_state*>(raw);
        if (!rs || rs->is_completed() || !rs->op)
            return;
        resolve_op* op = rs->op;
        op->flags.fetch_or(resolve_op::flag_cancel_requested, std::memory_order_acq_rel);
        if ((op->flags.load(std::memory_order_acquire) & resolve_op::flag_armed) != 0 &&
            op->dns_cancel_handle != nullptr) {
            (void)::GetAddrInfoExCancel(&op->dns_cancel_handle);
        }
    }

    static void WINAPI enter_resolve_callback(DWORD dwError, DWORD, LPWSAOVERLAPPED lpOverlapped) noexcept {
        auto* op = reinterpret_cast<resolve_op*>(lpOverlapped);
        PADDRINFOEXW local_results = nullptr;
        resolve_state* rs = nullptr;
        {
            op->lock.lock();
            local_results = op->results;
            op->results = nullptr;
            rs = op->owner;
            if (!rs) {
                op->lock.unlock();
                if (local_results)
                    ::FreeAddrInfoExW(local_results);
                op->release_ref();
                return;
            }
            op->cb_active = 1;
            op->lock.unlock();
        }

        struct results_guard {
            PADDRINFOEXW ptr;
            ~results_guard() noexcept {
                if (ptr)
                    ::FreeAddrInfoExW(ptr);
            }
        } rg{local_results};

        interrupt_unsafe_region ir;

        if (dwError == NO_ERROR && local_results) {
            bool matched = false;
            try {
                for (auto* ai = local_results; ai; ai = ai->ai_next) {
                    if (op->hints.ai_family != 0 && ai->ai_family != op->hints.ai_family)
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

        if (rs->deadline) {
            const bool fired = fast_task::io_deadline_node::disarm(rs->deadline);
            if (fired && (dwError == WSA_E_CANCELLED || dwError == WSA_OPERATION_ABORTED || dwError == WSAECANCELLED || dwError == WSAETIMEDOUT))
                rs->awaiter_timed_out = true;
        }

        auto to_resume = std::move(rs->awaiting_task);
        native_waiter* w = rs->waiter;
        rs->waiter = nullptr;

        {
            op->lock.lock();
            op->cb_active = 0;
            op->owner = nullptr;
            rs->signal_completed();
            op->lock.unlock();
        }

        if (to_resume) {
            try {
                transfer_task(std::move(to_resume));
            } catch (...) {
            }
        } else if (w) {
            w->notify();
        }
        op->release_ref();
    }

    static bool enter_resolve_impl(
        const task& t,
        opaque_network_state& state,
        address* out_single,
        std::vector<address>* out_multi,
        std::string_view host,
        std::string_view service,
        uint16_t port_override,
        address::family preferred_family,
        fast_task::time_point dl
    ) {
        if (dl != fast_task::time_point::max() && fast_task::clock::now() >= dl) {
            auto* rs = state.use<resolve_state>();
            rs->awaiter_timed_out = true;
            rs->error = WSA_OPERATION_ABORTED;
            return true;
        }
        init_networking();
        auto* rs = state.use<resolve_state>();
        resolve_op* op = pool_new_medium<resolve_op>();
        rs->op = op;
        op->owner = rs;
        rs->out_single = out_single;
        rs->out_multi = out_multi;
        op->hints.ai_family = AF_UNSPEC;
        if (preferred_family == address::family::ipv4)
            op->hints.ai_family = AF_INET;
        else if (preferred_family == address::family::ipv6)
            op->hints.ai_family = AF_INET6;
        op->hints.ai_socktype = SOCK_STREAM;

        int host_len = static_cast<int>(host.size());
        if (host_len > 0) {
            int wchar_host_len = MultiByteToWideChar(CP_UTF8, 0, host.data(), host_len, nullptr, 0);
            if (wchar_host_len <= 0) {
                rs->waiter = nullptr;
                rs->error = static_cast<int>(::GetLastError());
                return true;
            }
            if (wchar_host_len < static_cast<int>(_countof(op->host_inline))) {
                op->host_w = op->host_inline;
            } else {
                op->host_w = new wchar_t[static_cast<size_t>(wchar_host_len) + 1];
            }
            int host_zero_pos = MultiByteToWideChar(CP_UTF8, 0, host.data(), host_len, op->host_w, wchar_host_len);
            op->host_w[host_zero_pos] = 0;
        } else {
            op->host_inline[0] = 0;
            op->host_w = op->host_inline;
        }

        if (port_override != 0) {
            int pos = _snwprintf_s(op->port_str, _countof(op->port_str), L"%u", static_cast<unsigned>(port_override));
            op->service_w = op->port_str;
            if (pos >= 0 && pos < static_cast<int>(_countof(op->port_str)))
                op->service_w[pos] = 0;
        } else if (!service.empty()) {
            int svc_len = static_cast<int>(service.size());
            int wchar_svc_len = MultiByteToWideChar(CP_UTF8, 0, service.data(), svc_len, nullptr, 0);
            if (wchar_svc_len <= 0) {
                rs->waiter = nullptr;
                rs->error = static_cast<int>(::GetLastError());
                return true;
            }
            if (wchar_svc_len < static_cast<int>(_countof(op->port_str))) {
                op->service_w = op->port_str;
            } else {
                op->service_w = new wchar_t[static_cast<size_t>(wchar_svc_len) + 1];
            }
            int pos = MultiByteToWideChar(CP_UTF8, 0, service.data(), svc_len, op->service_w, wchar_svc_len);
            op->service_w[pos] = 0;
        }

        struct timeval* timeout_ptr = nullptr;
        if (dl != fast_task::time_point::max()) {
            const auto rem_us = std::chrono::duration_cast<std::chrono::microseconds>(dl - fast_task::clock::now()).count();
            const auto clamped_us = std::clamp<int64_t>(rem_us, 1000, 60LL * 1000 * 1000);
            op->timeout_tv.tv_sec = static_cast<long>(clamped_us / 1000000);
            op->timeout_tv.tv_usec = static_cast<long>(clamped_us % 1000000);
            timeout_ptr = &op->timeout_tv;
            rs->deadline_is_awaiter = true;
            rs->deadline = fast_task::io_deadline_node::arm_at(dl, rs, &cancel_win_dns_op);
            if (rs->deadline == fast_task::io_deadline_node::already_expired_sentinel()) {
                rs->deadline = nullptr;
                rs->awaiter_timed_out = true;
                rs->waiter = nullptr;
                rs->error = WSA_OPERATION_ABORTED;
                return true;
            }
        }

        rs->awaiting_task = t;
        rs->completed.store(native_state::completed_armed_bit, std::memory_order_seq_cst);
        // Transfer 1 ref to the GetAddrInfoExW completion path (callback or immediate call below).
        op->refs.store(2, std::memory_order_release);

        int result = GetAddrInfoExW(
            op->host_w,
            op->service_w,
            NS_DNS,
            NULL,
            &op->hints,
            &op->results,
            timeout_ptr,
            &op->overlapped,
            &enter_resolve_callback,
            &op->dns_cancel_handle
        );
        if (result == WSA_IO_PENDING) {
            op->flags.fetch_or(resolve_op::flag_armed, std::memory_order_acq_rel);
            if ((op->flags.load(std::memory_order_acquire) & resolve_op::flag_cancel_requested) != 0 &&
                op->dns_cancel_handle != nullptr) {
                (void)::GetAddrInfoExCancel(&op->dns_cancel_handle);
            }
            return false;
        }
        rs->awaiting_task.reset();
        rs->waiter = nullptr;
        enter_resolve_callback(static_cast<DWORD>(result), 0, &op->overlapped);
        return true;
    }

    bool address::enter_resolve(const task& t, opaque_network_state& state, address& res, std::string_view host, std::string_view service, address::family preferred_family, fast_task::time_point deadline) {
        return enter_resolve_impl(t, state, &res, nullptr, host, service, 0, preferred_family, deadline);
    }

    bool address::enter_resolve(const task& t, opaque_network_state& state, address& res, std::string_view host, std::string_view service, uint16_t port, address::family preferred_family, fast_task::time_point deadline) {
        return enter_resolve_impl(t, state, &res, nullptr, host, service, port, preferred_family, deadline);
    }

    bool address::enter_resolve_multiple(const task& t, opaque_network_state& state, std::vector<address>& res, std::string_view host, std::string_view service, address::family preferred_family, fast_task::time_point deadline) {
        return enter_resolve_impl(t, state, nullptr, &res, host, service, 0, preferred_family, deadline);
    }

    bool address::enter_resolve_multiple(const task& t, opaque_network_state& state, std::vector<address>& res, std::string_view host, std::string_view service, uint16_t port, address::family preferred_family, fast_task::time_point deadline) {
        return enter_resolve_impl(t, state, nullptr, &res, host, service, port, preferred_family, deadline);
    }
}

#endif /* _WIN32 */
