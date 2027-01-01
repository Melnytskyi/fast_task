// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include "net_linux_common.hpp"

#include <ares.h>

#include <charconv>
#include <string>
#include <vector>

namespace fast_task::net {
    struct FT_API_LOCAL resolve_impl {
        ares_channel channel = nullptr;
        address* out_single = nullptr;
        std::vector<address>* out_multi = nullptr;
        int* out_error = nullptr;
        task awaiting_task;
        native_waiter* waiter = nullptr;
        fast_task::io_deadline_node** deadline_slot = nullptr;

        fast_task::native::recursive_mutex mut;
        std::atomic<uint32_t> refs{1};
        address::family preferred_family = address::family::none;
        bool done = false;
        bool in_ares_call = false;

        resolve_impl() : waiter(tl_sync_waiter) {}

        void add_ref() noexcept {
            refs.fetch_add(1, std::memory_order_relaxed);
        }

        void release_ref() noexcept {
            if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1)
                pool_delete_small(this);
        }

        struct FT_API_LOCAL sock_poll_handle : public io::io_request {
            resolve_impl* owner;
            ares_socket_t fd;
            int events;
            bool is_active;
            bool cancel_pending;
            sock_poll_handle* next;

            sock_poll_handle(resolve_impl*, ares_socket_t f)
                : io::io_request(&iocp_callback), owner(nullptr), fd(f), events(0), is_active(false), cancel_pending(false), next(nullptr) {}

            static void iocp_callback(io::io_request* h, int32_t res, uint32_t flags) noexcept {
                auto* ph = static_cast<sock_poll_handle*>(h);
                resolve_impl* keep_alive = ph->owner;
                ph->owner = nullptr;
                if (keep_alive) {
                    keep_alive->handle(h, res, flags);
                    keep_alive->release_ref();
                } else {
                    ph->mark_completed();
                }
            }
        };

        sock_poll_handle* active_polls = nullptr;

        ~resolve_impl() {
            if (channel) {
                in_ares_call = true;
                ares_destroy(channel);
                in_ares_call = false;
                channel = nullptr;
            }
            while (active_polls) {
                auto* next = active_polls->next;
                pool_delete_medium(active_polls);
                active_polls = next;
            }
        }

        void add_poll(sock_poll_handle* ph) {
            ph->is_active = true;
            add_ref();
            ph->owner = this;
            try {
                io::post_op(ph, {.op = io::io_op::poll_add, .fd = ph->fd, .events = static_cast<short>(ph->events)});
            } catch (...) {
                ph->is_active = false;
                ph->owner = nullptr;
                release_ref();
                throw;
            }
        }

        void cancel_from_dtor() noexcept {
            {
                std::lock_guard<fast_task::native::recursive_mutex> lk(mut);
                out_single = nullptr;
                out_multi = nullptr;
                out_error = nullptr;
                awaiting_task = nullptr;
                waiter = nullptr;
                if (!done) {
                    done = true;
                    if (channel && !in_ares_call) {
                        in_ares_call = true;
                        ares_cancel(channel);
                        ares_destroy(channel);
                        in_ares_call = false;
                        channel = nullptr;
                    }
                }
                for (auto* ph = active_polls; ph; ph = ph->next) {
                    ph->events = 0;
                    ph->request_cancel();
                    ph->cancel_pending = (ph->is_active || ph->is_in_flight());
                }
            }
            for (;;) {
                sock_poll_handle* next_ph = nullptr;
                {
                    std::lock_guard<fast_task::native::recursive_mutex> lk(mut);
                    for (auto* ph = active_polls; ph; ph = ph->next) {
                        if (ph->cancel_pending) {
                            ph->cancel_pending = false;
                            next_ph = ph;
                            break;
                        }
                    }
                }
                if (!next_ph)
                    break;
                cancel_and_drain_linux(next_ph);
            }
            {
                std::lock_guard<fast_task::native::recursive_mutex> lk(mut);
                for (auto* ph = active_polls; ph; ph = ph->next) {
                    if (!ph->is_in_flight()) {
                        ph->is_active = false;
                        if (ph->owner) {
                            resolve_impl* o = ph->owner;
                            ph->owner = nullptr;
                            o->release_ref();
                        }
                    }
                }
            }
        }

        void cancel_on_timeout() noexcept {
            task to_resume;
            native_waiter* w_to_notify = nullptr;
            {
                std::lock_guard<fast_task::native::recursive_mutex> lk(mut);
                if (done)
                    return;
                done = true;
                if (out_error)
                    *out_error = ECANCELED;
                if (channel && !in_ares_call) {
                    in_ares_call = true;
                    ares_cancel(channel);
                    in_ares_call = false;
                }
                for (auto* ph = active_polls; ph; ph = ph->next) {
                    ph->events = 0;
                    if (ph->is_active || ph->is_in_flight())
                        ph->request_cancel();
                }
                to_resume = std::move(awaiting_task);
                w_to_notify = waiter;
                waiter = nullptr;
                out_single = nullptr;
                out_multi = nullptr;
                out_error = nullptr;
            }
            if (to_resume) {
                try {
                    transfer_task(std::move(to_resume));
                } catch (...) {
                }
            } else if (w_to_notify) {
                w_to_notify->notify();
            }
        }

        void handle(io::io_request* h, int32_t res, uint32_t) noexcept {
            interrupt_unsafe_region ir;
            auto* ph = static_cast<sock_poll_handle*>(h);

            task to_resume;
            native_waiter* w_to_notify = nullptr;
            try {
                std::lock_guard<fast_task::native::recursive_mutex> lk(mut);
                ph->is_active = false;
                ph->mark_completed();

                if (in_ares_call)
                    return;

                if (!done && channel && ph->events != 0) {
                    ares_socket_t fd = ph->fd;
                    ares_socket_t rfd = ARES_SOCKET_BAD, wfd = ARES_SOCKET_BAD;
                    if (res > 0) {
                        if (res & POLLIN)
                            rfd = fd;
                        if (res & POLLOUT)
                            wfd = fd;
                        if (res & (POLLERR | POLLHUP | POLLNVAL)) {
                            rfd = fd;
                            wfd = fd;
                        }
                    } else {
                        rfd = wfd = fd;
                    }
                    in_ares_call = true;
                    ares_process_fd(channel, rfd, wfd);
                    in_ares_call = false;
                }

                if (done) {
                    if (deadline_slot) {
                        (void)fast_task::io_deadline_node::disarm(*deadline_slot);
                        deadline_slot = nullptr;
                    }
                    if (channel) {
                        in_ares_call = true;
                        ares_destroy(channel);
                        in_ares_call = false;
                        channel = nullptr;
                    }
                    to_resume = std::move(awaiting_task);
                    w_to_notify = waiter;
                    waiter = nullptr;
                    out_single = nullptr;
                    out_multi = nullptr;
                    out_error = nullptr;
                } else {
                    if (!ph->is_active && ph->events != 0)
                        add_poll(ph);
                }
            } catch (...) {
                try {
                    std::lock_guard<fast_task::native::recursive_mutex> lk(mut);
                    in_ares_call = false;
                    ph->is_active = false;
                    ph->mark_completed();
                    done = true;
                    if (out_error)
                        *out_error = ENOMEM;
                    to_resume = std::move(awaiting_task);
                    w_to_notify = waiter;
                    waiter = nullptr;
                    out_single = nullptr;
                    out_multi = nullptr;
                    out_error = nullptr;
                } catch (...) {
                    ph->mark_completed();
                }
            }

            if (to_resume) {
                try {
                    transfer_task(std::move(to_resume));
                } catch (...) {
                }
            } else if (w_to_notify) {
                w_to_notify->notify();
            }
        }
    };

    struct FT_API_LOCAL resolve_state : public native_state {
        resolve_impl* impl = nullptr;

        resolve_state() : native_state(nullptr), impl(pool_new_small<resolve_impl>()) {
            impl->out_error = &error;
            impl->deadline_slot = &deadline;
        }

        ~resolve_state() {
            if (impl) {
                {
                    std::lock_guard<fast_task::native::recursive_mutex> lk(impl->mut);
                    impl->deadline_slot = nullptr;
                }
                (void)fast_task::io_deadline_node::disarm(deadline);
                impl->cancel_from_dtor();
                impl->release_ref();
                impl = nullptr;
            } else {
                (void)fast_task::io_deadline_node::disarm(deadline);
            }
        }
    };
    static_assert(sizeof(resolve_state) <= sizeof(opaque_network_state::data), "resolve_state exceeded opaque_network_state::data");

    static void cancel_linux_dns_op(void* raw) noexcept {
        auto* rs = static_cast<resolve_state*>(raw);
        if (!rs || !rs->impl)
            return;
        rs->awaiter_timed_out = true;
        rs->impl->cancel_on_timeout();
    }

    static void ares_sock_state_cb(void* data, ares_socket_t socket_fd, int readable, int writable) noexcept {
        auto* impl = static_cast<resolve_impl*>(data);

        int events = 0;
        if (readable)
            events |= POLLIN;
        if (writable)
            events |= POLLOUT;

        bool need_cleanup_fd = false;
        try {
            std::lock_guard<fast_task::native::recursive_mutex> lk(impl->mut);
            resolve_impl::sock_poll_handle* handle = nullptr;
            for (auto* ph = impl->active_polls; ph; ph = ph->next) {
                if (ph->fd == socket_fd) {
                    handle = ph;
                    break;
                }
            }

            if (events == 0) {
                if (handle) {
                    handle->events = 0;
                    if (handle->is_active)
                        handle->request_cancel();
                }
                need_cleanup_fd = true;
            } else if (!impl->done) {
                if (!handle) {
                    handle = pool_new_medium<resolve_impl::sock_poll_handle>(impl, socket_fd);
                    handle->next = impl->active_polls;
                    impl->active_polls = handle;
                }
                handle->events = events;
                if (!handle->is_active)
                    impl->add_poll(handle);
            }
        } catch (...) {
            try {
                std::lock_guard<fast_task::native::recursive_mutex> lk(impl->mut);
                if (impl->out_error)
                    *impl->out_error = ENOMEM;
                impl->done = true;
            } catch (...) {
            }
        }
        if (need_cleanup_fd)
            io::cleanup_fd(socket_fd);
    }

    static void ares_addrinfo_cb(void* arg, int status, int /*timeouts*/, struct ares_addrinfo* result) noexcept {
        auto* impl = static_cast<resolve_impl*>(arg);
        struct addrinfo_guard {
            struct ares_addrinfo* ptr;
            ~addrinfo_guard() noexcept {
                if (ptr)
                    ares_freeaddrinfo(ptr);
            }
        } result_guard{result};

        try {
            std::lock_guard<fast_task::native::recursive_mutex> lk(impl->mut);
            if (status == ARES_SUCCESS && result) {
                size_t matched = 0;
                for (auto* node = result->nodes; node; node = node->ai_next) {
                    if (impl->preferred_family != address::family::none) {
                        address::family nf = address::family::none;
                        if (node->ai_family == AF_INET)
                            nf = address::family::ipv4;
                        else if (node->ai_family == AF_INET6)
                            nf = address::family::ipv6;
                        if (nf != impl->preferred_family)
                            continue;
                    }
                    address addr = to_address(node->ai_addr);
                    ++matched;
                    if (impl->out_single) {
                        *impl->out_single = addr;
                        impl->out_single = nullptr;
                        break;
                    } else if (impl->out_multi) {
                        impl->out_multi->push_back(addr);
                    }
                }
                if (matched == 0 && impl->out_error)
                    *impl->out_error = ARES_ENODATA | ARES_ERR_BIT;
            } else if (status != ARES_SUCCESS) {
                if (impl->out_error)
                    *impl->out_error = status | ARES_ERR_BIT;
            } else if (impl->out_error) {
                *impl->out_error = ARES_ENODATA | ARES_ERR_BIT;
            }

            impl->done = true;
        } catch (...) {
            try {
                std::lock_guard<fast_task::native::recursive_mutex> lk(impl->mut);
                if (impl->out_error)
                    *impl->out_error = ENOMEM;
                impl->done = true;
            } catch (...) {
            }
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
        address::family preferred_family,
        fast_task::time_point dl
    ) {
        if (dl != fast_task::time_point::max() && fast_task::clock::now() >= dl) {
            auto* rs = state.use<resolve_state>();
            rs->awaiter_timed_out = true;
            rs->error = ECANCELED;
            return true;
        }
        init_networking();
        auto* rs = state.use<resolve_state>();
        auto* impl = rs->impl;
        impl->out_single = out_single;
        impl->out_multi = out_multi;
        impl->preferred_family = preferred_family;

        char host_stack[256];
        std::string host_heap;
        const char* host_ptr = nullptr;
        if (host.size() < sizeof(host_stack)) {
            memcpy(host_stack, host.data(), host.size());
            host_stack[host.size()] = '\0';
            host_ptr = host_stack;
        } else {
            host_heap.assign(host.data(), host.size());
            host_ptr = host_heap.c_str();
        }

        char service_stack[32];
        std::string service_heap;
        const char* service_ptr = nullptr;
        if (port_override != 0) {
            auto [end_ptr, ec] = std::to_chars(service_stack, service_stack + sizeof(service_stack) - 1, port_override);
            (void)ec;
            *end_ptr = '\0';
            service_ptr = service_stack;
        } else if (!service.empty()) {
            if (service.size() < sizeof(service_stack)) {
                memcpy(service_stack, service.data(), service.size());
                service_stack[service.size()] = '\0';
                service_ptr = service_stack;
            } else {
                service_heap.assign(service.data(), service.size());
                service_ptr = service_heap.c_str();
            }
        }

        std::lock_guard<fast_task::native::recursive_mutex> lk(impl->mut);

        struct ares_options options{};
        int optmask = ARES_OPT_SOCK_STATE_CB;
        options.sock_state_cb = ares_sock_state_cb;
        options.sock_state_cb_data = impl;
        if (dl != fast_task::time_point::max()) {
            const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(dl - fast_task::clock::now()).count();
            options.timeout = static_cast<int>(std::clamp<int64_t>(rem, 1, 60000));
            options.tries = 1;
            optmask |= ARES_OPT_TIMEOUTMS | ARES_OPT_TRIES;
        }

        if (const int init_status = ares_init_options(&impl->channel, &options, optmask); init_status != ARES_SUCCESS) {
            rs->error = init_status | ARES_ERR_BIT;
            impl->out_single = nullptr;
            impl->out_multi = nullptr;
            impl->out_error = nullptr;
            return true;
        }

        struct ares_addrinfo_hints hints{};
        hints.ai_family = AF_UNSPEC;
        if (preferred_family == address::family::ipv4)
            hints.ai_family = AF_INET;
        else if (preferred_family == address::family::ipv6)
            hints.ai_family = AF_INET6;
        hints.ai_socktype = SOCK_STREAM;

        impl->in_ares_call = true;
        ares_getaddrinfo(impl->channel, host_ptr, service_ptr, &hints, ares_addrinfo_cb, impl);
        impl->in_ares_call = false;

        if (impl->done) {
            if (impl->channel) {
                impl->in_ares_call = true;
                ares_destroy(impl->channel);
                impl->in_ares_call = false;
                impl->channel = nullptr;
            }
            impl->out_single = nullptr;
            impl->out_multi = nullptr;
            impl->out_error = nullptr;
            return true;
        }
        impl->awaiting_task = t;
        if (dl != fast_task::time_point::max()) {
            rs->deadline_is_awaiter = true;
            auto* armed = fast_task::io_deadline_node::arm_at(dl, rs, &cancel_linux_dns_op);
            if (armed == fast_task::io_deadline_node::already_expired_sentinel()) {
                rs->deadline = nullptr;
                rs->awaiter_timed_out = true;
                rs->error = ECANCELED;
                impl->deadline_slot = nullptr;
                impl->awaiting_task.reset();
                impl->cancel_on_timeout();
                return true;
            }
            rs->deadline = armed;
        }
        return false;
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

#endif /* !_WIN32 */
