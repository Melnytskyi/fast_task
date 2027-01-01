// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_NET_LINUX_COMMON
#define SRC_NET_LINUX_COMMON

#ifndef _WIN32

#include "../net_address_internal.hpp"
#include "../net_shared_helpers.hpp"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/uio.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <mutex>

#include <fast_task/interrupt.hpp>
#include <fast_task/net.hpp>
#include <fast_task/task/scheduler.hpp>
#include <tasks/core/execution/context_switch.hpp>
#include <tasks/core/execution/executors_local.hpp>
#include <tasks/core/execution/worker.hpp>
#include <tasks/core/notify/driver.hpp>
#include <tasks/core/notify/io_deadline.hpp>
#include <tasks/core/pool/router.hpp>
#include <tasks/core/runtime/allocators.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/io/io_reactor.hpp>
#include <tasks/io/linux/linux_io_cancel.hpp>
#include <tasks/io/linux_io.hpp>

namespace fast_task::net {
    using io::detail::cancel_and_drain_linux;
    using io::detail::native_waiter;
    using io::detail::wait_native_io;

    extern thread_local native_waiter* tl_sync_waiter;

    constexpr int ARES_ERR_BIT = 0x40000000;

#ifndef MSG_NOSIGNAL
    #define MSG_NOSIGNAL 0
#endif

    inline int create_posix_socket(int domain, int type, int protocol) noexcept {
#if defined(SOCK_CLOEXEC) && defined(SOCK_NONBLOCK) && !defined(__APPLE__)
        return ::socket(domain, type | SOCK_CLOEXEC | SOCK_NONBLOCK, protocol);
#else
        const int fd = ::socket(domain, type, protocol);
        if (fd >= 0) {
            const int fl = ::fcntl(fd, F_GETFL, 0);
            if (fl >= 0)
                (void)::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
            const int fdfl = ::fcntl(fd, F_GETFD, 0);
            if (fdfl >= 0)
                (void)::fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC);
    #if defined(SO_NOSIGPIPE)
            int one = 1;
            (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    #endif
        }
        return fd;
#endif
    }

    inline int accept_posix_nonblock(int fd) noexcept {
#if defined(SOCK_CLOEXEC) && defined(SOCK_NONBLOCK) && !defined(__APPLE__)
        return ::accept4(fd, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
#else
        const int cfd = ::accept(fd, nullptr, nullptr);
        if (cfd >= 0) {
            const int fl = ::fcntl(cfd, F_GETFL, 0);
            if (fl >= 0)
                (void)::fcntl(cfd, F_SETFL, fl | O_NONBLOCK);
            const int fdfl = ::fcntl(cfd, F_GETFD, 0);
            if (fdfl >= 0)
                (void)::fcntl(cfd, F_SETFD, fdfl | FD_CLOEXEC);
    #if defined(SO_NOSIGPIPE)
            int one = 1;
            (void)::setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    #endif
        }
        return cfd;
#endif
    }

    inline bool copy_sockaddr_for_socket(const address& addr, bool is_ipv6_socket, sockaddr_storage& out, socklen_t& out_len) noexcept {
        std::memset(&out, 0, sizeof(out));
        const size_t sz = addr.data_size();
        if (sz == 0 || sz > sizeof(out) || !addr.get_data()) {
            out_len = 0;
            return false;
        }
        std::memcpy(&out, addr.get_data(), sz);
        if (is_ipv6_socket) {
            if (out.ss_family == AF_INET6) {
                out_len = sizeof(sockaddr_in6);
                return true;
            }
            if (out.ss_family == AF_INET) {
                sockaddr_in sin{};
                std::memcpy(&sin, &out, sizeof(sin));
                sockaddr_in6 sin6{};
                sin6.sin6_family = AF_INET6;
                sin6.sin6_port = sin.sin_port;
                sin6.sin6_addr.s6_addr[10] = 0xFF;
                sin6.sin6_addr.s6_addr[11] = 0xFF;
                std::memcpy(&sin6.sin6_addr.s6_addr[12], &sin.sin_addr, sizeof(sin.sin_addr));
                std::memset(&out, 0, sizeof(out));
                std::memcpy(&out, &sin6, sizeof(sin6));
                out_len = sizeof(sockaddr_in6);
                return true;
            }
            out_len = static_cast<socklen_t>(sz);
            return true;
        }
        // IPv4-only fallback socket (C-18): extract IPv4 address from v4-mapped sockaddr_in6 or sockaddr_in.
        if (out.ss_family == AF_INET) {
            out_len = sizeof(sockaddr_in);
            return true;
        }
        if (out.ss_family == AF_INET6) {
            sockaddr_in6 sin6{};
            std::memcpy(&sin6, &out, sizeof(sin6));
            sockaddr_in sin{};
            sin.sin_family = AF_INET;
            sin.sin_port = sin6.sin6_port;
            if (IN6_IS_ADDR_V4MAPPED(&sin6.sin6_addr)) {
                std::memcpy(&sin.sin_addr, &sin6.sin6_addr.s6_addr[12], sizeof(sin.sin_addr));
            } else if (IN6_IS_ADDR_UNSPECIFIED(&sin6.sin6_addr)) {
                sin.sin_addr.s_addr = INADDR_ANY;
            } else if (IN6_IS_ADDR_LOOPBACK(&sin6.sin6_addr)) {
                sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            } else {
                out_len = 0;
                return false;
            }
            std::memset(&out, 0, sizeof(out));
            std::memcpy(&out, &sin, sizeof(sin));
            out_len = sizeof(sockaddr_in);
            return true;
        }
        out_len = 0;
        return false;
    }

    inline void cancel_linux_socket_op(void* raw) noexcept {
        io::detail::cancel_linux_io_request(raw);
    }

    union FT_API_LOCAL sockaddr_compact {
        sockaddr_in6 v6;
        sockaddr_in v4;
    };

    inline bool copy_sockaddr_compact(const address& addr, bool is_ipv6_socket, sockaddr_compact& out, socklen_t& out_len) noexcept {
        sockaddr_storage tmp{};
        if (!copy_sockaddr_for_socket(addr, is_ipv6_socket, tmp, out_len) || out_len > sizeof(out))
            return false;
        std::memset(&out, 0, sizeof(out));
        std::memcpy(&out, &tmp, static_cast<size_t>(out_len));
        return true;
    }

    inline bool set_socket_timeout(int sock, int optname, uint32_t timeout_ms) {
        timeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        return setsockopt(sock, SOL_SOCKET, optname, &tv, sizeof(tv)) != -1;
    }

    template <class EnterFn>
    inline void wait_sync_net_op(EnterFn&& enter_fn) {
        detail::wait_sync_net_op_impl(
            tl_sync_waiter,
            [](native_waiter& w) { wait_native_io(w); },
            std::forward<EnterFn>(enter_fn)
        );
    }

    inline struct iovec* alloc_iovecs(size_t count, size_t inline_cap, struct iovec* inline_buf, uint8_t& tier) {
        return detail::alloc_tier_array<struct iovec>(count, inline_cap, inline_buf, tier);
    }

    inline void free_iovecs(struct iovec*& ptr, uint8_t& tier) noexcept {
        detail::free_tier_array<struct iovec>(ptr, tier);
    }

    template <class SpanT>
    inline size_t fill_iovecs(struct iovec* out, std::span<SpanT> spans) noexcept {
        size_t cnt = 0;
        for (const auto& s : spans) {
            if (!s.empty()) {
                out[cnt].iov_base = const_cast<uint8_t*>(s.data());
                out[cnt].iov_len = s.size();
                ++cnt;
            }
        }
        return cnt;
    }

    // Pooled msghdr + compact sockaddr + 2 inline iovecs (120 B, fits exec_128_allocator).
    // Keeps opaque_network_state at 256 B while avoiding malloc for async sendmsg/recvmsg.
    struct FT_API_LOCAL net_msg_payload {
        static constexpr size_t inline_cap = 2;
        struct msghdr msg{};
        sockaddr_compact addr{};
        uint8_t iov_tier = 0;
        struct iovec inline_iovs[inline_cap]{};

        static net_msg_payload* create() {
            static_assert(sizeof(net_msg_payload) <= exec_128_allocator::block_size - sizeof(uint16_t),
                          "net_msg_payload exceeds exec_128_allocator");
            return pool_new_small<net_msg_payload>();
        }

        static void destroy(net_msg_payload*& p) noexcept {
            if (!p)
                return;
            if (p->iov_tier != 0 && p->msg.msg_iov) {
                struct iovec* iovs = p->msg.msg_iov;
                free_iovecs(iovs, p->iov_tier);
                p->msg.msg_iov = nullptr;
            }
            net_msg_payload* self = p;
            p = nullptr;
            pool_delete_small(self);
        }

        void set_single_iov(const void* buf, size_t len) noexcept {
            inline_iovs[0].iov_base = const_cast<void*>(buf);
            inline_iovs[0].iov_len = len;
            msg.msg_iov = inline_iovs;
            msg.msg_iovlen = 1;
            iov_tier = 0;
        }

        template <class SpanT>
        void set_iovs(std::span<SpanT> spans) {
            struct iovec* buf = alloc_iovecs(spans.size(), inline_cap, inline_iovs, iov_tier);
            msg.msg_iov = buf;
            msg.msg_iovlen = fill_iovecs(buf, spans);
        }
    };

    template <class SyscallFn, class OnSuccessFn, class OnErrorFn>
    inline bool try_speculative_sock_io(SyscallFn&& call, OnSuccessFn&& on_ok, OnErrorFn&& on_err) noexcept {
        if (io::worker_io::prefer_batched_submission())
            return false;
        for (;;) {
            const auto n = call();
            if (n >= 0) {
                on_ok(n);
                return true;
            }
            const int err = errno;
            if (err == EINTR)
                continue;
            if (err == EAGAIN || err == EWOULDBLOCK)
                return false;
            on_err(err);
            return true;
        }
    }

    struct FT_API_LOCAL native_state : public io::io_request {
        task awaiting_task;
        int32_t* out_processed_bytes = nullptr;
        native_waiter* waiter = nullptr;
        void (*on_complete)(void*) = nullptr;
        fast_task::io_deadline_node* deadline = nullptr;
        int error = 0;
        std::atomic<bool> cancelled_by_dtor{false};
        bool deadline_is_awaiter = false;
        bool awaiter_timed_out = false;

        explicit native_state(io::io_callback cb)
            : io::io_request(cb), waiter(tl_sync_waiter) {
        }

        void cancel_and_wait() noexcept {
            if (is_in_flight()) {
                cancelled_by_dtor.store(true, std::memory_order_release);
                cancel_and_drain_linux(this);
            }
        }

        ~native_state() {
            cancel_and_wait();
            fast_task::io_deadline_node::disarm(deadline);
        }
    };

    struct sync_net_header {
        int error = 0;
    };

    inline void store_sync_net_error(opaque_network_state& state, int err) noexcept {
        state.release();
        new (state.data) sync_net_header{err};
        state.destruct = &detail::sync_net_state_noop_dtor;
    }

    static_assert(sizeof(native_state) <= 152, "native_state exceeded 152 bytes");

    inline bool arm_linux_net_deadline(native_state& ns, fast_task::time_point awaiter_dl, uint32_t timeout_ms = 0) noexcept {
        fast_task::time_point effective_dl = awaiter_dl;
        bool is_awaiter = (awaiter_dl != fast_task::time_point::max());
        if (timeout_ms > 0) {
            const auto cfg_dl = fast_task::deadline_after(std::chrono::milliseconds(timeout_ms));
            if (cfg_dl < effective_dl) {
                effective_dl = cfg_dl;
                is_awaiter = false;
            }
        }
        if (effective_dl == fast_task::time_point::max())
            return true;
        ns.deadline_is_awaiter = is_awaiter;
        ns.deadline = fast_task::io_deadline_node::arm_at(effective_dl, &ns, &cancel_linux_socket_op);
        if (ns.deadline == fast_task::io_deadline_node::already_expired_sentinel()) {
            ns.deadline = nullptr;
            if (is_awaiter)
                ns.awaiter_timed_out = true;
            ns.error = is_awaiter ? ECANCELED : ETIMEDOUT;
            return false;
        }
        return true;
    }

    template <class HandlePtr, class PrepFn>
    inline bool enter_close_fd(HandlePtr& handle, const task& t, opaque_network_state& state, io::io_callback mgr, PrepFn&& prep_fd, fast_task::time_point dl = fast_task::time_point::max()) {
        if (!handle)
            return true;
        int fd = handle->detach_socket();
        if (fd == INVALID_SOCKET)
            return true;
        prep_fd(fd);
        auto& ns = *state.use<native_state>(mgr);
        if (!arm_linux_net_deadline(ns, dl, 0)) {
            io::cleanup_fd(fd);
            ::close(fd);
            return true;
        }
        ns.awaiting_task = t;
        try {
            io::post_op(&ns, {.op = io::io_op::close, .fd = fd});
        } catch (...) {
            fast_task::io_deadline_node::disarm(ns.deadline);
            if (!ns.is_in_flight()) {
                io::cleanup_fd(fd);
                ::close(fd);
            }
            throw;
        }
        return false;
    }

    inline void disarm_linux_net_deadline(native_state& ns) noexcept {
        if (!ns.deadline)
            return;
        const bool fired = fast_task::io_deadline_node::disarm(ns.deadline);
        if (fired && (ns.error == ECANCELED || ns.error == ETIMEDOUT)) {
            if (ns.deadline_is_awaiter)
                ns.awaiter_timed_out = true;
            else
                ns.error = ETIMEDOUT;
        }
    }

    io::io_callback socket_completion_mgr() noexcept;
    io::io_callback common_net_completion_mgr() noexcept;

    template <class HandlePtr, class PrepFn>
    inline void close_fd_sync(HandlePtr& handle, io::io_callback mgr, PrepFn&& prep_fd) {
        if (!handle)
            return;
        int fd = handle->detach_socket();
        if (fd == INVALID_SOCKET)
            return;
        prep_fd(fd);
        opaque_network_state state;
        auto& ns = *state.use<native_state>(mgr);
        auto* loc = get_loc();
        try {
            if (loc && loc->is_task_thread) {
                ns.awaiting_task = loc->curr_task;
                io::post_op(&ns, {.op = io::io_op::close, .fd = fd});
                swapCtx();
            } else {
                native_waiter w;
                ns.waiter = &w;
                io::post_op(&ns, {.op = io::io_op::close, .mode = io::post_mode::no_spawn, .fd = fd});
                wait_native_io(w);
            }
        } catch (...) {
            if (!ns.is_in_flight()) {
                io::cleanup_fd(fd);
                ::close(fd);
            }
            throw;
        }
    }

    inline bool configure_tcp_socket_options(int fd, bool ipv6_socket, const tcp_configuration& config, uint32_t* recv_timeout_out = nullptr, uint32_t* send_timeout_out = nullptr) noexcept {
        if (fd == INVALID_SOCKET)
            return false;
        int cfg = 0;
        if (ipv6_socket) {
            cfg = !config.allow_ip4;
            if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &cfg, sizeof(cfg)) == -1)
                return false;
        }
        cfg = config.disable_delay ? 1 : 0;
        if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &cfg, sizeof(cfg)) == -1)
            return false;
        if (recv_timeout_out)
            *recv_timeout_out = config.recv_timeout_ms;
        if (send_timeout_out)
            *send_timeout_out = config.send_timeout_ms;
        if (!set_socket_timeout(fd, SO_RCVTIMEO, config.recv_timeout_ms) ||
            !set_socket_timeout(fd, SO_SNDTIMEO, config.send_timeout_ms))
            return false;
        if (config.buffer_size > 0) {
            cfg = static_cast<int>(config.buffer_size);
            if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &cfg, sizeof(cfg)) == -1 ||
                setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &cfg, sizeof(cfg)) == -1)
                return false;
        }
        cfg = config.enable_keep_alive;
        if (setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &cfg, sizeof(cfg)) == -1)
            return false;
        if (config.enable_keep_alive) {
    #if defined(TCP_KEEPIDLE)
            int kcfg = static_cast<int>(std::max<uint32_t>(1, config.keep_alive_settings.idle_ms / 1000));
            if (setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &kcfg, sizeof(kcfg)) == -1)
                return false;
    #elif defined(TCP_KEEPALIVE)
            int kcfg = static_cast<int>(std::max<uint32_t>(1, config.keep_alive_settings.idle_ms / 1000));
            if (setsockopt(fd, IPPROTO_TCP, TCP_KEEPALIVE, &kcfg, sizeof(kcfg)) == -1)
                return false;
    #endif
    #if defined(TCP_KEEPINTVL)
            {
                int kcfg = static_cast<int>(std::max<uint32_t>(1, config.keep_alive_settings.interval_ms / 1000));
                if (setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &kcfg, sizeof(kcfg)) == -1)
                    return false;
            }
    #endif
    #if defined(TCP_KEEPCNT)
            {
                int kcfg = config.keep_alive_settings.retry_count == 0 ? 3 : config.keep_alive_settings.retry_count;
                if (setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &kcfg, sizeof(kcfg)) == -1)
                    return false;
            }
    #endif
    #if defined(TCP_USER_TIMEOUT)
            {
                int kcfg = static_cast<int>(config.keep_alive_settings.user_timeout_ms);
                if (setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &kcfg, sizeof(kcfg)) == -1)
                    return false;
            }
    #endif
        }
        return true;
    }

    class tcp_socket::manager : public detail::small_64_pooled {
        std::atomic<int> sock{-1};
        uint32_t recv_timeout_ms_ = 0;
        uint32_t send_timeout_ms_ = 0;
        std::atomic<uint8_t> recv_eagain_streak_{0};
        std::atomic<uint8_t> recv_probe_counter_{0};
        bool ipv6_socket_ = true;

    public:
        explicit manager(int s, bool ipv6 = true) : sock(s), ipv6_socket_(ipv6) {}

        ~manager() {
            int fd = sock.exchange(INVALID_SOCKET, std::memory_order_acq_rel);
            if (fd != INVALID_SOCKET) {
                io::cleanup_fd(fd);
                ::close(fd);
            }
        }

        manager(const manager&) = delete;
        manager& operator=(const manager&) = delete;
        manager(manager&&) = delete;
        manager& operator=(manager&&) = delete;

        bool is_ipv6() const noexcept {
            return ipv6_socket_;
        }

        uint32_t recv_timeout_ms() const noexcept {
            return recv_timeout_ms_;
        }

        uint32_t send_timeout_ms() const noexcept {
            return send_timeout_ms_;
        }

        void set_inherited_timeouts(uint32_t recv_ms, uint32_t send_ms) noexcept {
            recv_timeout_ms_ = recv_ms;
            send_timeout_ms_ = send_ms;
        }

        bool should_try_speculative_recv() noexcept {
            const uint8_t streak = recv_eagain_streak_.load(std::memory_order_relaxed);
            if (streak < 2u)
                return true;
            return (recv_probe_counter_.fetch_add(1, std::memory_order_relaxed) & 63u) == 0u;
        }

        void note_recv_eagain() noexcept {
            const uint8_t cur = recv_eagain_streak_.load(std::memory_order_relaxed);
            if (cur < 255u)
                recv_eagain_streak_.store(static_cast<uint8_t>(cur + 1u), std::memory_order_relaxed);
        }

        void note_recv_progress() noexcept {
            if (recv_eagain_streak_.load(std::memory_order_relaxed) != 0u)
                recv_eagain_streak_.store(0u, std::memory_order_relaxed);
        }

        int get_socket() const noexcept {
            return sock.load(std::memory_order_acquire);
        }

        int detach_socket() noexcept {
            return sock.exchange(INVALID_SOCKET, std::memory_order_acq_rel);
        }

        bool set_configuration(const tcp_configuration& config) {
            return configure_tcp_socket_options(get_socket(), ipv6_socket_, config, &recv_timeout_ms_, &send_timeout_ms_);
        }
    };
}

#endif /* !_WIN32 */

#endif /* SRC_NET_LINUX_COMMON */
