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

    inline bool set_socket_timeout(int sock, int optname, uint32_t timeout_ms) {
        timeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        return setsockopt(sock, SOL_SOCKET, optname, &tv, sizeof(tv)) != -1;
    }

    struct sync_waiter_scope : detail::sync_waiter_scope_impl<native_waiter> {
        explicit sync_waiter_scope(native_waiter* w) noexcept
            : detail::sync_waiter_scope_impl<native_waiter>(tl_sync_waiter, w) {}
    };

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

    struct FT_API_LOCAL native_state : public io::io_request {
        task awaiting_task;
        int32_t* out_processed_bytes = nullptr;
        native_waiter* waiter = nullptr;
        void (*on_complete)(void*) = nullptr;
        int error = 0;
        std::atomic<bool> cancelled_by_dtor{false};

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
        }
    };

    struct sync_net_header {
        int error = 0;
    };

    void sync_net_noop_destruct(void*) noexcept;

    inline void store_sync_net_error(opaque_network_state& state, int err) noexcept {
        state.release();
        auto* hdr = new (state.data) sync_net_header{err};
        (void)hdr;
        state.destruct = &sync_net_noop_destruct;
    }

    static_assert(sizeof(native_state) <= 160, "native_state exceeded 160 bytes");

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
                io::post_close(&ns, fd);
                swapCtx();
            } else {
                native_waiter w;
                ns.waiter = &w;
                io::post_close_no_spawn(&ns, fd);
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

    class tcp_socket::manager {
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

        explicit manager(int s) : sock(s) {}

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

        int get_socket() const noexcept {
            return sock.load(std::memory_order_acquire);
        }

        int detach_socket() noexcept {
            return sock.exchange(INVALID_SOCKET, std::memory_order_acq_rel);
        }

        bool set_configuration(const tcp_configuration& config) {
            int fd = get_socket();
            if (fd == INVALID_SOCKET)
                return false;
            int cfg = !config.allow_ip4;
            if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &cfg, sizeof(cfg)) == -1)
                return false;

            cfg = !config.enable_delay;
            if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &cfg, sizeof(cfg)) == -1)
                return false;

            if (!set_socket_timeout(fd, SO_RCVTIMEO, config.recv_timeout_ms))
                return false;

            if (!set_socket_timeout(fd, SO_SNDTIMEO, config.send_timeout_ms))
                return false;

            cfg = config.enable_keep_alive;
            if (setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &cfg, sizeof(cfg)) == -1)
                return false;
            if (config.enable_keep_alive) {
                int kcfg = static_cast<int>(std::max<uint32_t>(1, config.keep_alive_settings.idle_ms / 1000));
                if (setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &kcfg, sizeof(kcfg)) == -1)
                    return false;
                kcfg = static_cast<int>(std::max<uint32_t>(1, config.keep_alive_settings.interval_ms / 1000));
                if (setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &kcfg, sizeof(kcfg)) == -1)
                    return false;
                kcfg = config.keep_alive_settings.retry_count == 0 ? 3 : config.keep_alive_settings.retry_count;
                if (setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &kcfg, sizeof(kcfg)) == -1)
                    return false;
                kcfg = static_cast<int>(config.keep_alive_settings.user_timeout_ms);
                if (setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &kcfg, sizeof(kcfg)) == -1)
                    return false;
            }
            return true;
        }
    };
}

#endif /* !_WIN32 */

#endif /* SRC_NET_LINUX_COMMON */
