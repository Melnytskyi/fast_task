// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_TASKS_IO_IO_CONFIG
#define SRC_TASKS_IO_IO_CONFIG

#include <atomic>
#include <cstdint>

#include <fast_task/shared.hpp>
#include <fast_task/task/scheduler.hpp>
#include <tasks/io/io_platform.hpp>
#if FT_OS_POSIX
    #include <tasks/io/linux/linux_state.hpp>
#else
    #include <tasks/io/win_io.hpp>
#endif

namespace fast_task::io {
    enum class active_backend_kind : uint8_t {
        auto_default,
        io_uring,
        epoll,
        iocp,
        disabled,
        posix_poll,
        kqueue,
        thread_pool,
        custom,
    };

    struct FT_API_LOCAL io_runtime_config {
        active_backend_kind kind = active_backend_kind::auto_default;
        scheduler::io::backend::io_uring uring{};
        scheduler::io::backend::epoll epoll{};
        scheduler::io::backend::iocp iocp{};
        scheduler::io::backend::kqueue kqueue{};
        scheduler::io::backend::posix_poll posix_poll{};
        scheduler::io::backend::thread_pool thread_pool{};
        scheduler::io::backend::custom custom{};
        scheduler::io::custom_backend_vtable custom_vtable_copy{};
    };

    namespace detail {
        io_reactor_context& reactor_context() noexcept;

        inline bool io_is_disabled() noexcept {
            return reactor_context().config.disabled.load(std::memory_order_acquire);
        }

        inline bool io_is_initialized() noexcept {
            return reactor_context().config.initialized.load(std::memory_order_acquire);
        }

        inline void mark_io_initialized() noexcept {
            reactor_context().config.initialized.store(true, std::memory_order_release);
        }

        inline bool worker_uring_enabled() noexcept {
            return reactor_context().config.worker_uring_enabled.load(std::memory_order_acquire);
        }

        inline bool io_is_dedicated_polling() noexcept {
            return reactor_context().config.dedicated_polling.load(std::memory_order_acquire);
        }

        inline uint8_t active_submit_batch_size() noexcept {
            return reactor_context().config.submit_batch_size.load(std::memory_order_relaxed);
        }

        inline uint32_t active_park_spin_iters() noexcept {
            return reactor_context().config.park_spin_iters.load(std::memory_order_relaxed);
        }

#if FT_OS_POSIX
        // Single canonical config -> backend option converters (P-03).
        inline uring_options to_uring_options(const io_runtime_config& cfg) noexcept {
            uring_options opts{};
            if (cfg.kind == active_backend_kind::io_uring) {
                opts.entries = cfg.uring.shared_entries;
                opts.fixed_file_slots = cfg.uring.fixed_file_slots;
                opts.adaptive_ring_sizing = cfg.uring.adaptive_ring_sizing;
                opts.enable_sqpoll = cfg.uring.enable_sqpoll;
                opts.sqpoll_idle_ms = cfg.uring.sqpoll_idle_ms;
                opts.single_poller_dedicated =
                    (cfg.uring.mode == scheduler::io::backend::uring_mode::shared_only &&
                     cfg.uring.polling == scheduler::io::polling_mode::dedicated_threads);
            }
            return opts;
        }

        inline epoll_options to_epoll_options(const io_runtime_config& cfg) noexcept {
            epoll_options opts{};
            if (cfg.kind == active_backend_kind::epoll) {
                opts.file_pool_threads = cfg.epoll.blocking_pool.fast_threads
                                             ? cfg.epoll.blocking_pool.fast_threads
                                             : cfg.epoll.file_pool_threads;
                opts.slow_pool_threads = cfg.epoll.blocking_pool.slow_threads;
                opts.max_fast_queue = cfg.epoll.blocking_pool.max_fast_queue;
                opts.max_slow_queue = cfg.epoll.blocking_pool.max_slow_queue;
                opts.file_inline_on_worker =
                    (cfg.epoll.file_mode == scheduler::io::backend::epoll_file_mode::inline_on_worker);
                opts.fast_fd_table_limit = cfg.epoll.fast_fd_table_limit;
                opts.max_events_per_wait = cfg.epoll.max_events_per_wait;
            }
            return opts;
        }

        inline posix_poll_options to_posix_poll_options(const io_runtime_config& cfg) noexcept {
            posix_poll_options opts{};
            opts.fast_lane = {cfg.posix_poll.blocking_pool.fast_threads, cfg.posix_poll.blocking_pool.max_fast_queue};
            opts.slow_lane = {cfg.posix_poll.blocking_pool.slow_threads, cfg.posix_poll.blocking_pool.max_slow_queue};
            return opts;
        }

        inline thread_pool_options to_thread_pool_options(const io_runtime_config& cfg) noexcept {
            thread_pool_options opts{};
            opts.fast_lane = {cfg.thread_pool.blocking_pool.fast_threads, cfg.thread_pool.blocking_pool.max_fast_queue};
            opts.slow_lane = {cfg.thread_pool.blocking_pool.slow_threads, cfg.thread_pool.blocking_pool.max_slow_queue};
            return opts;
        }

        inline kqueue_options to_kqueue_options(const io_runtime_config& cfg) noexcept {
            kqueue_options opts{};
            opts.fast_fd_table_limit = cfg.kqueue.fast_fd_table_limit;
            opts.max_events_per_wait = cfg.kqueue.max_events_per_wait;
            opts.fast_lane = {cfg.kqueue.blocking_pool.fast_threads, cfg.kqueue.blocking_pool.max_fast_queue};
            opts.slow_lane = {cfg.kqueue.blocking_pool.slow_threads, cfg.kqueue.blocking_pool.max_slow_queue};
            return opts;
        }
#else
        inline iocp_options to_iocp_options(const io_runtime_config& cfg) noexcept {
            iocp_options opts{};
            if (cfg.kind == active_backend_kind::iocp) {
                opts.concurrency_hint = cfg.iocp.concurrency_hint;
                opts.dequeue_batch_size = cfg.iocp.dequeue_batch_size;
                opts.skip_completion_port_on_sync_success = cfg.iocp.skip_completion_port_on_sync_success;
                opts.shutdown_drain_timeout_ms = cfg.iocp.shutdown_drain_timeout_ms;
            }
            return opts;
        }
#endif

        io_runtime_config snapshot_io_config() noexcept;
        void notify_auto_fallback_backend(active_backend_kind actual_kind) noexcept;
        void stop_dedicated_pollers() noexcept;
    }
}

#endif /* SRC_TASKS_IO_IO_CONFIG */
