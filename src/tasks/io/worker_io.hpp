// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_TASKS_IO_WORKER_IO
#define SRC_TASKS_IO_WORKER_IO

#include <atomic>
#include <cstdint>

#include <fast_task/shared.hpp>
#include <tasks/io/io_platform.hpp>

namespace fast_task {
    struct executors_local;
    struct worker_pool_storage;
    struct stw_active_guard;

    struct FT_API_LOCAL io_park_waiter {
        io_park_waiter* prev = nullptr;
        io_park_waiter* next = nullptr;
        std::atomic<bool> wake_sent{false};
        bool linked = false;
        int wakeup_fd = -1;
    };
}

namespace fast_task::io {
    struct worker_io_state;

#if FT_HAS_IO_URING
    namespace worker_io {
        bool has_local_active_io(const executors_local* loc) noexcept;
        bool is_serving_worker(const executors_local* loc) noexcept;
        bool set_serving(executors_local* loc, bool serving) noexcept;
        void flush_local_sq(executors_local* loc) noexcept;
        void poll_local_if_due(executors_local* loc) noexcept;
        bool reap_local_io(executors_local* loc) noexcept;
        void park_local_io(worker_pool_storage& pool, executors_local* loc, stw_active_guard& guard, bool claim_driver) noexcept;
        void on_worker_thread_exit(executors_local* loc) noexcept;
        void cleanup_fd_local(int fd) noexcept;
        void notify_fixed_fd_closed(int fd) noexcept;
        bool has_any_in_flight() noexcept;
        void bump_config_epoch() noexcept;
        uint32_t current_config_epoch() noexcept;
        void teardown_if_stale(executors_local* loc) noexcept;
    }
#else
    namespace worker_io {
        inline bool has_local_active_io(const executors_local*) noexcept { return false; }
        inline bool is_serving_worker(const executors_local*) noexcept { return false; }
        inline bool set_serving(executors_local*, bool) noexcept { return false; }
        inline void flush_local_sq(executors_local*) noexcept {}
        inline void poll_local_if_due(executors_local*) noexcept {}
        inline bool reap_local_io(executors_local*) noexcept { return false; }
        inline void park_local_io(worker_pool_storage&, executors_local*, stw_active_guard&, bool) noexcept {}
        inline void on_worker_thread_exit(executors_local*) noexcept {}
        inline void cleanup_fd_local(int) noexcept {}
        inline void notify_fixed_fd_closed(int) noexcept {}
        inline bool has_any_in_flight() noexcept { return false; }
        inline void bump_config_epoch() noexcept {}
        inline uint32_t current_config_epoch() noexcept { return 0; }
        inline void teardown_if_stale(executors_local*) noexcept {}
    }
#endif
}

#endif /* SRC_TASKS_IO_WORKER_IO */
