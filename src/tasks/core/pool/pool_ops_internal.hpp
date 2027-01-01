// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_CORE_POOL_OPS_INTERNAL
#define FAST_TASK_CORE_POOL_OPS_INTERNAL

#include <cstddef>
#include <cstdint>
#include <vector>

#include <fast_task/shared.hpp>
#include <tasks/core/pool/pool.hpp>
#include <tasks/core/pool/pool_ops.hpp>

namespace fast_task {
    struct executors_local;
    struct worker_counter_fields;

    namespace pool_ops_detail {
        // Shared wake helpers (implemented in worker_loop.cpp)
        void FT_API_LOCAL wake_work(worker_pool_storage& pool) noexcept;
        void FT_API_LOCAL wake_work_all(worker_pool_storage& pool) noexcept;
        void FT_API_LOCAL wake_work_with_dormant(worker_pool_storage& pool) noexcept;
        inline bool pool_accepts_wake(const worker_pool_storage& pool) noexcept {
            return !pool.runtime.paused.load(std::memory_order_relaxed);
        }

        // Queue backend ops (implemented in queue_backend.cpp)
        bool FT_API_LOCAL ws_enqueue(worker_pool_storage& base, executors_local* loc, task_object* raw) noexcept;
        bool FT_API_LOCAL ws_requeue(worker_pool_storage& base, task_object* raw) noexcept;
        bool FT_API_LOCAL ws_enqueue_cold(worker_pool_storage& base, task_object* raw) noexcept;
        size_t FT_API_LOCAL ws_dequeue_bulk(worker_pool_storage& base, executors_local* loc, task_object** out, size_t max) noexcept;
        bool FT_API_LOCAL ws_has_queued_work(const worker_pool_storage& base, const executors_local* loc) noexcept;
        bool FT_API_LOCAL ws_has_runnable_work(const worker_pool_storage& base, const executors_local* loc) noexcept;
        void FT_API_LOCAL ws_drain_all(worker_pool_storage& base, std::vector<task_object*>& out) noexcept;
        void FT_API_LOCAL ws_drain_cold(worker_pool_storage& base) noexcept;
        size_t FT_API_LOCAL ws_pending(const worker_pool_storage& base) noexcept;

        bool FT_API_LOCAL pf_enqueue(worker_pool_storage& base, executors_local* loc, task_object* raw) noexcept;
        bool FT_API_LOCAL pf_requeue(worker_pool_storage& base, task_object* raw) noexcept;
        bool FT_API_LOCAL pf_enqueue_cold(worker_pool_storage& base, task_object* raw) noexcept;
        size_t FT_API_LOCAL pf_dequeue_bulk(worker_pool_storage& base, executors_local* loc, task_object** out, size_t max) noexcept;
        bool FT_API_LOCAL pf_has_queued_work(const worker_pool_storage& base, const executors_local* loc) noexcept;
        void FT_API_LOCAL pf_drain_all(worker_pool_storage& base, std::vector<task_object*>& out) noexcept;
        void FT_API_LOCAL pf_drain_cold(worker_pool_storage& base) noexcept;
        size_t FT_API_LOCAL pf_pending(const worker_pool_storage& base) noexcept;

        // Executor registry & counter ops (implemented in pool_counters.cpp)
        bool FT_API_LOCAL no_steal(worker_pool_storage&, executors_local*, task_object*&) noexcept;
        void FT_API_LOCAL init_executor_and_counter_ops(worker_pool_storage& pool, worker_pool_ops& ops, uint16_t max_workers) noexcept;
    }
}

#endif /* FAST_TASK_CORE_POOL_OPS_INTERNAL */
