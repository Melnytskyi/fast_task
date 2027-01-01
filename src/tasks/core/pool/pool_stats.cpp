// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <chrono>

#include <fast_task/task/scheduler.hpp>
#include <tasks/core/pool/pool_impl.hpp>
#include <tasks/core/pool/pool_storage.hpp>
#include <tasks/core/pool/pool_table.hpp>
#include <tasks/core/runtime/runtime.hpp>

namespace fast_task::scheduler {
    namespace {
        worker_pool_stats describe(const worker_pool_storage& pool) {
            const pool_worker_counts counts = pool.threads.snapshot();
            worker_pool_stats ws;
            ws.name = pool.config.name;
            ws.ordinal = pool.pool_index;
            ws.is_global = pool.is_global;
            ws.queue = pool.config.queue;
            ws.idle = pool.config.idle;
            ws.balancer = pool.config.balancer;
            ws.min_workers = pool.threads.min_limit();
            ws.max_workers = pool.threads.max_limit();
            ws.target_workers = counts.target;
            ws.active_workers = counts.active;
            ws.foreign_workers = counts.foreign;
            ws.dormant_workers = counts.dormant;
            ws.borrowed_in = counts.borrowed_in;
            ws.borrowed_out = counts.borrowed_out;
            ws.live_threads = counts.live;
            ws.queued_tasks_approx = pool.ops.queue.pending(pool);
            if (pool_counters_enabled(pool)) {
                ws.executing_tasks = pool.ops.counters.executing(pool, 0);
                ws.in_run_tasks = pool.ops.counters.in_run(pool);
                ws.completed_tasks = pool.ops.counters.completed(pool);
            } else {
                ws.executing_tasks = 0;
                ws.in_run_tasks = 0;
                ws.completed_tasks = 0;
            }
            ws.balance_samples = pool.ops.balancer.samples(pool);
            ws.affinity_failures = pool.runtime.affinity_failures.load(std::memory_order_relaxed);
            ws.paused = pool.runtime.paused.load(std::memory_order_relaxed);
            ws.shutting_down = pool.closing;
            ws.fixed_workers = pool.config.fixed_workers;
            ws.counters_enabled = pool_counters_enabled(pool);
            return ws;
        }
    }

    worker_pool_stats worker_pool::stats() const noexcept {
        return describe(storage_of(*this));
    }

    bool worker_pool::wait_idle(fast_task::time_point deadline) {
        auto* pool = &storage_of(*this);
        if (pool->ops.counters.quiescent(*pool))
            return true;

        struct idle_waiter_guard {
            std::atomic<uint32_t>& waiters;

            explicit idle_waiter_guard(std::atomic<uint32_t>& w) noexcept : waiters(w) {
                waiters.fetch_add(1, std::memory_order_seq_cst);
                glob.no_tasks.pool_idle_waiters.fetch_add(1, std::memory_order_seq_cst);
            }

            ~idle_waiter_guard() noexcept {
                glob.no_tasks.pool_idle_waiters.fetch_sub(1, std::memory_order_release);
                waiters.fetch_sub(1, std::memory_order_release);
            }

            idle_waiter_guard(const idle_waiter_guard&) = delete;
            idle_waiter_guard& operator=(const idle_waiter_guard&) = delete;
        } waiter_guard(pool->runtime.idle_waiters);

        return pool->runtime.idle_event.wait(
            [pool] { return pool->ops.counters.quiescent(*pool); },
            deadline
        );
    }

    runtime_stats get_runtime_stats() {
        runtime_stats stats;
        stats.shutting_down =
            glob.shutdown.executors_down.load(std::memory_order_acquire) ||
            glob.shutdown.requested.load(std::memory_order_acquire);
        stats.timers_pending = glob.timing.wheel.size() + glob.timing.locals.total_size();

        glob.pools.for_each_active_pool([&stats](uint8_t i) {
            auto pool = acquire_pool_ref(i);
            if (!pool)
                return false;

            worker_pool_stats ws = describe(*pool);
            stats.active_pools += 1;
            stats.total_active_workers += ws.active_workers;
            stats.total_foreign_workers += ws.foreign_workers;
            stats.total_dormant_workers += ws.dormant_workers;
            stats.total_live_threads += ws.live_threads;
            stats.executing_tasks += ws.executing_tasks;
            stats.in_run_tasks += ws.in_run_tasks;
            stats.pools.push_back(std::move(ws));
            return false;
        });
        return stats;
    }
}
