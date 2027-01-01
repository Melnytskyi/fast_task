// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <atomic>
#include <new>
#include <type_traits>

#include <tasks/core/execution/executors_local.hpp>
#include <tasks/core/execution/task_accounting.hpp>
#include <tasks/core/pool/pool_ops_internal.hpp>
#include <tasks/core/pool/queue_storage.hpp>
#include <tasks/core/pool/router.hpp>

namespace fast_task::pool_ops_detail {
    namespace {
        using ws_queue_t = queue_storage<scheduler::queue_policy::work_stealing_lifo>;
        using pf_queue_t = queue_storage<scheduler::queue_policy::priority_fifo>;

        inline ws_queue_t& ws_of(worker_pool_storage& base) noexcept {
            return *static_cast<ws_queue_t*>(base.queue_ptr);
        }

        inline const ws_queue_t& ws_of(const worker_pool_storage& base) noexcept {
            return *static_cast<const ws_queue_t*>(base.queue_ptr);
        }

        inline pf_queue_t& pf_of(worker_pool_storage& base) noexcept {
            return *static_cast<pf_queue_t*>(base.queue_ptr);
        }

        inline const pf_queue_t& pf_of(const worker_pool_storage& base) noexcept {
            return *static_cast<const pf_queue_t*>(base.queue_ptr);
        }

        inline void mark_global_queue_nonempty(worker_pool_storage& pool) noexcept {
            // Dekker fence paired with ws_dequeue_bulk / pf_dequeue_bulk clearing
            // global_queue_nonempty on empty transition (E-02).
            std::atomic_thread_fence(std::memory_order_seq_cst);
            if (!pool.global_queue_nonempty.load(std::memory_order_relaxed))
                pool.global_queue_nonempty.store(true, std::memory_order_release);
        }

        inline void maybe_wake_after_enqueue(worker_pool_storage& pool) noexcept {
            if (!pool_accepts_wake(pool))
                return;
            if (pool.is_dynamic)
                wake_work_with_dormant(pool);
            else
                wake_work(pool);
        }

        using task_consumer_token = moodycamel::ConcurrentQueue<task_object*>::consumer_token_t;
        static_assert(sizeof(task_consumer_token) <= sizeof(executors_local::consumer_token_storage),
                      "consumer_token_storage too small for ConcurrentQueue consumer_token_t");
        static_assert(alignof(task_consumer_token) <= alignof(executors_local::consumer_token_storage),
                      "consumer_token_storage alignment too small for ConcurrentQueue consumer_token_t");
        static_assert(std::is_trivially_destructible_v<task_consumer_token>,
                      "ConcurrentQueue consumer_token_t must be trivially destructible");
        static_assert(priority_level_count + 1 <= std::tuple_size_v<decltype(executors_local::consumer_tokens)>,
                      "consumer_tokens array too small for priority levels + cold_tasks");

        inline task_consumer_token& token_at(executors_local* loc, size_t idx) noexcept {
            return *std::launder(reinterpret_cast<task_consumer_token*>(loc->consumer_tokens[idx].bytes));
        }

        inline void ensure_pf_consumer_tokens(worker_pool_storage& pool, pf_queue_t& q, executors_local* loc) noexcept {
            const uint32_t tok = pool.slot_token();
            if (loc->consumer_token_slot != tok) {
                for (size_t i = 0; i < priority_level_count; ++i)
                    new (loc->consumer_tokens[i].bytes) task_consumer_token(q.tasks[i]);
                new (loc->consumer_tokens[priority_level_count].bytes) task_consumer_token(q.cold_tasks);
                loc->consumer_token_slot = tok;
            }
        }

        inline size_t priority_index(task_object* raw) noexcept {
            const size_t idx = static_cast<size_t>(raw->get_priority());
            return idx < priority_level_count ? idx : priority_level_count - 1;
        }
    }

    bool ws_enqueue(worker_pool_storage& pool, executors_local* loc, task_object* raw) noexcept {
        auto& q = ws_of(pool);
        if (!raw) {
            q.tasks.enqueue(nullptr);
            maybe_wake_after_enqueue(pool);
            return true;
        }

        const bool self_publish = loc && loc->curr_task && &get_data(loc->curr_task) == raw;
        if (!self_publish && loc && loc->owner_pool == &pool && loc->counter_slot != nullptr) {
            const bool can_local = pool.has_registry
                                       ? (loc->is_task_thread || loc->registry_slot != UINT32_MAX)
                                       : (loc->is_task_thread || (loc->is_busy && loc->is_spawned));
            if (can_local && loc->local_tasks.emplace(raw)) {
                mark_local_nonempty(loc, pool);
                if (pool.has_registry) {
                    // Suppress redundant cross-worker futex wake when this worker is actively
                    // reaping its own local io_uring CQEs and will immediately run the task (F-3).
                    const bool local_reap_only = loc->reaping_local_io && loc->curr_task == nullptr && loc->local_tasks.size() == 1;
                    if (!local_reap_only &&
                        (loc->local_tasks.size() > 1 || loc->curr_task != nullptr || !loc->is_busy))
                        maybe_wake_after_enqueue(pool);
                } else {
                    if (loc->local_tasks.size() > 1 || loc->curr_task != nullptr)
                        maybe_wake_after_enqueue(pool);
                }
                return true;
            }
        }

        if (pool.is_global && pool.counters_enabled && !can_be_scheduled_task_to_hot())
            q.cold_tasks.enqueue(raw);
        else
            q.tasks.enqueue(raw);
        mark_global_queue_nonempty(pool);
        maybe_wake_after_enqueue(pool);
        return false;
    }

    bool ws_requeue(worker_pool_storage& pool, task_object* raw) noexcept {
        ws_of(pool).tasks.enqueue(raw);
        if (raw)
            mark_global_queue_nonempty(pool);
        return true;
    }

    bool ws_enqueue_cold(worker_pool_storage& pool, task_object* raw) noexcept {
        ws_of(pool).cold_tasks.enqueue(raw);
        if (raw)
            mark_global_queue_nonempty(pool);
        return true;
    }

    size_t ws_dequeue_bulk(worker_pool_storage& pool, executors_local* loc, task_object** out, size_t max) noexcept {
        (void)loc;
        auto& q = ws_of(pool);
        const bool check_cold = pool.is_global && pool.counters_enabled;
        size_t count = q.tasks.try_dequeue_bulk(out, max);
        if (check_cold && count == 0 && can_be_scheduled_task_to_hot())
            count = q.cold_tasks.try_dequeue_bulk(out, max);
        if (count == 0 && pool.global_queue_nonempty.load(std::memory_order_relaxed)) {
            pool.global_queue_nonempty.store(false, std::memory_order_relaxed);
            std::atomic_thread_fence(std::memory_order_seq_cst);
            count = q.tasks.try_dequeue_bulk(out, max);
            if (check_cold && count == 0 && can_be_scheduled_task_to_hot())
                count = q.cold_tasks.try_dequeue_bulk(out, max);
            if (count != 0 || q.tasks.size_approx() != 0)
                pool.global_queue_nonempty.store(true, std::memory_order_release);
        }
        return count;
    }

    bool ws_has_queued_work(const worker_pool_storage& pool, const executors_local* loc) noexcept {
        if (loc && loc->local_tasks.size() != 0)
            return true;
        const auto& q = ws_of(pool);
        if (q.tasks.size_approx() != 0)
            return true;
        if (pool.is_global && pool.counters_enabled &&
            q.cold_tasks.size_approx() != 0 && can_be_scheduled_task_to_hot())
            return true;
        return false;
    }

    bool ws_has_runnable_work(const worker_pool_storage& pool, const executors_local* loc) noexcept {
        if (ws_has_queued_work(pool, loc))
            return true;
        return pool.has_registry && pool.ops.executors.any_work(pool);
    }

    void ws_drain_all(worker_pool_storage& pool, std::vector<task_object*>& out) noexcept {
        auto& q = ws_of(pool);
        task_object* raw = nullptr;
        while (q.tasks.try_dequeue(raw)) {
            if (raw)
                out.push_back(raw);
        }
        while (q.cold_tasks.try_dequeue(raw)) {
            if (raw)
                out.push_back(raw);
        }
        pool.global_queue_nonempty.store(false, std::memory_order_relaxed);
    }

    void ws_drain_cold(worker_pool_storage& pool) noexcept {
        auto& q = ws_of(pool);
        task_object* raw = nullptr;
        while (q.cold_tasks.try_dequeue(raw))
            task::adopt(raw);
    }

    size_t ws_pending(const worker_pool_storage& pool) noexcept {
        const auto& q = ws_of(pool);
        size_t queued = q.tasks.size_approx();
        if (pool.is_global)
            queued += q.cold_tasks.size_approx();
        return queued;
    }

    bool pf_enqueue(worker_pool_storage& pool, executors_local* loc, task_object* raw) noexcept {
        (void)loc;
        auto& q = pf_of(pool);
        if (!raw) {
            q.tasks[priority_level_count - 1].enqueue(nullptr);
            maybe_wake_after_enqueue(pool);
            return false;
        }

        if (pool.is_global && pool.counters_enabled && !can_be_scheduled_task_to_hot())
            q.cold_tasks.enqueue(raw);
        else
            q.tasks[priority_index(raw)].enqueue(raw);
        mark_global_queue_nonempty(pool);
        maybe_wake_after_enqueue(pool);
        return false;
    }

    bool pf_requeue(worker_pool_storage& pool, task_object* raw) noexcept {
        auto& q = pf_of(pool);
        if (!raw) {
            q.tasks[priority_level_count - 1].enqueue(nullptr);
        } else {
            q.tasks[priority_index(raw)].enqueue(raw);
            mark_global_queue_nonempty(pool);
        }
        return true;
    }

    bool pf_enqueue_cold(worker_pool_storage& pool, task_object* raw) noexcept {
        pf_of(pool).cold_tasks.enqueue(raw);
        if (raw)
            mark_global_queue_nonempty(pool);
        return true;
    }

    size_t pf_dequeue_bulk(worker_pool_storage& pool, executors_local* loc, task_object** out, size_t max) noexcept {
        if (max == 0)
            return 0;
        auto& q = pf_of(pool);
        if (loc)
            ensure_pf_consumer_tokens(pool, q, loc);

        const bool check_cold = pool.is_global && pool.counters_enabled;
        auto drain_once = [&]() noexcept -> size_t {
            size_t total = 0;
            for (size_t level = priority_level_count; level-- > 0 && total < max;) {
                const size_t got = loc
                                       ? q.tasks[level].try_dequeue_bulk(token_at(loc, level), out + total, max - total)
                                       : q.tasks[level].try_dequeue_bulk(out + total, max - total);
                total += got;
            }
            if (check_cold && total < max && can_be_scheduled_task_to_hot()) {
                total += loc
                             ? q.cold_tasks.try_dequeue_bulk(token_at(loc, priority_level_count), out + total, max - total)
                             : q.cold_tasks.try_dequeue_bulk(out + total, max - total);
            }
            return total;
        };

        size_t total = drain_once();
        if (total != 0)
            return total;

        if (pool.global_queue_nonempty.load(std::memory_order_relaxed)) {
            pool.global_queue_nonempty.store(false, std::memory_order_relaxed);
            std::atomic_thread_fence(std::memory_order_seq_cst);
            total = drain_once();
            if (total != 0)
                pool.global_queue_nonempty.store(true, std::memory_order_release);
        }
        return total;
    }

    bool pf_has_queued_work(const worker_pool_storage& pool, const executors_local* loc) noexcept {
        if (loc && loc->local_tasks.size() != 0)
            return true;
        const auto& q = pf_of(pool);
        for (size_t level = 0; level < priority_level_count; ++level) {
            if (q.tasks[level].size_approx() != 0)
                return true;
        }
        if (pool.is_global && pool.counters_enabled &&
            q.cold_tasks.size_approx() != 0 && can_be_scheduled_task_to_hot())
            return true;
        return false;
    }

    void pf_drain_all(worker_pool_storage& pool, std::vector<task_object*>& out) noexcept {
        auto& q = pf_of(pool);
        task_object* raw = nullptr;
        for (auto& queue : q.tasks) {
            while (queue.try_dequeue(raw)) {
                if (raw)
                    out.push_back(raw);
            }
        }
        while (q.cold_tasks.try_dequeue(raw)) {
            if (raw)
                out.push_back(raw);
        }
        pool.global_queue_nonempty.store(false, std::memory_order_relaxed);
    }

    void pf_drain_cold(worker_pool_storage& pool) noexcept {
        auto& q = pf_of(pool);
        task_object* raw = nullptr;
        while (q.cold_tasks.try_dequeue(raw))
            task::adopt(raw);
    }

    size_t pf_pending(const worker_pool_storage& pool) noexcept {
        const auto& q = pf_of(pool);
        size_t queued = 0;
        for (const auto& queue : q.tasks)
            queued += queue.size_approx();
        if (pool.is_global)
            queued += q.cold_tasks.size_approx();
        return queued;
    }
}
