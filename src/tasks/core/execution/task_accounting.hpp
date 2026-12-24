// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_CORE_TASK_ACCOUNTING
#define FAST_TASK_CORE_TASK_ACCOUNTING

#include <cassert>
#include <cstdint>
#include <functional>
#include <thread>

#include <tasks/core/execution/worker.hpp>
#include <tasks/core/pool/executor_registry.hpp>
#include <tasks/core/pool/pool.hpp>
#include <tasks/core/pool/pool_table.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/util/cpu_relax.hpp>

namespace fast_task {
    inline size_t external_shard_index() noexcept {
        static_assert((worker_pool_runtime::external_shard_count & (worker_pool_runtime::external_shard_count - 1)) == 0,
                      "external_shard_count must be power of two");
        thread_local const size_t cached = []() noexcept {
            const size_t h = std::hash<std::thread::id>{}(std::this_thread::get_id());
            return ((h ^ (h >> 16)) * 0x9E3779B97F4A7C15ULL) & (worker_pool_runtime::external_shard_count - 1);
        }();
        return cached;
    }

    inline void notify_no_tasks_waiters() noexcept {
        if (glob.no_tasks.waiters.load(std::memory_order_relaxed) == 0)
            return;
        fast_task::shared_lock guard(glob.no_tasks.guard);
        glob.no_tasks.epoch.fetch_add(1, std::memory_order_acq_rel);
        futex::wake_on_address(&glob.no_tasks.epoch, SIZE_MAX);
    }

    inline void notify_pool_idle_and_no_tasks(worker_pool_storage& pool) noexcept {
        std::atomic_thread_fence(std::memory_order_seq_cst);
        if (pool.runtime.idle_waiters.load(std::memory_order_relaxed) != 0)
            pool.runtime.idle_event.notify_all();
        notify_no_tasks_waiters();
    }

    inline void fold_worker_exec_delta(worker_pool_storage& pool, executors_local& loc) noexcept {
        if (!loc.counter_slot)
            return;
        fast_task::lock_guard guard(pool.runtime.counter_fold_lock);
        const uint64_t f = pool.runtime.fold_seq.load(std::memory_order_relaxed);
        pool.runtime.fold_seq.store(f + 1, std::memory_order_release);
        std::atomic_thread_fence(std::memory_order_seq_cst);

        const int32_t ed = loc.local_exec_delta;
        loc.local_exec_delta = 0;
        if (ed > 0) {
            pool.runtime.retired_exec_delta.fetch_add(ed, std::memory_order_release);
            loc.counter_slot->exec_packed.store(pack_exec(++loc.local_exec_seq, 0), std::memory_order_release);
        } else if (ed < 0) {
            loc.counter_slot->exec_packed.store(pack_exec(++loc.local_exec_seq, 0), std::memory_order_release);
            pool.runtime.retired_exec_delta.fetch_add(ed, std::memory_order_release);
        }

        pool.runtime.fold_seq.store(f + 2, std::memory_order_release);
    }

    inline void fold_external_exec_delta(worker_pool_storage& pool, external_counter_shard& shard) noexcept {
        fast_task::lock_guard guard(pool.runtime.counter_fold_lock);
        const uint64_t f = pool.runtime.fold_seq.load(std::memory_order_relaxed);
        pool.runtime.fold_seq.store(f + 1, std::memory_order_release);
        std::atomic_thread_fence(std::memory_order_seq_cst);

        uint64_t cur = shard.exec_packed.load(std::memory_order_acquire);
        int32_t d = 0;
        for (;;) {
            d = unpack_exec_delta(cur);
            if (d == 0)
                break;
            const uint64_t next = pack_exec(unpack_exec_seq(cur) + 1, 0);
            if (shard.exec_packed.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire))
                break;
        }
        if (d != 0)
            pool.runtime.retired_exec_delta.fetch_add(d, std::memory_order_release);

        pool.runtime.fold_seq.store(f + 2, std::memory_order_release);
    }

    inline void counter_add_executing(worker_pool_storage& pool, int32_t delta, executors_local* loc = nullptr) noexcept {
        if (!pool_counters_enabled(pool))
            return;
        if (!loc)
            loc = get_loc();
        if (loc && loc->owner_pool == &pool && loc->counter_slot) {
            loc->local_exec_delta += delta;
            loc->counter_slot->exec_packed.store(
                pack_exec(++loc->local_exec_seq, loc->local_exec_delta),
                std::memory_order_release
            );
            if (loc->local_exec_delta >= 0x40000000 || loc->local_exec_delta <= -0x40000000)
                fold_worker_exec_delta(pool, *loc);
            if (delta < 0 && !loc->is_busy)
                notify_pool_idle_and_no_tasks(pool);
            return;
        }
        auto& shard = pool.runtime.external_shards[external_shard_index()];
        const uint64_t prev = shard.exec_packed.fetch_add(pack_exec(1, delta), std::memory_order_acq_rel);
        const int32_t approx = unpack_exec_delta(prev) + delta;
        if (approx >= 0x40000000 || approx <= -0x40000000)
            fold_external_exec_delta(pool, shard);
        if (delta < 0)
            notify_pool_idle_and_no_tasks(pool);
    }

    inline pool_ref task_account_pool(task_object& t) noexcept {
        uint32_t slot = task_object::unassigned_pool_slot;
        unsigned mig_spins = 0;
        for (;;) {
            uint64_t cur = t.control.load(std::memory_order_acquire);
            if ((cur & task_object::ctrl_pool_migrating_bit) != 0) {
                spin_backoff(mig_spins);
                continue;
            }
            slot = task_object::extract_pool_slot(cur);
            if (slot == task_object::unassigned_pool_slot) {
                auto* loc = get_loc();
                const uint32_t candidate = (loc && loc->owner_pool) ? loc->owner_pool->slot_token() : static_cast<uint32_t>(global_pool_index);
                const uint64_t next = task_object::with_pool_slot(cur, candidate);
                if (!t.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire))
                    continue;
                slot = candidate;
            }
            break;
        }
        pool_ref pool = (task_object::slot_index(slot) != global_pool_index) ? acquire_pool_ref_slot(slot) : pool_ref{};
        if (!pool || (!pool->is_global && pool->closing.load(std::memory_order_acquire))) {
            if (slot != static_cast<uint32_t>(global_pool_index)) {
                uint64_t cur = t.control.load(std::memory_order_acquire);
                unsigned mig_spins2 = 0;
                for (;;) {
                    if ((cur & task_object::ctrl_pool_migrating_bit) != 0) {
                        spin_backoff(mig_spins2);
                        cur = t.control.load(std::memory_order_acquire);
                        continue;
                    }
                    if (task_object::extract_pool_slot(cur) != slot)
                        break;
                    const uint64_t next = task_object::with_pool_slot(cur, static_cast<uint32_t>(global_pool_index));
                    if (t.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire))
                        break;
                }
            }
            return pool_ref(&global_storage(), nullptr);
        }
        return pool;
    }

    inline void task_mark_created(task_object& t) noexcept {
        if (t.get_exec_accounted())
            return;
        auto pool = task_account_pool(t);
        if (!pool_counters_enabled(*pool))
            return;
        uint64_t cur = t.control.load(std::memory_order_acquire);
        unsigned mig_spins3 = 0;
        for (;;) {
            if ((cur & static_cast<uint64_t>(task_object::state_f::exec_accounted)) != 0)
                return;
            if ((cur & task_object::ctrl_pool_migrating_bit) != 0) {
                spin_backoff(mig_spins3);
                cur = t.control.load(std::memory_order_acquire);
                continue;
            }
            const uint32_t slot = task_object::extract_pool_slot(cur);
            if (slot != pool->slot_token()) {
                pool = task_account_pool(t);
                if (!pool_counters_enabled(*pool))
                    return;
                cur = t.control.load(std::memory_order_acquire);
                continue;
            }
            const uint64_t next = cur | static_cast<uint64_t>(task_object::state_f::exec_accounted);
            if (t.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                counter_add_executing(*pool, 1);
                return;
            }
        }
    }

    template <counter_mode C>
    inline void task_run_enter(executors_local& loc) noexcept {
        if constexpr (C == counter_mode::disabled) {
            (void)loc;
        } else {
            if (!loc.owner_pool)
                return;
            if (loc.counter_slot) {
                loc.counter_slot->in_run_delta.store(++loc.local_in_run, std::memory_order_release);
            } else {
                loc.owner_pool->runtime.external_shards[external_shard_index()]
                    .in_run_delta.fetch_add(1, std::memory_order_acq_rel);
            }
        }
    }

    template <counter_mode C>
    inline void task_run_exit(executors_local& loc) noexcept {
        if constexpr (C == counter_mode::disabled) {
            (void)loc;
        } else {
            if (!loc.owner_pool)
                return;
            if (loc.counter_slot) {
                loc.counter_slot->in_run_delta.store(--loc.local_in_run, std::memory_order_release);
            } else {
                loc.owner_pool->runtime.external_shards[external_shard_index()]
                    .in_run_delta.fetch_sub(1, std::memory_order_release);
            }
        }
    }

    inline uint32_t pool_in_run_tasks(const worker_pool_storage& pool) noexcept {
        return pool.ops.counters.in_run(pool);
    }

    inline void task_notify_completed(executors_local* loc, uint32_t acc_pool_slot) noexcept {
        if (acc_pool_slot == task_object::unassigned_pool_slot)
            return;
        if (!loc)
            loc = get_loc();
        if (loc && loc->owner_pool && loc->owner_pool->slot_token() == acc_pool_slot) {
            worker_pool_storage* pool = loc->owner_pool;
            if (!pool_counters_enabled(*pool))
                return;
            if (!loc->counter_slot || !loc->is_busy)
                notify_pool_idle_and_no_tasks(*pool);
            return;
        }

        const uint8_t pool_idx = task_object::slot_index(acc_pool_slot);
        pool_ref ref = (pool_idx != global_pool_index) ? acquire_pool_ref_slot(acc_pool_slot) : pool_ref{};
        if (pool_idx != global_pool_index && !ref)
            return;
        worker_pool_storage* pool = ref ? ref.get() : &global_storage();
        if (!pool_counters_enabled(*pool))
            return;
        notify_pool_idle_and_no_tasks(*pool);
    }

    inline void task_mark_completed(task_object& t, executors_local* loc, uint32_t acc_pool_slot, bool notify = true) noexcept {
        (void)t;
        if (acc_pool_slot == task_object::unassigned_pool_slot)
            return;
        if (!loc)
            loc = get_loc();
        const uint8_t pool_idx = task_object::slot_index(acc_pool_slot);

        if (loc && loc->owner_pool && loc->owner_pool->slot_token() == acc_pool_slot) {
            worker_pool_storage* pool = loc->owner_pool;
            if (!pool_counters_enabled(*pool))
                return;
            if (loc->counter_slot) {
                loc->counter_slot->completed.store(++loc->local_completed, std::memory_order_relaxed);
                loc->local_exec_delta -= 1;
                loc->counter_slot->exec_packed.store(
                    pack_exec(++loc->local_exec_seq, loc->local_exec_delta),
                    std::memory_order_release
                );
                if (loc->local_exec_delta <= -0x40000000)
                    fold_worker_exec_delta(*pool, *loc);
                if (notify && !loc->is_busy)
                    notify_pool_idle_and_no_tasks(*pool);
                return;
            }
            auto& shard = pool->runtime.external_shards[external_shard_index()];
            shard.completed.fetch_add(1, std::memory_order_relaxed);
            const uint64_t prev = shard.exec_packed.fetch_add(pack_exec(1, -1), std::memory_order_acq_rel);
            const int32_t approx = unpack_exec_delta(prev) - 1;
            if (approx <= -0x40000000)
                fold_external_exec_delta(*pool, shard);
            if (notify)
                notify_pool_idle_and_no_tasks(*pool);
            return;
        }

        pool_ref ref = (pool_idx != global_pool_index) ? acquire_pool_ref_slot(acc_pool_slot) : pool_ref{};
        if (pool_idx != global_pool_index && !ref)
            return;
        worker_pool_storage* pool = ref ? ref.get() : &global_storage();
        if (!pool_counters_enabled(*pool))
            return;
        auto& shard = pool->runtime.external_shards[external_shard_index()];
        shard.completed.fetch_add(1, std::memory_order_relaxed);
        const uint64_t prev = shard.exec_packed.fetch_add(pack_exec(1, -1), std::memory_order_acq_rel);
        const int32_t approx = unpack_exec_delta(prev) - 1;
        if (approx <= -0x40000000)
            fold_external_exec_delta(*pool, shard);
        if (notify)
            notify_pool_idle_and_no_tasks(*pool);
    }

    enum class task_schedule_state : uint8_t {
        scheduled,
        already_scheduled,
        running_or_ended,
        cancelled
    };

    inline task_schedule_state task_schedule_for_wait(
        task_object& td,
        bool& out_was_created,
        bool abort_on_cancelled = false,
        bool caller_holds_migrating = false
    ) noexcept {
        auto* loc = get_loc();
        unsigned mig_spins = 0;
        for (;;) {
            uint64_t cur = td.control.load(std::memory_order_acquire);
            const auto st = task_object::extract_status(cur);
            if (st == task_object::status_e::running ||
                st == task_object::status_e::ended ||
                st == task_object::status_e::cancelling)
                return task_schedule_state::running_or_ended;
            if (st == task_object::status_e::scheduled)
                return task_schedule_state::already_scheduled;
            if (!caller_holds_migrating && (cur & task_object::ctrl_pool_migrating_bit) != 0) {
                spin_backoff(mig_spins);
                continue;
            }

            if (abort_on_cancelled &&
                (cur & static_cast<uint64_t>(task_object::state_f::cancellation_requested)) != 0) {
                out_was_created = (st == task_object::status_e::created);
                uint64_t next = task_object::with_status(cur, task_object::status_e::cancelling);
                if (td.get_is_restartable())
                    next |= static_cast<uint64_t>(task_object::state_f::is_aborted);
                if (td.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire))
                    return task_schedule_state::cancelled;
                continue;
            }

            const bool was_created = (st == task_object::status_e::created);
            const uint32_t old_slot = task_object::extract_pool_slot(cur);
            uint32_t slot = old_slot;
            pool_ref old_pool;
            pool_ref target_pool;
            if (slot == task_object::unassigned_pool_slot) {
                slot = (loc && loc->owner_pool) ? loc->owner_pool->slot_token() : static_cast<uint32_t>(global_pool_index);
                target_pool = (task_object::slot_index(slot) != global_pool_index) ? acquire_pool_ref_slot(slot) : pool_ref{};
                if (!target_pool || (!target_pool->is_global && target_pool->closing.load(std::memory_order_acquire))) {
                    slot = static_cast<uint32_t>(global_pool_index);
                    target_pool = pool_ref(&global_storage(), nullptr);
                }
            } else {
                target_pool = (task_object::slot_index(slot) != global_pool_index)
                                  ? acquire_pool_ref_slot(slot)
                                  : pool_ref(&global_storage(), nullptr);
                if (!target_pool || (!target_pool->is_global && target_pool->closing.load(std::memory_order_acquire))) {
                    old_pool = std::move(target_pool);
                    slot = static_cast<uint32_t>(global_pool_index);
                    target_pool = pool_ref(&global_storage(), nullptr);
                }
            }

            const bool was_accounted = (cur & static_cast<uint64_t>(task_object::state_f::exec_accounted)) != 0;
            const bool migrating_slot = (old_slot != task_object::unassigned_pool_slot) && (slot != old_slot);
            const bool target_counters = pool_counters_enabled(*target_pool);
            const bool old_counters = old_pool && pool_counters_enabled(*old_pool);
            const bool need_counter_work =
                (migrating_slot && ((was_accounted && old_counters) || target_counters)) ||
                (!migrating_slot && !was_accounted && target_counters);

            uint64_t next = task_object::with_status(task_object::with_pool_slot(cur, slot), task_object::status_e::scheduled);
            if (target_counters)
                next |= static_cast<uint64_t>(task_object::state_f::exec_accounted);
            else if (migrating_slot)
                next &= ~static_cast<uint64_t>(task_object::state_f::exec_accounted);
            if (need_counter_work || caller_holds_migrating)
                next |= task_object::ctrl_pool_migrating_bit;

            if (td.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                if (need_counter_work) {
                    if (migrating_slot) {
                        if (was_accounted && old_counters)
                            counter_add_executing(*old_pool, -1, loc);
                        if (target_counters)
                            counter_add_executing(*target_pool, 1, loc);
                    } else {
                        counter_add_executing(*target_pool, 1, loc);
                    }
                    if (!caller_holds_migrating)
                        td.control.fetch_and(~task_object::ctrl_pool_migrating_bit, std::memory_order_release);
                }
                out_was_created = was_created;
                return task_schedule_state::scheduled;
            }
        }
    }

    inline void task_finalize_cancelled_unstarted(task_object& td) noexcept {
        cancel_and_free_task_timer(td);
        if (auto* ov = td.on_start_override.exchange(nullptr, std::memory_order_acq_rel))
            ov->on_destruct(ov);
        if (td.vtable && td.vtable->on_destruct) {
            const uint64_t prev_ctrl = td.control.fetch_or(
                static_cast<uint64_t>(task_object::state_f::is_destructed),
                std::memory_order_acq_rel
            );
            if ((prev_ctrl & static_cast<uint64_t>(task_object::state_f::is_destructed)) == 0) {
                if (!td.get_is_sbo()) {
                    void* udata = *reinterpret_cast<void**>(td.sbo_buffer);
                    *reinterpret_cast<void**>(td.sbo_buffer) = nullptr;
                    if (udata)
                        td.vtable->on_destruct(udata);
                } else {
                    td.vtable->on_destruct(td.user_data());
                }
            }
        }
        if (auto* ex = td.exdata.exchange(nullptr, std::memory_order_acq_rel))
            release_execution_data(ex);
        uint32_t acc_pool_slot = task_object::unassigned_pool_slot;
        const bool claimed = td.claim_completion_for_end(&acc_pool_slot);
        if (claimed && acc_pool_slot != task_object::unassigned_pool_slot)
            task_mark_completed(td, nullptr, acc_pool_slot, false);
        td.publish_ended_and_notify(true, true);
        if (claimed && acc_pool_slot != task_object::unassigned_pool_slot)
            task_notify_completed(nullptr, acc_pool_slot);
    }

    inline bool task_try_end_cancelled_unstarted(task_object& td) noexcept {
        if (!td.vtable || !td.vtable->on_start)
            return false;
        uint64_t cur = td.control.load(std::memory_order_acquire);
        unsigned mig_spins = 0;
        for (;;) {
            const auto st = task_object::extract_status(cur);
            if (st != task_object::status_e::scheduled ||
                (cur & static_cast<uint64_t>(task_object::state_f::has_started)) != 0)
                return false;
            if ((cur & task_object::ctrl_pool_migrating_bit) != 0) {
                spin_backoff(mig_spins);
                cur = td.control.load(std::memory_order_acquire);
                continue;
            }
            uint64_t next = task_object::with_status(cur, task_object::status_e::cancelling) |
                            static_cast<uint64_t>(task_object::state_f::cancellation_requested);
            if (td.get_is_restartable())
                next |= static_cast<uint64_t>(task_object::state_f::is_aborted);
            if (td.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                task_finalize_cancelled_unstarted(td);
                return true;
            }
        }
    }
}

#endif /* FAST_TASK_CORE_TASK_ACCOUNTING */
