// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <stdexcept>

#include <tasks/core/execution/task_accounting.hpp>
#include <tasks/core/pool/pool_dormant.hpp>
#include <tasks/core/pool/pool_table.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/util/cpu_relax.hpp>
#include <tasks/util/log.hpp>

namespace fast_task {
    namespace {
        bool try_retain_slot(pool_manager::slot_ref_entry& entry) noexcept {
            uint32_t cur = entry.refs.load(std::memory_order_acquire);
            for (;;) {
                if ((cur & pool_manager::slot_ref_entry::draining_bit) != 0)
                    return false;
                if (entry.refs.compare_exchange_weak(
                        cur,
                        cur + 1u,
                        std::memory_order_acq_rel,
                        std::memory_order_acquire
                    ))
                    return true;
            }
        }

        void release_slot_ref(pool_manager::slot_ref_entry& entry) noexcept {
            const uint32_t prev = entry.refs.fetch_sub(1, std::memory_order_acq_rel);
            if ((prev & pool_manager::slot_ref_entry::draining_bit) != 0 &&
                (prev & pool_manager::slot_ref_entry::count_mask) == 1u)
                entry.drain_wait.bump();
        }
    }

    pool_ref acquire_pool_ref(uint8_t index) noexcept {
        if constexpr (pool_table_size <= 255) {
            if (index >= pool_table_size)
                return {};
        }
        if (index == global_pool_index) {
            auto* pool = glob.pools.slots[global_pool_index].load(std::memory_order_acquire);
            return pool_ref(pool, nullptr, nullptr);
        }
        if (glob.pools.slots[index].load(std::memory_order_relaxed) == nullptr)
            return {};
        auto& entry = glob.pools.slot_refs[index];
        if (!try_retain_slot(entry))
            return {};
        auto* pool = glob.pools.slots[index].load(std::memory_order_seq_cst);
        if (!pool) {
            release_slot_ref(entry);
            return {};
        }
        return pool_ref(pool, &entry.refs, &entry.drain_wait);
    }

    pool_ref acquire_pool_ref_slot(uint32_t slot_state) noexcept {
        if (slot_state == task_object::unassigned_pool_slot)
            return {};
        const uint8_t index = task_object::slot_index(slot_state);
        const uint32_t expected_gen = task_object::slot_gen(slot_state);
        if constexpr (pool_table_size <= 255) {
            if (index >= pool_table_size)
                return {};
        }
        if (index == global_pool_index) {
            if (expected_gen != 0)
                return {};
            auto* pool = glob.pools.slots[global_pool_index].load(std::memory_order_acquire);
            return pool_ref(pool, nullptr, nullptr);
        }
        if (glob.pools.slots[index].load(std::memory_order_relaxed) == nullptr)
            return {};
        auto& entry = glob.pools.slot_refs[index];
        if (!try_retain_slot(entry))
            return {};
        auto* pool = glob.pools.slots[index].load(std::memory_order_seq_cst);
        if (!pool || pool->pool_gen != expected_gen) {
            release_slot_ref(entry);
            return {};
        }
        return pool_ref(pool, &entry.refs, &entry.drain_wait);
    }

    pool_ref acquire_implicit_pool_ref() noexcept {
        if (glob.pools.implicit_pool.load(std::memory_order_relaxed) == nullptr)
            return {};
        fast_task::shared_lock guard(glob.pools.safety);
        auto* pool = glob.pools.implicit_pool.load(std::memory_order_acquire);
        if (!pool || pool->closing)
            return {};
        auto& entry = glob.pools.slot_refs[pool->pool_index];
        if (!try_retain_slot(entry))
            return {};
        return pool_ref(pool, &entry.refs, &entry.drain_wait);
    }

    uint8_t allocate_pool_slot(worker_pool_storage* storage) {
        fast_task::unique_lock guard(glob.pools.safety);
        for (uint8_t i = 0; i < user_pool_count; ++i) {
            if ((glob.pools.slot_refs[i].refs.load(std::memory_order_acquire) & pool_manager::slot_ref_entry::draining_bit) != 0)
                continue;
            if (glob.pools.slots[i].load(std::memory_order_relaxed) == nullptr) {
                storage->pool_index = i;
                storage->pool_gen = glob.pools.slot_refs[i].gen.load(std::memory_order_relaxed);
                storage->is_global = false;
                if (storage->config.name.empty())
                    storage->config.name = "pool " + std::to_string(i);
                glob.pools.slots[i].store(storage, std::memory_order_release);
                glob.pools.mark_pool_active(i);
                if (storage->config.allow_driver_polling)
                    glob.driver.register_driver_pool(i);
                return i;
            }
        }
        throw std::length_error("fast_task: worker pool table is full (255 user pools)");
    }

    worker_pool_storage* release_pool_slot(uint8_t index) noexcept {
        if (index >= user_pool_count)
            return nullptr;
        auto& entry = glob.pools.slot_refs[index];
        worker_pool_storage* released = nullptr;
        {
            fast_task::unique_lock guard(glob.pools.safety);
            entry.refs.fetch_or(pool_manager::slot_ref_entry::draining_bit, std::memory_order_seq_cst);
            glob.driver.unregister_driver_pool(index);
            glob.pools.mark_pool_inactive(index);
            released = glob.pools.slots[index].exchange(nullptr, std::memory_order_seq_cst);
        }
        if (released) {
            if (released->config.allow_implicit_start)
                refresh_implicit_pool();
            if (released->config.allow_dormant_sharing)
                refresh_dormant_sharing();
            entry.drain_wait.wait_with_diagnostics(
                [&entry] {
                    return (entry.refs.load(std::memory_order_seq_cst) & pool_manager::slot_ref_entry::count_mask) == 0;
                },
                "pool_table",
                "release_pool_slot",
                [index, &entry](const char* comp, const char*) {
                    fast_task::detail::log_printf(
                        fast_task::log_level::warning,
                        comp,
                        "release_pool_slot(%u) waiting >5s for slot references to drain (refs=%u)",
                        static_cast<unsigned>(index),
                        static_cast<unsigned>(entry.refs.load(std::memory_order_acquire) & pool_manager::slot_ref_entry::count_mask)
                    );
                }
            );
        }
        {
            fast_task::unique_lock guard(glob.pools.safety);
            uint32_t next_gen = (entry.gen.load(std::memory_order_relaxed) + 1u) & task_object::pool_gen_mask;
            if (next_gen == 0)
                next_gen = 1;
            entry.gen.store(next_gen, std::memory_order_release);
            entry.refs.fetch_and(pool_manager::slot_ref_entry::count_mask, std::memory_order_release);
        }
        return released;
    }

    void refresh_implicit_pool() {
        fast_task::unique_lock guard(glob.pools.safety);
        worker_pool_storage* first = nullptr;
        for (uint8_t i = 0; i < user_pool_count; ++i) {
            auto* candidate = glob.pools.slots[i].load(std::memory_order_acquire);
            if (candidate && candidate->config.allow_implicit_start && !candidate->closing) {
                first = candidate;
                break;
            }
        }
        glob.pools.implicit_pool.store(first, std::memory_order_release);
    }

    bool pool_pristine(const worker_pool_storage& pool) noexcept {
        if (pool.closing)
            return false;
        if (!pool.ops.counters.quiescent(pool))
            return false;
        if (pool.threads.live() != 0 || pool.threads.foreign() != 0 || pool.threads.dormant() != 0 || pool.threads.pending() != 0)
            return false;
        if (pool.threads.borrowed_in() != 0 || pool.threads.borrowed_out() != 0 || pool.threads.pending_leases() != 0)
            return false;
        if (pool.ops.queue.pending(pool) != 0)
            return false;
        if (pool.ops.executors.active(pool) != 0)
            return false;
        return true;
    }

    void retarget_task(task_object& t, worker_pool_storage& to, executors_local* loc) noexcept {
        worker_pool_storage* dest = &to;
        pool_ref dest_guard;
        if (!dest->is_global) {
            if (!dest->closing.load(std::memory_order_acquire))
                dest_guard = acquire_pool_ref_slot(dest->slot_token());
            if (!dest_guard || dest_guard.get() != dest || dest->closing.load(std::memory_order_acquire)) {
                dest_guard.reset();
                dest = &global_storage();
            }
        }
        const uint32_t target_slot = dest->slot_token();
        const bool to_counters = pool_counters_enabled(*dest);

        uint64_t cur = t.control.load(std::memory_order_acquire);
        uint32_t cur_slot = task_object::unassigned_pool_slot;
        bool was_accounted = false;

        for (;;) {
            if ((cur & static_cast<uint64_t>(task_object::state_f::completed)) != 0 ||
                task_object::extract_status(cur) == task_object::status_e::ended ||
                task_object::extract_status(cur) == task_object::status_e::cancelling)
                return;
            if ((cur & task_object::ctrl_pool_migrating_bit) != 0) {
                t.spin_wait_migrating(cur);
                continue;
            }

            cur_slot = task_object::extract_pool_slot(cur);
            if (cur_slot == target_slot)
                return;

            was_accounted = (cur & static_cast<uint64_t>(task_object::state_f::exec_accounted)) != 0;
            const auto st = task_object::extract_status(cur);
            const bool need_counter_migration = was_accounted || (st != task_object::status_e::created && to_counters);

            if (!need_counter_migration) {
                const uint64_t next = task_object::with_pool_slot(cur, target_slot);
                if (t.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire))
                    return;
                continue;
            }

            const uint64_t claimed = cur | task_object::ctrl_pool_migrating_bit;
            if (t.control.compare_exchange_weak(cur, claimed, std::memory_order_acq_rel, std::memory_order_acquire))
                break;
        }

        const bool was_assigned = (cur_slot != task_object::unassigned_pool_slot);
        pool_ref from = was_assigned ? acquire_pool_ref_slot(cur_slot) : pool_ref{};
        if (from.get() != dest) {
            const bool from_counters = from && pool_counters_enabled(*from);
            if (was_accounted) {
                if (!loc && (to_counters || from_counters))
                    loc = get_loc();
                if (to_counters && (from || was_assigned))
                    counter_add_executing(*dest, 1, loc);
                if (from_counters)
                    counter_add_executing(*from, -1, loc);
            } else if (to_counters) {
                if (!loc)
                    loc = get_loc();
                counter_add_executing(*dest, 1, loc);
            }
        }

        const bool next_acc = (from.get() == dest) ? was_accounted : to_counters;
        uint64_t cur2 = t.control.load(std::memory_order_acquire);
        for (;;) {
            uint64_t next2 = task_object::with_pool_slot(cur2, target_slot) & ~task_object::ctrl_pool_migrating_bit;
            if (next_acc)
                next2 |= static_cast<uint64_t>(task_object::state_f::exec_accounted);
            else
                next2 &= ~static_cast<uint64_t>(task_object::state_f::exec_accounted);
            if (t.control.compare_exchange_weak(cur2, next2, std::memory_order_acq_rel, std::memory_order_acquire))
                break;
        }
    }
}
