// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <cstdlib>

#include <fast_task/task/scheduler.hpp>
#include <tasks/core/execution/executors_local.hpp>
#include <tasks/core/execution/task_accounting.hpp>
#include <tasks/core/notify/pool_wake.hpp>
#include <tasks/core/pool/pool_table.hpp>
#include <tasks/core/pool/router.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/util/cpu_relax.hpp>

namespace fast_task {
    bool can_be_scheduled_task_to_hot() {
        if (!task::max_running_tasks)
            return true;
        auto* global = glob.pools.slots[global_pool_index].load(std::memory_order_acquire);
        if (!global || !pool_counters_enabled(*global))
            return true;
        size_t running = 0;
        for (uint16_t i = 0; i < pool_table_size; ++i) {
            if (auto pool = acquire_pool_ref(static_cast<uint8_t>(i))) {
                if (pool_counters_enabled(*pool))
                    running += pool_in_run_tasks(*pool);
            }
        }
        return task::max_running_tasks > running;
    }

    namespace {
        inline pool_ref resolve_pool_ref(uint32_t slot_state, executors_local* loc) noexcept {
            if (slot_state == task_object::unassigned_pool_slot)
                return {};
            if (task_object::slot_index(slot_state) == global_pool_index) {
                return (slot_state == static_cast<uint32_t>(global_pool_index))
                           ? pool_ref(&global_storage(), nullptr)
                           : pool_ref{};
            }
            if (loc && loc->is_task_thread && loc->owner_pool &&
                loc->owner_pool->slot_token() == slot_state &&
                !loc->owner_pool->closing.load(std::memory_order_acquire))
                return pool_ref(loc->owner_pool, nullptr);
            return acquire_pool_ref_slot(slot_state);
        }

        inline pool_ref choose_pool_for(executors_local* loc, uint32_t& out_slot) noexcept {
            pool_ref inherit;
            if (loc && loc->is_task_thread && loc->curr_task) {
                auto& parent = get_data(loc->curr_task);
                const uint64_t pctrl = parent.control.load(std::memory_order_acquire);
                if ((pctrl & task_object::ctrl_pool_assigned_bit) != 0)
                    inherit = resolve_pool_ref(task_object::extract_pool_slot(pctrl), loc);
            }

            if (!inherit)
                inherit = acquire_implicit_pool_ref();

            if (!inherit && loc && loc->owner_pool)
                inherit = resolve_pool_ref(loc->owner_pool->slot_token(), loc);

            if (inherit && !inherit->closing.load(std::memory_order_acquire) &&
                (inherit->config.inherit_pool_on_spawn || inherit->config.allow_implicit_start)) {
                out_slot = inherit->slot_token();
                return inherit;
            }
            out_slot = static_cast<uint32_t>(global_pool_index);
            return pool_ref(&global_storage(), nullptr);
        }

        uint32_t choose_pool_slot_for(executors_local* loc) noexcept {
            uint32_t slot = static_cast<uint32_t>(global_pool_index);
            (void)choose_pool_for(loc, slot);
            return slot;
        }

        inline void ensure_global_for_enqueue(worker_pool_storage& global) {
            if (global.config.fixed_workers) {
                if (global.threads.target() == 0 && global.threads.max_limit() != 0)
                    scheduler::ensure_global_worker();
                return;
            }
            if (global.threads.active() != 0 || global.threads.target() != 0)
                return;
            if (global.closing.load(std::memory_order_acquire) ||
                global.runtime.stop_requested.load(std::memory_order_acquire) ||
                global.runtime.paused.load(std::memory_order_acquire))
                return;
            if (global.threads.dormant() != 0) {
                global.dormant_event.notify_one();
                return;
            }
            if (global.threads.live() != 0) {
                if (!global.explicitly_configured)
                    return;
                if (global.config.initial_workers == 0 && global.threads.min_limit() == 0) {
                    if (auto* loc = get_loc(); loc && loc->owner_pool == &global && !loc->is_task_thread)
                        return;
                }
            }
            if (global.threads.max_limit() != 0)
                scheduler::ensure_global_worker();
        }
        inline void spin_wait_migrating(task_object& td, uint64_t& cur) noexcept {
            unsigned mig_spins = 0;
            do {
                spin_backoff(mig_spins);
                cur = td.control.load(std::memory_order_acquire);
            } while ((cur & task_object::ctrl_pool_migrating_bit) != 0);
        }
    }

    void route_start(task&& tsk) {
        if (!tsk)
            return;

        task_object& td = get_data(tsk);
        auto* loc = get_loc();
        pool_ref target_pool;
        bool was_created = false;
        bool did_account = false;

        uint64_t cur = td.control.load(std::memory_order_acquire);
        for (;;) {
            const auto st = task_object::extract_status(cur);
            if (st == task_object::status_e::running ||
                st == task_object::status_e::ended ||
                st == task_object::status_e::cancelling) {
#ifdef FT_ENABLE_ABORT_IF_ALREADY_STARTED
                assert(false && "The task is already running or stopped.");
                std::abort();
#endif
                return;
            }
            if (st == task_object::status_e::scheduled) {
#ifdef FT_ENABLE_ABORT_IF_ALREADY_STARTED
                assert(false && "The task is already started.");
                std::abort();
#endif
                return;
            }

            if ((cur & task_object::ctrl_pool_migrating_bit) != 0) {
                spin_wait_migrating(td, cur);
                continue;
            }

            was_created = (st == task_object::status_e::created);
            if (!was_created) {
                const uint64_t next = task_object::with_status(cur, task_object::status_e::scheduled);
                if (td.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire))
                    break;
                continue;
            }

            uint32_t slot_state = task_object::extract_pool_slot(cur);
            if (slot_state == task_object::unassigned_pool_slot) {
                target_pool = choose_pool_for(loc, slot_state);
            } else {
                target_pool = resolve_pool_ref(slot_state, loc);
                if (!target_pool || (!target_pool->is_global && target_pool->closing.load(std::memory_order_acquire))) {
                    slot_state = static_cast<uint32_t>(global_pool_index);
                    target_pool = pool_ref(&global_storage(), nullptr);
                }
            }

            const bool want_acc = ((cur & static_cast<uint64_t>(task_object::state_f::exec_accounted)) == 0) &&
                                  pool_counters_enabled(*target_pool);
            uint64_t next = task_object::with_status(task_object::with_pool_slot(cur, slot_state), task_object::status_e::scheduled);
            if (want_acc)
                next |= static_cast<uint64_t>(task_object::state_f::exec_accounted);

            if (td.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                did_account = want_acc;
                break;
            }
            target_pool.reset();
        }

        if (did_account)
            counter_add_executing(*target_pool, 1, loc);

        if (!was_created) {
            transfer_task(std::move(tsk));
            return;
        }

        task_object* raw_task = tsk.release();
        target_pool->ops.queue.enqueue(*target_pool, loc, raw_task);
        if (target_pool->is_global)
            ensure_global_for_enqueue(*target_pool);
        else
            target_pool->ops.post_hook(*target_pool);
    }

    void route_task(task&& task, bool pre_scheduled, bool is_yield) {
        if (!task) {
            auto& global = global_storage();
            global.ops.queue.enqueue(global, nullptr, task.release());
            return;
        }

        task_object& td = get_data(task);

        bool created = pre_scheduled;
        if (!pre_scheduled) {
            uint64_t cur = td.control.load(std::memory_order_acquire);
            for (;;) {
                const auto st = task_object::extract_status(cur);
                if (st == task_object::status_e::ended || st == task_object::status_e::cancelling) {
                    if (auto* ov = td.on_start_override.exchange(nullptr, std::memory_order_acq_rel))
                        ov->on_destruct(ov);
                    return;
                }
                if (st == task_object::status_e::running) {
                    const uint64_t next = cur | static_cast<uint64_t>(task_object::state_f::resume_requested);
                    if (next == cur || td.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire))
                        return;
                    continue;
                }
                if ((cur & task_object::ctrl_pool_migrating_bit) != 0) {
                    spin_wait_migrating(td, cur);
                    continue;
                }
                created = (st == task_object::status_e::created);
                const uint64_t next = task_object::with_status(cur, task_object::status_e::scheduled);
                if (next == cur || td.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire))
                    break;
            }
        }

        task_object* raw_task = task.release();
        auto* loc = get_loc();
        const uint64_t cur_ctrl = raw_task->control.load(std::memory_order_acquire);
        const uint32_t slot_state = task_object::extract_pool_slot(cur_ctrl);
        pool_ref pool = (slot_state != task_object::unassigned_pool_slot)
                            ? resolve_pool_ref(slot_state, loc)
                            : pool_ref{};

        const bool need_resolve_or_account =
            created ||
            (cur_ctrl & task_object::ctrl_pool_migrating_bit) != 0 ||
            slot_state == task_object::unassigned_pool_slot ||
            !pool ||
            (!pool->is_global && pool->closing.load(std::memory_order_acquire)) ||
            ((cur_ctrl & static_cast<uint64_t>(task_object::state_f::exec_accounted)) == 0 && pool_counters_enabled(*pool));

        if (need_resolve_or_account) {
            unsigned mig_spins = 0;
            for (;;) {
                uint64_t cur = raw_task->control.load(std::memory_order_acquire);
                const auto st = task_object::extract_status(cur);
                if ((cur & static_cast<uint64_t>(task_object::state_f::completed)) != 0 ||
                    st == task_object::status_e::ended ||
                    st == task_object::status_e::cancelling) {
                    if (auto* ov = raw_task->on_start_override.exchange(nullptr, std::memory_order_acq_rel))
                        ov->on_destruct(ov);
                    task::adopt(raw_task);
                    return;
                }
                if ((cur & task_object::ctrl_pool_migrating_bit) != 0) {
                    spin_backoff(mig_spins);
                    continue;
                }
                const uint32_t cur_slot = task_object::extract_pool_slot(cur);
                if (cur_slot == task_object::unassigned_pool_slot) {
                    const uint32_t candidate = choose_pool_slot_for(loc);
                    pool_ref cand_pool = resolve_pool_ref(candidate, loc);
                    uint32_t final_slot = candidate;
                    if (!cand_pool || (!cand_pool->is_global && cand_pool->closing.load(std::memory_order_acquire))) {
                        final_slot = static_cast<uint32_t>(global_pool_index);
                        cand_pool = pool_ref(&global_storage(), nullptr);
                    }
                    const bool want_acc = ((cur & static_cast<uint64_t>(task_object::state_f::exec_accounted)) == 0) &&
                                          pool_counters_enabled(*cand_pool);
                    uint64_t next = task_object::with_pool_slot(cur, final_slot);
                    if (want_acc)
                        next |= static_cast<uint64_t>(task_object::state_f::exec_accounted);
                    if (!raw_task->control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire))
                        continue;
                    pool = std::move(cand_pool);
                    if (want_acc)
                        counter_add_executing(*pool, 1, loc);
                    break;
                }

                pool = resolve_pool_ref(cur_slot, loc);
                if (!pool || (!pool->is_global && pool->closing.load(std::memory_order_acquire))) {
                    auto& global = global_storage();
                    const bool global_counters = pool_counters_enabled(global);
                    const bool old_counters = pool && pool_counters_enabled(*pool);
                    const bool was_accounted = (cur & static_cast<uint64_t>(task_object::state_f::exec_accounted)) != 0;
                    uint64_t next = task_object::with_pool_slot(cur, static_cast<uint32_t>(global_pool_index));
                    if (global_counters)
                        next |= static_cast<uint64_t>(task_object::state_f::exec_accounted);
                    else
                        next &= ~static_cast<uint64_t>(task_object::state_f::exec_accounted);
                    if (!raw_task->control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire))
                        continue;
                    if (old_counters && was_accounted)
                        counter_add_executing(*pool, -1, loc);
                    pool = pool_ref(&global, nullptr);
                    if (global_counters)
                        counter_add_executing(global, 1, loc);
                    break;
                }

                if ((cur & static_cast<uint64_t>(task_object::state_f::exec_accounted)) == 0 && pool_counters_enabled(*pool)) {
                    const uint64_t next = cur | static_cast<uint64_t>(task_object::state_f::exec_accounted);
                    if (!raw_task->control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire))
                        continue;
                    counter_add_executing(*pool, 1, loc);
                    break;
                }
                break;
            }
        }

        executors_local* enqueue_loc = loc;
        if (is_yield && loc && loc->owner_pool == pool.get()) {
            if (!loc->local_tasks.empty() || pool->global_queue_nonempty.load(std::memory_order_relaxed))
                enqueue_loc = nullptr;
        }
        pool->ops.queue.enqueue(*pool, enqueue_loc, raw_task);
        if (pool->is_global)
            ensure_global_for_enqueue(*pool);
        else
            pool->ops.post_hook(*pool);
    }

    void route_to_pool(worker_pool_storage& pool, task&& task, bool is_yield) {
        if (!task)
            return;

        auto& td = get_data(task);
        auto* loc = get_loc();
        worker_pool_storage* target = &pool;
        bool did_account = false;

        uint64_t cur = td.control.load(std::memory_order_acquire);
        for (;;) {
            const auto st = task_object::extract_status(cur);
            if (st == task_object::status_e::running ||
                st == task_object::status_e::ended ||
                st == task_object::status_e::cancelling) {
#ifdef FT_ENABLE_ABORT_IF_ALREADY_STARTED
                assert(false && "The task is already running or stopped.");
                std::abort();
#endif
                return;
            }
            if (st == task_object::status_e::scheduled) {
#ifdef FT_ENABLE_ABORT_IF_ALREADY_STARTED
                assert(false && "The task is already started.");
                std::abort();
#endif
                return;
            }

            target = (!pool.is_global && pool.closing.load(std::memory_order_acquire)) ? &global_storage() : &pool;

            if (st == task_object::status_e::created) {
                if ((cur & task_object::ctrl_pool_migrating_bit) != 0) {
                    spin_wait_migrating(td, cur);
                    continue;
                }
                const bool want_acc = ((cur & static_cast<uint64_t>(task_object::state_f::exec_accounted)) == 0) &&
                                      pool_counters_enabled(*target);
                uint64_t next = task_object::with_status(
                    task_object::with_pool_slot(cur, target->slot_token()),
                    task_object::status_e::scheduled
                );
                if (want_acc)
                    next |= static_cast<uint64_t>(task_object::state_f::exec_accounted);
                if (td.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                    did_account = want_acc;
                    break;
                }
                continue;
            }

            // st == suspended
            retarget_task(td, *target, loc);
            cur = td.control.load(std::memory_order_acquire);
            unsigned mig_spins2 = 0;
            for (;;) {
                const auto st2 = task_object::extract_status(cur);
                if (st2 != task_object::status_e::suspended)
                    break;
                if ((cur & task_object::ctrl_pool_migrating_bit) != 0) {
                    spin_backoff(mig_spins2);
                    cur = td.control.load(std::memory_order_acquire);
                    continue;
                }
                worker_pool_storage* cur_target =
                    (!pool.is_global && pool.closing.load(std::memory_order_acquire)) ? &global_storage() : &pool;
                if (cur_target != target || task_object::extract_pool_slot(cur) != target->slot_token())
                    break;
                const bool want_acc = ((cur & static_cast<uint64_t>(task_object::state_f::exec_accounted)) == 0) &&
                                      pool_counters_enabled(*target);
                uint64_t next = task_object::with_status(cur, task_object::status_e::scheduled);
                if (want_acc)
                    next |= static_cast<uint64_t>(task_object::state_f::exec_accounted);
                if (td.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                    did_account = want_acc;
                    goto routed;
                }
            }
        }
    routed:
        if (did_account)
            counter_add_executing(*target, 1, loc);

        task_object* raw_task = task.release();
        if (target != &pool) {
            target->ops.queue.enqueue(*target, loc, raw_task);
            ensure_global_for_enqueue(*target);
            return;
        }

        executors_local* enqueue_loc = loc;
        if (is_yield && loc && loc->owner_pool == &pool) {
            if (!loc->local_tasks.empty() || pool.global_queue_nonempty.load(std::memory_order_relaxed))
                enqueue_loc = nullptr;
        }
        pool.ops.queue.enqueue(pool, enqueue_loc, raw_task);
    }

    void transfer_task(task&& task) {
        route_task(std::move(task), false, false);
    }

    void yield_task(task&& task) {
        if (task) {
            task_object& td = get_data(task);
            auto* loc = get_loc();
            const uint64_t cur = td.control.load(std::memory_order_acquire);
            if (task_object::extract_status(cur) == task_object::status_e::scheduled &&
                (cur & task_object::ctrl_pool_migrating_bit) == 0 &&
                loc && loc->owner_pool &&
                task_object::extract_pool_slot(cur) == loc->owner_pool->slot_token() &&
                (loc->owner_pool->is_global || !loc->owner_pool->closing.load(std::memory_order_acquire)) &&
                (!pool_counters_enabled(*loc->owner_pool) ||
                 (cur & static_cast<uint64_t>(task_object::state_f::exec_accounted)) != 0)) {
                worker_pool_storage* pool = loc->owner_pool;
                executors_local* enqueue_loc = loc;
                if (!loc->local_tasks.empty() || pool->global_queue_nonempty.load(std::memory_order_relaxed))
                    enqueue_loc = nullptr;
                pool->ops.queue.enqueue(*pool, enqueue_loc, task.release());
                if (!pool->is_global) {
                    if (pool->closing.load(std::memory_order_acquire))
                        wake_control(*pool);
                    else
                        pool->ops.post_hook(*pool);
                }
                return;
            }
        }
        route_task(std::move(task), false, true);
    }
}
