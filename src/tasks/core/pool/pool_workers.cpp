// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <bit>
#include <vector>

#include <tasks/core/execution/worker.hpp>
#include <tasks/core/notify/pool_wake.hpp>
#include <tasks/core/pool/pool_storage.hpp>
#include <tasks/core/pool/pool_table.hpp>
#include <tasks/core/runtime/runtime.hpp>

namespace fast_task {
    void launch_pool_workers(worker_pool_storage& storage, uint16_t spawn_count) {
        if (spawn_count == 0)
            return;

        const uint8_t slot = storage.pool_index;

        const auto& affinity = storage.config.affinity;
        const bool pin_round_robin =
            !affinity.cpus.empty() && affinity.mode == scheduler::pool_affinity_mode::round_robin;
        std::vector<uint32_t> cpus;
        try {
            if (!affinity.cpus.empty())
                cpus = affinity.cpus;
        } catch (...) {
            storage.threads.abort_pending_spawns(spawn_count);
            throw;
        }

        for (uint16_t i = 0; i < spawn_count; ++i) {
            bool launched_counted = false;
            try {
                if (pin_round_robin) {
                    const uint32_t cursor = storage.runtime.affinity_index.fetch_add(1, std::memory_order_relaxed);
                    cpus.assign(1, affinity.cpus[cursor % affinity.cpus.size()]);
                }
                threads_manager::count_thread_launch();
                launched_counted = true;
                native::thread worker(native::cpu_affinity{cpus}, pool_worker_main, slot);
                if (!worker.affinity_applied())
                    storage.runtime.affinity_failures.fetch_add(1, std::memory_order_relaxed);
                worker.detach();
            } catch (...) {
                if (launched_counted)
                    threads_manager::count_thread_exit();
                storage.threads.abort_pending_spawns(static_cast<uint16_t>(spawn_count - i));
                throw;
            }
        }
    }

    void spawn_pool_worker(worker_pool_storage& storage, uint16_t count) {
        if (count == 0)
            return;

        uint16_t sleepers = 0;
        uint16_t spawn_count = 0;
        storage.threads.claim_spawn_plan(count, sleepers, spawn_count);
        if (sleepers != 0)
            storage.dormant_event.notify_all();
        launch_pool_workers(storage, spawn_count);
    }

    void ensure_pool_worker(worker_pool_storage& storage) noexcept {
        if (storage.closing.load(std::memory_order_acquire) ||
            storage.runtime.stop_requested.load(std::memory_order_acquire))
            return;
        if (storage.runtime.paused.load(std::memory_order_acquire))
            return;
        if (storage.config.fixed_workers) {
            const uint16_t max_workers = storage.threads.max_limit();
            if (max_workers == 0 || storage.threads.target() >= max_workers ||
                !storage.ops.queue.has_runnable_work(storage, nullptr))
                return;
            try {
                spawn_pool_worker(storage, max_workers);
            } catch (...) {
            }
            return;
        }
        if (storage.threads.dormant() != 0) {
            storage.dormant_event.notify_one();
            return;
        }
        if (storage.threads.active() != 0 || storage.threads.target() != 0)
            return;
        if (storage.threads.live() != 0) {
            if (!storage.is_global)
                return;
            if (!storage.explicitly_configured ||
                (storage.config.initial_workers == 0 && storage.threads.min_limit() == 0)) {
                if (auto* loc = get_loc(); loc && loc->owner_pool == &storage && !loc->is_task_thread)
                    return;
            }
        }
        if (!storage.ops.queue.has_runnable_work(storage, nullptr))
            return;
        try {
            spawn_pool_worker(storage, 1);
        } catch (...) {
        }
    }

    void shrink_pool_workers(worker_pool_storage& storage, uint16_t count) noexcept {
        const uint16_t min = storage.threads.min_limit();
        if (storage.threads.release_target_clamped(count, min) != 0)
            wake_control(storage);
    }

    bool has_active_driver_worker() noexcept {
        const auto& global = global_storage();
        if (!global.closing.load(std::memory_order_acquire) &&
            !global.runtime.stop_requested.load(std::memory_order_acquire) &&
            global.threads.active() != 0)
            return true;
        for (size_t w = 0; w < 4; ++w) {
            uint64_t word = glob.driver.driver_pools_mask[w].load(std::memory_order_acquire);
            if (w == 3)
                word &= ~(uint64_t(1) << 63);
            while (word != 0) {
                const uint32_t bit = static_cast<uint32_t>(std::countr_zero(word));
                word &= (word - 1);
                const uint8_t idx = static_cast<uint8_t>(w * 64 + bit);
                if (auto p = acquire_pool_ref(idx)) {
                    if (!p->closing.load(std::memory_order_acquire) &&
                        !p->runtime.stop_requested.load(std::memory_order_acquire) &&
                        p->config.allow_driver_polling &&
                        p->threads.active() != 0)
                        return true;
                }
            }
        }
        return false;
    }

    bool global_can_serve_driver() noexcept {
        const auto& global = global_storage();
        return !global.closing.load(std::memory_order_acquire) &&
               !global.runtime.stop_requested.load(std::memory_order_acquire) &&
               !global.runtime.paused.load(std::memory_order_acquire) &&
               global.threads.max_limit() != 0;
    }

    void wake_or_spawn_driver_worker() noexcept {
        if (glob.shutdown.executors_down.load(std::memory_order_acquire))
            return;
        if (!glob.driver.driver_needed())
            return;

        auto pool_eligible = [](const worker_pool_storage& p) noexcept {
            return !p.closing.load(std::memory_order_acquire) &&
                   !p.runtime.stop_requested.load(std::memory_order_acquire) &&
                   !p.runtime.paused.load(std::memory_order_acquire) &&
                   p.config.allow_driver_polling;
        };

        uint8_t skip_idx = UINT8_MAX;
        if (auto* loc = get_loc(); loc && loc->owner_pool && !loc->owner_pool->is_global) {
            const uint8_t idx = loc->pool_index;
            if (idx < user_pool_count) {
                skip_idx = idx;
                if (auto p = acquire_pool_ref(idx)) {
                    if (pool_eligible(*p) && p->threads.dormant() != 0) {
                        p->dormant_event.notify_one();
                        return;
                    }
                }
            }
        }
        for (size_t w = 0; w < 4; ++w) {
            uint64_t word = glob.driver.driver_pools_mask[w].load(std::memory_order_acquire);
            if (w == 3)
                word &= ~(uint64_t(1) << 63);
            while (word != 0) {
                const uint32_t bit = static_cast<uint32_t>(std::countr_zero(word));
                word &= (word - 1);
                const uint8_t idx = static_cast<uint8_t>(w * 64 + bit);
                if (idx == skip_idx)
                    continue;
                if (auto p = acquire_pool_ref(idx)) {
                    if (pool_eligible(*p) && p->threads.dormant() != 0) {
                        p->dormant_event.notify_one();
                        return;
                    }
                }
            }
        }
        auto try_spawn_local = [&pool_eligible](worker_pool_storage& p) noexcept -> bool {
            fast_task::shared_lock guard(p.no_race);
            if (pool_eligible(p) &&
                p.threads.active() == 0 &&
                p.threads.target() < p.threads.max_limit()) {
                try {
                    spawn_pool_worker(p, p.config.fixed_workers ? p.threads.max_limit() : 1);
                    return true;
                } catch (...) {
                }
            }
            return false;
        };
        if (skip_idx < user_pool_count) {
            if (auto p = acquire_pool_ref(skip_idx)) {
                if (try_spawn_local(*p))
                    return;
            }
        }
        for (size_t w = 0; w < 4; ++w) {
            uint64_t word = glob.driver.driver_pools_mask[w].load(std::memory_order_acquire);
            if (w == 3)
                word &= ~(uint64_t(1) << 63);
            while (word != 0) {
                const uint32_t bit = static_cast<uint32_t>(std::countr_zero(word));
                word &= (word - 1);
                const uint8_t idx = static_cast<uint8_t>(w * 64 + bit);
                if (idx == skip_idx)
                    continue;
                if (auto p = acquire_pool_ref(idx)) {
                    if (try_spawn_local(*p))
                        return;
                }
            }
        }
        {
            fast_task::shared_lock sg(glob.pools.safety);
            auto& global = global_storage();
            if (global_can_serve_driver()) {
                if (global.threads.dormant() != 0) {
                    global.dormant_event.notify_one();
                    return;
                }
                try {
                    scheduler::ensure_global_worker();
                } catch (...) {
                }
                return;
            }
        }
    }

    void ensure_driver_worker_if_needed() noexcept {
        if (glob.shutdown.executors_down.load(std::memory_order_acquire))
            return;
        if (!glob.driver.driver_needed())
            return;
        if (has_active_driver_worker()) {
            if (!glob.driver.driver_lock.is_locked())
                glob.driver.handoff();
            return;
        }
        wake_or_spawn_driver_worker();
    }

    void ensure_driver_worker_on_scale_down(worker_pool_storage& pool, bool from_park) noexcept {
        if (!pool.config.allow_driver_polling || pool.threads.active() != 0)
            return;
        std::atomic_thread_fence(std::memory_order_seq_cst);
        if (glob.shutdown.executors_down.load(std::memory_order_acquire))
            return;
        if (!glob.driver.driver_needed()) {
            if (!glob.driver.driver_lock.is_locked()) {
                if (glob.driver.armed_deadline_ticks.load(std::memory_order_relaxed) != UINT64_MAX)
                    glob.driver.armed_deadline_ticks.store(UINT64_MAX, std::memory_order_seq_cst);
                if (glob.driver.claim_handoff.load(std::memory_order_relaxed))
                    glob.driver.claim_handoff.store(false, std::memory_order_seq_cst);
                if (!glob.driver.driver_needed())
                    return;
            } else {
                return;
            }
        }
        if (has_active_driver_worker()) {
            if (!glob.driver.driver_lock.is_locked())
                glob.driver.handoff();
            return;
        }
        if (!from_park || !pool.is_global || pool.threads.dormant() == 0)
            wake_or_spawn_driver_worker();
    }

}
