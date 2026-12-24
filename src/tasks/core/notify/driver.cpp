// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <bit>
#include <limits>

#include <tasks/core/execution/executor_wake.hpp>
#include <tasks/core/execution/executors_local.hpp>
#include <tasks/core/notify/driver.hpp>
#include <tasks/core/notify/pool_wake.hpp>
#include <tasks/core/pool/pool_lifecycle.hpp>
#include <tasks/core/pool/pool_table.hpp>
#include <tasks/core/pool/router.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/io/io_reactor.hpp>

namespace fast_task {
#if defined(__GNUC__) || defined(__clang__)
    #pragma GCC diagnostic push
    #pragma GCC diagnostic ignored "-Winvalid-offsetof"
#endif
    static_assert(offsetof(driver_context, driver_lock) == 0);
    static_assert(offsetof(driver_context, parked) == hardware_destructive_interference_size);
    static_assert(offsetof(driver_context, parked_deadline_ticks) == 2 * hardware_destructive_interference_size);
    static_assert(offsetof(driver_context, driver_pools_mask) == 3 * hardware_destructive_interference_size);
#if defined(__GNUC__) || defined(__clang__)
    #pragma GCC diagnostic pop
#endif
    static_assert(pool_table_size == 256 && user_pool_count == 255 && global_pool_index == 255);

    bool driver_context::try_claim() noexcept {
        if (!driver_lock.try_lock())
            return false;
        claim_handoff.store(false, std::memory_order_seq_cst);
        std::atomic_thread_fence(std::memory_order_seq_cst);
        return true;
    }

    bool driver_context::driver_needed() const noexcept {
        return (glob.timing.enabled.load(std::memory_order_acquire) && !glob.timing.wheel.empty()) ||
               io::io_reactor::has_active_or_pending_io() ||
               io::io_reactor::has_active_callbacks();
    }

    void driver_context::poll(executors_local* loc) {
        struct polling_scope_guard {
            std::atomic<bool>& flag;
            bool active = true;
            explicit polling_scope_guard(std::atomic<bool>& f) noexcept : flag(f) {
                flag.store(true, std::memory_order_release);
                std::atomic_thread_fence(std::memory_order_seq_cst);
            }
            void release_now() noexcept {
                if (active) {
                    active = false;
                    flag.store(false, std::memory_order_release);
                    std::atomic_thread_fence(std::memory_order_seq_cst);
                }
            }
            ~polling_scope_guard() noexcept {
                release_now();
            }
        } polling_guard(polling);

        const bool had_io_at_entry = io::io_reactor::has_active_or_pending_io() ||
                                     io::io_reactor::has_active_callbacks();
        const bool had_wheel_at_entry = glob.timing.enabled.load(std::memory_order_acquire) &&
                                        !glob.timing.wheel.empty();
        if ((!glob.timing.enabled.load(std::memory_order_acquire) || glob.timing.wheel.empty()) &&
            !io::io_reactor::has_ready_work()) {
            armed_deadline_ticks.store(UINT64_MAX, std::memory_order_seq_cst);
            if (had_io_at_entry)
                io::io_reactor::poll_all(0);
            polling_guard.release_now();
            const bool quiescent_driver =
                !io::io_reactor::has_active_or_pending_io() &&
                !io::io_reactor::has_active_callbacks() &&
                (!glob.timing.enabled.load(std::memory_order_acquire) || glob.timing.wheel.empty());
            if ((had_io_at_entry || (had_wheel_at_entry && quiescent_driver)) &&
                glob.no_tasks.waiters.load(std::memory_order_relaxed) != 0) {
                fast_task::shared_lock sg(glob.no_tasks.guard);
                glob.no_tasks.epoch.fetch_add(1, std::memory_order_acq_rel);
                futex::wake_on_address(&glob.no_tasks.epoch, SIZE_MAX);
            }
            if ((had_io_at_entry || had_wheel_at_entry) && quiescent_driver &&
                glob.no_tasks.pool_idle_waiters.load(std::memory_order_relaxed) != 0) {
                for (uint16_t i = 0; i < pool_table_size; ++i) {
                    if (auto p = acquire_pool_ref(static_cast<uint8_t>(i))) {
                        if (p->runtime.idle_waiters.load(std::memory_order_relaxed) != 0)
                            p->runtime.idle_event.notify_all();
                    }
                }
            }
            (void)loc;
            return;
        }

        constexpr size_t BATCH = 64;
        task wake_ups[BATCH];
        task cold_wakes[BATCH];
        task cancel_wakes[BATCH];
        size_t wake_count = 0;
        size_t cold_count = 0;
        size_t cancel_count = 0;

        auto flush_wake_ups = [&] {
            for (size_t i = 0; i < wake_count; ++i)
                transfer_task(std::move(wake_ups[i]));
            wake_count = 0;
        };
        auto flush_cancel_wakes = [&] {
            for (size_t i = 0; i < cancel_count; ++i) {
                task t = std::move(cancel_wakes[i]);
                if (t)
                    t.notify_cancel();
            }
            cancel_count = 0;
        };
        auto flush_cold = [&] {
            if (cold_count) {
                for (size_t i = 0; i < cold_count; ++i) {
                    task t = std::move(cold_wakes[i]);
                    if (!t)
                        continue;
                    auto& data = get_data(t);
                    pool_ref target = data.get_pool_assigned() ? acquire_pool_ref_slot(data.get_pool_slot()) : pool_ref{};
                    if (!target || (!target->is_global && target->closing.load(std::memory_order_acquire))) {
                        retarget_task(data, global_storage());
                        target = pool_ref(&global_storage(), nullptr);
                    }
                    worker_pool_storage& pool = *target;
                    {
                        fast_task::shared_lock sg(glob.no_tasks.guard);
                        if (pool.is_global)
                            pool.ops.queue.enqueue_cold(pool, t.release());
                        else
                            pool.ops.queue.enqueue(pool, nullptr, t.release());
                    }
                    wake_work_all(pool);
                    pool.ops.post_hook(pool);
                }
                cold_count = 0;
            }
        };

        auto enqueue_wake = [&](task&& t) {
            wake_ups[wake_count++] = std::move(t);
            if (wake_count == BATCH)
                flush_wake_ups();
        };
        auto enqueue_cold = [&](task&& t) {
            cold_wakes[cold_count++] = std::move(t);
            if (cold_count == BATCH)
                flush_cold();
        };

        auto enqueue_cancel = [&](task&& t) {
            cancel_wakes[cancel_count++] = std::move(t);
            if (cancel_count == BATCH)
                flush_cancel_wakes();
        };

        bool flushed_any = false;
        auto handle_expired = [&](timer_fire&& tmng) {
            if (!tmng.awake_task)
                return;
            auto& data = get_data(tmng.awake_task);
            if (tmng.get_cancel_on_fire()) {
                if (task_object::extract_awake_check(data.control.load(std::memory_order_acquire)) != tmng.check_id)
                    return;
                flushed_any = true;
                enqueue_cancel(std::move(tmng.awake_task));
                return;
            }
            bool is_cold = false;
            {
                uint64_t cur = data.control.load(std::memory_order_acquire);
                for (;;) {
                    if (task_object::extract_awake_check(cur) != tmng.check_id)
                        return;
                    const bool already_awaked = (cur & static_cast<uint64_t>(task_object::state_f::awaked)) != 0;
                    const bool probing = (cur & task_object::ctrl_lock_probing_bit) != 0;
                    if (already_awaked && !probing)
                        return;
                    const uint64_t next = cur | static_cast<uint64_t>(task_object::state_f::time_end);
                    if (data.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                        if (probing)
                            return;
                        is_cold = tmng.get_is_cold();
                        break;
                    }
                }
            }
            flushed_any = true;
            if (is_cold)
                enqueue_cold(std::move(tmng.awake_task));
            else
                enqueue_wake(std::move(tmng.awake_task));
        };

        auto current_now = fast_task::clock::now();
        if (glob.shutdown.requested.load(std::memory_order_acquire)) {
            glob.timing.wheel.clear([&](timer_fire&& tmng) {
                if (tmng.awake_task && tmng.check_id == get_data(tmng.awake_task).get_awake_check())
                    handle_expired(std::move(tmng));
            });
        } else
            glob.timing.wheel.collect_expired(current_now, handle_expired);

        flush_wake_ups();
        flush_cold();
        flush_cancel_wakes();

        const bool had_io = io::io_reactor::has_active_or_pending_io() ||
                            io::io_reactor::has_active_callbacks() ||
                            io::io_reactor::has_ready_work();
        if (had_io)
            io::io_reactor::poll_all(0);

        armed_deadline_ticks.store(UINT64_MAX, std::memory_order_seq_cst);
        const bool wheel_empty = !glob.timing.enabled.load(std::memory_order_acquire) || glob.timing.wheel.empty();
        polling_guard.release_now();
        const bool quiescent_driver =
            !io::io_reactor::has_active_or_pending_io() &&
            !io::io_reactor::has_active_callbacks() &&
            wheel_empty;
        if ((flushed_any || had_io || quiescent_driver) &&
            glob.no_tasks.waiters.load(std::memory_order_relaxed) != 0) {
            fast_task::shared_lock sg(glob.no_tasks.guard);
            glob.no_tasks.epoch.fetch_add(1, std::memory_order_acq_rel);
            futex::wake_on_address(&glob.no_tasks.epoch, SIZE_MAX);
        }
        if ((flushed_any || quiescent_driver) &&
            glob.no_tasks.pool_idle_waiters.load(std::memory_order_relaxed) != 0) {
            for (uint16_t i = 0; i < pool_table_size; ++i) {
                if (auto p = acquire_pool_ref(static_cast<uint8_t>(i))) {
                    if (p->runtime.idle_waiters.load(std::memory_order_relaxed) != 0)
                        p->runtime.idle_event.notify_all();
                }
            }
        }

        (void)loc;
    }

    void driver_context::park_until(executors_local* loc, fast_task::time_point max_wait, uint32_t token_before, uint32_t work_epoch_before) {
        using clock = fast_task::clock;

        const bool timers_live = glob.timing.enabled.load(std::memory_order_acquire);
        auto deadline = max_wait;
        armed_deadline_ticks.store(UINT64_MAX, std::memory_order_seq_cst);
        if (timers_live) {
            auto next_deadline = glob.timing.wheel.next_deadline();
            if (next_deadline < deadline)
                deadline = next_deadline;
        }

        int timeout_ms = -1;
        if (deadline != clock::time_point::max()) {
            auto now = clock::now();
            if (deadline <= now)
                timeout_ms = 0;
            else {
                auto remain = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
                if (remain >= static_cast<decltype(remain)>(std::numeric_limits<int>::max() - 1))
                    timeout_ms = std::numeric_limits<int>::max();
                else
                    timeout_ms = static_cast<int>(remain) + 1;
            }
        }

        if (timeout_ms == 0)
            return;

        if (!io::io_reactor::ensure_initialized())
            return;

        const uint64_t deadline_ticks = deadline == clock::time_point::max()
                                            ? UINT64_MAX
                                            : glob.timing.wheel.to_ticks(deadline);
        parked_deadline_ticks.store(deadline_ticks, std::memory_order_relaxed);
        parked_pool.store(loc ? loc->pool_index : UINT16_MAX, std::memory_order_release);
        parked.store(true, std::memory_order_release);
        std::atomic_thread_fence(std::memory_order_seq_cst);

        const bool woken = wake_token.load(std::memory_order_seq_cst) != token_before;

        const bool stopping = glob.shutdown.executors_down.load(std::memory_order_acquire);

        const bool work_notified = loc &&
                                   (has_runnable_work(loc->owner_pool, loc) ||
                                    work_event_of(*loc).current_epoch() != work_epoch_before);

        if (woken || stopping || work_notified) {
            parked.store(false, std::memory_order_release);
            parked_pool.store(UINT16_MAX, std::memory_order_release);
            parked_deadline_ticks.store(UINT64_MAX, std::memory_order_relaxed);
            return;
        }

        io::io_reactor::poll_all(timeout_ms);
        parked.store(false, std::memory_order_release);
        parked_pool.store(UINT16_MAX, std::memory_order_release);
        parked_deadline_ticks.store(UINT64_MAX, std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_seq_cst);
        if (!io::io_reactor::has_active_or_pending_io() &&
            !io::io_reactor::has_active_callbacks() &&
            glob.no_tasks.pool_idle_waiters.load(std::memory_order_relaxed) != 0) {
            for (uint16_t i = 0; i < pool_table_size; ++i) {
                if (auto p = acquire_pool_ref(static_cast<uint8_t>(i))) {
                    if (p->runtime.idle_waiters.load(std::memory_order_relaxed) != 0)
                        p->runtime.idle_event.notify_all();
                }
            }
        }
    }

    void driver_context::wake() {
        std::atomic_thread_fence(std::memory_order_seq_cst);
        if (!parked.load(std::memory_order_acquire) && !driver_lock.is_locked())
            return;
        wake_token.fetch_add(1, std::memory_order_seq_cst);
        if (parked.load(std::memory_order_acquire))
            io::io_reactor::wake_all();
    }

    namespace {
        bool can_serve_driver_no_spawn(const worker_pool_storage& pool) noexcept {
            if (!pool.config.allow_driver_polling ||
                pool.closing.load(std::memory_order_acquire) ||
                pool.runtime.stop_requested.load(std::memory_order_acquire))
                return false;
            if (pool.threads.active() != 0)
                return true;
            return !pool.runtime.paused.load(std::memory_order_acquire) &&
                   worker_pool_storage::has_driver_host_waiters(pool.load_host_waiters(std::memory_order_seq_cst));
        }

        bool try_wake_driver_pool(worker_pool_storage& pool) noexcept {
            if (!pool.config.allow_driver_polling ||
                pool.closing.load(std::memory_order_acquire) ||
                pool.runtime.stop_requested.load(std::memory_order_acquire))
                return false;

            const bool has_active = pool.threads.active() != 0;
            if (pool.runtime.paused.load(std::memory_order_acquire)) {
                if (!has_active)
                    return false;
                if (pool.threads.dormant() != 0)
                    pool.dormant_event.notify_all();
                else
                    pool.dormant_event.notify_one();
                return pool.threads.active() != 0;
            }

            const uint64_t waiters = pool.load_host_waiters(std::memory_order_seq_cst);
            const bool has_driver_host = worker_pool_storage::has_driver_host_waiters(waiters);
            if (!has_active && !has_driver_host)
                return false;

            if (worker_pool_storage::has_non_driver_host_waiters(waiters)) {
                pool.work_event.notify_all();
                return pool.threads.active() != 0 ||
                       worker_pool_storage::has_driver_host_waiters(pool.load_host_waiters(std::memory_order_seq_cst));
            }
            if (pool.work_event.notify_one()) {
                if (worker_pool_storage::has_non_driver_host_waiters(pool.load_host_waiters(std::memory_order_seq_cst)))
                    pool.work_event.notify_all();
                return pool.threads.active() != 0 ||
                       worker_pool_storage::has_driver_host_waiters(pool.load_host_waiters(std::memory_order_seq_cst));
            }
            return pool.threads.active() != 0;
        }
    }

    uint64_t driver_context::wake_driver_candidate_with_epoch() {
        claim_handoff.store(true, std::memory_order_seq_cst);
        const uint64_t epoch = handoff_epoch.fetch_add(1, std::memory_order_seq_cst) + 1;
        uint8_t skip_idx = UINT8_MAX;
        if (auto* loc = get_loc(); loc && loc->owner_pool && !loc->owner_pool->is_global) {
            const uint8_t idx = loc->pool_index;
            if (idx < user_pool_count) {
                skip_idx = idx;
                if (auto pool = acquire_pool_ref(idx)) {
                    if (try_wake_driver_pool(*pool))
                        return epoch;
                }
            }
        }
        for (size_t w = 0; w < 4; ++w) {
            uint64_t word = driver_pools_mask[w].load(std::memory_order_acquire);
            if (w == 3)
                word &= ~(uint64_t(1) << 63);
            while (word != 0) {
                const uint32_t bit = static_cast<uint32_t>(std::countr_zero(word));
                word &= (word - 1);
                const uint8_t idx = static_cast<uint8_t>(w * 64 + bit);
                if (idx == skip_idx)
                    continue;
                if (auto pool = acquire_pool_ref(idx)) {
                    if (try_wake_driver_pool(*pool))
                        return epoch;
                }
            }
        }
        if (auto* global_pool = glob.pools.slots[global_pool_index].load(std::memory_order_acquire)) {
            if (try_wake_driver_pool(*global_pool))
                return epoch;
        }
        wake_or_spawn_driver_worker();
        return epoch;
    }

    void driver_context::wake_driver_candidate() {
        (void)wake_driver_candidate_with_epoch();
    }

    bool driver_context::wake_existing_driver_no_spawn() noexcept {
        wake();
        if (driver_lock.is_locked())
            return true;

        auto try_pool = [this](worker_pool_storage& pool) noexcept -> bool {
            if (!can_serve_driver_no_spawn(pool))
                return false;
            claim_handoff.store(true, std::memory_order_seq_cst);
            handoff_epoch.fetch_add(1, std::memory_order_seq_cst);
            return try_wake_driver_pool(pool);
        };

        uint8_t skip_idx = UINT8_MAX;
        if (auto* loc = get_loc(); loc && loc->owner_pool && !loc->owner_pool->is_global) {
            const uint8_t idx = loc->pool_index;
            if (idx < user_pool_count) {
                skip_idx = idx;
                if (auto pool = acquire_pool_ref(idx)) {
                    if (try_pool(*pool))
                        return true;
                }
            }
        }
        for (size_t w = 0; w < 4; ++w) {
            uint64_t word = driver_pools_mask[w].load(std::memory_order_acquire);
            if (w == 3)
                word &= ~(uint64_t(1) << 63);
            while (word != 0) {
                const uint32_t bit = static_cast<uint32_t>(std::countr_zero(word));
                word &= (word - 1);
                const uint8_t idx = static_cast<uint8_t>(w * 64 + bit);
                if (idx == skip_idx)
                    continue;
                if (auto pool = acquire_pool_ref(idx)) {
                    if (try_pool(*pool))
                        return true;
                }
            }
        }
        if (auto* global_pool = glob.pools.slots[global_pool_index].load(std::memory_order_acquire)) {
            if (try_pool(*global_pool))
                return true;
        }
        return false;
    }

    void driver_context::ensure_driver() {
        wake();
        std::atomic_thread_fence(std::memory_order_seq_cst);
        if (!driver_lock.is_locked())
            wake_driver_candidate();
    }

    void notify_driver_of_timer(uint64_t tick) noexcept {
        if (glob.driver.parked.load(std::memory_order_acquire)) {
            const uint64_t parked_ticks =
                glob.driver.parked_deadline_ticks.load(std::memory_order_relaxed);
            if (parked_ticks != UINT64_MAX && tick >= parked_ticks)
                return;
        }
        uint64_t cur = glob.driver.armed_deadline_ticks.load(std::memory_order_seq_cst);
        while (tick < cur) {
            if (glob.driver.armed_deadline_ticks.compare_exchange_weak(
                    cur, tick, std::memory_order_seq_cst, std::memory_order_seq_cst)) {
                glob.driver.ensure_driver();
                return;
            }
        }
    }

    void driver_context::handoff() {
        if (!driver_needed())
            return;
        ensure_driver();
    }

    uint64_t driver_context::handoff_with_epoch() noexcept {
        uint64_t epoch = handoff_epoch.load(std::memory_order_seq_cst);
        if (!driver_needed())
            return epoch;
        wake();
        if (!driver_lock.is_locked())
            epoch = wake_driver_candidate_with_epoch();
        return epoch;
    }

    void notify_quiescence_waiters() noexcept {
        if (glob.no_tasks.waiters.load(std::memory_order_relaxed) != 0) {
            fast_task::shared_lock sg(glob.no_tasks.guard);
            glob.no_tasks.epoch.fetch_add(1, std::memory_order_acq_rel);
            futex::wake_on_address(&glob.no_tasks.epoch, SIZE_MAX);
        }
        if (glob.no_tasks.pool_idle_waiters.load(std::memory_order_relaxed) != 0) {
            for (uint16_t i = 0; i < pool_table_size; ++i) {
                if (auto p = acquire_pool_ref(static_cast<uint8_t>(i))) {
                    if (p->runtime.idle_waiters.load(std::memory_order_relaxed) != 0)
                        p->runtime.idle_event.notify_all();
                }
            }
        }
    }

    namespace util {
        void driver_notify_io_submission() noexcept {
            std::atomic_thread_fence(std::memory_order_seq_cst);
            if (!glob.driver.driver_needed())
                return;
            glob.driver.ensure_driver();
        }

        void driver_notify_io_submission_no_spawn() noexcept {
            std::atomic_thread_fence(std::memory_order_seq_cst);
            if (!glob.driver.driver_needed())
                return;
            (void)glob.driver.wake_existing_driver_no_spawn();
        }
    }
}
