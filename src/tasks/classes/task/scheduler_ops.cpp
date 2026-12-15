// Copyright Danyil Melnytskyi 2025-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)


#include <chrono>
#include <thread>

#include <fast_task/task.hpp>
#include <tasks/core/execution/executors_local.hpp>
#include <tasks/core/execution/task_access.hpp>
#include <tasks/core/execution/task_accounting.hpp>
#include <tasks/core/notify/pool_wake.hpp>
#include <tasks/core/pool/pool_dormant.hpp>
#include <tasks/core/pool/pool_lifecycle.hpp>
#include <tasks/core/pool/pool_table.hpp>
#include <tasks/core/pool/router.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/io/io_reactor.hpp>

namespace fast_task::scheduler {
    namespace {
        bool all_pools_quiescent() {
            uint64_t tok1[pool_table_size]{};
            bool active1[pool_table_size]{};

            constexpr unsigned max_retries = 16;
            for (unsigned retries = 0; retries < max_retries; ++retries) {
                if (glob.driver.polling.load(std::memory_order_acquire))
                    return false;
                if (!glob.timing.wheel.empty_of_live_timers())
                    return false;
                if (io::io_reactor::has_active_or_pending_io() ||
                    io::io_reactor::has_active_callbacks())
                    return false;
                if (glob.no_tasks.active_await_end_tasks.load(std::memory_order_acquire) != 0)
                    return false;

                for (uint16_t i = 0; i < pool_table_size; ++i) {
                    active1[i] = false;
                    tok1[i] = 0;
                    auto pool = acquire_pool_ref(static_cast<uint8_t>(i));
                    if (!pool)
                        continue;
                    active1[i] = true;
                    if (!pool->ops.counters.quiescent_snapshot(*pool, tok1[i]))
                        return false;
                    if (pool->ops.queue.pending(*pool) != 0 || pool->ops.executors.any_work(*pool))
                        return false;
                }

                std::atomic_thread_fence(std::memory_order_seq_cst);

                if (glob.driver.polling.load(std::memory_order_acquire))
                    return false;
                if (!glob.timing.wheel.empty_of_live_timers())
                    return false;
                if (io::io_reactor::has_active_or_pending_io() ||
                    io::io_reactor::has_active_callbacks())
                    return false;
                if (glob.no_tasks.active_await_end_tasks.load(std::memory_order_acquire) != 0)
                    return false;

                bool changed = false;
                for (uint16_t i = 0; i < pool_table_size; ++i) {
                    auto pool = acquire_pool_ref(static_cast<uint8_t>(i));
                    if (static_cast<bool>(pool) != active1[i]) {
                        changed = true;
                        break;
                    }
                    if (!pool)
                        continue;
                    uint64_t tok2 = 0;
                    if (!pool->ops.counters.quiescent_snapshot(*pool, tok2))
                        return false;
                    if (pool->ops.queue.pending(*pool) != 0 || pool->ops.executors.any_work(*pool))
                        return false;
                    if (tok2 != tok1[i]) {
                        changed = true;
                        break;
                    }
                }
                if (!changed)
                    return true;
                std::this_thread::yield();
            }
            return false;
        }

        bool all_other_tasks_ended(const executors_local* loc) {
            worker_pool_storage* self_pool = loc ? loc->owner_pool : nullptr;
            const uint32_t self_slot = loc ? loc->registry_slot : UINT32_MAX;
            const bool self_has_counter_slot = loc && loc->counter_slot != nullptr;

            uint64_t tok1[pool_table_size]{};
            bool active1[pool_table_size]{};

            constexpr unsigned max_retries = 16;
            for (unsigned retries = 0; retries < max_retries; ++retries) {
                if (glob.driver.polling.load(std::memory_order_acquire))
                    return false;
                if (!glob.timing.wheel.empty_of_live_timers())
                    return false;
                if (io::io_reactor::has_active_or_pending_io() ||
                    io::io_reactor::has_active_callbacks())
                    return false;

                for (uint16_t i = 0; i < pool_table_size; ++i) {
                    active1[i] = false;
                    tok1[i] = 0;
                    auto pool = acquire_pool_ref(static_cast<uint8_t>(i));
                    if (!pool)
                        continue;
                    active1[i] = true;
                    const bool ok = (pool.get() == self_pool)
                                        ? pool->ops.counters.quiescent_other_snapshot(*pool, self_slot, self_has_counter_slot, tok1[i])
                                        : pool->ops.counters.quiescent_snapshot(*pool, tok1[i]);
                    if (!ok)
                        return false;
                    if (pool->ops.queue.pending(*pool) != 0 || pool->ops.executors.any_work(*pool))
                        return false;
                }

                std::atomic_thread_fence(std::memory_order_seq_cst);

                if (glob.driver.polling.load(std::memory_order_acquire))
                    return false;
                if (!glob.timing.wheel.empty_of_live_timers())
                    return false;
                if (io::io_reactor::has_active_or_pending_io() ||
                    io::io_reactor::has_active_callbacks())
                    return false;

                bool changed = false;
                for (uint16_t i = 0; i < pool_table_size; ++i) {
                    auto pool = acquire_pool_ref(static_cast<uint8_t>(i));
                    if (static_cast<bool>(pool) != active1[i]) {
                        changed = true;
                        break;
                    }
                    if (!pool)
                        continue;
                    uint64_t tok2 = 0;
                    const bool ok = (pool.get() == self_pool)
                                        ? pool->ops.counters.quiescent_other_snapshot(*pool, self_slot, self_has_counter_slot, tok2)
                                        : pool->ops.counters.quiescent_snapshot(*pool, tok2);
                    if (!ok)
                        return false;
                    if (pool->ops.queue.pending(*pool) != 0 || pool->ops.executors.any_work(*pool))
                        return false;
                    if (tok2 != tok1[i]) {
                        changed = true;
                        break;
                    }
                }
                if (!changed)
                    return true;
                std::this_thread::yield();
            }
            return false;
        }

        void wake_all_pools() {
            for (uint16_t i = 0; i < pool_table_size; ++i) {
                if (auto pool = acquire_pool_ref(static_cast<uint8_t>(i)))
                    wake_control(*pool);
            }
        }

        void resume_all_pools() {
            for (uint16_t i = 0; i < pool_table_size; ++i) {
                auto pool = acquire_pool_ref(static_cast<uint8_t>(i));
                if (!pool)
                    continue;
                if (pool->runtime.paused.load(std::memory_order_acquire)) {
                    pool->runtime.paused.store(false, std::memory_order_release);
                    wake_control(*pool);
                }
            }
        }
    }

    void ensure_global_worker() {
        auto& storage = global_storage();
        if (storage.closing.load(std::memory_order_acquire) ||
            storage.runtime.stop_requested.load(std::memory_order_acquire) ||
            storage.runtime.paused.load(std::memory_order_acquire))
            return;
        if (storage.config.fixed_workers) {
            const uint16_t max_workers = storage.threads.max_limit();
            if (max_workers != 0 && storage.threads.target() == 0)
                spawn_pool_worker(storage, max_workers);
            return;
        }
        if (storage.threads.active() == 0 && storage.threads.target() == 0 && storage.threads.max_limit() != 0) {
            spawn_pool_worker(storage, 1);
            return;
        }
        if (storage.threads.dormant() != 0)
            storage.dormant_event.notify_one();
    }

    void schedule_until(task&& task, fast_task::time_point time_point) {
        schedule_until(task, time_point);
    }

    void schedule_until(const task& _task, fast_task::time_point time_point) {
        if (!_task)
            return;
        ensure_global_worker();
        task lgr_task = _task;
        uint16_t awake_check = 0;
        {
            auto& td = get_data(lgr_task);
            bool was_created = false;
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
                was_created = (st == task_object::status_e::created);
                awake_check = task_object::extract_awake_check(cur);
                const uint64_t next = task_object::with_status(cur, task_object::status_e::scheduled);
                if (td.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire))
                    break;
            }
            if (was_created)
                task_mark_created(td);
        }

        if (glob.shutdown.requested.load(std::memory_order_acquire)) {
            transfer_task(std::move(lgr_task));
            return;
        }

        startTimeController();

        uint64_t ticks = glob.timing.wheel.to_ticks(time_point);
        glob.timing.wheel.insert(ticks, lgr_task, awake_check, !can_be_scheduled_task_to_hot());

        notify_driver_of_timer(ticks);
    }

    void start(std::list<task>& tasks) {
        for (auto& it : tasks)
            start(it);
    }

    void start(std::vector<task>& tasks) {
        for (auto& it : tasks)
            start(it);
    }

    void start(task&& lgr_task) {
        if (!lgr_task) {
            start(static_cast<const task&>(lgr_task));
            return;
        }
        route_start(std::move(lgr_task));
    }

    void start(const task& tsk) {
        assert(tsk && "Cannot start an empty task");
        if (!tsk)
            return;
        route_start(task(tsk));
    }

    void become_task_executor() {
        threads_manager::count_thread_launch();
        taskExecutor();
    }

    namespace {
        void wait_no_tasks_epoch(uint64_t seen_epoch) {
            futex::wait_on_address(
                &glob.no_tasks.epoch,
                [](void* addr, void* user_data) {
                    const uint64_t expected = *reinterpret_cast<const uint64_t*>(user_data);
                    return static_cast<std::atomic<uint64_t>*>(addr)->load(std::memory_order_acquire) != expected;
                },
                &seen_epoch
            );
        }

        void wait_no_tasks_epoch_until(uint64_t seen_epoch, fast_task::time_point deadline) {
            futex::wait_on_address_until(
                &glob.no_tasks.epoch,
                [](void* addr, void* user_data) {
                    const uint64_t expected = *reinterpret_cast<const uint64_t*>(user_data);
                    return static_cast<std::atomic<uint64_t>*>(addr)->load(std::memory_order_acquire) != expected;
                },
                deadline,
                &seen_epoch
            );
        }

        struct FT_API_LOCAL no_tasks_waiter_guard {
            no_tasks_waiter_guard() noexcept {
                glob.no_tasks.waiters.fetch_add(1, std::memory_order_seq_cst);
            }

            ~no_tasks_waiter_guard() {
                glob.no_tasks.waiters.fetch_sub(1, std::memory_order_release);
            }

            no_tasks_waiter_guard(const no_tasks_waiter_guard&) = delete;
            no_tasks_waiter_guard& operator=(const no_tasks_waiter_guard&) = delete;
        };
    }

    void await_no_tasks(bool be_executor) {
        if (be_executor && !get_loc()) {
            threads_manager::count_thread_launch();
            taskExecutor({.mode = worker_entry::until_drained});
        } else {
            fast_task::unique_lock l(glob.no_tasks.guard);
            no_tasks_waiter_guard waiter;

            for (;;) {
                const uint64_t seen_epoch = glob.no_tasks.epoch.load(std::memory_order_acquire);
                if (all_pools_quiescent())
                    break;
                auto& global = global_storage();
                if (global.ops.queue.pending(global) != 0 ||
                    (glob.driver.driver_needed() && !has_active_driver_worker()))
                    ensure_global_worker();

                if (glob.shutdown.requested.load(std::memory_order_acquire)) {
                    l.unlock();
                    const bool has_driver_items =
                        (glob.timing.enabled.load(std::memory_order_acquire) && !glob.timing.wheel.empty()) ||
                        io::io_reactor::has_active_or_pending_io() ||
                        io::io_reactor::has_active_callbacks() ||
                        io::io_reactor::has_ready_work();
                    if (has_driver_items && glob.driver.try_claim()) {
                        {
                            driver_context::lock_guard driver_guard(glob.driver, std::adopt_lock);
                            glob.driver.poll(nullptr);
                        }
                        std::atomic_thread_fence(std::memory_order_seq_cst);
                        if (glob.driver.driver_needed())
                            glob.driver.handoff();
                    }
                    if (!has_active_driver_worker() &&
                        ((glob.timing.enabled.load(std::memory_order_acquire) && !glob.timing.wheel.empty_of_live_timers()) ||
                         io::io_reactor::has_active_or_pending_io() ||
                         io::io_reactor::has_active_callbacks() ||
                         io::io_reactor::has_ready_work()))
                        wait_no_tasks_epoch_until(seen_epoch, fast_task::clock::now() + std::chrono::milliseconds(1));
                    else
                        wait_no_tasks_epoch(seen_epoch);
                    l.lock();
                    continue;
                }

                l.unlock();
                wait_no_tasks_epoch(seen_epoch);
                l.lock();
            }
        }
    }

    void await_end_tasks(bool be_executor) {
        if (be_executor && !get_loc()) {
            while (!all_pools_quiescent()) {
                threads_manager::count_thread_launch();
                taskExecutor({.mode = worker_entry::until_drained, .prevent_naming = true});
            }
        } else {
            if (auto* loc = get_loc(); loc && loc->is_task_thread) {
                struct FT_API_LOCAL active_await_end_tasks_guard {
                    active_await_end_tasks_guard() noexcept {
                        glob.no_tasks.active_await_end_tasks.fetch_add(1, std::memory_order_seq_cst);
                    }

                    ~active_await_end_tasks_guard() noexcept {
                        glob.no_tasks.active_await_end_tasks.fetch_sub(1, std::memory_order_release);
                        std::atomic_thread_fence(std::memory_order_seq_cst);
                        notify_no_tasks_waiters();
                    }

                    active_await_end_tasks_guard(const active_await_end_tasks_guard&) = delete;
                    active_await_end_tasks_guard& operator=(const active_await_end_tasks_guard&) = delete;
                } active_guard;

                fast_task::unique_lock l(glob.no_tasks.guard);
                no_tasks_waiter_guard waiter;

                for (;;) {
                    auto* cur_loc = get_loc();
                    const uint64_t seen_epoch = glob.no_tasks.epoch.load(std::memory_order_acquire);
                    if (all_other_tasks_ended(cur_loc))
                        break;
                    auto& global = global_storage();
                    if (global.ops.queue.pending(global) != 0 ||
                        (glob.driver.driver_needed() && !has_active_driver_worker()))
                        ensure_global_worker();

                    struct FT_API_LOCAL self_suspended_guard {
                        ~self_suspended_guard() noexcept {
                            if (auto* resumed_loc = get_loc())
                                resumed_loc->self_suspended_no_tasks = false;
                        }
                    };
                    if (cur_loc) {
                        cur_loc->self_suspended_no_tasks_epoch = seen_epoch;
                        cur_loc->self_suspended_no_tasks = true;
                    }
                    l.unlock();
                    {
                        self_suspended_guard suspended_guard;
                        wait_no_tasks_epoch(seen_epoch);
                    }
                    l.lock();
                }
            } else {
                fast_task::unique_lock l(glob.no_tasks.guard);
                no_tasks_waiter_guard waiter;

                for (;;) {
                    const uint64_t seen_epoch = glob.no_tasks.epoch.load(std::memory_order_acquire);
                    if (all_pools_quiescent())
                        break;
                    auto& global = global_storage();
                    if (global.ops.queue.pending(global) != 0 ||
                        (glob.driver.driver_needed() && !has_active_driver_worker()))
                        ensure_global_worker();
                    l.unlock();
                    wait_no_tasks_epoch(seen_epoch);
                    l.lock();
                }
            }
        }
    }

    void explicit_start_timer() {
        startTimeController();
    }

    void shut_down() {
        close_dormant_broker();
        {
            fast_task::unique_lock guard(glob.no_tasks.guard);
            glob.shutdown.requested.store(true, std::memory_order_release);
            glob.driver.wake();
        }
        resume_all_pools();
        await_no_tasks();
        glob.shutdown.requested.store(false, std::memory_order_release);

        const size_t self_serving = get_loc() ? 1 : 0;

        glob.shutdown.executors_down.store(true, std::memory_order_release);
        wake_all_pools();
        glob.shutdown.lifecycle_wait.wait([] {
            return threads_manager::total_active() == 0;
        });

        for (uint16_t i = 0; i < pool_table_size; ++i) {
            if (auto pool = acquire_pool_ref(static_cast<uint8_t>(i)))
                pool->threads.set_target(0);
        }
        glob.shutdown.lifecycle_wait.wait([self_serving] {
            return glob.stw.serving_contexts.load(std::memory_order_acquire) <= self_serving;
        });

        glob.timing.enabled.store(false);
        glob.driver.wake();

        glob.shutdown.lifecycle_wait.wait([] {
            return threads_manager::thread_count() == 0;
        });
        {
            auto& global = global_storage();
            std::vector<task_object*> leftovers;
            global.ops.queue.drain_all(global, leftovers);
            for (task_object* raw : leftovers)
                task::adopt(raw);
        }
        glob.driver.claim_handoff.store(false, std::memory_order_seq_cst);
        glob.shutdown.executors_down.store(false, std::memory_order_release);
    }

    const task& current_context_task() {
        static const task empty;
        return get_loc() ? get_loc()->curr_task : empty;
    }

    void request_stw(const std::function<void()>& func) {
        if (!get_loc())
            unsafe_perform_stop_the_world(func);
        else
            throw invalid_native_context{};
    }

    void clean_up() {
        await_no_tasks();
        auto& loc = get_alloc_loc();
        loc.task_cache.release();
        loc.timing_cache.release();
        auto& global = global_storage();
        global.ops.queue.drain_cold(global);
        glob.allocators.gba.claim_unused();
        glob.allocators.timing_alloc.claim_unused();
    }

    void local_clean_up() {
        auto& loc = get_alloc_loc();
        loc.task_cache.release();
        loc.timing_cache.release();
    }

    bool preemption_enabled() {
#ifdef FT_ENABLE_PREEMPTIVE_SCHEDULER
        return true;
#else
        return false;
#endif
    }
}
