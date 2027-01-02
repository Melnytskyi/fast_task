// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <new>
#include <stdexcept>
#include <thread>
#include <utility>

#include <tasks/io/io_reactor.hpp>
#include <tasks/io/worker_io.hpp>

#include <tasks/core/execution/context_impl.hpp>
#include <tasks/core/execution/executor_wake.hpp>
#include <tasks/core/execution/task_accounting.hpp>
#include <tasks/core/notify/pool_wake.hpp>
#include <tasks/core/pool/pool_dormant.hpp>
#include <tasks/core/pool/pool_lifecycle.hpp>
#include <tasks/core/pool/pool_ops_internal.hpp>
#include <tasks/core/pool/pool_storage.hpp>
#include <tasks/core/pool/pool_table.hpp>
#include <tasks/core/pool/router.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/util/cpu_relax.hpp>

namespace fast_task {
    namespace pool_ops_detail {
        inline void pool_wake_dormant(worker_pool_storage& pool) noexcept {
            if (pool.threads.dormant() != 0)
                pool.dormant_event.notify_one();
        }

        void wake_work(worker_pool_storage& pool) noexcept {
            if (!pool.idle_busy_spin) {
                if (pool.work_event.notify_one())
                    return;
            } else {
                std::atomic_thread_fence(std::memory_order_seq_cst);
                if (worker_pool_storage::has_total_host_waiters(pool.load_host_waiters(std::memory_order_relaxed))) {
                    if (pool.work_event.notify_one_after_fence())
                        return;
                }
            }
            if (pool.io_park.has_waiters() && pool.io_park.wake_one())
                return;
            if (pool.driver_enabled)
                wake_driver_if_parked(pool.pool_index);
        }

        void wake_work_all(worker_pool_storage& pool) noexcept {
            if (!pool.idle_busy_spin) {
                pool.work_event.notify_all();
            } else {
                std::atomic_thread_fence(std::memory_order_seq_cst);
                if (worker_pool_storage::has_total_host_waiters(pool.load_host_waiters(std::memory_order_relaxed)))
                    pool.work_event.notify_all();
            }
            if (pool.io_park.has_waiters())
                pool.io_park.wake_all();
            if (pool.driver_enabled)
                wake_driver_if_parked(pool.pool_index);
        }

        void wake_work_with_dormant(worker_pool_storage& pool) noexcept {
            pool_ops_detail::wake_work(pool);
            pool_wake_dormant(pool);
        }
    }

    namespace {
        constexpr unsigned spin_budget = 8192;
        constexpr unsigned spin_interval_cap = 1024;
        constexpr unsigned probe_burst = 32;

        inline uint16_t max_spinners(const worker_pool_storage& pool) noexcept {
            if (pool.scale_kind == worker_scale::single_fixed)
                return 1;
            const uint16_t live = pool.threads.live();
            return live <= 1 ? 1 : 2;
        }

        inline bool spin_before_park(worker_pool_storage& pool, executors_local* loc) noexcept {
            scheduler_event& work_event = pool.work_event;
            spinner_ticket ticket(work_event.line());
            if (!ticket.try_acquire(max_spinners(pool)))
                return false;

            const bool is_ws = (pool.queue_kind == scheduler::queue_policy::work_stealing_lifo);
            const bool drv = pool.driver_enabled;
            const uint32_t epoch = work_event.current_epoch();
            unsigned budget = spin_budget;
            unsigned pause = 32;
            bool found = false;
            auto has_queued = [&]() noexcept {
                return is_ws ? pool_ops_detail::ws_has_queued_work(pool, loc)
                             : pool_ops_detail::pf_has_queued_work(pool, loc);
            };
            while (budget != 0) {
                const unsigned slice = pause < budget ? pause : budget;
                for (unsigned i = 0; i < slice; ++i)
                    cpu_relax();
                budget -= slice;

                if (scheduler_stopping() ||
                    pool.runtime.stop_requested.load(std::memory_order_relaxed) ||
                    glob.stw.request.load(std::memory_order_relaxed) ||
                    has_queued() || work_event.current_epoch() != epoch) {
                    found = true;
                    break;
                }
                if (drv && driver_claimable<std::memory_order_acquire>(loc)) {
                    found = true;
                    break;
                }

                if (pause < spin_interval_cap)
                    pause <<= 1;
            }

            ticket.release();
            if (found && has_queued())
                work_event.cascade();
            return found;
        }

        bool wait_until_impl(worker_pool_storage& pool, executors_local* loc, fast_task::time_point deadline) noexcept {
            const bool drv = pool.driver_enabled;
            const bool is_dyn = pool.is_dynamic;
            const bool is_ws = (pool.queue_kind == scheduler::queue_policy::work_stealing_lifo);
            const bool allow_driver = !drv || (loc && loc->driver_polling_enabled);
            if (allow_driver && deadline == fast_task::time_point::max() && spin_before_park(pool, loc))
                return true;

            auto pred = [&pool, loc, drv, is_dyn, is_ws] {
                if (scheduler_stopping() ||
                    pool.runtime.stop_requested.load(std::memory_order_acquire) ||
                    pool.runtime.paused.load(std::memory_order_acquire) ||
                    io::worker_io::has_local_active_io(loc))
                    return true;
                if (drv && driver_claimable<std::memory_order_seq_cst>(loc))
                    return true;
                if (is_dyn && pool.threads.surplus())
                    return true;
                return is_ws ? pool_ops_detail::ws_has_runnable_work(pool, loc)
                             : pool_ops_detail::pf_has_queued_work(pool, loc);
            };
            if (drv) {
                if (loc && !loc->driver_polling_enabled) {
                    pool.add_host_waiter(false, false);
                    pool.work_event.wait(pred, deadline);
                    pool.sub_host_waiter(false, false);
                    return true;
                }
                if (loc && !loc->is_spawned) {
                    pool.add_host_waiter(true, false);
                    pool.work_event.wait(pred, deadline);
                    pool.sub_host_waiter(true, false);
                    return true;
                }
            }
            pool.work_event.wait(pred, deadline);
            return true;
        }

        bool busy_spin_until_impl(worker_pool_storage& pool, executors_local* loc, fast_task::time_point deadline) noexcept {
            const bool drv = pool.driver_enabled;
            const bool is_dyn = pool.is_dynamic;
            const bool is_ws = (pool.queue_kind == scheduler::queue_policy::work_stealing_lifo);
            for (unsigned bursts = 0;; ++bursts) {
                if (scheduler_stopping() ||
                    pool.runtime.stop_requested.load(std::memory_order_acquire) ||
                    io::worker_io::has_local_active_io(loc))
                    return true;
                if (is_dyn && pool.threads.surplus())
                    return true;

                if (pool.runtime.paused.load(std::memory_order_acquire)) {
                    auto pred = [&pool, loc, drv, is_dyn] {
                        if (scheduler_stopping() ||
                            pool.runtime.stop_requested.load(std::memory_order_acquire) ||
                            !pool.runtime.paused.load(std::memory_order_acquire) ||
                            io::worker_io::has_local_active_io(loc))
                            return true;
                        if (drv && loc && driver_claimable<std::memory_order_seq_cst>(loc) && glob.driver.driver_needed())
                            return true;
                        if (is_dyn && pool.threads.surplus())
                            return true;
                        return false;
                    };
                    return pool.dormant_event.wait(pred, deadline);
                }

                if (drv && driver_claimable<std::memory_order_acquire>(loc))
                    return true;
                const bool runnable = is_ws ? pool_ops_detail::ws_has_runnable_work(pool, loc)
                                            : pool_ops_detail::pf_has_queued_work(pool, loc);
                if (io::worker_io::has_local_active_io(loc) || runnable)
                    return true;

                for (unsigned i = 0; i < probe_burst; ++i)
                    cpu_relax();

                if ((bursts & 0x1F) == 0) {
                    std::this_thread::yield();
                    if (deadline != fast_task::time_point::max() && fast_task::clock::now() >= deadline)
                        return false;
                }
            }
        }

        // Only 4 hot specializations: queue_policy (2) x counter_mode (2).
        template <scheduler::queue_policy Q>
        bool fetch_one_for(worker_pool_storage& pool, executors_local* loc) noexcept {
            auto clear_pending_work = [&pool]() noexcept -> bool {
                if (!pool.idle_busy_spin)
                    return pool.work_event.clear_pending();
                return worker_pool_storage::has_total_host_waiters(pool.load_host_waiters(std::memory_order_relaxed)) &&
                       pool.work_event.clear_pending();
            };
            auto has_more_work = [&pool, loc]() noexcept -> bool {
                if constexpr (Q == scheduler::queue_policy::work_stealing_lifo)
                    return pool_ops_detail::ws_has_runnable_work(pool, loc);
                else
                    return pool_ops_detail::pf_has_queued_work(pool, loc);
            };

            task_object* raw = nullptr;
            if (loc->local_tasks.pop(raw)) {
                if (loc->local_tasks.empty())
                    clear_local_nonempty(loc, pool);
                loc->curr_task = task::adopt(raw);
                return true;
            }

            clear_local_nonempty(loc, pool);

            constexpr size_t BATCH_SIZE = 32;
            const size_t dequeue_max = (Q == scheduler::queue_policy::work_stealing_lifo && loc->counter_slot) ? BATCH_SIZE : 1;
            task_object* batch[BATCH_SIZE];
            size_t count = 0;
            if constexpr (Q == scheduler::queue_policy::work_stealing_lifo)
                count = pool_ops_detail::ws_dequeue_bulk(pool, loc, batch, dequeue_max);
            else
                count = pool_ops_detail::pf_dequeue_bulk(pool, loc, batch, dequeue_max);

            if (count != 0) {
                if constexpr (Q == scheduler::queue_policy::priority_fifo) {
                    // Push in reverse order so LIFO local_tasks.pop() preserves priority+FIFO order.
                    for (size_t i = count; i-- > 1;) {
                        if (!loc->local_tasks.emplace(batch[i]))
                            pool_ops_detail::pf_requeue(pool, batch[i]);
                    }
                } else {
                    for (size_t i = 1; i < count; ++i) {
                        if (!loc->local_tasks.emplace(batch[i]))
                            pool_ops_detail::ws_requeue(pool, batch[i]);
                    }
                }
                if (count > 1)
                    mark_local_nonempty(loc, pool);
                loc->curr_task = task::adopt(batch[0]);
                const bool cleared = clear_pending_work();
                if (count > 1 || (cleared && has_more_work()))
                    pool_ops_detail::wake_work(pool);
                return true;
            }

            if constexpr (Q == scheduler::queue_policy::work_stealing_lifo) {
                if (pool.has_registry && pool.ops.queue.steal.call_relaxed(pool, loc, raw)) {
                    loc->curr_task = task::adopt(raw);
                    (void)clear_pending_work();
                    if (has_more_work())
                        pool_ops_detail::wake_work(pool);
                    return true;
                }
            }

            loc->curr_task = nullptr;
            return false;
        }

        template <scheduler::queue_policy Q, counter_mode C>
        size_t run_batch_for(worker_pool_storage& pool, executors_local* loc, size_t count, bool* retire_requested = nullptr) noexcept {
            if constexpr (C == counter_mode::disabled) {
                if (!loc->is_busy) {
                    const bool runnable = [&pool, loc]() noexcept {
                        if constexpr (Q == scheduler::queue_policy::work_stealing_lifo)
                            return pool_ops_detail::ws_has_runnable_work(pool, loc);
                        else
                            return pool_ops_detail::pf_has_queued_work(pool, loc);
                    }();
                    if (!runnable)
                        return 0;
                    loc->is_busy = true;
                    if (loc->counter_slot)
                        loc->counter_slot->busy_packed.store(pack_busy(++loc->local_busy_seq, true), std::memory_order_release);
                    else
                        pool.runtime.overflow_busy_packed.fetch_add(pack_overflow_busy(1, 1), std::memory_order_acq_rel);
                    std::atomic_thread_fence(std::memory_order_seq_cst);
                }
            } else {
                loc->is_busy = true;
            }

            size_t done = 0;
            const uint32_t expected_slot = pool.slot_token();
            const bool check_abort = pool.config.abort_tasks_on_shutdown;
            const bool drv = pool.driver_enabled;
            while (done < count) {
                glob.stw.safepoint(loc->stw);
                if (check_abort && pool.runtime.stop_requested.load(std::memory_order_acquire)) {
                    if (retire_requested)
                        *retire_requested = true;
                    break;
                }
                if (pool.runtime.paused.load(std::memory_order_acquire))
                    break;
                if (!fetch_one_for<Q>(pool, loc))
                    break;
                if (!loc->curr_task) {
                    if (retire_requested)
                        *retire_requested = true;
                    break;
                }
                auto& task_data = get_data(loc->curr_task);
                const uint64_t tctrl = task_data.control.load(std::memory_order_acquire);
                if ((tctrl & task_object::ctrl_pool_assigned_bit) != 0 &&
                    task_object::extract_pool_slot(tctrl) != expected_slot) {
                    transfer_task(std::move(loc->curr_task));
                    continue;
                }
                loc->self_suspended_no_tasks = false;
                execute_task<C>();
                if (io::has_tl_io_batch())
                    io::flush_tl_io_batch();
                if (loc->local_io)
                    io::worker_io::poll_local_if_due(loc);
                if (loc->local_timers && loc->local_timers->has_live()) {
                    if (loc->local_tasks.empty() || ++loc->local_timer_poll_tasks >= 16) {
                        loc->local_timer_poll_tasks = 0;
                        (void)poll_local_timers(*loc);
                    }
                }
                ++done;
                if (drv && loc->driver_polling_enabled && ++loc->driver_poll_tasks >= 10) {
                    loc->driver_poll_tasks = 0;
                    if (!glob.driver.driver_lock.is_locked() && glob.driver.driver_needed() && glob.driver.try_claim()) {
                        {
                            driver_context::lock_guard driver_guard(glob.driver, std::adopt_lock);
                            glob.driver.poll(loc);
                        }
                        std::atomic_thread_fence(std::memory_order_seq_cst);
                    }
                }
            }

            const bool self_suspended = loc->self_suspended_no_tasks;
            const uint64_t self_suspended_epoch = loc->self_suspended_no_tasks_epoch;
            loc->self_suspended_no_tasks = false;
            if constexpr (C == counter_mode::disabled) {
                if (loc->is_busy) {
                    loc->is_busy = false;
                    if (loc->counter_slot)
                        loc->counter_slot->busy_packed.store(pack_busy(++loc->local_busy_seq, false), std::memory_order_release);
                    else
                        pool.runtime.overflow_busy_packed.fetch_add(pack_overflow_busy(1, -1), std::memory_order_acq_rel);
                    std::atomic_thread_fence(std::memory_order_seq_cst);
                    if (pool.runtime.idle_waiters.load(std::memory_order_relaxed) != 0)
                        pool.runtime.idle_event.notify_all();
                    if (!self_suspended ||
                        glob.no_tasks.epoch.load(std::memory_order_acquire) != self_suspended_epoch)
                        notify_no_tasks_waiters();
                }
            } else {
                loc->is_busy = false;
                if (done != 0) {
                    std::atomic_thread_fence(std::memory_order_seq_cst);
                    if (pool.runtime.idle_waiters.load(std::memory_order_relaxed) != 0)
                        pool.runtime.idle_event.notify_all();
                    if (!self_suspended ||
                        glob.no_tasks.epoch.load(std::memory_order_acquire) != self_suspended_epoch)
                        notify_no_tasks_waiters();
                }
            }

            auto has_queued = [&pool, loc]() noexcept {
                if constexpr (Q == scheduler::queue_policy::work_stealing_lifo)
                    return pool_ops_detail::ws_has_queued_work(pool, loc);
                else
                    return pool_ops_detail::pf_has_queued_work(pool, loc);
            };
            if (!pool.idle_busy_spin) {
                if (pool.work_event.clear_pending() && has_queued())
                    pool.work_event.notify_one();
            } else {
                if (worker_pool_storage::has_total_host_waiters(pool.load_host_waiters(std::memory_order_relaxed)) &&
                    pool.work_event.clear_pending() && has_queued())
                    pool.work_event.notify_one();
            }
            return done;
        }

        template <scheduler::queue_policy Q, counter_mode C>
        size_t run_batch_ops(worker_pool_storage& base, executors_local& loc, size_t count, bool* retire_requested) noexcept {
            return run_batch_for<Q, C>(base, &loc, count, retire_requested);
        }

        void pause_service(worker_pool_storage& pool, executors_local* loc, stw_active_guard& guard) noexcept {
            struct pause_timer_scope {
                executors_local* loc;
                bool prev = false;
                explicit pause_timer_scope(executors_local* l) noexcept : loc(l) {
                    if (loc) {
                        prev = loc->is_serving_timers;
                        loc->is_serving_timers = false;
                        migrate_local_timers(loc, true);
                    }
                }
                ~pause_timer_scope() noexcept {
                    if (loc)
                        loc->is_serving_timers = prev;
                }
            } timer_pause_guard(loc);

            const bool drv = pool.driver_enabled;
            for (;;) {
                const bool should_exit =
                    !pool.runtime.paused.load(std::memory_order_acquire) ||
                    pool.runtime.stop_requested.load(std::memory_order_acquire) ||
                    glob.shutdown.executors_down.load(std::memory_order_acquire);
                if (should_exit) {
                    if (drv && loc && loc->driver_polling_enabled && glob.driver.driver_needed())
                        glob.driver.handoff();
                    return;
                }
                if (io::worker_io::has_local_active_io(loc)) {
                    const bool claim_driver = drv && loc && loc->driver_polling_enabled && glob.driver.driver_needed();
                    io::worker_io::park_local_io(pool, loc, guard, claim_driver);
                    continue;
                }
                io::worker_io::release_if_idle(loc);
                if (drv && loc && loc->driver_polling_enabled && glob.driver.driver_needed() && glob.driver.try_claim()) {
                    driver_context::lock_guard driver_guard(glob.driver, std::adopt_lock);
                    const uint32_t token = glob.driver.wake_token.load(std::memory_order_seq_cst);
                    const bool timer_due = glob.driver.has_due_timers(false);
                    if (timer_due || io::io_reactor::has_ready_work() || io::io_reactor::has_active_or_pending_io())
                        glob.driver.poll(nullptr);
                    if (pool.runtime.paused.load(std::memory_order_acquire) &&
                        !pool.runtime.stop_requested.load(std::memory_order_acquire) &&
                        !glob.shutdown.executors_down.load(std::memory_order_acquire) &&
                        glob.driver.driver_needed()) {
                        guard.release();
                        glob.driver.park_until(nullptr, fast_task::time_point::max(), token, 0);
                        driver_guard.unlock();
                        std::atomic_thread_fence(std::memory_order_seq_cst);
                        guard.reacquire();
                    } else {
                        driver_guard.unlock();
                        std::atomic_thread_fence(std::memory_order_seq_cst);
                    }
                    continue;
                }

                guard.release();
                pool.dormant_event.wait(
                    [&pool, loc, drv] {
                        if (!pool.runtime.paused.load(std::memory_order_acquire) ||
                            pool.runtime.stop_requested.load(std::memory_order_acquire) ||
                            glob.shutdown.executors_down.load(std::memory_order_acquire))
                            return true;
                        if (drv && loc && driver_claimable<std::memory_order_seq_cst>(loc) && glob.driver.driver_needed())
                            return true;
                        return false;
                    },
                    fast_task::time_point::max()
                );
                guard.reacquire();
            }
        }

        inline bool dormant_should_exit(worker_pool_storage& home) noexcept {
            return glob.shutdown.executors_down.load(std::memory_order_acquire) ||
                   home.closing ||
                   home.runtime.stop_requested.load(std::memory_order_acquire);
        }

        inline bool dormant_home_wants(worker_pool_storage& home) noexcept {
            return home.threads.wants_worker() || home.ops.queue.has_runnable_work(home, nullptr);
        }

        inline bool dormant_needs_driver(worker_pool_storage& home) noexcept {
            const auto he = query_driver_eligibility(home);
            if (!he.accepting ||
                glob.shutdown.executors_down.load(std::memory_order_acquire) ||
                he.has_active)
                return false;
            if (!glob.driver.driver_needed())
                return false;
            if (has_active_driver_worker())
                return false;
            if (!home.is_global)
                return true;
            return !glob.driver.for_each_user_driver_pool(UINT8_MAX, [](uint8_t idx) noexcept {
                if (auto p = acquire_pool_ref(idx)) {
                    const auto e = query_driver_eligibility(*p);
                    return e.accepting && e.has_dormant;
                }
                return false;
            });
        }

        inline void serve_dormant_lease(scheduler::worker_context_impl& impl, worker_pool_storage& home, worker_pool_storage& borrower) noexcept {
            try {
                impl.join(borrower, true, true);
            } catch (...) {
                return_dormant_lease(home, borrower);
                return;
            }
            {
                stw_active_guard lease_guard(glob.stw, impl.local.stw);
                constexpr size_t lease_batch = 32;
                impl.run_batch_step(lease_batch);
            }
            impl.leave(true, true);
            return_dormant_lease(home, borrower);
        }

        inline bool dormant_service(scheduler::worker_context_impl& impl, worker_pool_storage& home, stw_active_guard& guard, bool* for_driver = nullptr) noexcept {
            guard.release();
            impl.leave(false, false);
            bool exit_thread = false;
            for (;;) {
                if (dormant_should_exit(home)) {
                    if (home.dormant_event.has_sleepers())
                        home.dormant_event.notify_all();
                    exit_thread = true;
                    break;
                }
                if (worker_pool_storage* borrower = take_dormant_lease(home)) {
                    if (home.threads.pending_leases() != 0 || dormant_home_wants(home) || dormant_needs_driver(home))
                        home.dormant_event.notify_one();
                    serve_dormant_lease(impl, home, *borrower);
                    continue;
                }
                if (dormant_home_wants(home)) {
                    if (home.threads.pending_leases() != 0 ||
                        static_cast<uint32_t>(home.threads.active()) + 1 < home.threads.target())
                        home.dormant_event.notify_one();
                    break;
                }
                if (dormant_needs_driver(home)) {
                    if (home.threads.pending_leases() != 0)
                        home.dormant_event.notify_one();
                    if (for_driver)
                        *for_driver = true;
                    break;
                }
                home.dormant_event.wait(
                    [&home] {
                        return dormant_should_exit(home) || dormant_home_wants(home) ||
                               home.threads.pending_leases() != 0 || dormant_needs_driver(home);
                    },
                    fast_task::time_point::max()
                );
                home.dormant_event.clear_pending();
            }
            if (exit_thread) {
                home.threads.unpark_and_detach_live();
                return true;
            }
            home.threads.unpark();
            try {
                impl.join(home, true, false);
            } catch (...) {
                home.threads.detach_live();
                return true;
            }
            guard.reacquire();
            return false;
        }

        size_t serve_pool(worker_pool_storage& pool, executors_local& loc, bool spawned) noexcept {
            stw_active_guard guard(glob.stw, loc.stw);

            struct serving_scope_guard {
                executors_local& loc;
                bool prev_io;
                bool prev_timers;
                explicit serving_scope_guard(executors_local& l) noexcept
                    : loc(l),
                      prev_io(io::worker_io::set_serving(&l, true)),
                      prev_timers(l.is_serving_timers) {
                    l.is_serving_timers = true;
                }
                ~serving_scope_guard() noexcept {
                    io::worker_io::flush_local_sq(&loc);
                    (void)io::worker_io::set_serving(&loc, prev_io);
                    loc.is_serving_timers = prev_timers;
                    if (!prev_timers)
                        migrate_local_timers(&loc, true);
                }
            } serving_guard(loc);

            const bool drv = pool.driver_enabled;
            const bool is_dyn = pool.is_dynamic;
            const bool has_bal = pool.has_balancer;
            const size_t batch_limit = (is_dyn && has_bal) ? 256 : SIZE_MAX;

            size_t total = 0;
            bool woke_for_driver = false;
            while (!glob.shutdown.executors_down.load(std::memory_order_acquire)) {
                if (pool.runtime.stop_requested.load(std::memory_order_acquire)) {
                    if (drv && loc.driver_polling_enabled && glob.driver.driver_needed())
                        glob.driver.handoff();
                    break;
                }
                if (pool.runtime.paused.load(std::memory_order_acquire)) {
                    woke_for_driver = false;
                    pause_service(pool, &loc, guard);
                    continue;
                }

                if (has_bal)
                    pool.ops.balancer.run(pool);

                if (is_dyn) {
                    if (!woke_for_driver && claim_dormant_slot(pool, spawned, &loc)) {
                        bool for_driver = false;
                        if (dormant_service(scheduler::worker_context_impl::of(*loc.host_context), pool, guard, &for_driver))
                            break;
                        if (!for_driver)
                            continue;
                        woke_for_driver = true;
                    } else {
                        woke_for_driver = false;
                    }
                }

                bool retire = false;
                const size_t done = pool.ops.worker.run_batch(pool, loc, batch_limit, &retire);
                total += done;
                if (retire) {
                    if (drv && loc.driver_polling_enabled && glob.driver.driver_needed())
                        glob.driver.handoff();
                    break;
                }
                if (done != 0)
                    continue;

                if (pool.runtime.stop_requested.load(std::memory_order_acquire)) {
                    if (drv && loc.driver_polling_enabled && glob.driver.driver_needed())
                        glob.driver.handoff();
                    break;
                }

                if (loc.local_timers && loc.local_timers->has_live()) {
                    if (poll_local_timers(loc))
                        continue;
                }

                if (io::worker_io::has_local_active_io(&loc)) {
                    const bool claim_driver = drv && loc.driver_polling_enabled && glob.driver.driver_needed();
                    io::worker_io::park_local_io(pool, &loc, guard, claim_driver);
                    continue;
                }
                io::worker_io::release_if_idle(&loc);

                if (drv) {
                    if (loc.driver_polling_enabled && !glob.driver.driver_needed() &&
                        glob.driver.claim_handoff.load(std::memory_order_relaxed)) {
                        glob.driver.claim_handoff.store(false, std::memory_order_seq_cst);
                    }
                    if (loc.driver_polling_enabled && glob.driver.driver_needed() && glob.driver.try_claim()) {
                        driver_context::lock_guard driver_guard(glob.driver, std::adopt_lock);

                        const uint32_t token = glob.driver.wake_token.load(std::memory_order_seq_cst);
                        const uint32_t work_epoch = pool.work_event.current_epoch();
                        const bool drain = glob.shutdown.requested.load(std::memory_order_acquire);
                        const bool timer_due = glob.driver.has_due_timers(drain);

                        if (pool.ops.queue.has_runnable_work(pool, &loc) || pool.work_event.current_epoch() != work_epoch) {
                            if (timer_due || io::io_reactor::has_ready_work())
                                glob.driver.poll(&loc);
                            driver_guard.unlock();
                            std::atomic_thread_fence(std::memory_order_seq_cst);
                            if (!pool.runtime.paused.load(std::memory_order_acquire) && glob.driver.driver_needed())
                                glob.driver.handoff();
                            continue;
                        }

                        if (timer_due || io::io_reactor::has_ready_work() || io::io_reactor::has_active_or_pending_io())
                            glob.driver.poll(&loc);

                        if (pool.ops.queue.has_runnable_work(pool, &loc) || pool.work_event.current_epoch() != work_epoch || !glob.driver.driver_needed()) {
                            driver_guard.unlock();
                            std::atomic_thread_fence(std::memory_order_seq_cst);
                            if (!pool.runtime.paused.load(std::memory_order_acquire) && glob.driver.driver_needed())
                                glob.driver.handoff();
                            continue;
                        }

                        guard.release();
                        glob.driver.park_until(&loc, fast_task::time_point::max(), token, work_epoch);
                        driver_guard.unlock();
                        std::atomic_thread_fence(std::memory_order_seq_cst);
                        guard.reacquire();
                        if (loc.local_timers && loc.local_timers->has_live())
                            (void)poll_local_timers(loc);
                        if (!pool.runtime.paused.load(std::memory_order_acquire) && glob.driver.driver_needed())
                            glob.driver.handoff();
                        continue;
                    }
                }

                fast_task::time_point local_dl = fast_task::time_point::max();
                if (loc.local_timers && loc.local_timers->has_live())
                    local_dl = loc.local_timers->next_deadline();

                guard.release();
                pool.ops.queue.wait_until(pool, &loc, local_dl);
                guard.reacquire();
                if (loc.local_timers && loc.local_timers->has_live())
                    (void)poll_local_timers(loc);
            }
            return total;
        }

        void post_hook_noop(worker_pool_storage&) noexcept {}
        void post_hook_ensure_only(worker_pool_storage& pool) noexcept { ensure_pool_worker(pool); }
        void post_hook_dynamic(worker_pool_storage& pool) noexcept {
            ensure_pool_worker(pool);
            try_borrow_dormant(pool);
        }

        template <scheduler::queue_policy Q, registry_kind R, scheduler::worker_balancer B>
        void storage_destroy(worker_pool_storage& base) noexcept {
            static_cast<pool_destroy_base<Q, R, B>&>(base).~pool_destroy_base<Q, R, B>();
        }

        void balance_noop_arm(worker_pool_storage&) noexcept {}
        void balance_noop_run(worker_pool_storage&) noexcept {}
        uint64_t balance_noop_samples(const worker_pool_storage&) noexcept { return 0; }

        template <scheduler::queue_policy Q, registry_kind R, scheduler::worker_balancer B>
        void balance_arm(worker_pool_storage& base) noexcept {
            static_cast<pool_destroy_base<Q, R, B>&>(base).balancer.arm(base);
        }

        template <scheduler::queue_policy Q, registry_kind R, scheduler::worker_balancer B>
        void balance_run(worker_pool_storage& base) noexcept {
            static_cast<pool_destroy_base<Q, R, B>&>(base).balancer.run(base);
        }

        template <scheduler::queue_policy Q, registry_kind R, scheduler::worker_balancer B>
        uint64_t balance_samples(const worker_pool_storage& base) noexcept {
            return static_cast<const pool_destroy_base<Q, R, B>&>(base).balancer.samples();
        }

        template <scheduler::queue_policy Q, registry_kind R, scheduler::worker_balancer B>
        worker_pool_storage* construct_layout(
            void* buffer,
            const scheduler::worker_pool_options& options,
            bool is_global,
            worker_scale scale,
            bool has_reg
        ) {
            using storage_t = pool_destroy_base<Q, R, B>;
            static_assert(sizeof(storage_t) <= worker_pool_storage_size, "worker pool storage exceeds worker_pool_storage_size");
            static_assert(alignof(storage_t) <= 64, "worker pool storage alignment must not exceed a cache line");

            auto* pool = ::new (buffer) storage_t();
            pool->is_global = is_global;
            pool->counters_enabled = options.enable_counters;
            pool->is_dynamic = (scale == worker_scale::dynamic);
            pool->idle_busy_spin = (options.idle == scheduler::idle_policy::busy_spin);
            pool->has_balancer = (B != scheduler::worker_balancer::none);
            pool->driver_enabled = is_global || options.allow_driver_polling;
            pool->has_registry = has_reg;
            pool->reg_kind = R;
            pool->queue_kind = Q;
            pool->scale_kind = scale;
            pool->queue_ptr = &pool->queue_data;
            if constexpr (R != registry_kind::global_slots)
                pool->registry_ptr = &pool->registry_data;
            else
                pool->registry_ptr = nullptr;

            worker_pool_ops ops{};
            if constexpr (Q == scheduler::queue_policy::work_stealing_lifo) {
                ops.queue.enqueue = &pool_ops_detail::ws_enqueue;
                ops.queue.requeue = &pool_ops_detail::ws_requeue;
                ops.queue.enqueue_cold = &pool_ops_detail::ws_enqueue_cold;
                ops.queue.dequeue_bulk = &pool_ops_detail::ws_dequeue_bulk;
                ops.queue.has_queued_work = &pool_ops_detail::ws_has_queued_work;
                ops.queue.has_runnable_work = &pool_ops_detail::ws_has_runnable_work;
                ops.queue.drain_all = &pool_ops_detail::ws_drain_all;
                ops.queue.drain_cold = &pool_ops_detail::ws_drain_cold;
                ops.queue.pending = &pool_ops_detail::ws_pending;
            } else {
                ops.queue.enqueue = &pool_ops_detail::pf_enqueue;
                ops.queue.requeue = &pool_ops_detail::pf_requeue;
                ops.queue.enqueue_cold = &pool_ops_detail::pf_enqueue_cold;
                ops.queue.dequeue_bulk = &pool_ops_detail::pf_dequeue_bulk;
                ops.queue.has_queued_work = &pool_ops_detail::pf_has_queued_work;
                ops.queue.has_runnable_work = &pool_ops_detail::pf_has_queued_work;
                ops.queue.drain_all = &pool_ops_detail::pf_drain_all;
                ops.queue.drain_cold = &pool_ops_detail::pf_drain_cold;
                ops.queue.pending = &pool_ops_detail::pf_pending;
            }
            ops.queue.wait_until = pool->idle_busy_spin ? &busy_spin_until_impl : &wait_until_impl;
            ops.queue.destroy = &storage_destroy<Q, R, B>;

            pool_ops_detail::init_executor_and_counter_ops(*pool, ops, options.max_workers);

            if constexpr (B == scheduler::worker_balancer::none) {
                ops.balancer.arm = &balance_noop_arm;
                ops.balancer.run = &balance_noop_run;
                ops.balancer.samples = &balance_noop_samples;
            } else {
                ops.balancer.arm = &balance_arm<Q, R, B>;
                ops.balancer.run = &balance_run<Q, R, B>;
                ops.balancer.samples = &balance_samples<Q, R, B>;
            }

            ops.wake.wake_work = &pool_ops_detail::wake_work;
            ops.wake.wake_work_all = &pool_ops_detail::wake_work_all;
            ops.worker.serve = &serve_pool;
            ops.worker.run_batch = options.enable_counters
                                       ? &run_batch_ops<Q, counter_mode::enabled>
                                       : &run_batch_ops<Q, counter_mode::disabled>;
            if (pool->is_dynamic)
                ops.post_hook = &post_hook_dynamic;
            else if (is_global)
                ops.post_hook = &post_hook_ensure_only;
            else
                ops.post_hook = &post_hook_noop;

            pool->ops = ops;
            return pool;
        }

        template <scheduler::queue_policy Q, registry_kind R>
        worker_pool_storage* dispatch_balancer(
            void* buffer,
            const scheduler::worker_pool_options& options,
            bool is_global,
            worker_scale scale,
            bool has_reg
        ) {
            const bool want_hc = (scale == worker_scale::dynamic) &&
                                 options.enable_counters &&
                                 (options.balancer == scheduler::worker_balancer::hill_climb);
            if (want_hc)
                return construct_layout<Q, R, scheduler::worker_balancer::hill_climb>(buffer, options, is_global, scale, has_reg);
            return construct_layout<Q, R, scheduler::worker_balancer::none>(buffer, options, is_global, scale, has_reg);
        }

        worker_pool_storage* make_pool_storage(void* buffer, const scheduler::worker_pool_options& options, bool is_global) {
            const worker_scale scale = options.fixed_workers
                                           ? (options.max_workers <= 1 ? worker_scale::single_fixed : worker_scale::multi_fixed)
                                           : worker_scale::dynamic;
            const bool has_reg = (options.queue == scheduler::queue_policy::work_stealing_lifo) &&
                                 (scale != worker_scale::single_fixed);
            const registry_kind reg = is_global
                                          ? registry_kind::global_slots
                                          : (has_reg ? registry_kind::local_reg : registry_kind::local_bank);

            if (options.queue == scheduler::queue_policy::priority_fifo) {
                switch (reg) {
                case registry_kind::global_slots:
                    return dispatch_balancer<scheduler::queue_policy::priority_fifo, registry_kind::global_slots>(buffer, options, is_global, scale, has_reg);
                case registry_kind::local_reg:
                case registry_kind::local_bank:
                    return dispatch_balancer<scheduler::queue_policy::priority_fifo, registry_kind::local_bank>(buffer, options, is_global, scale, has_reg);
                }
            } else {
                switch (reg) {
                case registry_kind::global_slots:
                    return dispatch_balancer<scheduler::queue_policy::work_stealing_lifo, registry_kind::global_slots>(buffer, options, is_global, scale, has_reg);
                case registry_kind::local_reg:
                    return dispatch_balancer<scheduler::queue_policy::work_stealing_lifo, registry_kind::local_reg>(buffer, options, is_global, scale, has_reg);
                case registry_kind::local_bank:
                    return dispatch_balancer<scheduler::queue_policy::work_stealing_lifo, registry_kind::local_bank>(buffer, options, is_global, scale, has_reg);
                }
            }
            return nullptr;
        }

        void validate_options(const scheduler::worker_pool_options& options) {
            if (options.queue != scheduler::queue_policy::work_stealing_lifo &&
                options.queue != scheduler::queue_policy::priority_fifo)
                throw std::invalid_argument("worker_pool: unknown queue policy");
            if (options.idle != scheduler::idle_policy::wait &&
                options.idle != scheduler::idle_policy::busy_spin)
                throw std::invalid_argument("worker_pool: unknown idle policy");
            if (options.affinity.mode != scheduler::pool_affinity_mode::mask &&
                options.affinity.mode != scheduler::pool_affinity_mode::round_robin)
                throw std::invalid_argument("worker_pool: unknown affinity mode");
            if (options.affinity.mode == scheduler::pool_affinity_mode::round_robin &&
                options.affinity.cpus.empty())
                throw std::invalid_argument("worker_pool: round_robin affinity requires at least one cpu");
            if (options.fixed_workers && options.balancer == scheduler::worker_balancer::hill_climb)
                throw std::invalid_argument("worker_pool: fixed_workers cannot be used with hill_climb balancer");
            if (options.fixed_workers && options.allow_dormant_sharing)
                throw std::invalid_argument("worker_pool: fixed_workers cannot be used with allow_dormant_sharing");
            if (!options.enable_counters && options.balancer == scheduler::worker_balancer::hill_climb)
                throw std::invalid_argument("worker_pool: hill_climb balancer requires enable_counters");
        }
    }

    void FT_API_LOCAL validate_pool_options(const scheduler::worker_pool_options& options) {
        validate_options(options);
    }

    FT_API_LOCAL worker_pool_storage* construct_pool_storage(void* buffer, const scheduler::worker_pool_options& options) {
        return make_pool_storage(buffer, options, false);
    }

    FT_API_LOCAL worker_pool_storage* construct_global_pool_storage(void* buffer, const scheduler::worker_pool_options& options) {
        return make_pool_storage(buffer, options, true);
    }
}
