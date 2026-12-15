// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <new>

#include <tasks/core/execution/context_impl.hpp>
#include <tasks/core/execution/executor_wake.hpp>
#include <tasks/core/execution/task_accounting.hpp>
#include <tasks/core/notify/pool_wake.hpp>
#include <tasks/core/pool/pool_lifecycle.hpp>
#include <tasks/core/runtime/debug_objects.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/util/cpu_topology.hpp>
#include <tasks/util/interrupt.hpp>
#include <tasks/io/io_reactor.hpp>

namespace fast_task::scheduler {

    worker_context_impl& worker_context_impl::of(worker_context& ctx) noexcept {
        static_assert(sizeof(worker_context_impl) <= 1024, "worker_context_impl must fit into worker_context");
        static_assert(alignof(worker_context_impl) <= 64, "worker_context_impl alignment must fit into worker_context");
        return *std::launder(reinterpret_cast<worker_context_impl*>(ctx.data));
    }

    namespace {
        bool runnable_or_shutting_down(const executors_local* loc, const worker_pool_storage* home) noexcept {
            return glob.shutdown.executors_down.load(std::memory_order_acquire) ||
                   glob.shutdown.requested.load(std::memory_order_acquire) ||
                   (home && (home->runtime.stop_requested.load(std::memory_order_acquire) || home->closing)) ||
                   has_runnable_work(home, loc);
        }

        void name_joined_worker(std::string& saved, const worker_pool_storage& pool) {
            saved = _get_name_thread_dbg(_thread_id());
            if (pool.is_global)
                _set_name_thread_dbg("fast_task worker");
            else
                _set_name_thread_dbg("pool " + std::to_string(pool.pool_index) + " worker");
        }

        struct FT_API_LOCAL host_waiter_guard {
            worker_pool_storage& pool;
            bool driver_capable;

            host_waiter_guard(worker_pool_storage& p, bool driver_capable_) noexcept
                : pool(p), driver_capable(driver_capable_) {
                pool.host_waiters.fetch_add(1, std::memory_order_seq_cst);
                if (driver_capable)
                    pool.driver_host_waiters.fetch_add(1, std::memory_order_seq_cst);
                else
                    pool.non_driver_host_waiters.fetch_add(1, std::memory_order_seq_cst);
            }

            ~host_waiter_guard() noexcept {
                if (driver_capable)
                    pool.driver_host_waiters.fetch_sub(1, std::memory_order_seq_cst);
                else
                    pool.non_driver_host_waiters.fetch_sub(1, std::memory_order_seq_cst);
                pool.host_waiters.fetch_sub(1, std::memory_order_relaxed);
            }

            host_waiter_guard(const host_waiter_guard&) = delete;
            host_waiter_guard& operator=(const host_waiter_guard&) = delete;
        };
    }

    void worker_context_impl::join(worker_pool_storage& target, bool is_spawned, bool count_live, bool consume_pending_spawn) {
        if (joined)
            throw std::logic_error("worker_context is already joined to a pool");
        if (get_loc() != nullptr)
            throw std::logic_error("Current thread already has a joined worker_context");
        if (!is_spawned && (target.closing || target.runtime.stop_requested.load(std::memory_order_acquire)))
            throw std::logic_error("Cannot join a worker pool that is stopping");

        local.owner_pool = &target;
        local.pool_index = target.pool_index;
        local.host_context = owner;
        local.llc_id = util::current_llc();
        local.counters_enabled = target.counters_enabled;
        local.driver_polling_enabled = local.options.allow_driver_polling && target.config.allow_driver_polling;
        local.registry_slot = target.ops.executors.claim(target, &local.local_tasks, local.llc_id);
        local.counter_slot = (local.registry_slot != UINT32_MAX) ? target.ops.executors.counter_slot(target, local.registry_slot) : nullptr;
        if (local.counter_slot) {
            local.local_exec_seq = unpack_exec_seq(local.counter_slot->exec_packed.load(std::memory_order_acquire));
            local.local_exec_delta = 0;
            local.local_in_run = 0;
            local.local_completed = 0;
            local.local_busy_seq = unpack_busy_seq(local.counter_slot->busy_packed.load(std::memory_order_acquire));
        }
        local.is_busy = false;
        local.self_suspended_no_tasks = false;
        local.self_suspended_no_tasks_epoch = 0;
        local.is_spawned = is_spawned;
        joined = true;
        spawned = is_spawned;

        const bool name = is_spawned ? !target.config.prevent_thread_naming
                                     : !local.options.prevent_thread_naming;
        if (name)
            name_joined_worker(saved_thread_name, target);

        if (consume_pending_spawn)
            target.threads.attach_spawned();
        else
            target.threads.attach(is_spawned, count_live);
        glob.stw.register_slot(local.stw);
        set_loc(&local);
        set_interruptTask();
    }

    void worker_context_impl::leave(bool count_live, bool count_active) noexcept {
        if (!joined)
            return;
        interrupt::uninstall_timer_handle_local();
        joined = false;
        const bool was_spawned = spawned;
        spawned = false;

        if (!saved_thread_name.empty()) {
            _set_name_thread_dbg(saved_thread_name);
            saved_thread_name.clear();
        }

        worker_pool_storage* home = local.owner_pool;
        if (!home) {
            glob.stw.unregister_slot(local.stw);
            if (get_loc() == &local)
                set_loc(nullptr);
            local.host_context = nullptr;
            return;
        }

        if (!local.local_tasks.empty()) {
            if (!pool_counters_enabled(*home) && !local.is_busy) {
                local.is_busy = true;
                if (local.counter_slot)
                    local.counter_slot->busy_packed.store(pack_busy(++local.local_busy_seq, true), std::memory_order_release);
                else
                    home->runtime.overflow_busy_packed.fetch_add(pack_overflow_busy(1, 1), std::memory_order_acq_rel);
                std::atomic_thread_fence(std::memory_order_seq_cst);
            }
            {
                fast_task::unique_lock guard(glob.no_tasks.guard);
                task_object* raw = nullptr;
                while (local.local_tasks.pop(raw))
                    home->ops.queue.requeue(*home, raw);
            }
        }
        clear_local_nonempty(&local, *home);

        if (local.counter_slot) {
            if (home->counters_enabled &&
                (local.local_exec_delta != 0 || local.local_in_run != 0 || local.local_completed != 0)) {
                fast_task::lock_guard fold_guard(home->runtime.counter_fold_lock);
                const uint64_t f = home->runtime.fold_seq.load(std::memory_order_relaxed);
                home->runtime.fold_seq.store(f + 1, std::memory_order_release);
                std::atomic_thread_fence(std::memory_order_seq_cst);

                if (local.local_completed != 0) {
                    home->runtime.retired_completed.fetch_add(local.local_completed, std::memory_order_release);
                    local.counter_slot->completed.store(0, std::memory_order_release);
                    local.local_completed = 0;
                }
                if (local.local_in_run > 0) {
                    home->runtime.retired_in_run.fetch_add(local.local_in_run, std::memory_order_release);
                    local.counter_slot->in_run_delta.store(0, std::memory_order_release);
                } else if (local.local_in_run < 0) {
                    local.counter_slot->in_run_delta.store(0, std::memory_order_release);
                    home->runtime.retired_in_run.fetch_add(local.local_in_run, std::memory_order_release);
                }
                local.local_in_run = 0;

                if (local.local_exec_delta > 0) {
                    home->runtime.retired_exec_delta.fetch_add(local.local_exec_delta, std::memory_order_release);
                    local.counter_slot->exec_packed.store(pack_exec(++local.local_exec_seq, 0), std::memory_order_release);
                } else if (local.local_exec_delta < 0) {
                    local.counter_slot->exec_packed.store(pack_exec(++local.local_exec_seq, 0), std::memory_order_release);
                    home->runtime.retired_exec_delta.fetch_add(local.local_exec_delta, std::memory_order_release);
                }
                local.local_exec_delta = 0;

                home->runtime.fold_seq.store(f + 2, std::memory_order_release);
            }
            if (local.is_busy) {
                local.is_busy = false;
                local.counter_slot->busy_packed.store(pack_busy(++local.local_busy_seq, false), std::memory_order_release);
            }
            local.counter_slot = nullptr;
        } else if (local.is_busy) {
            local.is_busy = false;
            home->runtime.overflow_busy_packed.fetch_add(pack_overflow_busy(1, -1), std::memory_order_acq_rel);
        }

        home->ops.executors.release(*home, local.registry_slot);
        local.registry_slot = UINT32_MAX;
        std::atomic_thread_fence(std::memory_order_seq_cst);

        notify_pool_idle_and_no_tasks(*home);
        wake_work_all(*home);
        home->threads.detach(was_spawned, count_live, count_active);
        if (was_spawned && count_active)
            ensure_driver_worker_on_scale_down(*home, false);
        else if (!was_spawned && local.driver_polling_enabled &&
                 glob.driver.driver_needed() &&
                 !glob.driver.driver_lock.is_locked())
            glob.driver.handoff();

        glob.stw.unregister_slot(local.stw);
        if (get_loc() == &local)
            set_loc(nullptr);
        local.owner_pool = nullptr;
        local.host_context = nullptr;
        local.reset();
        glob.shutdown.lifecycle_wait.bump();
    }

    bool worker_context_impl::shutting_down() const noexcept {
        if (joined) {
            if (const auto* home = local.owner_pool)
                if (home->runtime.stop_requested.load(std::memory_order_acquire) || home->closing)
                    return true;
        }
        return glob.shutdown.executors_down.load(std::memory_order_acquire) ||
               glob.shutdown.requested.load(std::memory_order_acquire);
    }

    namespace {
        inline size_t run_batch(executors_local* loc, size_t count, bool* retire_requested = nullptr) noexcept {
            if (!loc || !loc->owner_pool)
                return 0;
            return loc->owner_pool->ops.worker.run_batch(*loc->owner_pool, *loc, count, retire_requested);
        }
    }

    size_t worker_context_impl::run_batch_step(size_t count, bool* retire_requested) {
        return run_batch(&local, count, retire_requested);
    }

    size_t worker_context_impl::poll(size_t count) {
        if (!joined)
            throw std::logic_error("worker_context is not joined to a pool");
        if (count == 0)
            return 0;

        stw_active_guard guard(glob.stw, local.stw);
        check_stw();

        size_t done = run_batch(&local, count);

        if (done < count && local.driver_polling_enabled && glob.driver.driver_needed()) {
            if (glob.driver.try_claim()) {
                {
                    driver_context::lock_guard driver_guard(glob.driver, std::adopt_lock);
                    glob.driver.poll(&local);
                }
                std::atomic_thread_fence(std::memory_order_seq_cst);
                if (glob.driver.driver_needed())
                    glob.driver.handoff();
            }
            done += run_batch(&local, count - done);
        }
        return done;
    }

    size_t worker_context_impl::poll_drained() {
        if (!joined)
            throw std::logic_error("worker_context is not joined to a pool");

        stw_active_guard guard(glob.stw, local.stw);
        check_stw();

        bool retire = false;
        size_t total = run_batch(&local, SIZE_MAX, &retire);

        if (!retire && local.driver_polling_enabled && glob.driver.driver_needed() && glob.driver.try_claim()) {
            {
                driver_context::lock_guard driver_guard(glob.driver, std::adopt_lock);
                glob.driver.poll(&local);
            }
            std::atomic_thread_fence(std::memory_order_seq_cst);
            if (glob.driver.driver_needed())
                glob.driver.handoff();
            total += run_batch(&local, SIZE_MAX);
        }
        return total;
    }

    size_t worker_context_impl::poll_all() {
        if (!joined)
            throw std::logic_error("worker_context is not joined to a pool");

        struct FT_API_LOCAL serving_guard {
            serving_guard() noexcept {
                glob.stw.serving_contexts.fetch_add(1, std::memory_order_acq_rel);
            }

            ~serving_guard() noexcept {
                if (glob.stw.serving_contexts.fetch_sub(1, std::memory_order_acq_rel) == 1 ||
                    glob.shutdown.executors_down.load(std::memory_order_acquire))
                    glob.shutdown.lifecycle_wait.bump();
            }
        } serving;

        worker_pool_storage* home = local.owner_pool;
        if (!home)
            return 0;
        return home->ops.worker.serve(*home, local, spawned);
    }

    size_t worker_context_impl::poll_until(size_t count, fast_task::time_point time_point) {
        if (!joined)
            throw std::logic_error("worker_context is not joined to a pool");
        if (count == 0)
            return 0;

        stw_active_guard guard(glob.stw, local.stw);
        check_stw();

        worker_pool_storage* home = local.owner_pool;
        if (!home)
            return 0;

        scheduler_event& work_event = home->work_event;

        bool waited = false;
        size_t done = run_batch(&local, count);
        while (done < count && !shutting_down()) {
            if (fast_task::clock::now() >= time_point)
                break;

            if (local.driver_polling_enabled && glob.driver.driver_needed() && glob.driver.try_claim()) {
                bool parked_or_handoff = false;
                {
                    driver_context::lock_guard driver_guard(glob.driver, std::adopt_lock);
                    const uint32_t token = glob.driver.wake_token.load(std::memory_order_seq_cst);
                    const uint32_t work_epoch = work_event.current_epoch();
                    glob.driver.poll(&local);
                    const size_t more = run_batch(&local, count - done);
                    done += more;
                    if (done < count &&
                        more == 0 &&
                        !shutting_down() &&
                        fast_task::clock::now() < time_point &&
                        glob.driver.driver_needed() &&
                        !runnable_or_shutting_down(&local, home)) {
                        guard.release();
                        {
                            host_waiter_guard waiter_guard(*home, true);
                            waited = true;
                            glob.driver.park_until(&local, time_point, token, work_epoch);
                        }
                        driver_guard.unlock();
                        std::atomic_thread_fence(std::memory_order_seq_cst);
                        guard.reacquire();
                        if (glob.driver.driver_needed())
                            glob.driver.handoff();
                        done += run_batch(&local, count - done);
                        parked_or_handoff = true;
                    }
                }
                if (!parked_or_handoff) {
                    std::atomic_thread_fence(std::memory_order_seq_cst);
                    if (glob.driver.driver_needed())
                        glob.driver.handoff();
                }
                if (done >= count)
                    break;
                continue;
            }

            const uint64_t handoff_seq = glob.driver.handoff_epoch.load(std::memory_order_seq_cst);
            auto pred = [this, home, handoff_seq] {
                if (runnable_or_shutting_down(&local, home))
                    return true;
                if (local.driver_polling_enabled && glob.driver.driver_needed() &&
                    (!glob.driver.driver_lock.is_locked() ||
                     (glob.driver.handoff_epoch.load(std::memory_order_seq_cst) != handoff_seq && driver_claimable(&local)) ||
                     io::io_reactor::has_ready_work()))
                    return true;
                return false;
            };

            guard.release();
            {
                host_waiter_guard waiter_guard(*home, local.driver_polling_enabled);
                waited = true;
                work_event.wait(pred, time_point);
            }
            guard.reacquire();

            done += run_batch(&local, count - done);
        }
        if (waited && local.driver_polling_enabled &&
            glob.driver.driver_needed() &&
            !glob.driver.driver_lock.is_locked())
            glob.driver.handoff();
        return done;
    }

    bool worker_context_impl::next_until(fast_task::time_point time_point) {
        if (!joined)
            throw std::logic_error("worker_context is not joined to a pool");

        if (poll(1) == 1)
            return true;
        if (shutting_down())
            return false;

        stw_active_guard guard(glob.stw, local.stw);
        check_stw();

        worker_pool_storage* home = local.owner_pool;
        if (!home)
            return false;

        scheduler_event& work_event = home->work_event;

        bool waited = false;
        bool found = false;
        while (!shutting_down()) {
            if (fast_task::clock::now() >= time_point)
                break;

            if (local.driver_polling_enabled && glob.driver.driver_needed() && glob.driver.try_claim()) {
                bool parked_or_handoff = false;
                {
                    driver_context::lock_guard driver_guard(glob.driver, std::adopt_lock);
                    const uint32_t token = glob.driver.wake_token.load(std::memory_order_seq_cst);
                    const uint32_t work_epoch = work_event.current_epoch();
                    glob.driver.poll(&local);
                    if (run_batch(&local, 1) == 1) {
                        found = true;
                        driver_guard.unlock();
                        std::atomic_thread_fence(std::memory_order_seq_cst);
                        if (glob.driver.driver_needed())
                            glob.driver.handoff();
                        break;
                    }
                    if (!shutting_down() &&
                        fast_task::clock::now() < time_point &&
                        glob.driver.driver_needed() &&
                        !runnable_or_shutting_down(&local, home)) {
                        guard.release();
                        {
                            host_waiter_guard waiter_guard(*home, true);
                            waited = true;
                            glob.driver.park_until(&local, time_point, token, work_epoch);
                        }
                        driver_guard.unlock();
                        std::atomic_thread_fence(std::memory_order_seq_cst);
                        guard.reacquire();
                        if (glob.driver.driver_needed())
                            glob.driver.handoff();
                        if (run_batch(&local, 1) == 1) {
                            found = true;
                            break;
                        }
                        parked_or_handoff = true;
                    }
                }
                if (!parked_or_handoff) {
                    std::atomic_thread_fence(std::memory_order_seq_cst);
                    if (glob.driver.driver_needed())
                        glob.driver.handoff();
                }
                continue;
            }

            const uint64_t handoff_seq = glob.driver.handoff_epoch.load(std::memory_order_seq_cst);
            auto pred = [this, home, handoff_seq] {
                if (runnable_or_shutting_down(&local, home))
                    return true;
                if (local.driver_polling_enabled && glob.driver.driver_needed() &&
                    (!glob.driver.driver_lock.is_locked() ||
                     (glob.driver.handoff_epoch.load(std::memory_order_seq_cst) != handoff_seq && driver_claimable(&local)) ||
                     io::io_reactor::has_ready_work()))
                    return true;
                return false;
            };

            guard.release();
            {
                host_waiter_guard waiter_guard(*home, local.driver_polling_enabled);
                waited = true;
                work_event.wait(pred, time_point);
            }
            guard.reacquire();

            if (run_batch(&local, 1) == 1) {
                found = true;
                break;
            }
        }

        if (!found)
            found = (run_batch(&local, 1) == 1);
        if (waited && local.driver_polling_enabled &&
            glob.driver.driver_needed() &&
            !glob.driver.driver_lock.is_locked())
            glob.driver.handoff();
        return found;
    }

    worker_context::worker_context(worker_context_options options) {
        auto* impl = ::new (static_cast<void*>(data)) worker_context_impl();
        impl->owner = this;
        impl->local.options = options;
    }

    worker_context::~worker_context() {
        auto* impl = &worker_context_impl::of(*this);
        if (impl->joined)
            impl->leave(true, true);
        else if (get_loc() == &impl->local)
            set_loc(nullptr);
        impl->~worker_context_impl();
    }

    bool worker_context::is_joined() const noexcept {
        return worker_context_impl::of(const_cast<worker_context&>(*this)).joined;
    }

    bool worker_context::is_shut_down() const noexcept {
        return worker_context_impl::of(const_cast<worker_context&>(*this)).shutting_down();
    }

    size_t worker_context::poll(size_t count) {
        return worker_context_impl::of(*this).poll(count);
    }

    size_t worker_context::poll_drained() {
        return worker_context_impl::of(*this).poll_drained();
    }

    size_t worker_context::poll_all() {
        return worker_context_impl::of(*this).poll_all();
    }

    size_t worker_context::poll_until(fast_task::time_point time_point) {
        return worker_context_impl::of(*this).poll_until(SIZE_MAX, time_point);
    }

    size_t worker_context::poll_until(size_t count, fast_task::time_point time_point) {
        return worker_context_impl::of(*this).poll_until(count, time_point);
    }

    bool worker_context::next() {
        return worker_context_impl::of(*this).poll(1) == 1;
    }

    bool worker_context::next_until(fast_task::time_point time_point) {
        return worker_context_impl::of(*this).next_until(time_point);
    }
}
