// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <cstring>
#include <fast_task/native/thread.hpp>
#include <tasks/core/execution/executors_local.hpp>
#include <tasks/core/execution/executor_wake.hpp>
#include <tasks/core/execution/task_access.hpp>
#include <tasks/core/notify/driver.hpp>
#include <tasks/core/notify/io_deadline.hpp>
#include <tasks/core/notify/pool_wake.hpp>
#include <tasks/core/notify/timer_dispatch.hpp>
#include <tasks/core/pool/pool_lifecycle.hpp>
#include <tasks/core/pool/pool_table.hpp>
#include <tasks/core/pool/router.hpp>
#include <tasks/core/runtime/allocators.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/io/io_reactor.hpp>
#include <tasks/util/hashed_timing_wheel.hpp>
#include <tasks/util/local_timing_wheel.hpp>
#include <tasks/util/interrupt.hpp>
#include <tasks/util/light_stack.hpp>

namespace fast_task {

    // The dedicated timer thread is gone: driver_context::poll() performs the
    // exact same wheel collection from whichever worker is idle. Enabling the
    // controller is now just a flag flip plus a driver wake-up.
    void startTimeController() {
        if (glob.timing.enabled.load(std::memory_order_acquire))
            return;
        bool expected = false;
        if (glob.timing.enabled.compare_exchange_strong(expected, true, std::memory_order_acq_rel, std::memory_order_acquire))
            glob.driver.wake();
    }

    namespace {
        timer_node* alloc_pool_timer_node() {
            void* raw = alloc_pool_64();
            uint16_t saved_offset = 0;
            std::memcpy(&saved_offset, static_cast<const char*>(raw) + offsetof(timer_node, arena_offset_pages), sizeof(saved_offset));
            auto* n = ::new (raw) timer_node{};
            n->arena_offset_pages = saved_offset;
            return n;
        }

        void free_pool_timer_node(timer_node* n) noexcept {
            if (!n)
                return;
            const uint16_t saved_offset = n->arena_offset_pages;
            (void)cancel_timer_node(*n);
            void* raw = n;
            n->~timer_node();
            if (alloc_globals_alive.load(std::memory_order_acquire)) {
                std::memcpy(static_cast<char*>(raw) + offsetof(timer_node, arena_offset_pages), &saved_offset, sizeof(saved_offset));
                free_pool_64(raw);
            }
        }

        // Arm a pooled timer_node and publish it in td.active_timer_node with seq_cst
        // ordering against task::notify_cancel() / task_object::free().
        void arm_pooled_timer_on_task(task_object& td, fast_task::time_point t, bool is_cold) {
            const uint64_t tick = glob.timing.wheel.to_ticks(t);
            timer_node* n = alloc_pool_timer_node();
            timer_payload payload{
                &td,
                td.get_awake_check(),
                static_cast<uint8_t>(is_cold ? 1u : 0u)
            };
            (void)arm_timer_node(*n, tick, payload, false);
            td.control.fetch_or(task_object::ctrl_has_active_timer_bit, std::memory_order_seq_cst);
            if (auto* prev = static_cast<timer_node*>(td.active_timer_node.exchange(n, std::memory_order_seq_cst)))
                free_pool_timer_node(prev);
            if (td.get_cancellation_requested() || td.get_completed())
                cancel_and_free_task_timer(td);
        }
    }

    bool arm_timer_node_no_notify(timer_node& node, uint64_t tick, const timer_payload& payload, bool replacing, bool* armed_local) noexcept {
        if (replacing)
            (void)cancel_timer_node(node);
        executors_local* loc = get_loc();
        if (loc && loc->is_serving_timers) {
            if (!loc->local_timers)
                loc->local_timers = glob.timing.locals.acquire(glob.timing.wheel.epoch());
            if (loc->local_timers && loc->local_timers->try_arm(node, tick, payload)) {
                if (armed_local)
                    *armed_local = true;
                return true;
            }
        }
        if (armed_local)
            *armed_local = false;
        return glob.timing.wheel.arm(node, tick, payload);
    }

    bool arm_timer_node(timer_node& node, uint64_t tick, const timer_payload& payload, bool replacing) noexcept {
        bool armed_local = false;
        if (!arm_timer_node_no_notify(node, tick, payload, replacing, &armed_local))
            return false;
        if (armed_local)
            std::atomic_thread_fence(std::memory_order_seq_cst);
        if (!armed_local || glob.driver.parked.load(std::memory_order_acquire))
            notify_driver_of_timer(tick);
        return true;
    }

    bool arm_inline_task_timer(const task& t, enter_state& timer_state, fast_task::time_point tp, uint64_t& out_tick) noexcept {
        if (tp == fast_task::time_point::max())
            return false;
        startTimeController();
        auto& td = get_data(t);
        const bool is_cold = !can_be_scheduled_task_to_hot();
        const uint64_t tick = glob.timing.wheel.to_ticks(tp);
        timer_node* n = timer_state.use<timer_node>();
        timer_payload payload{
            &td,
            td.get_awake_check(),
            static_cast<uint8_t>(is_cold ? 1u : 0u)
        };
        if (!arm_timer_node_no_notify(*n, tick, payload, true))
            return false;
        out_tick = tick;
        return true;
    }

    namespace {
        struct FT_API_LOCAL local_timing_transition_guard {
            std::atomic<size_t>& count;
            explicit local_timing_transition_guard(std::atomic<size_t>& c) noexcept : count(c) {
                count.fetch_add(1, std::memory_order_acq_rel);
                std::atomic_thread_fence(std::memory_order_seq_cst);
            }
            ~local_timing_transition_guard() noexcept {
                if (count.fetch_sub(1, std::memory_order_acq_rel) == 1) {
                    std::atomic_thread_fence(std::memory_order_seq_cst);
                    if (all_timing_wheels_empty() &&
                        !io::io_reactor::has_active_or_pending_io() &&
                        !io::io_reactor::has_active_callbacks()) {
                        notify_quiescence_waiters(true, true);
                    }
                }
            }
        };
    }

    void migrate_local_timers(executors_local* loc, bool release_wheel) noexcept {
        if (!loc)
            return;
        local_timing_wheel* w = loc->local_timers;
        if (!w)
            return;
        uint64_t earliest_tick = UINT64_MAX;
        {
            local_timing_transition_guard guard(glob.timing.locals.migrating_count);
            if (timer_node* head = w->detach_all_for_migration(earliest_tick)) {
                glob.timing.wheel.adopt_migrated_batch(head);
                if (earliest_tick != UINT64_MAX)
                    notify_driver_of_timer(earliest_tick);
            }
        }
        if (release_wheel) {
            loc->local_timers = nullptr;
            glob.timing.locals.release(w);
        }
    }

    bool poll_local_timers(executors_local& loc) noexcept {
        local_timing_wheel* w = loc.local_timers;
        if (!w || !w->has_live())
            return false;
        const auto now = fast_task::clock::now();
        const uint64_t now_ticks = w->to_ticks(now);
        if (!w->maybe_due(now_ticks))
            return false;
        timer_fire_dispatcher dispatcher;
        {
            local_timing_transition_guard guard(glob.timing.locals.migrating_count);
            try {
                (void)w->collect_expired(now, dispatcher.collector());
                dispatcher.flush();
            } catch (...) {
            }
        }
        return dispatcher.flushed_any;
    }

    bool all_timing_wheels_empty() noexcept {
        return glob.timing.wheel.empty() && glob.timing.locals.empty();
    }

    void cancel_and_free_task_timer(task_object& td) noexcept {
        if ((td.control.load(std::memory_order_acquire) & task_object::ctrl_has_active_timer_bit) == 0)
            return;
        if (auto* n = static_cast<timer_node*>(td.active_timer_node.exchange(nullptr, std::memory_order_seq_cst)))
            free_pool_timer_node(n);
    }

    void makeTimeWait_extern(task _task, fast_task::time_point time_point) {
        arm_scheduled_task_timer(_task, time_point, !can_be_scheduled_task_to_hot());
    }

    void arm_scheduled_task_timer(const task& _task, fast_task::time_point time_point, bool is_cold) {
        auto& td = get_data(_task);
        td.reset_wait_flags();
        if (time_point == fast_task::time_point::max())
            return;
        startTimeController();

        arm_pooled_timer_on_task(td, time_point, is_cold);
    }

    void makeTimeWait(fast_task::time_point t, timer_node* caller_node) {
        auto loc = get_loc();
        auto& td = get_data(loc->curr_task);
        td.reset_wait_flags();
        if (t == fast_task::time_point::max())
            return;
        startTimeController();

        const bool is_cold = !can_be_scheduled_task_to_hot();
        if (caller_node != nullptr) {
            const uint64_t tick = glob.timing.wheel.to_ticks(t);
            timer_payload payload{
                &td,
                td.get_awake_check(),
                static_cast<uint8_t>(is_cold ? 1u : 0u)
            };
            (void)arm_timer_node(*caller_node, tick, payload, true);
        } else {
            arm_pooled_timer_on_task(td, t, is_cold);
        }
    }

    void resetTimeWait() {
        auto loc = get_loc();
        if (loc && loc->curr_task)
            get_data(loc->curr_task).reset_wait_flags();
    }

    static_assert(sizeof(io_deadline_node) <= exec_128_allocator::block_size - sizeof(uint16_t),
                  "io_deadline_node must fit in exec_128_allocator");

    void io_deadline_node::release_ref(io_deadline_node* d) noexcept {
        if (d && d->refs.fetch_sub(1, std::memory_order_acq_rel) == 1)
            pool_delete_small(d);
    }

    void io_deadline_node::on_fire(void* raw) noexcept {
        static thread_local char tl_marker;
        auto* d = static_cast<io_deadline_node*>(raw);
        d->firing_tid.store(static_cast<unsigned long>(reinterpret_cast<uintptr_t>(&tl_marker)), std::memory_order_release);
        d->phase.store(1, std::memory_order_seq_cst);
        if (void* t = d->target.load(std::memory_order_acquire)) {
            d->timed_out.store(true, std::memory_order_release);
            if (d->cancel_fn)
                d->cancel_fn(t);
        }
        d->phase.store(0, std::memory_order_release);
        d->firing_tid.store(0, std::memory_order_release);
        release_ref(d);
    }

    io_deadline_node* io_deadline_node::arm_at(fast_task::time_point tp, void* target_ptr, void (*cancel_cb)(void*) noexcept) noexcept {
        if (tp == fast_task::time_point::max() || !target_ptr || !cancel_cb)
            return nullptr;
        if (fast_task::clock::now() >= tp) {
            cancel_cb(target_ptr);
            return already_expired_sentinel();
        }
        io_deadline_node* d = nullptr;
        try {
            d = pool_new_small<io_deadline_node>();
        } catch (...) {
            return nullptr;
        }
        d->target.store(target_ptr, std::memory_order_relaxed);
        d->cancel_fn = cancel_cb;
        startTimeController();
        const uint64_t tick = glob.timing.wheel.to_ticks(tp);
        const timer_payload payload = timer_payload::make_callback(&on_fire, d);
        if (!arm_timer_node(d->node, tick, payload, false)) {
            pool_delete_small(d);
            return nullptr;
        }
        return d;
    }

    io_deadline_node* io_deadline_node::arm(uint32_t timeout_ms, void* target_ptr, void (*cancel_cb)(void*) noexcept) noexcept {
        if (timeout_ms == 0 || !target_ptr || !cancel_cb)
            return nullptr;
        return arm_at(fast_task::clock::now() + std::chrono::milliseconds(timeout_ms), target_ptr, cancel_cb);
    }

    bool io_deadline_node::disarm(io_deadline_node*& slot) noexcept {
        io_deadline_node* d = slot;
        if (!d)
            return false;
        slot = nullptr;
        if (d == already_expired_sentinel())
            return true;
        d->target.store(nullptr, std::memory_order_seq_cst);
        static thread_local char tl_marker;
        const unsigned long self_tid = static_cast<unsigned long>(reinterpret_cast<uintptr_t>(&tl_marker));
        while (d->phase.load(std::memory_order_acquire) != 0) {
            if (d->firing_tid.load(std::memory_order_acquire) == self_tid)
                break;
            std::this_thread::yield();
        }
        const bool fired = d->timed_out.load(std::memory_order_acquire);
        const auto res = cancel_timer_node(d->node);
        if (res == remove_result::removed)
            release_ref(d);
        release_ref(d);
        return fired;
    }

    void timer_fire_dispatcher::flush_wake_ups() {
        for (size_t i = 0; i < wake_count; ++i)
            transfer_task(std::move(wake_ups[i]));
        wake_count = 0;
    }

    void timer_fire_dispatcher::flush_cancel_wakes() {
        for (size_t i = 0; i < cancel_count; ++i) {
            task t = std::move(cancel_wakes[i]);
            if (t)
                t.notify_cancel();
        }
        cancel_count = 0;
    }

    void timer_fire_dispatcher::flush_cold() {
        if (!cold_count)
            return;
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

    void timer_fire_dispatcher::handle(timer_fire&& tmng) {
        if (tmng.get_is_callback()) {
            flushed_any = true;
            if (tmng.cb_fn)
                tmng.cb_fn(tmng.cb_ctx);
            return;
        }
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
                if ((cur & static_cast<uint64_t>(task_object::state_f::awaked)) != 0)
                    return;
                const uint64_t next = cur | static_cast<uint64_t>(task_object::state_f::time_end);
                if (data.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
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
    }

    void timer_fire_dispatcher::flush() {
        flush_wake_ups();
        flush_cold();
        flush_cancel_wakes();
    }
} // namespace fast_task
