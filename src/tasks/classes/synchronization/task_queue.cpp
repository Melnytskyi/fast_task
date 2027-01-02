// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <algorithm>
#include <list>

#include <fast_task/futex.hpp>
#include <tasks/core/task_object.hpp>
#include <fast_task/task.hpp>
#include <tasks/core/execution/executors_local.hpp>
#include <tasks/core/execution/task_access.hpp>
#include <tasks/core/execution/task_accounting.hpp>
#include <tasks/core/pool/router.hpp>
#include <tasks/core/runtime/debug_objects.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/util/cpu_relax.hpp>

namespace fast_task {
    struct FT_API_LOCAL queue_handle {
        std::list<task> tasks;
        condition_variable end_of_queue;
        fast_task::mutex no_race;
        std::atomic_uint8_t wait_futex{0};
        queue* tq = nullptr;
        size_t now_at_execution = 0;
        size_t at_execution_max = 0;
        bool destructed = false;
        bool is_running = false;
    };

    void __TaskQueue_add_task_leave(queue_handle* tqh);

    namespace {
        class redefine_start_queue : public to_start_override {
        public:
            queue_handle* tqh;
            bool started = false;

            redefine_start_queue(queue_handle* tqh) : tqh(tqh) {}

            virtual bool callback(task_object* cb) override {
                auto* handle = tqh;
                bool was_started = started;
                tqh = nullptr;
                cb->on_start_override.store(nullptr, std::memory_order_release);
                auto* on_start = cb->vtable->on_start;
                void* user_data = cb->user_data();
                pool_delete_small(this);
                try {
                    on_start(user_data);
                } catch (...) {
                    if (handle && was_started)
                        __TaskQueue_add_task_leave(handle);
                    throw;
                }
                if (handle && was_started)
                    __TaskQueue_add_task_leave(handle);
                return true;
            }

            virtual void on_destruct(to_start_override* self) override {
                auto* me = static_cast<redefine_start_queue*>(self);
                auto* handle = me->tqh;
                bool was_started = me->started;
                me->tqh = nullptr;
                pool_delete_small(me);
                if (handle && was_started)
                    __TaskQueue_add_task_leave(handle);
            }

            virtual void mark_started() noexcept override {
                started = true;
            }

            virtual ~redefine_start_queue() = default;
        };

        void rollback_queue_override(task_object& td, to_start_override* ov) noexcept {
            to_start_override* expected_ov = ov;
            if (td.on_start_override.compare_exchange_strong(
                    expected_ov, nullptr, std::memory_order_acq_rel, std::memory_order_acquire)) {
                pool_delete_small(static_cast<redefine_start_queue*>(ov));
            }
            // Otherwise either on_destruct already deleted the chain (expected_ov == nullptr)
            // or an outer override owns ov and will release it cleanly.
        }

        futex::check_result queue_wait_check_callback(void* addr, void*) noexcept {
            return reinterpret_cast<std::atomic_uint8_t*>(addr)->load(std::memory_order_acquire) == 0
                       ? futex::check_result::ready
                       : futex::check_result::park;
        }
        void drain_ready_tasks_locked(queue_handle* handle, std::list<task>& to_dispatch, std::list<task>& to_cancel) {
            if (!handle->destructed && handle->is_running && !handle->tasks.empty()) {
                while (handle->now_at_execution < handle->at_execution_max && !handle->tasks.empty()) {
                    auto& front_task = handle->tasks.front();
                    auto& td = get_data(front_task);
                    uint64_t ctrl = td.control.load(std::memory_order_acquire);
                    bool claimed_mig = false;
                    unsigned mig_spins = 0;
                    for (;;) {
                        const auto st = task_object::extract_status(ctrl);
                        if (st == task_object::status_e::ended ||
                            st == task_object::status_e::cancelling ||
                            (ctrl & static_cast<uint64_t>(task_object::state_f::cancellation_requested)) != 0) {
                            break;
                        }
                        if ((ctrl & task_object::ctrl_pool_migrating_bit) != 0) {
                            spin_backoff(mig_spins);
                            ctrl = td.control.load(std::memory_order_acquire);
                            continue;
                        }
                        if (td.control.compare_exchange_weak(
                                ctrl,
                                ctrl | task_object::ctrl_pool_migrating_bit,
                                std::memory_order_acq_rel,
                                std::memory_order_acquire
                            )) {
                            claimed_mig = true;
                            break;
                        }
                    }
                    if (!claimed_mig) {
                        if (auto* raw = td.on_start_override.exchange(nullptr, std::memory_order_acq_rel))
                            raw->on_destruct(raw);
                        to_cancel.splice(to_cancel.end(), handle->tasks, handle->tasks.begin());
                        continue;
                    }
                    if (auto* ov = td.on_start_override.load(std::memory_order_acquire))
                        ov->mark_started();
                    handle->now_at_execution++;
                    to_dispatch.splice(to_dispatch.end(), handle->tasks, handle->tasks.begin());
                    td.control.fetch_and(~task_object::ctrl_pool_migrating_bit, std::memory_order_release);
                }
            }
            if (handle->now_at_execution == 0 && (handle->tasks.empty() || handle->destructed)) {
                handle->wait_futex.store(0, std::memory_order_release);
                handle->end_of_queue.notify_all();
                futex::wake_on_address(&handle->wait_futex, SIZE_MAX);
            }
        }

        void finalize_or_route_cancelled(task&& t) {
            auto& td = get_data(t);
            td.set_cancellation_requested(true);
            if (task_try_end_cancelled_unstarted(td))
                return;
            uint64_t cur = td.control.load(std::memory_order_acquire);
            for (;;) {
                const auto st = task_object::extract_status(cur);
                if (st == task_object::status_e::ended ||
                    st == task_object::status_e::cancelling ||
                    st == task_object::status_e::released ||
                    st == task_object::status_e::running)
                    return;
                const uint64_t wake_flags = static_cast<uint64_t>(task_object::state_f::cancellation_requested) |
                                            static_cast<uint64_t>(task_object::state_f::time_end) |
                                            static_cast<uint64_t>(task_object::state_f::awaked);
                const uint64_t next = (st == task_object::status_e::suspended)
                                          ? (cur | wake_flags)
                                          : (cur | static_cast<uint64_t>(task_object::state_f::cancellation_requested));
                if (td.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                    if (st == task_object::status_e::suspended || st == task_object::status_e::scheduled)
                        route_task(std::move(t), true);
                    return;
                }
            }
        }

        void finish_drained_tasks(std::list<task>& to_dispatch, std::list<task>& to_cancel) {
            for (auto& t : to_cancel)
                finalize_or_route_cancelled(std::move(t));
            to_cancel.clear();
            for (auto& t : to_dispatch)
                route_task(std::move(t), true);
            to_dispatch.clear();
        }
    }

    queue::queue(size_t at_execution_max) {
        FT_DEBUG_ONLY(register_object(this));
        handle = new queue_handle{.tasks{}, .end_of_queue{}, .no_race{}, .wait_futex{0}, .tq = this, .at_execution_max = at_execution_max};
    }

    void __TaskQueue_add_task_leave(queue_handle* tqh) {
        auto* loc = get_loc();
        const bool cannot_park = loc && loc->is_task_thread && loc->curr_task &&
            get_data(loc->curr_task).get_execution_mode() != task_object::execution_mode::stackfull;
        if (cannot_park) {
            unsigned spins = 0;
            while (!tqh->no_race.try_lock())
                spin_backoff(spins);
        } else {
            tqh->no_race.lock();
        }

        std::list<task> to_dispatch;
        std::list<task> to_cancel;
        {
            struct FT_API_LOCAL unlock_guard {
                fast_task::mutex& m;

                ~unlock_guard() {
                    m.unlock();
                }
            } lock{tqh->no_race};
            tqh->now_at_execution--;
            drain_ready_tasks_locked(tqh, to_dispatch, to_cancel);
        }
        finish_drained_tasks(to_dispatch, to_cancel);
    }

    redefine_start_queue* redefine_start_function(task& task, queue_handle* tqh) {
        auto& td = get_data(task);
        if (!td.vtable || !td.vtable->on_start)
            throw std::logic_error("queue::add requires the on_start variable to be set");
        auto* ov = pool_new_small<redefine_start_queue>(tqh);
        to_start_override* expected_ov = nullptr;
        if (!td.on_start_override.compare_exchange_strong(expected_ov, ov, std::memory_order_acq_rel, std::memory_order_acquire)) {
            pool_delete_small(ov);
            throw std::logic_error("queue::add requires the on_start_override variable to be unset");
        }
        return ov;
    }

    void queue::add(task&& queueing_task) {
        if (!queueing_task)
            throw std::logic_error("queue::add requires a valid task");
        std::list<task> staging;
        staging.emplace_back(nullptr);

        auto& td = get_data(queueing_task);
        redefine_start_queue* ov = nullptr;
        struct FT_API_LOCAL migrating_guard {
            task_object& td;
            bool active = false;

            void release() noexcept {
                if (active) {
                    active = false;
                    td.control.fetch_and(~task_object::ctrl_pool_migrating_bit, std::memory_order_release);
                }
            }

            ~migrating_guard() {
                release();
            }
        } mig_guard{td};

        {
            uint64_t cur = td.control.load(std::memory_order_acquire);
            unsigned mig_spins = 0;
            for (;;) {
                const auto st = task_object::extract_status(cur);
                if (st == task_object::status_e::running ||
                    st == task_object::status_e::ended ||
                    st == task_object::status_e::cancelling)
                    throw std::runtime_error("Task is running or completed and cannot be added");
                if (st == task_object::status_e::scheduled)
                    throw std::runtime_error("Task is already in the scheduler queue");
                if ((cur & static_cast<uint64_t>(task_object::state_f::has_started)) != 0 ||
                    st != task_object::status_e::created)
                    throw std::runtime_error("Task has already started and cannot be added to queue");
                if ((cur & task_object::ctrl_pool_migrating_bit) != 0) {
                    spin_backoff(mig_spins);
                    cur = td.control.load(std::memory_order_acquire);
                    continue;
                }
                if (td.control.compare_exchange_weak(cur, cur | task_object::ctrl_pool_migrating_bit, std::memory_order_acq_rel, std::memory_order_acquire)) {
                    mig_guard.active = true;
                    break;
                }
            }
            if (!td.vtable || !td.vtable->on_start)
                throw std::logic_error("queue::add requires the on_start callback to be set");

            ov = redefine_start_function(queueing_task, handle);
        }

        bool dispatch_now = false;
        bool was_cancelled = false;
        {
            fast_task::lock_guard lock(handle->no_race);
            bool was_created = false;
            const auto sched_state = task_schedule_for_wait(td, was_created, /*abort_on_cancelled=*/true, /*caller_holds_migrating=*/true);
            if (sched_state == task_schedule_state::running_or_ended) {
                rollback_queue_override(td, ov);
                throw std::runtime_error("Task is running or completed and cannot be added");
            }
            if (sched_state == task_schedule_state::already_scheduled) {
                rollback_queue_override(td, ov);
                throw std::runtime_error("Task is already in the scheduler queue");
            }
            if (sched_state == task_schedule_state::cancelled) {
                rollback_queue_override(td, ov);
                was_cancelled = true;
            } else {
                handle->wait_futex.store(1, std::memory_order_release);
                if (handle->is_running && handle->now_at_execution < handle->at_execution_max) {
                    ov->started = true;
                    handle->now_at_execution++;
                    dispatch_now = true;
                } else {
                    staging.front() = std::move(queueing_task);
                    handle->tasks.splice(handle->tasks.end(), staging);
                }
            }
        }
        mig_guard.release();

        if (was_cancelled) {
            task_finalize_cancelled_unstarted(td);
            return;
        }
        if (dispatch_now) {
            try {
                route_task(std::move(queueing_task), true);
            } catch (...) {
                __TaskQueue_add_task_leave(handle);
                throw;
            }
        }
    }

    void queue::add(task& queueing_task) {
        add(task(queueing_task));
    }

    void queue::enable() {
        std::list<task> to_dispatch;
        std::list<task> to_cancel;
        {
            fast_task::lock_guard lock(handle->no_race);
            handle->is_running = true;
            drain_ready_tasks_locked(handle, to_dispatch, to_cancel);
        }
        finish_drained_tasks(to_dispatch, to_cancel);
    }

    void queue::disable() {
        fast_task::lock_guard lock(handle->no_race);
        handle->is_running = false;
    }

    bool queue::in_queue(const task& task) {
        if (!task)
            return false;
        {
            const uint64_t cur = get_data(task).control.load(std::memory_order_acquire);
            const auto st = task_object::extract_status(cur);
            if (st == task_object::status_e::running ||
                st == task_object::status_e::ended ||
                st == task_object::status_e::cancelling)
                return false;
        }
        fast_task::lock_guard lock(handle->no_race);
        return std::find(handle->tasks.begin(), handle->tasks.end(), task) != handle->tasks.end();
    }

    void queue::set_max_at_execution(size_t val) {
        std::list<task> to_dispatch;
        std::list<task> to_cancel;
        {
            fast_task::lock_guard lock(handle->no_race);
            handle->at_execution_max = val;
            if (handle->is_running)
                drain_ready_tasks_locked(handle, to_dispatch, to_cancel);
        }
        finish_drained_tasks(to_dispatch, to_cancel);
    }

    size_t queue::get_max_at_execution() {
        fast_task::lock_guard lock(handle->no_race);
        return handle->at_execution_max;
    }

    void queue::wait() {
        fast_task::unique_lock lock(handle->no_race);
        while (handle->now_at_execution != 0 || !handle->tasks.empty())
            handle->end_of_queue.wait(lock);
    }

    bool queue::wait_until(fast_task::time_point time_point) {
        fast_task::unique_lock lock(handle->no_race);
        while (handle->now_at_execution != 0 || !handle->tasks.empty()) {
            if (!handle->end_of_queue.wait_until(lock, time_point))
                return handle->now_at_execution == 0 && handle->tasks.empty();
        }
        return true;
    }

    queue::~queue() {
        FT_DEBUG_ONLY(unregister_object(this));
        if (handle) {
            std::list<task> unstarted;
            {
                fast_task::unique_lock lock(handle->no_race);
                handle->is_running = false;
                handle->destructed = true;
                unstarted.swap(handle->tasks);
                for (auto& t : unstarted) {
                    auto& td = get_data(t);
                    if (auto* raw = td.on_start_override.exchange(nullptr, std::memory_order_acq_rel))
                        raw->on_destruct(raw);
                }
                while (handle->now_at_execution != 0)
                    handle->end_of_queue.wait(lock);
                handle->wait_futex.store(0, std::memory_order_release);
                handle->end_of_queue.notify_all();
                futex::wake_on_address(&handle->wait_futex, SIZE_MAX);
            }
            for (auto& t : unstarted)
                finalize_or_route_cancelled(std::move(t));
            unstarted.clear();
            delete handle;
            handle = nullptr;
        }
    }

    bool queue::enter_wait(const task& task, enter_state& st) {
        {
            fast_task::lock_guard lock(handle->no_race);
            if (handle->now_at_execution == 0 && handle->tasks.empty())
                return true;
        }
        return futex::enter_wait_on_address(task, &handle->wait_futex, &queue_wait_check_callback, st) != futex::enter_result::parked;
    }

    bool queue::enter_wait_until(const task& task, enter_state& st, enter_state& timer_state, fast_task::time_point time_point) {
        {
            fast_task::lock_guard lock(handle->no_race);
            if (handle->now_at_execution == 0 && handle->tasks.empty()) {
                get_data(task).mark_wait_ready();
                return true;
            }
        }
        return futex::enter_wait_on_address_until(task, &handle->wait_futex, &queue_wait_check_callback, st, timer_state, time_point) != futex::enter_result::parked;
    }
}
