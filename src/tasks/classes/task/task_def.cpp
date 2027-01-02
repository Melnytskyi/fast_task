// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <fast_task/futex.hpp>
#include <tasks/core/task_object.hpp>
#include <fast_task/task.hpp>
#include <tasks/core/execution/task_access.hpp>
#include <tasks/core/execution/task_accounting.hpp>
#include <tasks/core/execution/worker.hpp>
#include <tasks/core/pool/pool.hpp>
#include <tasks/core/pool/pool_table.hpp>
#include <tasks/core/pool/router.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/core/runtime/thread_identity.hpp>
#include <tasks/util/cpu_relax.hpp>

namespace fast_task {
    namespace {
        void manual_noop_start(void*) {}

        constexpr task_vtable manual_wait_vtable{
            nullptr,
            nullptr,
            &manual_noop_start,
            nullptr,
            false
        };

        bool task_needs_global_worker(const task_object& obj) noexcept {
            if (obj.vtable == &manual_wait_vtable)
                return false;
            if (obj.is_ended())
                return false;
            if (!obj.get_pool_assigned())
                return true;
            const uint32_t slot = obj.get_pool_slot();
            if (task_object::slot_index(slot) == global_pool_index)
                return true;
            auto pool = acquire_pool_ref_slot(slot);
            if (!pool || pool->closing.load(std::memory_order_acquire))
                return true;
            if ((!pool->config.allow_driver_polling || pool->threads.active() == 0) && glob.driver.driver_needed())
                return true;
            return false;
        }
    }

    std::atomic<bool> task::enable_task_naming{false};

    void task::init_pointer(void* heap_state, const task_vtable* vtable, bool is_restartable, bool is_on_scheduler) {
        uint64_t ctrl = task_object::with_status(0, task_object::status_e::created);
        if (is_restartable)
            ctrl |= static_cast<uint64_t>(task_object::state_f::is_restartable);
        if (is_on_scheduler)
            ctrl |= static_cast<uint64_t>(task_object::state_f::is_on_scheduler);
        obj = task_object::alloc_init(vtable, ctrl);
        *reinterpret_cast<void**>(obj->sbo_buffer) = heap_state;
    }

    void* task::init_inplace(const task_vtable* vtable, bool is_restartable, bool is_on_scheduler) {
        uint64_t ctrl = task_object::with_status(0, task_object::status_e::created) |
                        static_cast<uint64_t>(task_object::state_f::is_sbo);
        if (is_restartable)
            ctrl |= static_cast<uint64_t>(task_object::state_f::is_restartable);
        if (is_on_scheduler)
            ctrl |= static_cast<uint64_t>(task_object::state_f::is_on_scheduler);
        obj = task_object::alloc_init(vtable, ctrl);
        return obj->sbo_buffer;
    }

    void* task::user_data() const noexcept {
        return obj ? obj->user_data() : nullptr;
    }

    void task::end_of_life_notify() const {
        if (obj)
            obj->end_of_life_notify();
    }

    task::task(void* data, const task_vtable* vtable, bool is_restartable, bool is_on_scheduler) {
        init_pointer(data, vtable, is_restartable, is_on_scheduler);
    }

    task::task() noexcept {
        obj = nullptr;
    }

    task::task(std::nullptr_t) noexcept {
        obj = nullptr;
    }

    task::task(task&& mov) noexcept
        : obj(mov.obj) {
        mov.obj = nullptr;
    }

    task::task(const task& copy) noexcept : obj(task_object::use(copy.obj)) {
    }

    task::~task() {
        if (obj)
            task_object::free(obj);
    }

    task& task::operator=(task&& mov) noexcept {
        if (this != &mov) {
            if (obj)
                task_object::free(obj);
            obj = mov.obj;
            mov.obj = nullptr;
        }
        return *this;
    }

    task& task::operator=(const task& copy) noexcept {
        if (this != &copy) {
            if (obj)
                task_object::free(obj);
            obj = task_object::use(copy.obj);
        }
        return *this;
    }

    void task::reset() noexcept {
        *this = task();
    }

    task_object* task::release() noexcept {
        task_object* temp = obj;
        obj = nullptr;
        return temp;
    }

    task task::adopt(task_object* raw) noexcept {
        task t(nullptr);
        t.obj = raw;
        return t;
    }

    void task::set_priority(task_priority p) const noexcept {
        if (!obj)
            return;
        obj->set_priority(p);
#ifdef FT_ENABLE_PREEMPTIVE_SCHEDULER
        if (auto* ex = get_fiber_header(obj))
            ex->priority = p;
#endif
    }

    task_priority task::get_priority() const noexcept {
        if (!obj)
            return task_priority::semi_realtime;
        return obj->get_priority();
    }

    size_t task::get_counter_interrupt() const noexcept {
        if (!obj)
            return 0;
#ifdef FT_ENABLE_PREEMPTIVE_SCHEDULER
        return obj->interrupt_count.load(std::memory_order_relaxed);
#else
        return 0;
#endif
    }

    size_t task::get_counter_context_switch() const noexcept {
        if (!obj)
            return 0;
        return obj->context_switch_count.load(std::memory_order_relaxed);
    }

    bool task::has_wait_timed_out() const noexcept {
        if (!obj)
            return false;
        const uint64_t mask = static_cast<uint64_t>(task_object::state_f::time_end) |
                              static_cast<uint64_t>(task_object::state_f::awaked);
        const uint64_t prev = obj->control.fetch_and(~mask, std::memory_order_acq_rel);
#if FT_HARDENING_LEVEL >= FT_HARDENING_EXTENSIVE
        assert((prev & mask) != 0 && "has_wait_timed_out called with neither time_end nor awaked set (corrupted wake state)");
#endif
        return (prev & static_cast<uint64_t>(task_object::state_f::time_end)) != 0;
    }

    bool task::is_cancellation_requested() const noexcept {
        if (!obj)
            return false;
        return obj->get_cancellation_requested();
    }

    bool task::is_ended() const noexcept {
        if (!obj)
            return false;
        return obj->is_ended();
    }

    void task::await_task() const {
        if (!obj)
            return;

        if (!obj->is_scheduled() && obj->vtable && obj->vtable->on_start)
            scheduler::start(*this);
        if (obj->vtable && obj->vtable->on_await)
            obj->vtable->on_await(obj->user_data());
        if (!obj->vtable || !obj->vtable->on_start)
            return;
        if (!obj->is_scheduled())
            return;
        if (task_needs_global_worker(*obj))
            scheduler::ensure_global_worker();
        obj->wait();
    }

    void task::callback(const task& cbtask) const {
        if (!obj || !cbtask.obj)
            return;
        if (obj == cbtask.obj)
            throw std::logic_error("task::callback cannot register a task as a callback of itself");

        if (obj->is_ended()) {
            scheduler::start(cbtask);
            return;
        }

        auto& cd = get_data(cbtask);
        if (!cd.vtable || !cd.vtable->on_start)
            throw std::logic_error("task::callback requires the on_start callback to be set");

        struct FT_API_LOCAL redefine_start_callback : public to_start_override {
            enter_state state;

            redefine_start_callback() {}

            virtual bool callback(task_object* cb) override {
                cb->on_start_override.store(nullptr, std::memory_order_release);
                auto* vtable = cb->vtable;
                void* udata = cb->user_data();
                pool_delete_medium(this);
                if (vtable && vtable->on_start)
                    vtable->on_start(udata);
                return true;
            }

            virtual void on_destruct(to_start_override* self) override {
                pool_delete_medium(static_cast<redefine_start_callback*>(self));
            }

            virtual ~redefine_start_callback() = default;
        };

        auto res = pool_new_medium<redefine_start_callback>();
        to_start_override* expected_ov = nullptr;
        if (!cd.on_start_override.compare_exchange_strong(expected_ov, res, std::memory_order_acq_rel, std::memory_order_acquire)) {
            pool_delete_medium(res);
            throw std::logic_error("task::callback requires the on_start_override variable to be unset");
        }

        bool was_created = false;
        switch (task_schedule_for_wait(cd, was_created)) {
        case task_schedule_state::running_or_ended:
            cd.on_start_override.store(nullptr, std::memory_order_release);
            pool_delete_medium(res);
            throw std::runtime_error("Task is running or completed and cannot be registered");
        case task_schedule_state::already_scheduled:
            cd.on_start_override.store(nullptr, std::memory_order_release);
            pool_delete_medium(res);
            throw std::runtime_error("Task is already in the scheduler queue");
        case task_schedule_state::scheduled:
        case task_schedule_state::cancelled:
            break;
        }

        bool already_ended = obj->is_ended();
        if (!already_ended) {
            const uint64_t prev_obj = obj->control.fetch_or(task_object::ctrl_waiter_hint_bit, std::memory_order_seq_cst);
            if (task_object::extract_status(prev_obj) == task_object::status_e::ended) {
                already_ended = true;
            } else {
                already_ended = futex::enter_wait_on_address(
                    cbtask,
                    obj,
                    [](void* self, void*) noexcept {
                        return reinterpret_cast<task_object*>(self)->is_ended() ? futex::check_result::ready : futex::check_result::park;
                    },
                    res->state
                ) != futex::enter_result::parked;
            }
        }
        if (already_ended)
            route_task(task(cbtask), true);
    }

    void task::notify_cancel() const {
        if (!obj)
            return;
        if (obj->vtable && obj->vtable->on_cancel)
            obj->vtable->on_cancel(obj->user_data());

        bool should_transfer = false;
        bool should_end_unstarted = false;
        uint64_t cur = obj->control.load(std::memory_order_acquire);
        unsigned mig_spins = 0;
        for (;;) {
            const auto st = task_object::extract_status(cur);
            if (st == task_object::status_e::ended ||
                st == task_object::status_e::cancelling ||
                st == task_object::status_e::released) {
                if ((cur & static_cast<uint64_t>(task_object::state_f::cancellation_requested)) != 0)
                    break;
                const uint64_t next = cur | static_cast<uint64_t>(task_object::state_f::cancellation_requested);
                if (obj->control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire))
                    break;
                continue;
            }

            if (st == task_object::status_e::scheduled &&
                (cur & static_cast<uint64_t>(task_object::state_f::has_started)) == 0 &&
                obj->vtable && obj->vtable->on_start) {
                if ((cur & task_object::ctrl_pool_migrating_bit) != 0) {
                    spin_backoff(mig_spins);
                    cur = obj->control.load(std::memory_order_acquire);
                    continue;
                }
                uint64_t next = task_object::with_status(cur, task_object::status_e::cancelling) |
                                static_cast<uint64_t>(task_object::state_f::cancellation_requested);
                if (obj->get_is_restartable())
                    next |= static_cast<uint64_t>(task_object::state_f::is_aborted);
                if (obj->control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                    should_end_unstarted = true;
                    break;
                }
                continue;
            }

            uint64_t next = cur | static_cast<uint64_t>(task_object::state_f::cancellation_requested);
            const bool can_wake = (st == task_object::status_e::suspended) &&
                                  ((cur & static_cast<uint64_t>(task_object::state_f::time_end | task_object::state_f::awaked)) == 0);
            if (can_wake)
                next |= static_cast<uint64_t>(task_object::state_f::time_end | task_object::state_f::awaked);
            if (next == cur) {
                should_transfer = false;
                break;
            }
            if (obj->control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                should_transfer = can_wake;
                break;
            }
        }
        cancel_and_free_task_timer(*obj);
        if (should_end_unstarted) {
            task_finalize_cancelled_unstarted(*obj);
            return;
        }
        if (should_transfer)
            fast_task::transfer_task(task(*this));
    }

    void task::await_notify_cancel() const {
        if (!obj)
            return;
        notify_cancel();
        obj->wait();
    }

    void task::reset_awake() const {
        if (!obj)
            return;
        obj->reset_wait_flags();
    }

    void task::start() const {
        if (!obj)
            return;
        if (!obj->is_scheduled())
            scheduler::start(*this);
    }

    bool task::enter_wait(const task& waiter, enter_state& st) const {
        if (!obj)
            return true;
        if (!obj->is_scheduled() && obj->vtable && obj->vtable->on_start)
            scheduler::start(*this);
        return obj->enter_wait(waiter, st);
    }

    bool task::enter_wait_until(const task& waiter, enter_state& st, enter_state& timer_state, fast_task::time_point time_point) const {
        if (!obj)
            return true;
        if (!obj->is_scheduled() && obj->vtable && obj->vtable->on_start)
            scheduler::start(*this);
        return obj->enter_wait_until(waiter, st, timer_state, time_point);
    }

    bool task::enter_cancel(const task& waiter, enter_state& st) const {
        if (!obj)
            return true;
        notify_cancel();
        return enter_wait(waiter, st);
    }

    void task::await_task(const task& lgr_task, bool make_start) {
        auto& d = get_data(lgr_task);
        if (d.is_created() && make_start)
            scheduler::start(lgr_task);
        if (d.vtable && d.vtable->on_await)
            d.vtable->on_await(lgr_task.obj->user_data());
        if (!d.vtable || !d.vtable->on_start)
            return;
        if (!(make_start || d.is_scheduled() || d.get_is_restartable()))
            return;
        if (task_needs_global_worker(d))
            scheduler::ensure_global_worker();
        d.wait();
    }

    bool task::await_task_until(fast_task::time_point time_point) const {
        if (!obj)
            return true;

        if (obj->vtable && obj->vtable->on_await)
            obj->vtable->on_await(obj->user_data());
        if (!obj->vtable || !obj->vtable->on_start)
            return true;
        if (!obj->is_scheduled() && !obj->get_is_restartable())
            return false;
        if (task_needs_global_worker(*obj))
            scheduler::ensure_global_worker();
        obj->wait_until(time_point);
        return obj->is_ended();
    }

    size_t task::get_id() const noexcept {
        return reinterpret_cast<size_t>(obj) & native_thread_mask;
    }

    namespace {
        struct FT_API_LOCAL coro_retry_hook_table {
            static constexpr size_t shards = 64;
            native::spin_lock locks[shards]{};
            std::atomic<uint64_t> next_id{1};

            native::spin_lock& lock_for(const task_object* td) noexcept {
                const size_t h = (reinterpret_cast<uintptr_t>(td) >> 7) & (shards - 1);
                return locks[h];
            }
        };

        coro_retry_hook_table& hook_table() noexcept {
            static coro_retry_hook_table tbl{};
            return tbl;
        }

        struct FT_API_LOCAL coro_retry_override : public to_start_override {
            bool (*fn)(void*) = nullptr;
            void* ctx = nullptr;
            uint64_t id = 0;
            bool in_callback = false;
            bool removed_while_busy = false;
            to_start_override* prev_override = nullptr;

            coro_retry_override(bool (*f)(void*), void* c, uint64_t hook_id, to_start_override* prev) noexcept
                : fn(f), ctx(c), id(hook_id), prev_override(prev) {}

            bool is_coro_retry() const noexcept override {
                return true;
            }

            bool callback(task_object* cb) override {
                bool (*f)(void*) = nullptr;
                void* c = nullptr;
                to_start_override* prev = nullptr;
                {
                    fast_task::lock_guard guard(hook_table().lock_for(cb));
                    f = fn;
                    c = ctx;
                    prev = prev_override;
                    in_callback = true;
                }
                const bool proceed = f ? f(c) : true;
                to_start_override* next_to_call = nullptr;
                bool delete_self = false;
                {
                    fast_task::lock_guard guard(hook_table().lock_for(cb));
                    in_callback = false;
                    if (removed_while_busy) {
                        delete_self = true;
                    } else if (proceed) {
                        next_to_call = prev_override;
                        to_start_override* p = nullptr;
                        to_start_override* cur = cb->on_start_override.load(std::memory_order_acquire);
                        while (cur) {
                            if (cur == this) {
                                if (p)
                                    p->set_next_override(next_to_call);
                                else
                                    cb->on_start_override.store(next_to_call, std::memory_order_release);
                                delete_self = true;
                                break;
                            }
                            p = cur;
                            cur = cur->next_override();
                        }
                    }
                    if (delete_self)
                        pool_delete_small(this);
                }
                if (!proceed)
                    return false;
                if (next_to_call)
                    return next_to_call->callback(cb);
                if (prev && delete_self)
                    return true;
                if (cb->vtable && cb->vtable->on_start)
                    cb->vtable->on_start(cb->user_data());
                return true;
            }

            void on_destruct(to_start_override* self) override {
                auto* me = static_cast<coro_retry_override*>(self);
                auto* prev = me->prev_override;
                pool_delete_small(me);
                if (prev)
                    prev->on_destruct(prev);
            }

            to_start_override* next_override() const noexcept override {
                return prev_override;
            }

            void set_next_override(to_start_override* p) noexcept override {
                prev_override = p;
            }

            ~coro_retry_override() override = default;
        };
    }

    coro_resume_hook_token install_coro_resume_hook(const task& t, bool (*fn)(void*), void* ctx) {
        if (!t)
            return {};
        auto& td = get_data(t);
        auto& tbl = hook_table();
        const uint64_t id = tbl.next_id.fetch_add(1, std::memory_order_relaxed);
        fast_task::lock_guard guard(tbl.lock_for(&td));
        auto* prev = td.on_start_override.load(std::memory_order_acquire);
        auto* ov = pool_new_small<coro_retry_override>(fn, ctx, id, prev);
        td.on_start_override.store(ov, std::memory_order_release);
        return coro_resume_hook_token{ov, id};
    }

    void uninstall_coro_resume_hook(const task& t, coro_resume_hook_token tok) noexcept {
        if (!t || !tok.handle || tok.id == 0)
            return;
        auto& td = get_data(t);
        fast_task::lock_guard guard(hook_table().lock_for(&td));
        to_start_override* prev = nullptr;
        to_start_override* cur = td.on_start_override.load(std::memory_order_acquire);
        while (cur) {
            if (cur == tok.handle && cur->is_coro_retry()) {
                auto* target = static_cast<coro_retry_override*>(cur);
                if (target->id == tok.id) {
                    target->fn = nullptr;
                    target->ctx = nullptr;
                    to_start_override* next = target->prev_override;
                    if (prev)
                        prev->set_next_override(next);
                    else
                        td.on_start_override.store(next, std::memory_order_release);
                    if (target->in_callback)
                        target->removed_while_busy = true;
                    else
                        pool_delete_small(target);
                }
                return;
            }
            prev = cur;
            cur = cur->next_override();
        }
    }

    namespace detail {
        void mark_task_wait_ready(const task& t) noexcept {
            if (t)
                get_data(t).mark_wait_ready();
        }
        task make_manual_wait_task() {
            task res(nullptr, &manual_wait_vtable, false, false);
            auto& d = get_data(res);
            uint64_t cur = d.control.load(std::memory_order_relaxed);
            d.control.store(task_object::with_status(cur, task_object::status_e::suspended), std::memory_order_release);
            return res;
        }
    }
}
