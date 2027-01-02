// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <cstddef>
#include <fast_task/futex.hpp>
#include <tasks/core/task_object.hpp>
#include <tasks/core/execution/task_access.hpp>
#include <tasks/core/execution/task_accounting.hpp>
#include <tasks/core/pool/pool.hpp>
#include <tasks/core/runtime/debug_objects.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/core/runtime/thread_identity.hpp>
#include <tasks/util/cpu_relax.hpp>

namespace fast_task {
    static_assert(sizeof(task_object) == 128, "task_object must match global_task_allocator::block_size");
    static_assert(alignof(task_object) == 64, "task_object must be cache-line aligned");
    static_assert(offsetof(task_object, fiber_hdr) == 0);
    static_assert(offsetof(task_object, control) == 8);
    static_assert(offsetof(task_object, tls_slot) == 16);
    static_assert(offsetof(task_object, active_timer_node) == 24);
    static_assert(offsetof(task_object, vtable) == 32);
    static_assert(offsetof(task_object, on_start_override) == 40);
    static_assert(offsetof(task_object, link_counter) == 48);
    static_assert(offsetof(task_object, priority) == 52);
    static_assert(offsetof(task_object, exec_mode) == 53);
    static_assert(offsetof(task_object, arena_offset_pages) == 54);
    static_assert(offsetof(task_object, context_switch_count) == 56);
    static_assert(offsetof(task_object, interrupt_count) == 60);
    static_assert(offsetof(task_object, sbo_buffer) == 64);
    static_assert(sizeof(task_object::sbo_buffer) == task::sbo_size, "task::sbo_size must match task_object::sbo_buffer");
    static_assert(std::atomic<uint64_t>::is_always_lock_free);
    static_assert(std::atomic<to_start_override*>::is_always_lock_free);
    static_assert(static_cast<uint8_t>(task_object::status_e::released) == 0u &&
                  static_cast<uint8_t>(task_object::status_e::ended) <= 7u);
    static_assert(static_cast<uint16_t>(task_object::state_f::exec_accounted) <= 0x1000u);
    static_assert(task_object::pool_index_mask == 0xFFu && task_object::pool_gen_shift == 8u && task_object::pool_gen_mask == 0x000FFFFFu, "slot_token packing must match task_object::make_pool_slot");

    bool task_object::get_time_end() const noexcept {
        return (control.load(std::memory_order_acquire) & static_cast<uint64_t>(state_f::time_end)) != 0;
    }

    bool task_object::get_awaked() const noexcept {
        return (control.load(std::memory_order_acquire) & static_cast<uint64_t>(state_f::awaked)) != 0;
    }

    bool task_object::get_pool_assigned() const noexcept {
        return (control.load(std::memory_order_acquire) & ctrl_pool_assigned_bit) != 0;
    }

    uint32_t task_object::get_pool_slot() const noexcept {
        return extract_pool_slot(control.load(std::memory_order_acquire));
    }

    uint8_t task_object::get_pool_index() const noexcept {
        return extract_pool_index(control.load(std::memory_order_acquire));
    }

    bool task_object::get_is_restartable() const noexcept {
        return (control.load(std::memory_order_relaxed) & static_cast<uint64_t>(state_f::is_restartable)) != 0;
    }

    bool task_object::get_is_on_scheduler() const noexcept {
        return (control.load(std::memory_order_relaxed) & static_cast<uint64_t>(state_f::is_on_scheduler)) != 0;
    }

    bool task_object::get_is_sbo() const noexcept {
        return (control.load(std::memory_order_relaxed) & static_cast<uint64_t>(state_f::is_sbo)) != 0;
    }

    bool task_object::get_is_aborted() const noexcept {
        return (control.load(std::memory_order_acquire) & static_cast<uint64_t>(state_f::is_aborted)) != 0;
    }

    bool task_object::get_cancellation_requested() const noexcept {
        return (control.load(std::memory_order_acquire) & static_cast<uint64_t>(state_f::cancellation_requested)) != 0;
    }

    bool task_object::get_invalid_switch_caught() const noexcept {
        return (control.load(std::memory_order_relaxed) & static_cast<uint64_t>(state_f::invalid_switch_caught)) != 0;
    }

    bool task_object::get_completed() const noexcept {
        return (control.load(std::memory_order_acquire) & static_cast<uint64_t>(state_f::completed)) != 0;
    }

    bool task_object::get_exec_accounted() const noexcept {
        return (control.load(std::memory_order_acquire) & static_cast<uint64_t>(state_f::exec_accounted)) != 0;
    }

    template <fast_task::task_object::state_f::f flag>
    void set_flag(std::atomic<uint64_t>& control, bool on) noexcept {
        if (on)
            control.fetch_or(static_cast<uint64_t>(flag), std::memory_order_acq_rel);
        else
            control.fetch_and(~static_cast<uint64_t>(flag), std::memory_order_acq_rel);
    }

    void task_object::set_time_end(bool on) noexcept {
        set_flag<state_f::time_end>(control, on);
    }

    void task_object::set_awaked(bool on) noexcept {
        set_flag<state_f::awaked>(control, on);
    }

    void task_object::reset_wait_flags() noexcept {
        control.fetch_and(
            ~static_cast<uint64_t>(static_cast<uint64_t>(state_f::time_end) | static_cast<uint64_t>(state_f::awaked)),
            std::memory_order_acq_rel
        );
    }

    void task_object::mark_wait_ready() noexcept {
        constexpr uint64_t time_end_bit = static_cast<uint64_t>(state_f::time_end);
        constexpr uint64_t awaked_bit = static_cast<uint64_t>(state_f::awaked);
        uint64_t cur = control.load(std::memory_order_relaxed);
        while (!control.compare_exchange_weak(
            cur, (cur & ~time_end_bit) | awaked_bit, std::memory_order_acq_rel, std::memory_order_relaxed)) {
        }
    }

    void task_object::mark_wait_timed_out() noexcept {
        constexpr uint64_t time_end_bit = static_cast<uint64_t>(state_f::time_end);
        constexpr uint64_t awaked_bit = static_cast<uint64_t>(state_f::awaked);
        uint64_t cur = control.load(std::memory_order_relaxed);
        while (!control.compare_exchange_weak(
            cur, (cur & ~awaked_bit) | time_end_bit, std::memory_order_acq_rel, std::memory_order_relaxed)) {
        }
    }

    void task_object::set_is_restartable(bool on) noexcept {
        set_flag<state_f::is_restartable>(control, on);
    }

    void task_object::set_cancellation_requested(bool on) noexcept {
        set_flag<state_f::cancellation_requested>(control, on);
    }

    void task_object::set_invalid_switch_caught(bool on) noexcept {
        set_flag<state_f::invalid_switch_caught>(control, on);
    }

    task_object::execution_mode task_object::get_execution_mode() const noexcept {
        return exec_mode;
    }

    uint16_t task_object::get_awake_check() const noexcept {
        return extract_awake_check(control.load(std::memory_order_acquire));
    }

    uint16_t task_object::increment_awake_check() noexcept {
        uint64_t cur = control.load(std::memory_order_acquire);
        for (;;) {
            const uint16_t next_ac = static_cast<uint16_t>(extract_awake_check(cur) + 1u);
            const uint64_t next = with_awake_check(cur, next_ac);
            if (control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire))
                return next_ac;
        }
    }

    task_priority task_object::get_priority() const noexcept {
        return priority;
    }

    void task_object::set_priority(task_priority p) noexcept {
        priority = p;
    }

    task_object::status_e task_object::get_status() const noexcept {
        return extract_status(control.load(std::memory_order_acquire));
    }

    bool task_object::is_scheduled() const noexcept {
        return get_status() != status_e::created;
    }

    bool task_object::is_created() const noexcept {
        return get_status() == status_e::created;
    }

    bool task_object::is_running() const noexcept {
        return get_status() == status_e::running;
    }

    bool task_object::is_ended() const noexcept {
        return get_status() == status_e::ended;
    }

    bool task_object::is_released() const noexcept {
        return get_status() == status_e::released;
    }

    void* task_object::user_data() const noexcept {
        if ((control.load(std::memory_order_acquire) & static_cast<uint64_t>(state_f::is_sbo)) != 0)
            return const_cast<std::byte*>(sbo_buffer);
        return *reinterpret_cast<void* const*>(sbo_buffer);
    }

    void task_object::end_of_life_notify() {
        uint64_t cur = control.load(std::memory_order_acquire);
        for (;;) {
            uint64_t next = with_status(cur, status_e::ended);
            if (control.compare_exchange_weak(cur, next, std::memory_order_seq_cst, std::memory_order_acquire)) {
                if ((cur & ctrl_waiter_hint_bit) != 0)
                    futex::wake_on_address(this, SIZE_MAX);
                break;
            }
        }
    }

    void task_object::spin_wait_migrating(uint64_t& cur) const noexcept {
        unsigned mig_spins = 0;
        do {
            spin_backoff(mig_spins);
            cur = control.load(std::memory_order_acquire);
        } while ((cur & ctrl_pool_migrating_bit) != 0);
    }

    bool task_object::try_claim_schedule(bool& out_was_created, uint64_t* out_prev_ctrl) noexcept {
        uint64_t cur = control.load(std::memory_order_acquire);
        for (;;) {
            const auto st = extract_status(cur);
            if (st == status_e::running || st == status_e::ended ||
                st == status_e::cancelling || st == status_e::scheduled) {
                if (out_prev_ctrl)
                    *out_prev_ctrl = cur;
                out_was_created = false;
                return false;
            }
            if ((cur & ctrl_pool_migrating_bit) != 0) {
                spin_wait_migrating(cur);
                continue;
            }
            const uint64_t next = with_status(cur, status_e::scheduled);
            if (control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                if (out_prev_ctrl)
                    *out_prev_ctrl = cur;
                out_was_created = (st == status_e::created);
                return true;
            }
        }
    }

    bool task_object::claim_completion_for_end(uint32_t* out_pool_slot) noexcept {
        uint64_t cur = control.load(std::memory_order_acquire);
        for (;;) {
            if ((cur & ctrl_pool_migrating_bit) != 0) {
                spin_wait_migrating(cur);
                continue;
            }
            if ((cur & static_cast<uint64_t>(state_f::completed)) != 0) {
                if (out_pool_slot)
                    *out_pool_slot = unassigned_pool_slot;
                return false;
            }
            uint64_t next = cur | static_cast<uint64_t>(state_f::completed);
            if (control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                if (out_pool_slot) {
                    *out_pool_slot = ((cur & static_cast<uint64_t>(state_f::exec_accounted)) != 0)
                                         ? extract_pool_slot(cur)
                                         : unassigned_pool_slot;
                }
                return true;
            }
        }
    }

    bool task_object::transition_running_to_suspended(
        execution_mode mode,
        bool yield_request,
        bool& out_end_of_life,
        bool& out_should_decrement,
        uint32_t& out_acc_pool_slot,
        bool& out_yield_transfer,
        bool& out_invalid_transfer
    ) noexcept {
        uint64_t cur = control.load(std::memory_order_acquire);
        for (;;) {
            const auto st = extract_status(cur);
            if (st == status_e::ended || st == status_e::cancelling) {
                out_end_of_life = true;
                out_yield_transfer = false;
                out_invalid_transfer = false;
                if (st == status_e::cancelling) {
                    out_should_decrement = false;
                    out_acc_pool_slot = unassigned_pool_slot;
                    return true;
                }
                out_should_decrement = claim_completion_for_end(&out_acc_pool_slot) &&
                                       (out_acc_pool_slot != unassigned_pool_slot);
                return true;
            }

            if (mode == execution_mode::stackless_callback) {
                out_end_of_life = false;
                out_should_decrement = false;
                out_acc_pool_slot = unassigned_pool_slot;
                out_yield_transfer = yield_request;
                out_invalid_transfer = false;
                return false;
            }

            bool iter_yield = yield_request;
            bool iter_invalid = false;
            uint64_t next = cur;

            if ((cur & static_cast<uint64_t>(state_f::resume_requested)) != 0) {
                next &= ~static_cast<uint64_t>(state_f::resume_requested);
                iter_yield = true;
            } else if ((cur & static_cast<uint64_t>(state_f::cancellation_requested)) != 0 &&
                       (cur & static_cast<uint64_t>(state_f::awaked)) == 0) {
                next |= static_cast<uint64_t>(state_f::awaked);
                iter_yield = true;
#if FT_HARDENING_LEVEL >= FT_HARDENING_EXTENSIVE
            } else if (mode != execution_mode::as_coroutine &&
                       !iter_yield &&
                       link_counter.load(std::memory_order_acquire) == 1) {
                next |= static_cast<uint64_t>(state_f::invalid_switch_caught);
                iter_invalid = true;
#endif
            }

            const auto target_status = iter_yield ? status_e::scheduled : status_e::suspended;
            next = with_status(next, target_status);
            if (control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                out_end_of_life = false;
                out_should_decrement = false;
                out_acc_pool_slot = unassigned_pool_slot;
                out_yield_transfer = iter_yield;
                out_invalid_transfer = iter_invalid;
                return true;
            }
        }
    }

    bool task_object::publish_ended_status(bool clear_resume_requested, bool clear_restartable) noexcept {
        uint64_t cur = control.load(std::memory_order_acquire);
        for (;;) {
            uint64_t next = with_status(cur, status_e::ended);
            if (clear_resume_requested)
                next &= ~static_cast<uint64_t>(state_f::resume_requested);
            if (clear_restartable)
                next &= ~static_cast<uint64_t>(state_f::is_restartable);
            if (next == cur)
                return false;
            if (control.compare_exchange_weak(cur, next, std::memory_order_seq_cst, std::memory_order_acquire))
                return extract_status(cur) != status_e::ended && (cur & ctrl_waiter_hint_bit) != 0;
        }
    }

    void task_object::wake_ended_waiters() noexcept {
        futex::wake_on_address(this, SIZE_MAX);
    }

    void task_object::publish_ended_and_notify(bool clear_resume_requested, bool clear_restartable) noexcept {
        if (publish_ended_status(clear_resume_requested, clear_restartable))
            wake_ended_waiters();
    }

    bool task_object::mark_completed_on_ended(uint32_t* out_pool_slot) noexcept {
        return claim_completion_for_end(out_pool_slot);
    }

    namespace {
        futex::check_result check_task_ended(void* self, void*) noexcept {
            return reinterpret_cast<task_object*>(self)->is_ended() ? futex::check_result::ready : futex::check_result::park;
        }
    } // namespace

    void task_object::wait() {
        if (is_ended())
            return;
        const uint64_t prev = control.fetch_or(ctrl_waiter_hint_bit, std::memory_order_seq_cst);
        if (extract_status(prev) == status_e::ended)
            return;
        futex::wait_on_address(this, &check_task_ended);
    }

    void task_object::wait_until(fast_task::time_point time_point) {
        if (is_ended())
            return;
        const uint64_t prev = control.fetch_or(ctrl_waiter_hint_bit, std::memory_order_seq_cst);
        if (extract_status(prev) == status_e::ended)
            return;
        futex::wait_on_address_until(this, &check_task_ended, time_point);
    }

    bool task_object::enter_wait(const task& waiter, enter_state& st) {
        if (is_ended())
            return true;
        const uint64_t prev = control.fetch_or(ctrl_waiter_hint_bit, std::memory_order_seq_cst);
        if (extract_status(prev) == status_e::ended)
            return true;
        return futex::enter_wait_on_address(waiter, this, &check_task_ended, st) != futex::enter_result::parked;
    }

    bool task_object::enter_wait_until(const task& waiter, enter_state& st, enter_state& timer_state, fast_task::time_point time_point) {
        if (is_ended()) {
            get_data(waiter).mark_wait_ready();
            return true;
        }
        const uint64_t prev = control.fetch_or(ctrl_waiter_hint_bit, std::memory_order_seq_cst);
        if (extract_status(prev) == status_e::ended) {
            get_data(waiter).mark_wait_ready();
            return true;
        }
        return futex::enter_wait_on_address_until(waiter, this, &check_task_ended, st, timer_state, time_point) != futex::enter_result::parked;
    }

    task_object* task_object::alloc_init(const task_vtable* vtable, uint64_t ctrl) {
        auto obj = static_cast<task_object*>(get_alloc_loc().task_cache.allocate());

        obj->fiber_hdr.store(nullptr, std::memory_order_relaxed);
        obj->control.store(ctrl, std::memory_order_relaxed);
        obj->tls_slot.store(nullptr, std::memory_order_relaxed);
        obj->active_timer_node.store(nullptr, std::memory_order_relaxed);
        obj->vtable = vtable;
        obj->on_start_override.store(nullptr, std::memory_order_relaxed);
        obj->link_counter.store(1, std::memory_order_relaxed);
        obj->priority = task_priority::high;
        obj->exec_mode = static_cast<execution_mode>(ctrl & 0x3u);
        obj->context_switch_count.store(0, std::memory_order_relaxed);
        obj->interrupt_count.store(0, std::memory_order_relaxed);
        FT_DEBUG_ONLY(register_object(obj));
        return obj;
    }

    task_object* task_object::alloc() {
        return alloc_init(nullptr, with_status(0, status_e::created));
    }

    task_object* task_object::use(task_object* obj) noexcept {
        if (!obj)
            return nullptr;
        uint32_t cur = obj->link_counter.load(std::memory_order_relaxed);
        while (cur != 0) {
            if (obj->link_counter.compare_exchange_weak(
                    cur, cur + 1, std::memory_order_acquire, std::memory_order_relaxed)) {
                return obj;
            }
        }
        return nullptr;
    }

    void task_object::free(task_object* obj) {
        if (!obj)
            return;
        if (obj->link_counter.fetch_sub(1, std::memory_order_acq_rel) == 1) {
            if ((obj->control.load(std::memory_order_acquire) & task_object::ctrl_has_active_timer_bit) != 0)
                cancel_and_free_task_timer(*obj);

            uint64_t ctrl = obj->control.load(std::memory_order_acquire);
            const auto init_st = task_object::extract_status(ctrl);
            const bool started = init_st != task_object::status_e::created;

            if (obj->on_start_override.load(std::memory_order_relaxed) != nullptr) {
                if (auto* ov = obj->on_start_override.exchange(nullptr, std::memory_order_acq_rel))
                    ov->on_destruct(ov);
            }

            release_fiber_header(*obj);
            if (obj->vtable && obj->vtable->on_destruct &&
                (ctrl & static_cast<uint64_t>(task_object::state_f::is_destructed)) == 0)
                obj->vtable->on_destruct(obj->user_data());

            destroy_task_local_storage(*obj);

            const bool ended = init_st == task_object::status_e::ended;
            const bool completed = (ctrl & static_cast<uint64_t>(task_object::state_f::completed)) != 0;
            if (!ended && started && !completed) {
                uint32_t acc_pool_slot = task_object::unassigned_pool_slot;
                const bool claimed = obj->claim_completion_for_end(&acc_pool_slot);
                if (claimed && acc_pool_slot != task_object::unassigned_pool_slot)
                    task_mark_completed(*obj, nullptr, acc_pool_slot, false);
                obj->publish_ended_and_notify(false, false);
                if (claimed && acc_pool_slot != task_object::unassigned_pool_slot)
                    task_notify_completed(nullptr, acc_pool_slot);
                ctrl = obj->control.load(std::memory_order_relaxed);
            }

#ifdef FT_ENABLE_ABORT_IF_NEVER_STARTED
            if (!started && !ended) {
                assert(false && "The task should always be started.");
                std::abort();
            }
#endif
            if (obj->vtable && obj->vtable->heap_allocated)
                delete const_cast<task_vtable*>(obj->vtable);

            obj->control.store(
                task_object::with_status(ctrl, task_object::status_e::released),
                std::memory_order_release
            );
            FT_DEBUG_ONLY(unregister_object(obj));
            get_alloc_loc().task_cache.deallocate(obj);
        }
    }

    size_t task_object::get_id() const noexcept {
        return reinterpret_cast<size_t>(this) & ~native_thread_flag;
    }
}
