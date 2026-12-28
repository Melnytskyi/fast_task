// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include "hashed_timing_wheel.hpp"
#include <thread>

#include <tasks/core/execution/task_access.hpp>
#include <tasks/core/runtime/runtime.hpp>

namespace fast_task {
    void* tl_timing_alloc_cache::allocate() {
        return cache.allocate(glob.allocators.timing_alloc);
    }

    void tl_timing_alloc_cache::deallocate(void* p) {
        cache.deallocate(glob.allocators.timing_alloc, p);
    }

    void tl_timing_alloc_cache::release() {
        cache.release(glob.allocators.timing_alloc);
    }

    hashed_timing_wheel::hashed_timing_wheel()
        : epoch_(fast_task::clock::now()) {
        accepting_.store(true, std::memory_order_release);
        alive_.store(true, std::memory_order_release);
    }

    hashed_timing_wheel::~hashed_timing_wheel() {
        accepting_.store(false, std::memory_order_release);
        try {
            for (;;) {
                clear([](timer_fire&&) {});
                std::lock_guard guard(wheel_lock_);
                if (core_.live_count_.load(std::memory_order_relaxed) == 0) {
                    alive_.store(false, std::memory_order_release);
                    break;
                }
            }
        } catch (...) {
            alive_.store(false, std::memory_order_release);
        }
        while (active_teardown_users_.load(std::memory_order_acquire) != 0)
            std::this_thread::yield();
    }

    void timer_node::unlink_on_destroy(timer_node& n) noexcept {
        auto& wheel = glob.timing.wheel;
        wheel.active_teardown_users_.fetch_add(1, std::memory_order_acq_rel);
        if (wheel.alive_.load(std::memory_order_acquire))
            (void)cancel_timer_node(n);
        wheel.active_teardown_users_.fetch_sub(1, std::memory_order_release);
    }

    uint64_t hashed_timing_wheel::to_ticks(fast_task::time_point tp) const noexcept {
        return core_t::to_ticks(epoch_, tp);
    }

    fast_task::time_point hashed_timing_wheel::to_timepoint(uint64_t ticks) const noexcept {
        return core_t::to_timepoint(epoch_, ticks);
    }

    bool hashed_timing_wheel::arm(timer_node& node, uint64_t deadline_tick, timer_payload payload) noexcept {
        task_object* retained = nullptr;
        if (!payload.get_is_callback() && payload.task_target) {
            retained = task_object::use(payload.task_target);
            if (!retained)
                return false;
            payload.task_target = retained;
        }
        {
            std::lock_guard guard(wheel_lock_);
            const uint32_t st = node.state_flags.load(std::memory_order_relaxed);
            if (accepting_.load(std::memory_order_acquire) && (st & timer_node::armed_bit) == 0) {
                core_.arm_locked(node, deadline_tick, payload, epoch_, hooks_);
                return true;
            }
        }
        if (retained)
            task_object::free(retained);
        return false;
    }

    remove_result hashed_timing_wheel::cancel(timer_node& node) noexcept {
        remove_result res = remove_result::not_armed;
        task_object* old_target = nullptr;
        {
            std::lock_guard guard(wheel_lock_);
            res = core_.cancel_locked(node, old_target, hooks_);
        }
        if (old_target)
            task_object::free(old_target);
        return res;
    }

    void hashed_timing_wheel::adopt_migrated_batch(timer_node* head) noexcept {
        if (!head)
            return;
        std::lock_guard guard(wheel_lock_);
        const bool can_accept = accepting_.load(std::memory_order_acquire);
        timer_node* n = head;
        while (n) {
            timer_node* nxt = n->next;
            n->next = nullptr;
            n->prev = nullptr;
            if (can_accept) {
                core_.arm_locked(*n, n->deadline_tick, n->payload, epoch_, hooks_);
            } else {
                task_object* old_target = n->payload.get_is_callback() ? nullptr : n->payload.task_target;
                n->payload.task_target = nullptr;
                n->payload.cb_ctx = nullptr;
                const uint32_t st = n->state_flags.load(std::memory_order_relaxed);
                n->state_flags.store(st & ~timer_node::armed_bit, std::memory_order_release);
                n->owner_wheel.store(nullptr, std::memory_order_release);
                if (old_target)
                    task_object::free(old_target);
            }
            n = nxt;
        }
    }

    fast_task::time_point hashed_timing_wheel::next_deadline() const noexcept {
        if (!core_.earliest_dirty_.load(std::memory_order_acquire)) {
            const uint64_t cached = core_.cached_earliest_tick_.load(std::memory_order_acquire);
            return (cached == UINT64_MAX) ? fast_task::time_point::max() : to_timepoint(cached);
        }
        std::lock_guard guard(wheel_lock_);
        const uint64_t min_tick = core_.scan_earliest_tick_locked();
        const_cast<hashed_timing_wheel*>(this)->core_.cached_earliest_tick_.store(min_tick, std::memory_order_release);
        const_cast<hashed_timing_wheel*>(this)->core_.earliest_dirty_.store(false, std::memory_order_release);
        return (min_tick == UINT64_MAX) ? fast_task::time_point::max() : to_timepoint(min_tick);
    }

} // namespace fast_task
