// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include "local_timing_wheel.hpp"

#include <new>

#include <tasks/core/runtime/runtime.hpp>
#include <tasks/util/cpu_relax.hpp>

namespace fast_task {
    local_timing_wheel::local_timing_wheel(fast_task::time_point epoch, uint8_t slot_idx, std::atomic<uint64_t>& active_mask) noexcept
        : registry_slot_(slot_idx), epoch_(epoch), active_mask_(active_mask), hooks_{this} {}

    local_timing_wheel::~local_timing_wheel() {
        try {
            clear([](timer_fire&&) {});
        } catch (...) {
        }
    }

    uint64_t local_timing_wheel::to_ticks(fast_task::time_point tp) const noexcept {
        return core_t::to_ticks(epoch_, tp);
    }

    fast_task::time_point local_timing_wheel::to_timepoint(uint64_t ticks) const noexcept {
        return core_t::to_timepoint(epoch_, ticks);
    }

    bool local_timing_wheel::try_arm(timer_node& node, uint64_t deadline_tick, timer_payload payload) noexcept {
        task_object* retained = nullptr;
        if (!payload.get_is_callback() && payload.task_target) {
            retained = task_object::use(payload.task_target);
            if (!retained)
                return false;
            payload.task_target = retained;
        }
        bool armed = false;
        {
            std::lock_guard guard(lock_);
            const uint32_t st = node.state_flags.load(std::memory_order_relaxed);
            if ((st & timer_node::armed_bit) == 0) {
                uint64_t cur = core_.current_tick_.load(std::memory_order_relaxed);
                if (core_.live_count_.load(std::memory_order_relaxed) == 0) {
                    const uint64_t now_ticks = to_ticks(fast_task::clock::now());
                    if (now_ticks > cur)
                        cur = now_ticks;
                }
                const uint64_t d = (deadline_tick <= cur) ? ((cur < UINT64_MAX) ? (cur + 1) : UINT64_MAX) : deadline_tick;
                const uint64_t delta = (d > cur) ? (d - cur) : 1ULL;
                if (delta < MAX_SPAN_TICKS) {
                    core_.arm_locked(node, d, payload, epoch_, hooks_);
                    armed = true;
                }
            }
        }
        if (!armed && retained)
            task_object::free(retained);
        return armed;
    }

    void local_timing_wheel::reset_epoch_if_empty() noexcept {
        std::lock_guard guard(lock_);
        if (core_.live_count_.load(std::memory_order_relaxed) == 0) {
            const uint64_t now_ticks = to_ticks(fast_task::clock::now());
            if (now_ticks > core_.current_tick_.load(std::memory_order_relaxed))
                core_.current_tick_.store(now_ticks, std::memory_order_release);
        }
    }

    timer_node* local_timing_wheel::detach_all_for_migration(uint64_t& earliest_tick_out) noexcept {
        earliest_tick_out = UINT64_MAX;
        if (core_.live_count_.load(std::memory_order_acquire) == 0)
            return nullptr;

        timer_node* head = nullptr;
        std::lock_guard guard(lock_);
        if (core_.live_count_.load(std::memory_order_relaxed) == 0)
            return nullptr;

        for (size_t L = 0; L < LEVELS; ++L) {
            uint64_t bits = core_.level_occupancy_[L][0];
            core_.level_occupancy_[L][0] = 0;
            while (bits != 0) {
                const size_t slot = static_cast<size_t>(std::countr_zero(bits));
                bits &= bits - 1;
                timer_node* n = core_.slots_[L][slot];
                core_.slots_[L][slot] = nullptr;
                while (n) {
                    timer_node* nxt = n->next;
                    n->prev = nullptr;
                    if (n->deadline_tick < earliest_tick_out)
                        earliest_tick_out = n->deadline_tick;
                    // Mark migrating BEFORE linking onto batch head so concurrent
                    // cancel_timer_node() waits until global adopt_migrated_batch finishes.
                    n->owner_wheel.store(migrating_sentinel(), std::memory_order_release);
                    n->next = head;
                    head = n;
                    n = nxt;
                }
            }
        }
        core_.live_count_.store(0, std::memory_order_release);
        core_.cached_earliest_tick_.store(UINT64_MAX, std::memory_order_release);
        core_.earliest_dirty_.store(false, std::memory_order_release);
        hooks_.on_became_empty();
        return head;
    }

    uint64_t local_timing_wheel::next_deadline_tick() const noexcept {
        if (core_.live_count_.load(std::memory_order_acquire) == 0)
            return UINT64_MAX;
        if (!core_.earliest_dirty_.load(std::memory_order_acquire))
            return core_.cached_earliest_tick_.load(std::memory_order_acquire);
        std::lock_guard guard(lock_);
        const uint64_t min_tick = core_.scan_earliest_tick_locked();
        const_cast<local_timing_wheel*>(this)->core_.cached_earliest_tick_.store(min_tick, std::memory_order_release);
        const_cast<local_timing_wheel*>(this)->core_.earliest_dirty_.store(false, std::memory_order_release);
        return min_tick;
    }

    fast_task::time_point local_timing_wheel::next_deadline() const noexcept {
        const uint64_t t = next_deadline_tick();
        return (t == UINT64_MAX) ? fast_task::time_point::max() : to_timepoint(t);
    }

    local_timing_registry::~local_timing_registry() {
        for (size_t i = 0; i < max_slots; ++i) {
            if (local_timing_wheel* w = slots[i].exchange(nullptr, std::memory_order_acq_rel))
                delete w;
        }
        freelist_ = nullptr;
        active_mask.store(0, std::memory_order_release);
    }

    local_timing_wheel* local_timing_registry::acquire(fast_task::time_point epoch) noexcept {
        local_timing_wheel* w = nullptr;
        {
            std::lock_guard guard(reg_lock_);
            if (freelist_) {
                w = freelist_;
                freelist_ = w->freelist_next_;
                w->freelist_next_ = nullptr;
            } else if (next_new_slot_ < max_slots) {
                const uint8_t slot = next_new_slot_++;
                w = new (std::nothrow) local_timing_wheel(epoch, slot, active_mask);
                if (!w) {
                    --next_new_slot_;
                    return nullptr;
                }
                slots[slot].store(w, std::memory_order_release);
            }
        }
        if (w)
            w->reset_epoch_if_empty();
        return w;
    }

    void local_timing_registry::release(local_timing_wheel* w) noexcept {
        if (!w)
            return;
        std::lock_guard guard(reg_lock_);
        w->freelist_next_ = freelist_;
        freelist_ = w;
    }

    uint64_t local_timing_registry::earliest_tick() const noexcept {
        uint64_t mask = active_mask.load(std::memory_order_acquire);
        uint64_t best = UINT64_MAX;
        while (mask != 0) {
            const uint32_t idx = static_cast<uint32_t>(std::countr_zero(mask));
            mask &= mask - 1;
            if (const local_timing_wheel* w = slots[idx].load(std::memory_order_acquire)) {
                const uint64_t t = w->next_deadline_tick();
                if (t < best)
                    best = t;
            }
        }
        return best;
    }

    fast_task::time_point local_timing_registry::earliest_deadline() const noexcept {
        const uint64_t best = earliest_tick();
        if (best == UINT64_MAX)
            return fast_task::time_point::max();
        return glob.timing.wheel.to_timepoint(best);
    }

    bool local_timing_registry::has_any_due(uint64_t now_ticks) const noexcept {
        uint64_t mask = active_mask.load(std::memory_order_acquire);
        while (mask != 0) {
            const uint32_t idx = static_cast<uint32_t>(std::countr_zero(mask));
            mask &= mask - 1;
            if (const local_timing_wheel* w = slots[idx].load(std::memory_order_acquire)) {
                if (w->maybe_due(now_ticks))
                    return true;
            }
        }
        return false;
    }

    size_t local_timing_registry::total_size() const noexcept {
        uint64_t mask = active_mask.load(std::memory_order_acquire);
        size_t total = 0;
        while (mask != 0) {
            const uint32_t idx = static_cast<uint32_t>(std::countr_zero(mask));
            mask &= mask - 1;
            if (const local_timing_wheel* w = slots[idx].load(std::memory_order_acquire))
                total += w->size();
        }
        return total;
    }

    remove_result cancel_timer_node(timer_node& n) noexcept {
        unsigned spins = 0;
        for (;;) {
            local_timing_wheel* w = n.owner_wheel.load(std::memory_order_acquire);
            if (!w) {
                const uint32_t st = n.state_flags.load(std::memory_order_acquire);
                return (st & timer_node::fired_bit) != 0 ? remove_result::fired : remove_result::not_armed;
            }
            if (w == local_timing_wheel::migrating_sentinel()) {
                spin_backoff(spins);
                continue;
            }
            if (w == local_timing_wheel::global_wheel_sentinel())
                return glob.timing.wheel.cancel(n);
            task_object* old_target = nullptr;
            remove_result res = remove_result::not_armed;
            bool retry = false;
            {
                std::lock_guard guard(w->lock_);
                if (n.owner_wheel.load(std::memory_order_relaxed) != w)
                    retry = true;
                else
                    res = w->core_.cancel_locked(n, old_target, w->hooks_);
            }
            if (retry)
                continue;
            if (old_target)
                task_object::free(old_target);
            return res;
        }
    }
} // namespace fast_task
