// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include "hashed_timing_wheel.hpp"
#include <algorithm>
#include <cassert>
#include <limits>
#include <new>
#include <thread>

#include <tasks/core/execution/task_access.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/util/cpu_relax.hpp>
#include <tasks/util/macro.hpp>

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
        for (size_t L = 0; L < LEVELS; ++L) {
            for (size_t S = 0; S < SLOTS; ++S)
                slots_[L][S] = nullptr;
            for (size_t w = 0; w < OCCUPANCY_WORDS; ++w)
                level_occupancy_[L][w] = 0;
        }
        accepting_.store(true, std::memory_order_release);
        alive_.store(true, std::memory_order_release);
    }

    hashed_timing_wheel::~hashed_timing_wheel() {
        accepting_.store(false, std::memory_order_release);
        try {
            for (;;) {
                clear([](timer_fire&&) {});
                std::lock_guard guard(wheel_lock_);
                if (live_count_.load(std::memory_order_relaxed) == 0) {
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

    size_t hashed_timing_wheel::slot_of(uint64_t tick, size_t level) noexcept {
        return static_cast<size_t>((tick >> (level * SLOT_BITS)) & (SLOTS - 1));
    }

    size_t hashed_timing_wheel::choose_level(uint64_t delta) noexcept {
        const size_t bits = static_cast<size_t>(std::bit_width(delta));
        const size_t level = (bits == 0) ? 0 : (bits - 1) / SLOT_BITS;
        return level < LEVELS ? level : (LEVELS - 1);
    }

    int hashed_timing_wheel::next_occupied_slot(const uint64_t* occupancy, size_t from) noexcept {
        size_t slot = from;
        for (size_t scanned = 0; scanned < SLOTS;) {
            const size_t word = slot >> 6;
            const size_t bit = slot & 63;
            const uint64_t masked = occupancy[word] & (~uint64_t(0) << bit);
            if (masked)
                return static_cast<int>(word * 64 + static_cast<size_t>(std::countr_zero(masked)));
            const size_t step = 64 - bit;
            scanned += step;
            slot = (slot + step) & (SLOTS - 1);
        }
        return -1;
    }

    namespace {
        constexpr uint64_t FT_TICK_US = FT_TIMER_PRECISION;
        constexpr uint64_t FT_TICK_NS = FT_TICK_US * 1000ULL;
    }

    uint64_t hashed_timing_wheel::to_ticks(fast_task::time_point tp) const noexcept {
        if (tp <= epoch_)
            return 0;
        const auto dur = (epoch_ < fast_task::time_point{} && tp > fast_task::time_point::max() + epoch_.time_since_epoch())
                             ? fast_task::duration::max()
                             : (tp - epoch_);
        const auto us = std::chrono::duration_cast<std::chrono::microseconds>(dur).count();
        if (us <= 0)
            return 0;
        const uint64_t u = static_cast<uint64_t>(us);
        if constexpr (FT_TICK_US == 1)
            return u;
        return (u / FT_TICK_US) + ((u % FT_TICK_US) ? 1u : 0u);
    }

    fast_task::time_point hashed_timing_wheel::to_timepoint(uint64_t ticks) const noexcept {
        using rep = fast_task::time_point::rep;
        constexpr uint64_t max_rep = static_cast<uint64_t>(std::numeric_limits<rep>::max());
        const auto rem_ns = (fast_task::time_point::max() - epoch_).count();
        const uint64_t rem = rem_ns > 0 ? static_cast<uint64_t>(rem_ns) : 0ULL;
        const uint64_t max_dur_ticks = std::min<uint64_t>(rem / FT_TICK_NS, max_rep);
        if (ticks >= max_dur_ticks)
            return fast_task::time_point::max();
        return epoch_ + std::chrono::microseconds(static_cast<rep>(ticks * FT_TICK_US));
    }

    void hashed_timing_wheel::set_occupancy_locked(size_t level, size_t slot, bool occupied) noexcept {
        const uint64_t mask = uint64_t(1) << (slot & 63);
        if (occupied)
            level_occupancy_[level][slot >> 6] |= mask;
        else
            level_occupancy_[level][slot >> 6] &= ~mask;
    }

    void hashed_timing_wheel::link_head_locked(size_t level, size_t slot, timer_node& n) noexcept {
        timer_node* old_head = slots_[level][slot];
        n.prev = nullptr;
        n.next = old_head;
        if (old_head)
            old_head->prev = &n;
        slots_[level][slot] = &n;
        n.slot_level = static_cast<uint8_t>(level);
        n.slot_index = static_cast<uint8_t>(slot);
    }

    void hashed_timing_wheel::unlink_locked(timer_node& n) noexcept {
        if (n.prev)
            n.prev->next = n.next;
        else
            slots_[n.slot_level][n.slot_index] = n.next;
        if (n.next)
            n.next->prev = n.prev;
        if (!slots_[n.slot_level][n.slot_index])
            set_occupancy_locked(n.slot_level, n.slot_index, false);
        n.prev = nullptr;
        n.next = nullptr;
    }

    timer_fire hashed_timing_wheel::make_fire_event_locked(timer_node& n, uint64_t tick) noexcept {
        timer_fire ev;
        ev.check_id = n.payload.check_id;
        ev.flags = n.payload.flags;
        ev.fired_tick = tick;
        ev.generation = (n.state_flags.load(std::memory_order_relaxed) >> timer_node::gen_shift) & timer_node::gen_mask;
        if (n.payload.get_is_callback()) {
            ev.cb_fn = n.payload.callback_fn();
            ev.cb_ctx = n.payload.cb_ctx;
            n.payload.task_target = nullptr;
            n.payload.cb_ctx = nullptr;
        } else if (n.payload.task_target) {
            ev.awake_task = task::adopt(n.payload.task_target);
            n.payload.task_target = nullptr;
        }
        return ev;
    }

    void hashed_timing_wheel::detach_and_mark_fired_locked(timer_node& n, uint64_t tick, timer_fire& out) noexcept {
        unlink_locked(n);
        out = make_fire_event_locked(n, tick);
        const uint32_t gen = (n.state_flags.load(std::memory_order_relaxed) >> timer_node::gen_shift) & timer_node::gen_mask;
        n.state_flags.store((gen << timer_node::gen_shift) | timer_node::fired_bit, std::memory_order_release);
        live_count_.store(live_count_.load(std::memory_order_relaxed) - 1, std::memory_order_release);
    }

    void hashed_timing_wheel::detach_and_record_locked(timer_node& n, uint64_t tick, std::vector<timer_fire>& out) {
        n.prev = nullptr;
        n.next = nullptr;
        out.push_back(make_fire_event_locked(n, tick));
        const uint32_t gen = (n.state_flags.load(std::memory_order_relaxed) >> timer_node::gen_shift) & timer_node::gen_mask;
        n.state_flags.store((gen << timer_node::gen_shift) | timer_node::fired_bit, std::memory_order_release);
        live_count_.store(live_count_.load(std::memory_order_relaxed) - 1, std::memory_order_release);
    }

    void hashed_timing_wheel::arm_locked(timer_node& n, uint64_t deadline, const timer_payload& payload) noexcept {
        uint64_t cur = current_tick_.load(std::memory_order_relaxed);
        const bool was_empty = (live_count_.load(std::memory_order_relaxed) == 0);
        if (was_empty) {
            const uint64_t now_ticks = to_ticks(fast_task::clock::now());
            if (now_ticks > cur) {
                cur = now_ticks;
                current_tick_.store(cur, std::memory_order_release);
            }
        }
        uint64_t d = deadline;
        if (d <= cur)
            d = (cur < UINT64_MAX) ? (cur + 1) : UINT64_MAX;
        const uint64_t delta = (d > cur) ? (d - cur) : 1ULL;
        const size_t level = choose_level(delta);
        const size_t slot = slot_of(d, level);
        n.deadline_tick = d;
        n.payload = payload;
        link_head_locked(level, slot, n);
        set_occupancy_locked(level, slot, true);
        n.owner_wheel.store(nullptr, std::memory_order_release);
        const uint32_t st = n.state_flags.load(std::memory_order_relaxed);
        const uint32_t gen = ((st >> timer_node::gen_shift) + 1u) & timer_node::gen_mask;
        n.state_flags.store((gen << timer_node::gen_shift) | timer_node::armed_bit, std::memory_order_release);
        live_count_.store(live_count_.load(std::memory_order_relaxed) + 1, std::memory_order_release);
        const uint64_t prev_earliest = cached_earliest_tick_.load(std::memory_order_relaxed);
        if (was_empty || d < prev_earliest) {
            cached_earliest_tick_.store(d, std::memory_order_release);
            if (was_empty)
                earliest_dirty_.store(false, std::memory_order_release);
        }
    }

    remove_result hashed_timing_wheel::cancel_locked(timer_node& n, task_object*& out_release) noexcept {
        out_release = nullptr;
        const uint32_t st = n.state_flags.load(std::memory_order_relaxed);
        if ((st & timer_node::armed_bit) == 0)
            return (st & timer_node::fired_bit) != 0 ? remove_result::fired : remove_result::not_armed;
        const uint64_t cancelled_tick = n.deadline_tick;
        unlink_locked(n);
        if (!n.payload.get_is_callback())
            out_release = n.payload.task_target;
        n.payload.task_target = nullptr;
        n.payload.cb_ctx = nullptr;
        n.state_flags.store(st & ~timer_node::armed_bit, std::memory_order_release);
        const size_t remaining = live_count_.load(std::memory_order_relaxed) - 1;
        live_count_.store(remaining, std::memory_order_release);
        if (remaining == 0) {
            cached_earliest_tick_.store(UINT64_MAX, std::memory_order_release);
            earliest_dirty_.store(false, std::memory_order_release);
        } else if (cancelled_tick <= cached_earliest_tick_.load(std::memory_order_relaxed)) {
            earliest_dirty_.store(true, std::memory_order_release);
        }
        return remove_result::removed;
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
                arm_locked(node, deadline_tick, payload);
                return true;
            }
        }
        if (retained)
            task_object::free(retained);
        return false;
    }

    remove_result hashed_timing_wheel::arm_replacing(timer_node& node, uint64_t deadline_tick, timer_payload payload) noexcept {
        task_object* retained = nullptr;
        bool has_retained = true;
        if (!payload.get_is_callback() && payload.task_target) {
            retained = task_object::use(payload.task_target);
            has_retained = (retained != nullptr);
            payload.task_target = retained;
        }
        remove_result prev = remove_result::not_armed;
        task_object* old_target = nullptr;
        bool armed_new = false;
        {
            std::lock_guard guard(wheel_lock_);
            prev = cancel_locked(node, old_target);
            if (has_retained && accepting_.load(std::memory_order_acquire)) {
                arm_locked(node, deadline_tick, payload);
                armed_new = true;
            }
        }
        if (!armed_new && retained)
            task_object::free(retained);
        if (old_target)
            task_object::free(old_target);
        return prev;
    }

    remove_result hashed_timing_wheel::cancel(timer_node& node) noexcept {
        remove_result res = remove_result::not_armed;
        task_object* old_target = nullptr;
        {
            std::lock_guard guard(wheel_lock_);
            res = cancel_locked(node, old_target);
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
                arm_locked(*n, n->deadline_tick, n->payload);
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

    size_t hashed_timing_wheel::cascade_boundary_locked(
        size_t level,
        size_t slot,
        uint64_t boundary,
        uint64_t target,
        timer_fire* out,
        size_t& count,
        size_t cap,
        bool& out_hit_cap
    ) noexcept {
        timer_node* n = slots_[level][slot];
        while (n) {
            timer_node* nxt = n->next;
            if (n->deadline_tick <= boundary || n->deadline_tick <= target) {
                if (count >= cap) {
                    out_hit_cap = true;
                    break;
                }
                const uint64_t ev_tick = (n->deadline_tick <= boundary) ? boundary : n->deadline_tick;
                detach_and_mark_fired_locked(*n, ev_tick, out[count++]);
            } else {
                unlink_locked(*n);
                const uint64_t delta = n->deadline_tick - boundary;
                const size_t finer = choose_level(delta);
                const size_t finer_slot = slot_of(n->deadline_tick, finer);
                link_head_locked(finer, finer_slot, *n);
                set_occupancy_locked(finer, finer_slot, true);
            }
            n = nxt;
        }
        return count;
    }

    size_t hashed_timing_wheel::advance_toward_locked(uint64_t target, timer_fire* out, size_t cap, bool& out_done) noexcept {
        size_t count = 0;
        out_done = false;
        uint64_t cur = current_tick_.load(std::memory_order_relaxed);

        while (cur < target && count < cap) {
            if (live_count_.load(std::memory_order_relaxed) == 0) {
                current_tick_.store(target, std::memory_order_release);
                cached_earliest_tick_.store(UINT64_MAX, std::memory_order_release);
                earliest_dirty_.store(false, std::memory_order_release);
                out_done = true;
                return count;
            }

            uint64_t best_tick = UINT64_MAX;
            bool any_found = false;

            const size_t l0_from = static_cast<size_t>((cur + 1ULL) & (SLOTS - 1));
            const int l0_occ = next_occupied_slot(level_occupancy_[0], l0_from);
            if (l0_occ >= 0) {
                const uint64_t dist = 1ULL + static_cast<uint64_t>((static_cast<size_t>(l0_occ) - l0_from) & (SLOTS - 1));
                if (cur <= UINT64_MAX - dist) {
                    const uint64_t l0_tick = cur + dist;
                    if (l0_tick <= target) {
                        best_tick = l0_tick;
                        any_found = true;
                    }
                }
            }

            for (size_t L = 1; L < LEVELS; ++L) {
                const uint64_t step = uint64_t(1) << (L * SLOT_BITS);
                const uint64_t low_mask = step - 1ULL;
                const uint64_t base = cur & ~low_mask;
                if (base > UINT64_MAX - step)
                    continue;
                const uint64_t next_zero = base + step;
                if (next_zero > target || (any_found && next_zero > best_tick))
                    continue;
                const size_t from_slot = slot_of(next_zero, L);
                const int occ = next_occupied_slot(level_occupancy_[L], from_slot);
                if (occ < 0)
                    continue;
                const uint64_t dist_slots = static_cast<uint64_t>((static_cast<size_t>(occ) - from_slot) & (SLOTS - 1));
                if (dist_slots > (UINT64_MAX - next_zero) / step)
                    continue;
                const uint64_t boundary = next_zero + dist_slots * step;
                if (boundary <= target && (!any_found || boundary < best_tick)) {
                    best_tick = boundary;
                    any_found = true;
                }
            }

            if (!any_found) {
                current_tick_.store(target, std::memory_order_release);
                const uint64_t min_tick = scan_earliest_tick_locked();
                cached_earliest_tick_.store(min_tick, std::memory_order_release);
                earliest_dirty_.store(false, std::memory_order_release);
                out_done = true;
                return count;
            }

            bool hit_cap = false;
            for (size_t L = LEVELS - 1; L >= 1; --L) {
                const uint64_t low_mask = (uint64_t(1) << (L * SLOT_BITS)) - 1ULL;
                if ((best_tick & low_mask) == 0) {
                    (void)cascade_boundary_locked(L, slot_of(best_tick, L), best_tick, target, out, count, cap, hit_cap);
                    if (hit_cap) {
                        current_tick_.store(best_tick - 1ULL, std::memory_order_release);
                        cached_earliest_tick_.store(best_tick, std::memory_order_release);
                        earliest_dirty_.store(false, std::memory_order_release);
                        return count;
                    }
                }
            }

            const size_t s0 = slot_of(best_tick, 0);
            timer_node* n = slots_[0][s0];
            while (n) {
                timer_node* nxt = n->next;
                if (n->deadline_tick <= best_tick) {
                    if (count >= cap) {
                        hit_cap = true;
                        break;
                    }
                    detach_and_mark_fired_locked(*n, best_tick, out[count++]);
                }
                n = nxt;
            }
            if (hit_cap) {
                current_tick_.store(best_tick - 1ULL, std::memory_order_release);
                cached_earliest_tick_.store(best_tick, std::memory_order_release);
                earliest_dirty_.store(false, std::memory_order_release);
                return count;
            }

            current_tick_.store(best_tick, std::memory_order_release);
            cur = best_tick;
        }

        if (cur >= target || live_count_.load(std::memory_order_relaxed) == 0) {
            if (cur < target)
                current_tick_.store(target, std::memory_order_release);
            out_done = true;
        }
        const uint64_t min_tick = scan_earliest_tick_locked();
        cached_earliest_tick_.store(min_tick, std::memory_order_release);
        earliest_dirty_.store(false, std::memory_order_release);
        return count;
    }

    uint64_t hashed_timing_wheel::scan_earliest_tick_locked() const noexcept {
        if (live_count_.load(std::memory_order_relaxed) == 0)
            return UINT64_MAX;

        const uint64_t cur = current_tick_.load(std::memory_order_relaxed);
        uint64_t min_tick = UINT64_MAX;
        bool has_min = false;

        const size_t l0_from = static_cast<size_t>((cur + 1ULL) & (SLOTS - 1));
        const int l0_occ = next_occupied_slot(level_occupancy_[0], l0_from);
        if (l0_occ >= 0) {
            const uint64_t dist = 1ULL + static_cast<uint64_t>((static_cast<size_t>(l0_occ) - l0_from) & (SLOTS - 1));
            min_tick = (cur <= UINT64_MAX - dist) ? (cur + dist) : UINT64_MAX;
            has_min = true;
        }

        for (size_t L = 1; L < LEVELS; ++L) {
            const uint64_t step = uint64_t(1) << (L * SLOT_BITS);
            const uint64_t low_mask = step - 1ULL;
            const uint64_t base = cur & ~low_mask;
            if (base > UINT64_MAX - step)
                continue;
            const uint64_t next_zero = base + step;
            if (has_min && next_zero >= min_tick)
                break;

            const size_t from_slot = slot_of(next_zero, L);
            const int occ = next_occupied_slot(level_occupancy_[L], from_slot);
            if (occ < 0)
                continue;

            const uint64_t dist_slots = static_cast<uint64_t>((static_cast<size_t>(occ) - from_slot) & (SLOTS - 1));
            const uint64_t slot_start = (dist_slots <= (UINT64_MAX - next_zero) / step)
                                            ? (next_zero + dist_slots * step)
                                            : UINT64_MAX;
            if (has_min && slot_start >= min_tick)
                continue;

            for (timer_node* n = slots_[L][static_cast<size_t>(occ)]; n; n = n->next) {
                if (!has_min || n->deadline_tick < min_tick) {
                    min_tick = n->deadline_tick;
                    has_min = true;
                }
            }
        }
        return has_min ? min_tick : UINT64_MAX;
    }

    fast_task::time_point hashed_timing_wheel::next_deadline() const noexcept {
        if (!earliest_dirty_.load(std::memory_order_acquire)) {
            const uint64_t cached = cached_earliest_tick_.load(std::memory_order_acquire);
            return (cached == UINT64_MAX) ? fast_task::time_point::max() : to_timepoint(cached);
        }
        std::lock_guard guard(wheel_lock_);
        const uint64_t min_tick = scan_earliest_tick_locked();
        const_cast<hashed_timing_wheel*>(this)->cached_earliest_tick_.store(min_tick, std::memory_order_release);
        const_cast<hashed_timing_wheel*>(this)->earliest_dirty_.store(false, std::memory_order_release);
        return (min_tick == UINT64_MAX) ? fast_task::time_point::max() : to_timepoint(min_tick);
    }

} // namespace fast_task
