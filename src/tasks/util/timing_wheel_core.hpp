// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#pragma once
#include <algorithm>
#include <atomic>
#include <bit>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <limits>
#include <mutex>
#include <vector>

#include <tasks/util/macro.hpp>

namespace fast_task {
    // Shared hierarchical hashed timing-wheel storage and algorithms used by both
    // the Tier-2 global hashed_timing_wheel (8 x 256) and Tier-1 per-worker
    // local_timing_wheel (4 x 64).
    //
    // Caller owns synchronization (`wheel_lock`) and any external owner/mask hooks.
    template <size_t Levels, size_t SlotBits, class Hooks>
    struct FT_API_LOCAL timing_wheel_core {
        static constexpr size_t LEVELS = Levels;
        static constexpr size_t SLOT_BITS = SlotBits;
        static constexpr size_t SLOTS = size_t(1) << SLOT_BITS;
        static constexpr size_t OCCUPANCY_WORDS = (SLOTS + 63u) / 64u;
        static constexpr uint64_t TICK_US = FT_TIMER_PRECISION;
        static constexpr uint64_t TICK_NS = TICK_US * 1000ULL;

        alignas(64) timer_node* slots_[LEVELS][SLOTS]{};
        alignas(64) uint64_t level_occupancy_[LEVELS][OCCUPANCY_WORDS]{};
        alignas(64) std::atomic<uint64_t> current_tick_{0};
        std::atomic<size_t> live_count_{0};
        std::atomic<uint64_t> cached_earliest_tick_{UINT64_MAX};
        std::atomic<bool> earliest_dirty_{false};

        static size_t slot_of(uint64_t tick, size_t level) noexcept {
            return static_cast<size_t>((tick >> (level * SLOT_BITS)) & (SLOTS - 1));
        }

        static size_t choose_level(uint64_t delta) noexcept {
            const size_t bits = static_cast<size_t>(std::bit_width(delta));
            const size_t level = (bits == 0) ? 0 : (bits - 1) / SLOT_BITS;
            return level < LEVELS ? level : (LEVELS - 1);
        }

        static int next_occupied_slot(const uint64_t* occupancy, size_t from) noexcept {
            if constexpr (OCCUPANCY_WORDS == 1) {
                const uint64_t mask = occupancy[0];
                if (!mask)
                    return -1;
                const uint64_t tail = mask & (~uint64_t(0) << from);
                return static_cast<int>(std::countr_zero(tail ? tail : mask));
            } else {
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
        }

        static uint64_t to_ticks(fast_task::time_point epoch, fast_task::time_point tp) noexcept {
            if (tp <= epoch)
                return 0;
            const auto dur = (epoch < fast_task::time_point{} && tp > fast_task::time_point::max() + epoch.time_since_epoch())
                                 ? fast_task::duration::max()
                                 : (tp - epoch);
            const auto us = std::chrono::duration_cast<std::chrono::microseconds>(dur).count();
            if (us <= 0)
                return 0;
            const uint64_t u = static_cast<uint64_t>(us);
            if constexpr (TICK_US == 1)
                return u;
            return (u / TICK_US) + ((u % TICK_US) ? 1u : 0u);
        }

        static fast_task::time_point to_timepoint(fast_task::time_point epoch, uint64_t ticks) noexcept {
            using rep = fast_task::time_point::rep;
            constexpr uint64_t max_rep = static_cast<uint64_t>(std::numeric_limits<rep>::max());
            const auto rem_ns = (fast_task::time_point::max() - epoch).count();
            const uint64_t rem = rem_ns > 0 ? static_cast<uint64_t>(rem_ns) : 0ULL;
            const uint64_t max_dur_ticks = (std::min)(rem / TICK_NS, max_rep);
            if (ticks >= max_dur_ticks)
                return fast_task::time_point::max();
            return epoch + std::chrono::microseconds(static_cast<rep>(ticks * TICK_US));
        }

        static timer_fire make_fire_event_locked(timer_node& n, uint64_t tick) noexcept {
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

        void set_occupancy_locked(size_t level, size_t slot, bool occupied) noexcept {
            const uint64_t mask = uint64_t(1) << (slot & 63);
            if (occupied)
                level_occupancy_[level][slot >> 6] |= mask;
            else
                level_occupancy_[level][slot >> 6] &= ~mask;
        }

        void link_head_locked(size_t level, size_t slot, timer_node& n) noexcept {
            timer_node* old_head = slots_[level][slot];
            n.prev = nullptr;
            n.next = old_head;
            if (old_head)
                old_head->prev = &n;
            slots_[level][slot] = &n;
            n.slot_level = static_cast<uint8_t>(level);
            n.slot_index = static_cast<uint8_t>(slot);
        }

        void unlink_locked(timer_node& n) noexcept {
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

        void finish_detach_locked(timer_node& n, Hooks& hooks) noexcept {
            const uint32_t gen = (n.state_flags.load(std::memory_order_relaxed) >> timer_node::gen_shift) & timer_node::gen_mask;
            // Clear owner_wheel BEFORE clearing armed_bit so a concurrent ~timer_node()
            // observing armed_bit == 0 is guaranteed no thread will touch n again.
            hooks.on_node_detached(n);
            n.state_flags.store((gen << timer_node::gen_shift) | timer_node::fired_bit, std::memory_order_release);
            const size_t remaining = live_count_.load(std::memory_order_relaxed) - 1;
            live_count_.store(remaining, std::memory_order_release);
            if (remaining == 0)
                hooks.on_became_empty();
        }

        void detach_and_mark_fired_locked(timer_node& n, uint64_t tick, timer_fire& out, Hooks& hooks) noexcept {
            unlink_locked(n);
            out = make_fire_event_locked(n, tick);
            finish_detach_locked(n, hooks);
        }

        void detach_and_record_locked(timer_node& n, uint64_t tick, std::vector<timer_fire>& out, Hooks& hooks) {
            n.prev = nullptr;
            n.next = nullptr;
            out.push_back(make_fire_event_locked(n, tick));
            finish_detach_locked(n, hooks);
        }

        void arm_locked(timer_node& n, uint64_t deadline, const timer_payload& payload, fast_task::time_point epoch, Hooks& hooks) noexcept {
            uint64_t cur = current_tick_.load(std::memory_order_relaxed);
            const bool was_empty = (live_count_.load(std::memory_order_relaxed) == 0);
            if (was_empty) {
                const uint64_t now_ticks = to_ticks(epoch, fast_task::clock::now());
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
            hooks.on_node_armed(n);
            const uint32_t st = n.state_flags.load(std::memory_order_relaxed);
            const uint32_t gen = ((st >> timer_node::gen_shift) + 1u) & timer_node::gen_mask;
            n.state_flags.store((gen << timer_node::gen_shift) | timer_node::armed_bit, std::memory_order_release);
            live_count_.store(live_count_.load(std::memory_order_relaxed) + 1, std::memory_order_release);
            if (was_empty)
                hooks.on_became_nonempty();
            const uint64_t prev_earliest = cached_earliest_tick_.load(std::memory_order_relaxed);
            if (was_empty || d < prev_earliest) {
                cached_earliest_tick_.store(d, std::memory_order_release);
                if (was_empty)
                    earliest_dirty_.store(false, std::memory_order_release);
            }
        }

        remove_result cancel_locked(timer_node& n, task_object*& out_release, Hooks& hooks) noexcept {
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
            hooks.on_node_detached(n);
            n.state_flags.store(st & ~timer_node::armed_bit, std::memory_order_release);
            const size_t remaining = live_count_.load(std::memory_order_relaxed) - 1;
            live_count_.store(remaining, std::memory_order_release);
            if (remaining == 0) {
                cached_earliest_tick_.store(UINT64_MAX, std::memory_order_release);
                earliest_dirty_.store(false, std::memory_order_release);
                hooks.on_became_empty();
            } else if (cancelled_tick <= cached_earliest_tick_.load(std::memory_order_relaxed)) {
                earliest_dirty_.store(true, std::memory_order_release);
            }
            return remove_result::removed;
        }

        size_t cascade_boundary_locked(
            size_t level,
            size_t slot,
            uint64_t boundary,
            uint64_t target,
            timer_fire* out,
            size_t& count,
            size_t cap,
            bool& out_hit_cap,
            Hooks& hooks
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
                    detach_and_mark_fired_locked(*n, ev_tick, out[count++], hooks);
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

        size_t advance_toward_locked(uint64_t target, timer_fire* out, size_t cap, bool& out_done, Hooks& hooks) noexcept {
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
                    cached_earliest_tick_.store(scan_earliest_tick_locked(), std::memory_order_release);
                    earliest_dirty_.store(false, std::memory_order_release);
                    out_done = true;
                    return count;
                }

                bool hit_cap = false;
                for (size_t L = LEVELS - 1; L >= 1; --L) {
                    const uint64_t low_mask = (uint64_t(1) << (L * SLOT_BITS)) - 1ULL;
                    if ((best_tick & low_mask) == 0) {
                        (void)cascade_boundary_locked(L, slot_of(best_tick, L), best_tick, target, out, count, cap, hit_cap, hooks);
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
                        detach_and_mark_fired_locked(*n, best_tick, out[count++], hooks);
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
            cached_earliest_tick_.store(scan_earliest_tick_locked(), std::memory_order_release);
            earliest_dirty_.store(false, std::memory_order_release);
            return count;
        }

        uint64_t scan_earliest_tick_locked() const noexcept {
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

        template <size_t BatchSize, class Lock, class F>
        bool collect_expired(Lock& lock, fast_task::time_point epoch, fast_task::time_point now, F&& handler, Hooks& hooks) {
            const uint64_t target = to_ticks(epoch, now);
            if (current_tick_.load(std::memory_order_acquire) >= target)
                return false;
            if (target < cached_earliest_tick_.load(std::memory_order_acquire))
                return false;
            bool any_collected = false;
            std::exception_ptr first_exc;
            for (;;) {
                timer_fire batch[BatchSize];
                size_t count = 0;
                bool done = false;
                {
                    std::lock_guard guard(lock);
                    const uint64_t cur = current_tick_.load(std::memory_order_relaxed);
                    if (cur >= target) {
                        done = true;
                    } else if (live_count_.load(std::memory_order_relaxed) == 0) {
                        current_tick_.store(target, std::memory_order_release);
                        cached_earliest_tick_.store(UINT64_MAX, std::memory_order_release);
                        earliest_dirty_.store(false, std::memory_order_release);
                        done = true;
                    } else {
                        count = advance_toward_locked(target, batch, BatchSize, done, hooks);
                    }
                }
                if (count != 0)
                    any_collected = true;
                for (size_t i = 0; i < count; ++i) {
                    try {
                        handler(std::move(batch[i]));
                    } catch (...) {
                        if (!first_exc)
                            first_exc = std::current_exception();
                    }
                }
                if (done)
                    break;
            }
            if (first_exc)
                std::rethrow_exception(first_exc);
            return any_collected;
        }

        template <bool TasksOnly, class Lock, class F>
        bool clear_impl(Lock& lock, fast_task::time_point epoch, F&& handler, Hooks& hooks) {
            std::vector<timer_fire> fired;
            for (;;) {
                const size_t est = live_count_.load(std::memory_order_acquire);
                if (est == 0 && !TasksOnly)
                    return false;
                if (est != 0 && fired.capacity() < est)
                    fired.reserve(est);

                std::lock_guard guard(lock);
                const size_t actual_live = live_count_.load(std::memory_order_relaxed);
                if (fired.capacity() < actual_live)
                    continue;

                const uint64_t cur = current_tick_.load(std::memory_order_relaxed);
                const uint64_t now_ticks = to_ticks(epoch, fast_task::clock::now());
                const uint64_t fire_tick = (now_ticks > cur) ? now_ticks : cur;
                for (size_t L = 0; L < LEVELS; ++L) {
                    for (size_t w = 0; w < OCCUPANCY_WORDS; ++w) {
                        uint64_t bits = level_occupancy_[L][w];
                        if constexpr (!TasksOnly)
                            level_occupancy_[L][w] = 0;
                        while (bits != 0) {
                            const size_t bit = static_cast<size_t>(std::countr_zero(bits));
                            bits &= bits - 1;
                            const size_t slot = w * 64 + bit;
                            timer_node* n = slots_[L][slot];
                            if constexpr (!TasksOnly)
                                slots_[L][slot] = nullptr;
                            while (n) {
                                timer_node* nxt = n->next;
                                if constexpr (TasksOnly) {
                                    if (!n->payload.get_is_callback()) {
                                        unlink_locked(*n);
                                        detach_and_record_locked(*n, fire_tick, fired, hooks);
                                    }
                                } else {
                                    detach_and_record_locked(*n, fire_tick, fired, hooks);
                                }
                                n = nxt;
                            }
                        }
                    }
                }
                if (live_count_.load(std::memory_order_relaxed) == 0) {
                    current_tick_.store(fire_tick, std::memory_order_release);
                    cached_earliest_tick_.store(UINT64_MAX, std::memory_order_release);
                    hooks.on_became_empty();
                } else {
                    cached_earliest_tick_.store(scan_earliest_tick_locked(), std::memory_order_release);
                }
                earliest_dirty_.store(false, std::memory_order_release);
                break;
            }

            std::exception_ptr first_exc;
            for (auto& ev : fired) {
                try {
                    handler(std::move(ev));
                } catch (...) {
                    if (!first_exc)
                        first_exc = std::current_exception();
                }
            }
            if (first_exc)
                std::rethrow_exception(first_exc);
            return !fired.empty();
        }
    };
} // namespace fast_task
