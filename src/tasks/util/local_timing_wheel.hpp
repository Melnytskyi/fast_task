// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#pragma once
#include <array>
#include <atomic>
#include <bit>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <mutex>
#include <vector>

#include <fast_task/native/spin_lock.hpp>
#include <tasks/util/hashed_timing_wheel.hpp>
#include <tasks/util/macro.hpp>

namespace fast_task {
    // Tier-1 per-worker hashed timing wheel (~2.1 KiB, lazily acquired from
    // local_timing_registry by serving pool workers).
    //
    // Geometry: 4 levels x 64 slots = 2^24 ticks (~16.7 s at 1 us precision).
    // Any deadline >= 2^24 ticks ahead of current_tick_ falls back cleanly
    // to Tier-2 glob.timing.wheel.
    //
    // Concurrency invariant:
    //  - local_timing_wheel objects live inside local_timing_registry::slots[]
    //    until ~scheduler_runtime(), so reading n.owner_wheel and acquiring
    //    w->lock_ from any thread is always valid memory.
    //  - Lock order: never hold w->lock_ and glob.timing.wheel.wheel_lock_
    //    simultaneously. Migration detaches nodes under w->lock_ with
    //    owner_wheel == migrating_sentinel(), unlocks w->lock_, and then calls
    //    glob.timing.wheel.adopt_migrated_batch().
    class FT_API_LOCAL local_timing_wheel {
    public:
        static constexpr size_t LEVELS = 4;
        static constexpr size_t SLOT_BITS = 6;
        static constexpr size_t SLOTS = 1u << SLOT_BITS;
        static constexpr uint64_t MAX_SPAN_TICKS = uint64_t(1) << (LEVELS * SLOT_BITS);

        static local_timing_wheel* migrating_sentinel() noexcept {
            return reinterpret_cast<local_timing_wheel*>(uintptr_t(1));
        }

        local_timing_wheel(fast_task::time_point epoch, uint8_t slot_idx, std::atomic<uint64_t>& active_mask) noexcept;
        ~local_timing_wheel();

        local_timing_wheel(const local_timing_wheel&) = delete;
        local_timing_wheel& operator=(const local_timing_wheel&) = delete;

        bool try_arm(timer_node& node, uint64_t deadline_tick, timer_payload payload = {}) noexcept;
        remove_result cancel(timer_node& node) noexcept;

        // Resets current_tick_ when reused from registry freelist while empty.
        void reset_epoch_if_empty() noexcept;

        // Detaches all live nodes into a singly-linked list (next) with
        // owner_wheel = migrating_sentinel() so caller can adopt them into the global wheel.
        timer_node* detach_all_for_migration(uint64_t& earliest_tick_out) noexcept;

        bool has_live() const noexcept {
            return live_count_.load(std::memory_order_relaxed) != 0;
        }

        bool empty() const noexcept {
            return live_count_.load(std::memory_order_acquire) == 0;
        }

        size_t size() const noexcept {
            return live_count_.load(std::memory_order_acquire);
        }

        bool maybe_due(uint64_t now_ticks) const noexcept {
            if (live_count_.load(std::memory_order_relaxed) == 0)
                return false;
            if (earliest_dirty_.load(std::memory_order_acquire))
                return true;
            return cached_earliest_tick_.load(std::memory_order_acquire) <= now_ticks;
        }

        uint64_t to_ticks(fast_task::time_point tp) const noexcept;
        fast_task::time_point to_timepoint(uint64_t ticks) const noexcept;
        uint64_t next_deadline_tick() const noexcept;
        fast_task::time_point next_deadline() const noexcept;

        template <typename F>
        bool collect_expired(fast_task::time_point now, F&& handler) {
            const uint64_t target = to_ticks(now);
            if (!maybe_due(target))
                return false;
            if (current_tick_.load(std::memory_order_acquire) >= target)
                return false;
            bool any_collected = false;
            std::exception_ptr first_exc;
            for (;;) {
                constexpr size_t BATCH = 128;
                timer_fire batch[BATCH];
                size_t count = 0;
                bool done = false;
                {
                    std::lock_guard guard(lock_);
                    const uint64_t cur = current_tick_.load(std::memory_order_relaxed);
                    if (cur >= target) {
                        done = true;
                    } else if (live_count_.load(std::memory_order_relaxed) == 0) {
                        current_tick_.store(target, std::memory_order_release);
                        cached_earliest_tick_.store(UINT64_MAX, std::memory_order_release);
                        earliest_dirty_.store(false, std::memory_order_release);
                        done = true;
                    } else {
                        count = advance_toward_locked(target, batch, BATCH, done);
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

        template <typename F>
        bool clear_tasks_only(F&& handler) {
            if (live_count_.load(std::memory_order_acquire) == 0)
                return false;
            std::vector<timer_fire> fired;
            for (;;) {
                const size_t est = live_count_.load(std::memory_order_acquire);
                if (est == 0)
                    return false;
                if (fired.capacity() < est)
                    fired.reserve(est);

                std::lock_guard guard(lock_);
                const size_t actual_live = live_count_.load(std::memory_order_relaxed);
                if (fired.capacity() < actual_live)
                    continue;

                const uint64_t cur = current_tick_.load(std::memory_order_relaxed);
                const uint64_t now_ticks = to_ticks(fast_task::clock::now());
                const uint64_t fire_tick = (now_ticks > cur) ? now_ticks : cur;
                for (size_t L = 0; L < LEVELS; ++L) {
                    uint64_t bits = level_occupancy_[L];
                    while (bits != 0) {
                        const size_t slot = static_cast<size_t>(std::countr_zero(bits));
                        bits &= bits - 1;
                        timer_node* n = slots_[L][slot];
                        while (n) {
                            timer_node* nxt = n->next;
                            if (!n->payload.get_is_callback()) {
                                unlink_locked(*n);
                                detach_and_record_locked(*n, fire_tick, fired);
                            }
                            n = nxt;
                        }
                    }
                }
                const size_t rem = live_count_.load(std::memory_order_relaxed);
                if (rem == 0) {
                    current_tick_.store(fire_tick, std::memory_order_release);
                    cached_earliest_tick_.store(UINT64_MAX, std::memory_order_release);
                    clear_active_bit_locked();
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

        template <typename F>
        void clear(F&& handler) {
            std::vector<timer_fire> fired;
            for (;;) {
                const size_t est = live_count_.load(std::memory_order_acquire);
                if (est == 0)
                    return;
                if (fired.capacity() < est)
                    fired.reserve(est);

                std::lock_guard guard(lock_);
                const size_t actual_live = live_count_.load(std::memory_order_relaxed);
                if (fired.capacity() < actual_live)
                    continue;

                const uint64_t cur = current_tick_.load(std::memory_order_relaxed);
                const uint64_t now_ticks = to_ticks(fast_task::clock::now());
                const uint64_t fire_tick = (now_ticks > cur) ? now_ticks : cur;
                for (size_t L = 0; L < LEVELS; ++L) {
                    uint64_t bits = level_occupancy_[L];
                    level_occupancy_[L] = 0;
                    while (bits != 0) {
                        const size_t slot = static_cast<size_t>(std::countr_zero(bits));
                        bits &= bits - 1;
                        timer_node* n = slots_[L][slot];
                        slots_[L][slot] = nullptr;
                        while (n) {
                            timer_node* nxt = n->next;
                            detach_and_record_locked(*n, fire_tick, fired);
                            n = nxt;
                        }
                    }
                }
                current_tick_.store(fire_tick, std::memory_order_release);
                cached_earliest_tick_.store(UINT64_MAX, std::memory_order_release);
                earliest_dirty_.store(false, std::memory_order_release);
                clear_active_bit_locked();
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
        }

    private:
        friend class local_timing_registry;
        friend remove_result cancel_timer_node(timer_node& n) noexcept;

        alignas(64) mutable fast_task::native::spin_lock lock_;
        alignas(64) timer_node* slots_[LEVELS][SLOTS]{};
        alignas(64) uint64_t level_occupancy_[LEVELS]{};
        std::atomic<uint64_t> current_tick_{0};
        std::atomic<size_t> live_count_{0};
        std::atomic<uint64_t> cached_earliest_tick_{UINT64_MAX};
        std::atomic<bool> earliest_dirty_{false};
        const uint8_t registry_slot_;
        const fast_task::time_point epoch_;
        std::atomic<uint64_t>& active_mask_;
        local_timing_wheel* freelist_next_ = nullptr;

        static size_t slot_of(uint64_t tick, size_t level) noexcept;
        static size_t choose_level(uint64_t delta) noexcept;
        static int next_occupied_slot(uint64_t mask, size_t from) noexcept;
        static timer_fire make_fire_event_locked(timer_node& n, uint64_t tick) noexcept;

        void set_active_bit_locked() noexcept {
            active_mask_.fetch_or(uint64_t(1) << registry_slot_, std::memory_order_release);
        }

        void clear_active_bit_locked() noexcept {
            active_mask_.fetch_and(~(uint64_t(1) << registry_slot_), std::memory_order_release);
        }

        uint64_t scan_earliest_tick_locked() const noexcept;
        void set_occupancy_locked(size_t level, size_t slot, bool occupied) noexcept;
        void link_head_locked(size_t level, size_t slot, timer_node& n) noexcept;
        void unlink_locked(timer_node& n) noexcept;
        void detach_and_mark_fired_locked(timer_node& n, uint64_t tick, timer_fire& out) noexcept;
        void detach_and_record_locked(timer_node& n, uint64_t tick, std::vector<timer_fire>& out);
        void arm_locked(timer_node& n, uint64_t deadline, const timer_payload& payload) noexcept;
        remove_result cancel_locked(timer_node& n, task_object*& out_release) noexcept;
        size_t advance_toward_locked(uint64_t target, timer_fire* out, size_t cap, bool& out_done) noexcept;
        size_t cascade_boundary_locked(size_t level, size_t slot, uint64_t boundary, uint64_t target, timer_fire* out, size_t& count, size_t cap, bool& out_hit_cap) noexcept;
    };

    class FT_API_LOCAL local_timing_registry {
    public:
        static constexpr size_t max_slots = 64;

        std::atomic<uint64_t> active_mask{0};
        std::atomic<size_t> migrating_count{0};
        std::array<std::atomic<local_timing_wheel*>, max_slots> slots{};

        local_timing_registry() noexcept = default;
        ~local_timing_registry();

        local_timing_registry(const local_timing_registry&) = delete;
        local_timing_registry& operator=(const local_timing_registry&) = delete;

        local_timing_wheel* acquire(fast_task::time_point epoch) noexcept;
        void release(local_timing_wheel* w) noexcept;

        bool empty() const noexcept {
            return active_mask.load(std::memory_order_acquire) == 0 &&
                   migrating_count.load(std::memory_order_acquire) == 0;
        }

        uint64_t earliest_tick() const noexcept;
        fast_task::time_point earliest_deadline() const noexcept;
        bool has_any_due(uint64_t now_ticks) const noexcept;
        size_t total_size() const noexcept;

        template <typename F>
        bool collect_all_due(fast_task::time_point now, uint64_t now_ticks, F&& handler) {
            uint64_t mask = active_mask.load(std::memory_order_acquire);
            if (!mask)
                return false;
            bool any = false;
            while (mask != 0) {
                const uint32_t idx = static_cast<uint32_t>(std::countr_zero(mask));
                mask &= mask - 1;
                if (local_timing_wheel* w = slots[idx].load(std::memory_order_acquire)) {
                    if (w->maybe_due(now_ticks)) {
                        if (w->collect_expired(now, handler))
                            any = true;
                    }
                }
            }
            return any;
        }

        template <typename F>
        bool clear_all_tasks_only(F&& handler) {
            uint64_t mask = active_mask.load(std::memory_order_acquire);
            if (!mask)
                return false;
            bool any = false;
            while (mask != 0) {
                const uint32_t idx = static_cast<uint32_t>(std::countr_zero(mask));
                mask &= mask - 1;
                if (local_timing_wheel* w = slots[idx].load(std::memory_order_acquire)) {
                    if (w->clear_tasks_only(handler))
                        any = true;
                }
            }
            return any;
        }

    private:
        mutable fast_task::native::spin_lock reg_lock_;
        local_timing_wheel* freelist_ = nullptr;
        uint8_t next_new_slot_ = 0;
    };
} // namespace fast_task
