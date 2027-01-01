// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#pragma once
#include <array>
#include <atomic>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <mutex>

#include <fast_task/native/spin_lock.hpp>
#include <tasks/util/hashed_timing_wheel.hpp>
#include <tasks/util/macro.hpp>
#include <tasks/util/timing_wheel_core.hpp>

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

        static local_timing_wheel* global_wheel_sentinel() noexcept {
            return reinterpret_cast<local_timing_wheel*>(uintptr_t(2));
        }

        local_timing_wheel(fast_task::time_point epoch, uint8_t slot_idx, std::atomic<uint64_t>& active_mask) noexcept;
        ~local_timing_wheel();

        local_timing_wheel(const local_timing_wheel&) = delete;
        local_timing_wheel& operator=(const local_timing_wheel&) = delete;

        bool try_arm(timer_node& node, uint64_t deadline_tick, timer_payload payload = {}) noexcept;
        void reset_epoch_if_empty() noexcept;
        timer_node* detach_all_for_migration(uint64_t& earliest_tick_out) noexcept;

        bool has_live() const noexcept {
            return core_.live_count_.load(std::memory_order_relaxed) != 0;
        }

        bool empty() const noexcept {
            return core_.live_count_.load(std::memory_order_acquire) == 0;
        }

        size_t size() const noexcept {
            return core_.live_count_.load(std::memory_order_acquire);
        }

        bool maybe_due(uint64_t now_ticks) const noexcept {
            if (core_.live_count_.load(std::memory_order_relaxed) == 0)
                return false;
            if (core_.earliest_dirty_.load(std::memory_order_acquire))
                return true;
            return core_.cached_earliest_tick_.load(std::memory_order_acquire) <= now_ticks;
        }

        uint64_t to_ticks(fast_task::time_point tp) const noexcept;
        fast_task::time_point to_timepoint(uint64_t ticks) const noexcept;
        uint64_t next_deadline_tick() const noexcept;
        fast_task::time_point next_deadline() const noexcept;

        template <typename F>
        bool collect_expired(fast_task::time_point now, F&& handler) {
            if (!maybe_due(to_ticks(now)))
                return false;
            return core_.template collect_expired<128>(lock_, epoch_, now, std::forward<F>(handler), hooks_);
        }

        template <typename F>
        bool clear_tasks_only(F&& handler) {
            if (core_.live_count_.load(std::memory_order_acquire) == 0)
                return false;
            return core_.template clear_impl<true>(lock_, epoch_, std::forward<F>(handler), hooks_);
        }

        template <typename F>
        void clear(F&& handler) {
            (void)core_.template clear_impl<false>(lock_, epoch_, std::forward<F>(handler), hooks_);
        }

    private:
        friend class local_timing_registry;
        friend remove_result cancel_timer_node(timer_node& n) noexcept;

        struct hooks {
            local_timing_wheel* self;
            void on_node_armed(timer_node& n) noexcept {
                n.owner_wheel.store(self, std::memory_order_release);
            }
            static void on_node_detached(timer_node& n) noexcept {
                n.owner_wheel.store(nullptr, std::memory_order_release);
            }
            void on_became_nonempty() noexcept {
                self->active_mask_.fetch_or(uint64_t(1) << self->registry_slot_, std::memory_order_release);
            }
            void on_became_empty() noexcept {
                self->active_mask_.fetch_and(~(uint64_t(1) << self->registry_slot_), std::memory_order_release);
            }
        };
        using core_t = timing_wheel_core<LEVELS, SLOT_BITS, hooks>;

        alignas(64) mutable fast_task::native::spin_lock lock_;
        core_t core_{};
        const uint8_t registry_slot_;
        const fast_task::time_point epoch_;
        std::atomic<uint64_t>& active_mask_;
        hooks hooks_;
        local_timing_wheel* freelist_next_ = nullptr;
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
                    if (w->maybe_due(now_ticks) && w->collect_expired(now, handler))
                        any = true;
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
