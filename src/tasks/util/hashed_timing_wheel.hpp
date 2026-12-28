// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#pragma once
#include <atomic>
#include <bit>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <fast_task/native/spin_lock.hpp>
#include <fast_task/internal/task_object.hpp>
#include <fast_task/task.hpp>
#include <mutex>
#include <tasks/util/fixed_pool_allocator.hpp>
#include <tasks/util/macro.hpp>

namespace fast_task {
    class hashed_timing_wheel;
    class local_timing_wheel;
    struct task_object;

    enum class remove_result : uint8_t {
        not_armed = 0,
        removed = 1,
        fired = 2
    };

    struct FT_API_LOCAL timer_payload {
        static constexpr uint8_t flag_is_cold = 1u << 0;
        static constexpr uint8_t flag_cancel_on_fire = 1u << 1;
        static constexpr uint8_t flag_is_callback = 1u << 2;

        task_object* task_target = nullptr;
        uint16_t check_id = 0;
        uint8_t flags = 0;
        void* cb_ctx = nullptr;

        static timer_payload make_callback(void (*fn)(void*) noexcept, void* ctx) noexcept {
            timer_payload p{};
            p.task_target = reinterpret_cast<task_object*>(reinterpret_cast<uintptr_t>(fn));
            p.flags = flag_is_callback;
            p.cb_ctx = ctx;
            return p;
        }

        auto callback_fn() const noexcept -> void (*)(void*) noexcept {
            return reinterpret_cast<void (*)(void*) noexcept>(reinterpret_cast<uintptr_t>(task_target));
        }

        bool get_is_cold() const noexcept {
            return (flags & flag_is_cold) != 0;
        }

        bool get_cancel_on_fire() const noexcept {
            return (flags & flag_cancel_on_fire) != 0;
        }

        bool get_is_callback() const noexcept {
            return (flags & flag_is_callback) != 0;
        }
    };

    struct FT_API_LOCAL timer_fire {
        task awake_task;
        void (*cb_fn)(void*) noexcept = nullptr;
        void* cb_ctx = nullptr;
        uint16_t check_id = 0;
        uint8_t flags = 0;
        uint64_t fired_tick = 0;
        uint32_t generation = 0;

        bool get_is_cold() const noexcept {
            return (flags & timer_payload::flag_is_cold) != 0;
        }

        bool get_cancel_on_fire() const noexcept {
            return (flags & timer_payload::flag_cancel_on_fire) != 0;
        }

        bool get_is_callback() const noexcept {
            return (flags & timer_payload::flag_is_callback) != 0;
        }
    };

    // Caller-owned timing-wheel node for the single global hashed_timing_wheel.
    // The wheel only links/unlinks it under wheel_lock_ while armed.
    struct FT_API_LOCAL timer_node {
        static constexpr uint32_t armed_bit = 1u << 0;
        static constexpr uint32_t fired_bit = 1u << 1;
        static constexpr uint32_t gen_shift = 2u;
        static constexpr uint32_t gen_mask = (1u << 30) - 1u;

        timer_node* next = nullptr;
        timer_node* prev = nullptr;
        uint64_t deadline_tick = 0;
        timer_payload payload{};
        std::atomic<uint32_t> state_flags{0};
        uint16_t arena_offset_pages = 0;
        uint8_t slot_level = 0;
        uint8_t slot_index = 0;
        std::atomic<local_timing_wheel*> owner_wheel{nullptr};

        timer_node() noexcept = default;
        timer_node(const timer_node&) = delete;
        timer_node& operator=(const timer_node&) = delete;
        inline ~timer_node() noexcept;

        uint32_t generation() const noexcept {
            return (state_flags.load(std::memory_order_relaxed) >> gen_shift) & gen_mask;
        }

    private:
        friend class hashed_timing_wheel;
        friend class local_timing_wheel;
        friend remove_result cancel_timer_node(timer_node& n) noexcept;
        static void unlink_on_destroy(timer_node& n) noexcept;
    };

    remove_result FT_API_LOCAL cancel_timer_node(timer_node& n) noexcept;

    static_assert(sizeof(timer_node) <= 64 && alignof(timer_node) <= alignof(std::max_align_t), "timer_node must fit in 64 bytes and enter_state alignment");

    struct FT_API_LOCAL timing_block_traits {
        template <size_t BlockSize>
        static uint16_t get_arena_offset(const void* node) noexcept {
            return static_cast<const timer_node*>(node)->arena_offset_pages;
        }

        template <size_t BlockSize>
        static void set_arena_offset(void* node, uint16_t offset) noexcept {
            static_cast<timer_node*>(node)->arena_offset_pages = offset;
        }

        static void init_block(void*) noexcept {}
    };

    class FT_API_LOCAL timing_allocator
        : public fixed_pool_allocator<64, 64, 128, 256, 1024, 131072, timing_block_traits> {
    public:
        using base_t = fixed_pool_allocator<64, 64, 128, 256, 1024, 131072, timing_block_traits>;
        static_assert(block_size == 64 && block_alignment == 64, "timing_allocator blocks must match 64-byte timer_node");
        using base_t::base_t;

        free_node* pop_batch(size_t count, size_t& out_count, size_t shard_hint = 0) {
            return base_t::pop_batch(count, out_count, shard_hint);
        }

        free_node* pop_batch(size_t count) {
            size_t unused = 0;
            return base_t::pop_batch(count, unused, 0);
        }
    };

    struct FT_API_LOCAL tl_timing_alloc_cache {
        tl_pool_alloc_cache<timing_allocator> cache;

        void* allocate();
        void deallocate(void* p);
        void release();
    };

    class FT_API_LOCAL hashed_timing_wheel {
    public:
        static constexpr size_t LEVELS = 8;
        static constexpr size_t SLOT_BITS = 8;
        static constexpr size_t SLOTS = 1u << SLOT_BITS;
        static constexpr size_t OCCUPANCY_WORDS = SLOTS / 64;

        hashed_timing_wheel();
        ~hashed_timing_wheel();

        hashed_timing_wheel(const hashed_timing_wheel&) = delete;
        hashed_timing_wheel& operator=(const hashed_timing_wheel&) = delete;

        bool arm(timer_node& node, uint64_t deadline_tick, timer_payload payload = {}) noexcept;
        remove_result arm_replacing(timer_node& node, uint64_t deadline_tick, timer_payload payload = {}) noexcept;
        remove_result cancel(timer_node& node) noexcept;
        void adopt_migrated_batch(timer_node* head) noexcept;

        template <typename F>
        void collect_expired(fast_task::time_point now, F&& handler) {
            const uint64_t target = to_ticks(now);
            if (current_tick_.load(std::memory_order_acquire) >= target)
                return;
            if (target < cached_earliest_tick_.load(std::memory_order_acquire))
                return;
            std::exception_ptr first_exc;
            for (;;) {
                constexpr size_t BATCH = 256;
                timer_fire batch[BATCH];
                size_t count = 0;
                bool done = false;
                {
                    std::lock_guard guard(wheel_lock_);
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
        }

        template <typename F>
        void clear(F&& handler) {
            std::vector<timer_fire> fired;
            for (;;) {
                const size_t est = live_count_.load(std::memory_order_acquire);
                if (est != 0 && fired.capacity() < est)
                    fired.reserve(est);

                std::lock_guard guard(wheel_lock_);
                const size_t actual_live = live_count_.load(std::memory_order_relaxed);
                if (fired.capacity() < actual_live)
                    continue;

                const uint64_t cur = current_tick_.load(std::memory_order_relaxed);
                const uint64_t now_ticks = to_ticks(fast_task::clock::now());
                const uint64_t new_tick = (now_ticks > cur) ? now_ticks : cur;
                for (size_t L = 0; L < LEVELS; ++L) {
                    for (size_t w = 0; w < OCCUPANCY_WORDS; ++w) {
                        uint64_t bits = level_occupancy_[L][w];
                        level_occupancy_[L][w] = 0;
                        while (bits != 0) {
                            const size_t bit = static_cast<size_t>(std::countr_zero(bits));
                            bits &= bits - 1;
                            const size_t slot = w * 64 + bit;
                            timer_node* n = slots_[L][slot];
                            slots_[L][slot] = nullptr;
                            while (n) {
                                timer_node* nxt = n->next;
                                detach_and_record_locked(*n, new_tick, fired);
                                n = nxt;
                            }
                        }
                    }
                }
                current_tick_.store(new_tick, std::memory_order_release);
                cached_earliest_tick_.store(UINT64_MAX, std::memory_order_release);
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
        }

        // Drain all task-bound timers immediately (used during scheduler shutdown so
        // sleeping tasks wake promptly) while leaving unexpired callback timers
        // (such as active I/O deadline guards) armed until their real deadline or disarm.
        template <typename F>
        void clear_tasks_only(F&& handler) {
            std::vector<timer_fire> fired;
            for (;;) {
                const size_t est = live_count_.load(std::memory_order_acquire);
                if (est != 0 && fired.capacity() < est)
                    fired.reserve(est);

                std::lock_guard guard(wheel_lock_);
                const size_t actual_live = live_count_.load(std::memory_order_relaxed);
                if (fired.capacity() < actual_live)
                    continue;

                const uint64_t cur = current_tick_.load(std::memory_order_relaxed);
                const uint64_t now_ticks = to_ticks(fast_task::clock::now());
                const uint64_t fire_tick = (now_ticks > cur) ? now_ticks : cur;
                for (size_t L = 0; L < LEVELS; ++L) {
                    for (size_t w = 0; w < OCCUPANCY_WORDS; ++w) {
                        uint64_t bits = level_occupancy_[L][w];
                        while (bits != 0) {
                            const size_t bit = static_cast<size_t>(std::countr_zero(bits));
                            bits &= bits - 1;
                            const size_t slot = w * 64 + bit;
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
                }
                if (live_count_.load(std::memory_order_relaxed) == 0) {
                    current_tick_.store(fire_tick, std::memory_order_release);
                    cached_earliest_tick_.store(UINT64_MAX, std::memory_order_release);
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
        }

        uint64_t to_ticks(fast_task::time_point tp) const noexcept;
        fast_task::time_point to_timepoint(uint64_t ticks) const noexcept;
        fast_task::time_point next_deadline() const noexcept;

        fast_task::time_point epoch() const noexcept {
            return epoch_;
        }

        bool empty() const noexcept {
            return live_count_.load(std::memory_order_acquire) == 0;
        }

        bool is_alive() const noexcept {
            return alive_.load(std::memory_order_acquire);
        }

        size_t size() const noexcept {
            return live_count_.load(std::memory_order_acquire);
        }

    private:
        alignas(64) mutable fast_task::native::spin_lock wheel_lock_;
        alignas(64) timer_node* slots_[LEVELS][SLOTS]{};
        alignas(64) uint64_t level_occupancy_[LEVELS][OCCUPANCY_WORDS]{};
        alignas(64) std::atomic<uint64_t> current_tick_{0};
        std::atomic<size_t> live_count_{0};
        std::atomic<uint64_t> cached_earliest_tick_{UINT64_MAX};
        std::atomic<bool> earliest_dirty_{false};
        std::atomic<bool> accepting_{false};
        std::atomic<bool> alive_{false};
        std::atomic<size_t> active_teardown_users_{0};
        const fast_task::time_point epoch_;

        friend struct timer_node;

        static size_t slot_of(uint64_t tick, size_t level) noexcept;
        static size_t choose_level(uint64_t delta) noexcept;
        static int next_occupied_slot(const uint64_t* occupancy, size_t from) noexcept;
        static timer_fire make_fire_event_locked(timer_node& n, uint64_t tick) noexcept;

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

    inline timer_node::~timer_node() noexcept {
        if ((state_flags.load(std::memory_order_acquire) & armed_bit) != 0)
            unlink_on_destroy(*this);
    }

} // namespace fast_task
