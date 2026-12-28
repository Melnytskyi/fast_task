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

} // namespace fast_task

#include <tasks/util/timing_wheel_core.hpp>

namespace fast_task {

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
        remove_result cancel(timer_node& node) noexcept;
        void adopt_migrated_batch(timer_node* head) noexcept;

        template <typename F>
        void collect_expired(fast_task::time_point now, F&& handler) {
            core_.template collect_expired<256>(wheel_lock_, epoch_, now, std::forward<F>(handler), hooks_);
        }

        template <typename F>
        void clear(F&& handler) {
            (void)core_.template clear_impl<false>(wheel_lock_, epoch_, std::forward<F>(handler), hooks_);
        }

        // Drain all task-bound timers immediately (used during scheduler shutdown so
        // sleeping tasks wake promptly) while leaving unexpired callback timers
        // (such as active I/O deadline guards) armed until their real deadline or disarm.
        template <typename F>
        void clear_tasks_only(F&& handler) {
            (void)core_.template clear_impl<true>(wheel_lock_, epoch_, std::forward<F>(handler), hooks_);
        }

        uint64_t to_ticks(fast_task::time_point tp) const noexcept;
        fast_task::time_point to_timepoint(uint64_t ticks) const noexcept;
        fast_task::time_point next_deadline() const noexcept;

        fast_task::time_point epoch() const noexcept {
            return epoch_;
        }

        bool empty() const noexcept {
            return core_.live_count_.load(std::memory_order_acquire) == 0;
        }

        size_t size() const noexcept {
            return core_.live_count_.load(std::memory_order_acquire);
        }

    private:
        struct hooks {
            static void on_node_armed(timer_node& n) noexcept {
                n.owner_wheel.store(nullptr, std::memory_order_release);
            }
            static void on_node_detached(timer_node&) noexcept {}
            static void on_became_nonempty() noexcept {}
            static void on_became_empty() noexcept {}
        };
        using core_t = timing_wheel_core<LEVELS, SLOT_BITS, hooks>;

        alignas(64) mutable fast_task::native::spin_lock wheel_lock_;
        core_t core_{};
        hooks hooks_{};
        std::atomic<bool> accepting_{false};
        std::atomic<bool> alive_{false};
        std::atomic<size_t> active_teardown_users_{0};
        const fast_task::time_point epoch_;

        friend struct timer_node;
    };

    inline timer_node::~timer_node() noexcept {
        if ((state_flags.load(std::memory_order_acquire) & armed_bit) != 0)
            unlink_on_destroy(*this);
    }

} // namespace fast_task
