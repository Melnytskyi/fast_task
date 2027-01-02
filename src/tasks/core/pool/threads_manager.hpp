// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_CORE_THREADS_MANAGER
#define FAST_TASK_CORE_THREADS_MANAGER

#include <atomic>
#include <cstddef>
#include <cstdint>

#include <fast_task/native/spin_lock.hpp>
#include <fast_task/shared.hpp>
#include <fast_task/shared/primitives.hpp>
#include <tasks/core/runtime/wait_word.hpp>

namespace fast_task {
    enum class park_result : uint8_t {
        parked,
        no_surplus,
        retry,
    };

    struct pool_worker_counts {
        uint16_t target = 0;
        uint16_t active = 0;
        uint16_t foreign = 0;
        uint16_t dormant = 0;
        uint16_t borrowed_in = 0;
        uint16_t borrowed_out = 0;
        uint16_t pending_leases = 0;
        uint16_t live = 0;
    };

    class FT_API_LOCAL threads_manager {
        // Cache line 1: read-mostly / publish-read
        alignas(64) std::atomic<uint16_t> target_workers{0};
        std::atomic<uint16_t> live_threads{0};
        std::atomic<uint16_t> dormant_workers{0};
        std::atomic<uint16_t> dormant_claimed{0};
        std::atomic<uint16_t> min_workers{1};
        std::atomic<uint16_t> max_workers{UINT16_MAX};
        std::atomic<uint16_t> pending_spawns{0};
        mutable fast_task::native::spin_lock dormant_lock_{};

        // Cache line 2: mutation-hot + lifecycle wait word
        alignas(64) std::atomic<uint16_t> active_workers{0};
        std::atomic<uint16_t> foreign_workers{0};
        std::atomic<uint16_t> borrowed_in_count{0};
        std::atomic<uint16_t> borrowed_out_count{0};
        std::atomic<uint16_t> pending_leases_count{0};
        wait_word lifecycle_wait;

        alignas(64) static std::atomic<size_t> total_active_;

        void clamp_dormant_claimed_locked(uint16_t new_goal) noexcept {
            const uint16_t active = active_workers.load(std::memory_order_acquire);
            const uint16_t pending = pending_spawns.load(std::memory_order_acquire);
            const uint32_t active_and_pending = static_cast<uint32_t>(active) + pending;
            const uint16_t max_needed =
                (new_goal > active_and_pending) ? static_cast<uint16_t>(new_goal - active_and_pending) : 0;
            const uint16_t claimed = dormant_claimed.load(std::memory_order_relaxed);
            if (claimed > max_needed)
                dormant_claimed.store(max_needed, std::memory_order_relaxed);
        }

        void plan_wake_or_spawn_locked(uint16_t new_goal, uint16_t& out_sleepers, uint16_t& out_spawn) noexcept {
            out_sleepers = 0;
            out_spawn = 0;

            const uint16_t cap = max_workers.load(std::memory_order_acquire);
            const uint16_t live = live_threads.load(std::memory_order_acquire);
            const uint16_t foreign = foreign_workers.load(std::memory_order_acquire);
            const uint16_t spawned_live = (live > foreign) ? static_cast<uint16_t>(live - foreign) : 0;
            const uint16_t pending = pending_spawns.load(std::memory_order_acquire);
            const uint32_t total_threads = static_cast<uint32_t>(spawned_live) + pending;

            const uint16_t dormant_cnt = dormant_workers.load(std::memory_order_acquire);
            const uint16_t claimed_cnt = dormant_claimed.load(std::memory_order_relaxed);
            const uint16_t avail_dormant =
                (dormant_cnt > claimed_cnt) ? static_cast<uint16_t>(dormant_cnt - claimed_cnt) : 0;

            const uint32_t active_or_pending =
                (total_threads > dormant_cnt) ? static_cast<uint32_t>(total_threads - dormant_cnt) : 0;
            const uint32_t accounted = active_or_pending + claimed_cnt;

            if (new_goal <= accounted)
                return;

            const uint32_t needed = static_cast<uint32_t>(new_goal) - accounted;
            out_sleepers = static_cast<uint16_t>(needed < avail_dormant ? needed : avail_dormant);
            if (out_sleepers != 0)
                dormant_claimed.store(static_cast<uint16_t>(claimed_cnt + out_sleepers), std::memory_order_relaxed);

            const uint32_t remaining_need = needed - out_sleepers;
            const uint32_t cap_room = (cap > total_threads) ? static_cast<uint32_t>(cap) - total_threads : 0;
            out_spawn = static_cast<uint16_t>(remaining_need < cap_room ? remaining_need : cap_room);
            if (out_spawn != 0)
                pending_spawns.store(static_cast<uint16_t>(pending + out_spawn), std::memory_order_release);
        }

    public:
        enum class request_target_result : uint8_t {
            unchanged,
            grow,
            shrink,
            closing_rejected,
        };

        void attach(bool spawned, bool count_live) noexcept {
            if (count_live) {
                fast_task::lock_guard lock(dormant_lock_);
                if (spawned) {
                    active_workers.fetch_add(1, std::memory_order_acq_rel);
                    total_active_.fetch_add(1, std::memory_order_acq_rel);
                } else {
                    foreign_workers.fetch_add(1, std::memory_order_acq_rel);
                }
                live_threads.fetch_add(1, std::memory_order_acq_rel);
                lifecycle_wait.bump();
                return;
            }
            if (spawned) {
                active_workers.fetch_add(1, std::memory_order_acq_rel);
                total_active_.fetch_add(1, std::memory_order_acq_rel);
            } else {
                foreign_workers.fetch_add(1, std::memory_order_acq_rel);
            }
            lifecycle_wait.bump();
        }

        void attach_spawned() noexcept {
            {
                fast_task::lock_guard lock(dormant_lock_);
                active_workers.fetch_add(1, std::memory_order_acq_rel);
                total_active_.fetch_add(1, std::memory_order_acq_rel);
                live_threads.fetch_add(1, std::memory_order_acq_rel);
                const uint16_t pending = pending_spawns.load(std::memory_order_acquire);
                if (pending != 0)
                    pending_spawns.store(static_cast<uint16_t>(pending - 1), std::memory_order_release);
            }
            lifecycle_wait.bump();
        }

        void finish_pending_spawn() noexcept {
            {
                fast_task::lock_guard lock(dormant_lock_);
                const uint16_t pending = pending_spawns.load(std::memory_order_acquire);
                if (pending != 0)
                    pending_spawns.store(static_cast<uint16_t>(pending - 1), std::memory_order_release);
            }
            lifecycle_wait.bump();
        }

        void detach(bool spawned, bool count_live, bool count_active) noexcept {
            bool notify_shutdown = false;
            if (count_live) {
                {
                    fast_task::lock_guard lock(dormant_lock_);
                    live_threads.fetch_sub(1, std::memory_order_acq_rel);
                    if (spawned) {
                        if (count_active) {
                            active_workers.fetch_sub(1, std::memory_order_acq_rel);
                            notify_shutdown = (total_active_.fetch_sub(1, std::memory_order_acq_rel) == 1);
                        }
                    } else {
                        foreign_workers.fetch_sub(1, std::memory_order_acq_rel);
                    }
                }
                if (notify_shutdown)
                    notify_shutdown_lifecycle();
                lifecycle_wait.bump();
                return;
            }
            if (spawned) {
                if (count_active) {
                    active_workers.fetch_sub(1, std::memory_order_acq_rel);
                    notify_shutdown = (total_active_.fetch_sub(1, std::memory_order_acq_rel) == 1);
                }
            } else {
                foreign_workers.fetch_sub(1, std::memory_order_acq_rel);
            }
            if (notify_shutdown)
                notify_shutdown_lifecycle();
            lifecycle_wait.bump();
        }

        void detach_live() noexcept {
            {
                fast_task::lock_guard lock(dormant_lock_);
                live_threads.fetch_sub(1, std::memory_order_acq_rel);
            }
            lifecycle_wait.bump();
        }

        park_result park() noexcept {
            bool notify_shutdown = false;
            {
                fast_task::lock_guard lock(dormant_lock_);
                uint16_t active = active_workers.load(std::memory_order_acquire);
                const uint16_t goal = target_workers.load(std::memory_order_acquire);
                if (active <= goal)
                    return park_result::no_surplus;
                if (!active_workers.compare_exchange_weak(active, static_cast<uint16_t>(active - 1), std::memory_order_acq_rel))
                    return park_result::retry;
                dormant_workers.fetch_add(1, std::memory_order_acq_rel);
                notify_shutdown = (total_active_.fetch_sub(1, std::memory_order_acq_rel) == 1);
            }
            if (notify_shutdown)
                notify_shutdown_lifecycle();
            lifecycle_wait.bump();
            return park_result::parked;
        }

        void unpark() noexcept {
            {
                fast_task::lock_guard lock(dormant_lock_);
                dormant_workers.fetch_sub(1, std::memory_order_acq_rel);
                const uint16_t claimed = dormant_claimed.load(std::memory_order_relaxed);
                if (claimed != 0)
                    dormant_claimed.store(static_cast<uint16_t>(claimed - 1), std::memory_order_relaxed);
            }
            lifecycle_wait.bump();
        }

        void unpark_and_detach_live() noexcept {
            {
                fast_task::lock_guard lock(dormant_lock_);
                dormant_workers.fetch_sub(1, std::memory_order_acq_rel);
                const uint16_t claimed = dormant_claimed.load(std::memory_order_relaxed);
                if (claimed != 0)
                    dormant_claimed.store(static_cast<uint16_t>(claimed - 1), std::memory_order_relaxed);
                live_threads.fetch_sub(1, std::memory_order_acq_rel);
            }
            lifecycle_wait.bump();
        }

        void lend() noexcept {
            borrowed_out_count.fetch_add(1, std::memory_order_acq_rel);
            pending_leases_count.fetch_add(1, std::memory_order_acq_rel);
            lifecycle_wait.bump();
        }

        void accept_lease() noexcept {
            borrowed_in_count.fetch_add(1, std::memory_order_acq_rel);
            lifecycle_wait.bump();
        }

        void take_pending() noexcept {
            pending_leases_count.fetch_sub(1, std::memory_order_acq_rel);
            lifecycle_wait.bump();
        }

        void return_lease_to(threads_manager& lender) noexcept {
            borrowed_in_count.fetch_sub(1, std::memory_order_acq_rel);
            lender.borrowed_out_count.fetch_sub(1, std::memory_order_acq_rel);
            lifecycle_wait.bump();
            lender.lifecycle_wait.bump();
        }

        void drop_lease_of(threads_manager& borrower) noexcept {
            pending_leases_count.fetch_sub(1, std::memory_order_acq_rel);
            borrowed_out_count.fetch_sub(1, std::memory_order_acq_rel);
            borrower.borrowed_in_count.fetch_sub(1, std::memory_order_acq_rel);
            lifecycle_wait.bump();
            borrower.lifecycle_wait.bump();
        }

        uint16_t target() const noexcept {
            return target_workers.load(std::memory_order_acquire);
        }

        uint16_t active() const noexcept {
            return active_workers.load(std::memory_order_acquire);
        }

        uint16_t foreign() const noexcept {
            return foreign_workers.load(std::memory_order_acquire);
        }

        uint16_t dormant() const noexcept {
            return dormant_workers.load(std::memory_order_acquire);
        }

        uint16_t borrowed_in() const noexcept {
            return borrowed_in_count.load(std::memory_order_acquire);
        }

        uint16_t borrowed_out() const noexcept {
            return borrowed_out_count.load(std::memory_order_acquire);
        }

        uint16_t pending_leases() const noexcept {
            return pending_leases_count.load(std::memory_order_acquire);
        }

        uint16_t live() const noexcept {
            return live_threads.load(std::memory_order_acquire);
        }

        uint16_t min_limit() const noexcept {
            return min_workers.load(std::memory_order_acquire);
        }

        uint16_t max_limit() const noexcept {
            return max_workers.load(std::memory_order_acquire);
        }

        uint16_t pending() const noexcept {
            return pending_spawns.load(std::memory_order_acquire);
        }

        bool surplus() const noexcept {
            return active_workers.load(std::memory_order_relaxed) >
                   static_cast<uint32_t>(target_workers.load(std::memory_order_relaxed));
        }

        bool wants_worker() const noexcept {
            return active_workers.load(std::memory_order_relaxed) <
                   target_workers.load(std::memory_order_relaxed);
        }

        void set_target(uint16_t target) noexcept {
            fast_task::lock_guard lock(dormant_lock_);
            target_workers.store(target, std::memory_order_release);
            clamp_dormant_claimed_locked(target);
        }

        void set_limits(uint16_t min, uint16_t max) noexcept {
            fast_task::lock_guard lock(dormant_lock_);
            min_workers.store(min, std::memory_order_release);
            max_workers.store(max < min ? min : max, std::memory_order_release);
        }

        void set_min(uint16_t min) noexcept {
            fast_task::lock_guard lock(dormant_lock_);
            const uint16_t cur_max = max_workers.load(std::memory_order_acquire);
            if (min > cur_max)
                max_workers.store(min, std::memory_order_release);
            min_workers.store(min, std::memory_order_release);
        }

        void set_max(uint16_t max) noexcept {
            fast_task::lock_guard lock(dormant_lock_);
            const uint16_t cur_min = min_workers.load(std::memory_order_acquire);
            if (cur_min > max)
                min_workers.store(max, std::memory_order_release);
            max_workers.store(max, std::memory_order_release);
        }

        void claim_spawn_plan(uint16_t count, uint16_t& out_sleepers, uint16_t& out_spawn) noexcept {
            out_sleepers = 0;
            out_spawn = 0;
            if (count == 0)
                return;
            fast_task::lock_guard lock(dormant_lock_);
            const uint16_t goal = target_workers.load(std::memory_order_acquire);
            const uint16_t cap = max_workers.load(std::memory_order_acquire);
            if (goal >= cap)
                return;
            const uint16_t room = static_cast<uint16_t>(cap - goal);
            const uint16_t wanted = count < room ? count : room;
            const uint16_t new_goal = static_cast<uint16_t>(goal + wanted);
            target_workers.store(new_goal, std::memory_order_release);
            plan_wake_or_spawn_locked(new_goal, out_sleepers, out_spawn);
        }

        request_target_result request_target(uint16_t requested, bool is_closing, uint16_t& out_sleepers, uint16_t& out_spawn) noexcept {
            out_sleepers = 0;
            out_spawn = 0;
            fast_task::lock_guard lock(dormant_lock_);
            const uint16_t min = min_workers.load(std::memory_order_acquire);
            const uint16_t max = max_workers.load(std::memory_order_acquire);
            if (requested < min)
                requested = min;
            if (requested > max)
                requested = max;
            const uint16_t goal = target_workers.load(std::memory_order_acquire);
            if (requested == goal)
                return request_target_result::unchanged;
            if (requested < goal) {
                target_workers.store(requested, std::memory_order_release);
                clamp_dormant_claimed_locked(requested);
                return request_target_result::shrink;
            }
            if (is_closing)
                return request_target_result::closing_rejected;
            target_workers.store(requested, std::memory_order_release);
            plan_wake_or_spawn_locked(requested, out_sleepers, out_spawn);
            return request_target_result::grow;
        }

        uint16_t claim_target(uint16_t count) noexcept {
            if (count == 0)
                return 0;
            fast_task::lock_guard lock(dormant_lock_);
            const uint16_t goal = target_workers.load(std::memory_order_acquire);
            const uint16_t cap = max_workers.load(std::memory_order_acquire);
            if (goal >= cap)
                return 0;
            const uint16_t room = static_cast<uint16_t>(cap - goal);
            const uint16_t grow = count < room ? count : room;
            target_workers.store(static_cast<uint16_t>(goal + grow), std::memory_order_release);
            return grow;
        }

        void release_target(uint16_t count) noexcept {
            fast_task::lock_guard lock(dormant_lock_);
            const uint16_t goal = target_workers.load(std::memory_order_acquire);
            const uint16_t new_goal = (goal > count) ? static_cast<uint16_t>(goal - count) : 0;
            target_workers.store(new_goal, std::memory_order_release);
            clamp_dormant_claimed_locked(new_goal);
        }

        void abort_pending_spawns(uint16_t count) noexcept {
            if (count == 0)
                return;
            {
                fast_task::lock_guard lock(dormant_lock_);
                const uint16_t pending = pending_spawns.load(std::memory_order_acquire);
                const uint16_t sub_p = count < pending ? count : pending;
                pending_spawns.store(static_cast<uint16_t>(pending - sub_p), std::memory_order_release);

                const uint16_t goal = target_workers.load(std::memory_order_acquire);
                const uint16_t min = min_workers.load(std::memory_order_acquire);
                uint16_t new_goal = (goal > count) ? static_cast<uint16_t>(goal - count) : 0;
                if (new_goal < min)
                    new_goal = min;
                target_workers.store(new_goal, std::memory_order_release);
                clamp_dormant_claimed_locked(new_goal);
            }
            lifecycle_wait.bump();
        }

        uint16_t release_target_clamped(uint16_t count, uint16_t min) noexcept {
            if (count == 0)
                return 0;
            fast_task::lock_guard lock(dormant_lock_);
            const uint16_t goal = target_workers.load(std::memory_order_acquire);
            if (goal <= min)
                return 0;
            const uint16_t avail = static_cast<uint16_t>(goal - min);
            const uint16_t shrink = count < avail ? count : avail;
            const uint16_t new_goal = static_cast<uint16_t>(goal - shrink);
            target_workers.store(new_goal, std::memory_order_release);
            clamp_dormant_claimed_locked(new_goal);
            return shrink;
        }

        pool_worker_counts snapshot() const noexcept {
            fast_task::lock_guard lock(dormant_lock_);
            return pool_worker_counts{target(), active(), foreign(), dormant(), borrowed_in(), borrowed_out(), pending_leases(), live()};
        }

        static void count_thread_launch() noexcept;
        static void count_thread_exit() noexcept;
        static void notify_shutdown_lifecycle() noexcept;

        static size_t thread_count() noexcept {
            return thread_count_.load(std::memory_order_acquire);
        }

        static size_t total_active() noexcept {
            return total_active_.load(std::memory_order_acquire);
        }

        wait_word& lifecycle_event() noexcept {
            return lifecycle_wait;
        }

        alignas(64) static std::atomic<size_t> thread_count_;
    };

    static_assert(alignof(threads_manager) == 64, "threads_manager must be cache-line aligned");
    static_assert(sizeof(threads_manager) == 128, "threads_manager must occupy exactly two cache lines");
}

#endif /* FAST_TASK_CORE_THREADS_MANAGER */
