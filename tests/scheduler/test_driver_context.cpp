// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <thread>
#include <vector>
#ifdef __linux__
    #include <cerrno>
    #include <fcntl.h>
    #include <poll.h>
    #include <time.h>
    #include <unistd.h>
#endif

#include <helpers.hpp>
#include <tasks/core/execution/context_impl.hpp>
#include <tasks/core/notify/driver.hpp>
#include <tasks/core/pool/pool_impl.hpp>
#include <tasks/core/runtime/runtime.hpp>
#if defined(FT_API_STATIC) && !defined(_WIN32)
    #include <tasks/io/io_reactor_ops.hpp>
    #include <tasks/io/linux/linux_state.hpp>
#endif

namespace fast_task::util {
    void driver_notify_io_submission() noexcept;
}

namespace {
    using namespace std::chrono_literals;

    template <class Pred>
    bool eventually(Pred&& pred, std::chrono::milliseconds limit = 5000ms) {
        const auto deadline = fast_task::clock::now() + limit;
        while (fast_task::clock::now() < deadline) {
            if (pred())
                return true;
            std::this_thread::sleep_for(1ms);
        }
        return pred();
    }

    bool mask_has_bit(const fast_task::driver_context& drv, uint8_t idx) noexcept {
        const uint64_t word = drv.driver_pools_mask[idx >> 6].load(std::memory_order_acquire);
        return (word & (uint64_t(1) << (idx & 63))) != 0;
    }
}

TEST(DriverContext, DriverContextLayout) {
    static_assert(alignof(fast_task::driver_context) == 64);
    static_assert(sizeof(fast_task::driver_context) == 256);

#if defined(__GNUC__) || defined(__clang__)
    #pragma GCC diagnostic push
    #pragma GCC diagnostic ignored "-Winvalid-offsetof"
#endif
    static_assert(offsetof(fast_task::driver_context, driver_lock) == 0);
    static_assert(offsetof(fast_task::driver_context, parked) == 64);
    static_assert(offsetof(fast_task::driver_context, parked_deadline_ticks) == 128);
    static_assert(offsetof(fast_task::driver_context, driver_pools_mask) == 192);
#if defined(__GNUC__) || defined(__clang__)
    #pragma GCC diagnostic pop
#endif

    EXPECT_EQ(alignof(fast_task::driver_context), 64u);
    EXPECT_EQ(sizeof(fast_task::driver_context), 256u);
    EXPECT_TRUE(mask_has_bit(fast_task::glob.driver, fast_task::global_pool_index));
}

TEST(DriverContext, PureTaskWorkloadNoDriverSerialization) {
    fast_task::scheduler::shut_down();
    const uint32_t token_before = fast_task::glob.driver.wake_token.load(std::memory_order_seq_cst);

    {
        fast_task::scheduler::worker_pool_options gopts;
        gopts.start_with_worker_per_core = false;
        gopts.min_workers = 2;
        gopts.max_workers = 2;
        gopts.initial_workers = 2;
        gopts.enable_counters = false;
        fast_task::scheduler::worker_pool::configure_global(gopts);
    }

    ensure_global_workers(2);

    fast_task::scheduler::worker_pool_options popts;
    popts.start_with_worker_per_core = false;
    popts.fixed_workers = true;
    popts.min_workers = 2;
    popts.max_workers = 2;
    popts.initial_workers = 2;
    popts.enable_counters = true;
    auto user_pool = fast_task::scheduler::worker_pool::create(popts);
    ASSERT_TRUE(eventually([&] { return user_pool.stats().active_workers == 2u; }));

    std::atomic<int> done{0};
    constexpr int N = 200;
    for (int i = 0; i < N; ++i) {
        fast_task::task::create([&] { done.fetch_add(1, std::memory_order_relaxed); }).start();
        user_pool.post(fast_task::task::create([&] { done.fetch_add(1, std::memory_order_relaxed); }));
    }
    ASSERT_TRUE(eventually([&] { return done.load(std::memory_order_acquire) == 2 * N; }));

    // Exercise pause / resume on pure-task pools
    user_pool.pause();
    ASSERT_TRUE(eventually([&] { return user_pool.stats().paused; }));
    user_pool.resume();
    ASSERT_TRUE(eventually([&] { return !user_pool.stats().paused; }));

    // Exercise worker_context poll / poll_drained / poll_until / next_until without timers or IO
    {
        fast_task::scheduler::worker_context ctx;
        user_pool.join_pool(ctx);

        std::atomic<int> host_ran{0};
        for (int i = 0; i < 8; ++i)
            user_pool.post(fast_task::task::create([&] { host_ran.fetch_add(1, std::memory_order_relaxed); }));
        ctx.poll(4);
        ctx.poll_drained();
        ASSERT_TRUE(eventually([&] { return host_ran.load(std::memory_order_acquire) == 8; }));

        EXPECT_EQ(ctx.poll_until(1, fast_task::clock::now() + 5ms), 0u);
        EXPECT_FALSE(ctx.next_until(fast_task::clock::now() + 5ms));

        user_pool.leave_pool(ctx);
    }

    std::this_thread::sleep_for(15ms);

    EXPECT_FALSE(fast_task::glob.driver.driver_needed());
    EXPECT_FALSE(fast_task::glob.driver.claim_handoff.load(std::memory_order_seq_cst));
    EXPECT_EQ(fast_task::glob.driver.wake_token.load(std::memory_order_seq_cst), token_before);
    EXPECT_FALSE(fast_task::glob.driver.parked.load(std::memory_order_seq_cst));
    EXPECT_FALSE(fast_task::glob.driver.polling.load(std::memory_order_seq_cst));
    EXPECT_FALSE(fast_task::glob.driver.driver_lock.is_locked());

    fast_task::scheduler::shut_down();
}

TEST(DriverContext, DriverPoolsMaskHighSlotsAndRecycling) {
    fast_task::scheduler::shut_down();

    {
        fast_task::scheduler::worker_pool_options gopts;
        gopts.start_with_worker_per_core = false;
        gopts.fixed_workers = true;
        gopts.min_workers = 0;
        gopts.max_workers = 0;
        gopts.initial_workers = 0;
        gopts.enable_counters = false;
        fast_task::scheduler::worker_pool::configure_global(gopts);
    }

    // Create 200 zero-worker pools so we populate words 0, 1, 2, and 3 (slots > 192),
    // mixing allow_driver_polling = true and false.
    constexpr size_t pool_count = 200;
    std::vector<std::unique_ptr<fast_task::scheduler::worker_pool>> pools;
    pools.reserve(pool_count);
    std::vector<uint8_t> indices;
    indices.reserve(pool_count);

    for (size_t i = 0; i < pool_count; ++i) {
        fast_task::scheduler::worker_pool_options opts;
        opts.start_with_worker_per_core = false;
        opts.min_workers = 0;
        opts.max_workers = 1;
        opts.initial_workers = 0;
        opts.allow_driver_polling = (i % 2 == 0);
        auto p = std::make_unique<fast_task::scheduler::worker_pool>(opts);
        const uint8_t idx = fast_task::scheduler::storage_of(*p).pool_index;
        indices.push_back(idx);
        EXPECT_EQ(mask_has_bit(fast_task::glob.driver, idx), opts.allow_driver_polling);
        pools.push_back(std::move(p));
    }

    // Confirm high slots (> 64 and > 192) are set when allow_driver_polling == true
    bool saw_gt_64 = false;
    bool saw_gt_192 = false;
    for (size_t i = 0; i < pool_count; ++i) {
        if (i % 2 == 0 && indices[i] >= 64)
            saw_gt_64 = true;
        if (i % 2 == 0 && indices[i] >= 192)
            saw_gt_192 = true;
    }
    EXPECT_TRUE(saw_gt_64);
    EXPECT_TRUE(saw_gt_192);

    // Pick the last driver-enabled high-slot pool (index >= 192) and test wake_driver_candidate()
    // waking a driver_host_waiter when global max_workers == 0.
    size_t high_idx = pool_count;
    for (size_t i = pool_count; i-- > 0;) {
        if (i % 2 == 0 && indices[i] >= 192) {
            high_idx = i;
            break;
        }
    }
    ASSERT_LT(high_idx, pool_count);
    auto& high_pool = *pools[high_idx];
    const uint8_t high_slot = indices[high_idx];
    EXPECT_TRUE(mask_has_bit(fast_task::glob.driver, high_slot));

    {
        std::atomic<bool> timer_ran{false};
        std::atomic<bool> waiter_parked{false};
        std::thread host([&] {
            fast_task::scheduler::worker_context_options copts;
            copts.allow_driver_polling = true;
            fast_task::scheduler::worker_context ctx(copts);
            high_pool.join_pool(ctx);
            waiter_parked.store(true, std::memory_order_release);
            // Wait up to 2s until the timer fires and executes on global or high_pool
            ctx.poll_until(1, fast_task::clock::now() + 2000ms);
            high_pool.leave_pool(ctx);
        });

        ASSERT_TRUE(eventually([&] {
            return waiter_parked.load(std::memory_order_acquire) &&
                   fast_task::scheduler::storage_of(high_pool).driver_host_waiters.load(std::memory_order_seq_cst) == 1u;
        }));

        // Schedule a short timer bound to high_pool so wake_driver_candidate() wakes
        // the high-slot driver_host_waiter (slot >= 192) when global max_workers == 0.
        high_pool.schedule(
            fast_task::task::create([&] {
                timer_ran.store(true, std::memory_order_release);
            }),
            20ms
        );

        const bool ran = eventually([&] { return timer_ran.load(std::memory_order_acquire); }, 3000ms);
        host.join();
        ASSERT_TRUE(ran);
    }

    // Destroy all user pools and verify every bit in driver_pools_mask[0..3] (except global bit 255) is cleared.
    pools.clear();
    for (uint8_t idx : indices)
        EXPECT_FALSE(mask_has_bit(fast_task::glob.driver, idx));
    EXPECT_TRUE(mask_has_bit(fast_task::glob.driver, fast_task::global_pool_index));

    // Recycle a few pools to verify slot reuse re-registers the bit cleanly
    {
        fast_task::scheduler::worker_pool_options opts;
        opts.start_with_worker_per_core = false;
        opts.min_workers = 0;
        opts.max_workers = 1;
        opts.initial_workers = 0;
        opts.allow_driver_polling = true;
        auto recycled = fast_task::scheduler::worker_pool::create(opts);
        const uint8_t idx = fast_task::scheduler::storage_of(recycled).pool_index;
        EXPECT_TRUE(mask_has_bit(fast_task::glob.driver, idx));
    }

    fast_task::scheduler::shut_down();
}

TEST(DriverContext, AllowDriverPollingPropagationAndKB3) {
    fast_task::scheduler::shut_down();

    {
        fast_task::scheduler::worker_pool_options gopts;
        gopts.start_with_worker_per_core = false;
        gopts.fixed_workers = true;
        gopts.min_workers = 0;
        gopts.max_workers = 0;
        gopts.initial_workers = 0;
        gopts.enable_counters = false;
        fast_task::scheduler::worker_pool::configure_global(gopts);
    }

    // Part A (KB-4): worker_context(allow_driver_polling=true) joined to pool with allow_driver_polling=false
    std::atomic<bool> timer_fired{false};
    {
        fast_task::scheduler::worker_pool_options popts;
        popts.start_with_worker_per_core = false;
        popts.fixed_workers = true;
        popts.min_workers = 0;
        popts.max_workers = 0;
        popts.initial_workers = 0;
        popts.allow_driver_polling = false;
        auto no_drv_pool = fast_task::scheduler::worker_pool::create(popts);

        fast_task::scheduler::schedule(
            fast_task::task::create([&] { timer_fired.store(true, std::memory_order_release); }),
            1ms
        );
        std::this_thread::sleep_for(15ms);
        fast_task::glob.driver.claim_handoff.store(true, std::memory_order_seq_cst);

        fast_task::scheduler::worker_context_options copts;
        copts.allow_driver_polling = true;
        fast_task::scheduler::worker_context ctx(copts);
        no_drv_pool.join_pool(ctx);

        EXPECT_FALSE(fast_task::scheduler::worker_context_impl::of(ctx).local.driver_polling_enabled);
        EXPECT_EQ(ctx.poll(1), 0u);
        EXPECT_EQ(ctx.poll_drained(), 0u);
        EXPECT_TRUE(fast_task::glob.driver.claim_handoff.load(std::memory_order_seq_cst));
        EXPECT_FALSE(timer_fired.load(std::memory_order_acquire));

        std::atomic<bool> in_wait{false};
        std::atomic<bool> next_res{false};
        std::thread waiter([&] {
            fast_task::scheduler::worker_context_options wopts;
            wopts.allow_driver_polling = true;
            fast_task::scheduler::worker_context wctx(wopts);
            no_drv_pool.join_pool(wctx);
            in_wait.store(true, std::memory_order_release);
            next_res.store(wctx.next_until(fast_task::clock::now() + 2000ms), std::memory_order_release);
            no_drv_pool.leave_pool(wctx);
        });
        const bool saw_non_drv = eventually([&] {
            return in_wait.load(std::memory_order_acquire) &&
                   fast_task::scheduler::storage_of(no_drv_pool).non_driver_host_waiters.load(std::memory_order_seq_cst) == 1u;
        });
        const uint32_t drv_waiters = fast_task::scheduler::storage_of(no_drv_pool).driver_host_waiters.load(std::memory_order_seq_cst);
        no_drv_pool.post(fast_task::task::create([] {}));
        waiter.join();
        ASSERT_TRUE(saw_non_drv);
        EXPECT_EQ(drv_waiters, 0u);
        EXPECT_TRUE(next_res.load(std::memory_order_acquire));
        EXPECT_FALSE(timer_fired.load(std::memory_order_acquire));

        no_drv_pool.leave_pool(ctx);
    }

    // Drain the 1ms timer via a temporary worker_context on global before shut_down()
    // because global was configured with max_workers = 0.
    std::this_thread::sleep_for(5ms);
    {
        fast_task::scheduler::worker_context drain_ctx;
        fast_task::scheduler::worker_pool::global().join_pool(drain_ctx);
        drain_ctx.poll_drained();
        fast_task::scheduler::worker_pool::global().leave_pool(drain_ctx);
    }

    fast_task::scheduler::shut_down();

    // Reconfigure global max_workers = 0 after shut_down
    {
        fast_task::scheduler::worker_pool_options gopts;
        gopts.start_with_worker_per_core = false;
        gopts.fixed_workers = true;
        gopts.min_workers = 0;
        gopts.max_workers = 0;
        gopts.initial_workers = 0;
        gopts.enable_counters = false;
        fast_task::scheduler::worker_pool::configure_global(gopts);
    }

    // Part B (KB-3): driver_host_waiter enters poll_until / next_until while driver_lock is briefly held,
    // with a far-future timer (500ms) already in the wheel; exiting driver calls handoff() -> must wake waiter
    // immediately (< 50ms) to claim driver_lock, without spinning when polled_driver == true.
    for (int mode = 0; mode < 2; ++mode) {
        fast_task::scheduler::worker_pool_options popts;
        popts.start_with_worker_per_core = false;
        popts.fixed_workers = true;
        popts.min_workers = 0;
        popts.max_workers = 0;
        popts.initial_workers = 0;
        popts.allow_driver_polling = true;
        auto drv_pool = fast_task::scheduler::worker_pool::create(popts);

        // Queue a far-future timer on drv_pool so wait_deadline is ~500ms
        std::atomic<bool> far_timer_ran{false};
        drv_pool.schedule(
            fast_task::task::create([&] { far_timer_ran.store(true, std::memory_order_release); }),
            500ms
        );

        // Hold driver_lock while waiter enters poll_until / next_until
        fast_task::glob.driver.driver_lock.lock();
        fast_task::glob.driver.armed_deadline_ticks.store(12345, std::memory_order_seq_cst);

        std::atomic<bool> waiter_done{false};
        std::thread waiter([&] {
            fast_task::scheduler::worker_context_options copts;
            copts.allow_driver_polling = true;
            fast_task::scheduler::worker_context ctx(copts);
            drv_pool.join_pool(ctx);
            if (mode == 0)
                ctx.poll_until(1, fast_task::clock::now() + 500ms);
            else
                ctx.next_until(fast_task::clock::now() + 500ms);
            drv_pool.leave_pool(ctx);
            waiter_done.store(true, std::memory_order_release);
        });

        const bool parked_waiter = eventually([&] {
            return fast_task::scheduler::storage_of(drv_pool).driver_host_waiters.load(std::memory_order_seq_cst) == 1u;
        });
        if (!parked_waiter) {
            fast_task::glob.driver.driver_lock.unlock();
            drv_pool.post(fast_task::task::create([] {}));
            waiter.join();
            FAIL() << "driver_host_waiter did not park";
        }
        std::this_thread::sleep_for(5ms);

        // Release driver_lock and call handoff(): KB-3 fix must wake the waiter immediately so it claims
        // the driver and runs driver.poll() (resetting armed_deadline_ticks to UINT64_MAX) in well under 50ms.
        const auto wake_start = fast_task::clock::now();
        fast_task::glob.driver.driver_lock.unlock();
        fast_task::glob.driver.handoff();

        const bool claimed = eventually([&] {
            return fast_task::glob.driver.armed_deadline_ticks.load(std::memory_order_seq_cst) == UINT64_MAX;
        }, 200ms);
        const auto wake_latency = fast_task::clock::now() - wake_start;

        // Unblock waiter cleanly via a task
        drv_pool.post(fast_task::task::create([] {}));
        const bool finished = eventually([&] { return waiter_done.load(std::memory_order_acquire); }, 1000ms);
        waiter.join();

        EXPECT_TRUE(claimed);
        EXPECT_LT(wake_latency, 50ms);
        EXPECT_TRUE(finished);

        // Drain the 500ms timer before shut_down() while global has max_workers = 0.
        fast_task::glob.shutdown.requested.store(true, std::memory_order_release);
        {
            fast_task::scheduler::worker_context drain_ctx;
            drv_pool.join_pool(drain_ctx);
            drain_ctx.poll_drained();
            drv_pool.leave_pool(drain_ctx);
        }
        fast_task::glob.shutdown.requested.store(false, std::memory_order_release);

        fast_task::scheduler::shut_down();
        if (mode == 0) {
            fast_task::scheduler::worker_pool_options gopts;
            gopts.start_with_worker_per_core = false;
            gopts.fixed_workers = true;
            gopts.min_workers = 0;
            gopts.max_workers = 0;
            gopts.initial_workers = 0;
            gopts.enable_counters = false;
            fast_task::scheduler::worker_pool::configure_global(gopts);
        }
    }
}

TEST(DriverContext, WakeParkHandoffStress) {
    for (bool enable_counters : {true, false}) {
        fast_task::scheduler::shut_down();
        {
            fast_task::scheduler::worker_pool_options gopts;
            gopts.start_with_worker_per_core = false;
            gopts.min_workers = 1;
            gopts.max_workers = 4;
            gopts.initial_workers = 2;
            gopts.enable_counters = enable_counters;
            fast_task::scheduler::worker_pool::configure_global(gopts);
        }
        ensure_global_workers(2);

        fast_task::scheduler::worker_pool_options popts;
        popts.start_with_worker_per_core = false;
        popts.min_workers = 1;
        popts.max_workers = 4;
        popts.initial_workers = 2;
        popts.enable_counters = enable_counters;
        popts.allow_driver_polling = true;
        auto pool = fast_task::scheduler::worker_pool::create(popts);

        constexpr int total_timers = 120;
        std::atomic<int> completed{0};
        std::atomic<bool> stop_churn{false};

        std::thread host_drv([&] {
            fast_task::scheduler::worker_context_options copts;
            copts.allow_driver_polling = true;
            fast_task::scheduler::worker_context ctx(copts);
            pool.join_pool(ctx);
            while (!stop_churn.load(std::memory_order_acquire))
                ctx.poll_until(4, fast_task::clock::now() + 5ms);
            pool.leave_pool(ctx);
        });

        std::thread host_nodrv([&] {
            fast_task::scheduler::worker_context_options copts;
            copts.allow_driver_polling = false;
            fast_task::scheduler::worker_context ctx(copts);
            pool.join_pool(ctx);
            while (!stop_churn.load(std::memory_order_acquire))
                ctx.next_until(fast_task::clock::now() + 5ms);
            pool.leave_pool(ctx);
        });

        std::thread scaler([&] {
            for (int i = 0; i < 12 && !stop_churn.load(std::memory_order_acquire); ++i) {
                pool.add_workers(1);
                std::this_thread::sleep_for(3ms);
                pool.remove_workers(1);
                std::this_thread::sleep_for(3ms);
                if (i % 4 == 0) {
                    pool.pause();
                    std::this_thread::sleep_for(2ms);
                    pool.resume();
                }
            }
        });

        for (int i = 0; i < total_timers; ++i) {
            fast_task::scheduler::schedule(
                fast_task::task::create([&] {
                    pool.post(fast_task::task::create([&] {
                        completed.fetch_add(1, std::memory_order_release);
                    }));
                }),
                std::chrono::milliseconds(1 + (i % 8))
            );
            if (i % 15 == 0)
                std::this_thread::sleep_for(2ms);
        }

        ASSERT_TRUE(eventually([&] { return completed.load(std::memory_order_acquire) == total_timers; }, 10000ms));
        stop_churn.store(true, std::memory_order_release);
        scaler.join();
        host_drv.join();
        host_nodrv.join();
    }

    fast_task::scheduler::shut_down();
}

TEST(DriverContext, TimerParkSleepNoBusySpin) {
    fast_task::scheduler::shut_down();
    {
        fast_task::scheduler::worker_pool_options gopts;
        gopts.start_with_worker_per_core = false;
        gopts.min_workers = 1;
        gopts.max_workers = 1;
        gopts.initial_workers = 1;
        gopts.allow_driver_polling = true;
        gopts.enable_counters = false;
        fast_task::scheduler::worker_pool::configure_global(gopts);
    }
    ensure_global_workers(1);

    std::atomic<bool> timer_ran{false};
    const auto start = fast_task::clock::now();
    fast_task::scheduler::schedule(
        fast_task::task::create([&] {
            timer_ran.store(true, std::memory_order_release);
        }),
        250ms
    );

    // Wait briefly so the single worker enters driver_context::park_until
    std::this_thread::sleep_for(20ms);

#ifdef __linux__
    struct timespec cpu_before{}, cpu_after{};
    ASSERT_EQ(::clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cpu_before), 0);
#endif
    std::this_thread::sleep_for(150ms);
#ifdef __linux__
    ASSERT_EQ(::clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cpu_after), 0);
    const double cpu_ms =
        static_cast<double>(cpu_after.tv_sec - cpu_before.tv_sec) * 1000.0 +
        static_cast<double>(cpu_after.tv_nsec - cpu_before.tv_nsec) / 1e6;
    EXPECT_LT(cpu_ms, 50.0);
#endif

    ASSERT_TRUE(eventually([&] { return timer_ran.load(std::memory_order_acquire); }, 2000ms));
    const auto elapsed = fast_task::clock::now() - start;
    EXPECT_GE(elapsed, 200ms);

    fast_task::scheduler::shut_down();
}

TEST(DriverContext, KB7IoSubmissionWakesParkedDriverHostWaiter) {
    for (int mode : {0, 1}) {
        fast_task::scheduler::shut_down();
        {
            fast_task::scheduler::worker_pool_options gopts;
            gopts.start_with_worker_per_core = false;
            gopts.fixed_workers = true;
            gopts.min_workers = 0;
            gopts.max_workers = 0;
            gopts.initial_workers = 0;
            gopts.enable_counters = false;
            fast_task::scheduler::worker_pool::configure_global(gopts);
        }

        fast_task::scheduler::worker_pool_options popts;
        popts.start_with_worker_per_core = false;
        popts.fixed_workers = true;
        popts.min_workers = 0;
        popts.max_workers = 0;
        popts.initial_workers = 0;
        popts.allow_driver_polling = true;
        auto drv_pool = fast_task::scheduler::worker_pool::create(popts);

        drv_pool.schedule(
            fast_task::task::create([] {}),
            2000ms
        );

        std::atomic<bool> host_done{false};
        std::thread host([&] {
            fast_task::scheduler::worker_context_options copts;
            copts.allow_driver_polling = true;
            fast_task::scheduler::worker_context ctx(copts);
            drv_pool.join_pool(ctx);
            if (mode == 0)
                ctx.poll_until(1, fast_task::clock::now() + 2000ms);
            else
                ctx.next_until(fast_task::clock::now() + 2000ms);
            drv_pool.leave_pool(ctx);
            host_done.store(true, std::memory_order_release);
        });

        ASSERT_TRUE(eventually([&] {
            return fast_task::scheduler::storage_of(drv_pool).driver_host_waiters.load(std::memory_order_seq_cst) == 1u;
        }));
        std::this_thread::sleep_for(10ms);

        // Set sentinel and fire external IO submission notify while host has polled_driver == true
        fast_task::glob.driver.armed_deadline_ticks.store(12345, std::memory_order_seq_cst);
        const auto wake_start = fast_task::clock::now();
        fast_task::util::driver_notify_io_submission();

        const bool claimed = eventually([&] {
            return fast_task::glob.driver.armed_deadline_ticks.load(std::memory_order_seq_cst) == UINT64_MAX;
        }, 200ms);
        const auto wake_latency = fast_task::clock::now() - wake_start;

        drv_pool.post(fast_task::task::create([] {}));
        ASSERT_TRUE(eventually([&] { return host_done.load(std::memory_order_acquire); }, 1000ms));
        host.join();

        EXPECT_TRUE(claimed);
        EXPECT_LT(wake_latency, 100ms);

        // Drain the 2000ms timer cleanly before shut_down()
        fast_task::glob.shutdown.requested.store(true, std::memory_order_release);
        {
            fast_task::scheduler::worker_context drain_ctx;
            drv_pool.join_pool(drain_ctx);
            drain_ctx.poll_drained();
            drv_pool.leave_pool(drain_ctx);
        }
        fast_task::glob.shutdown.requested.store(false, std::memory_order_release);
        fast_task::scheduler::shut_down();
    }
}

TEST(DriverContext, KB9_DriverShutdownNoBusySpin) {
    fast_task::scheduler::shut_down();
    {
        fast_task::scheduler::worker_pool_options gopts;
        gopts.start_with_worker_per_core = false;
        gopts.min_workers = 1;
        gopts.max_workers = 1;
        gopts.initial_workers = 1;
        gopts.allow_driver_polling = true;
        fast_task::scheduler::worker_pool::configure_global(gopts);
    }
    ensure_global_workers(1);

    std::atomic<bool> task_started{false};
    auto t = fast_task::task::run([&] {
        task_started.store(true, std::memory_order_release);
        std::this_thread::sleep_for(120ms);
    });
    ASSERT_TRUE(eventually([&] { return task_started.load(std::memory_order_acquire); }));

#ifdef __linux__
    struct timespec cpu_before{}, cpu_after{};
    ASSERT_EQ(::clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cpu_before), 0);
#endif
    fast_task::scheduler::shut_down();
#ifdef __linux__
    ASSERT_EQ(::clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cpu_after), 0);
    const double cpu_ms =
        static_cast<double>(cpu_after.tv_sec - cpu_before.tv_sec) * 1000.0 +
        static_cast<double>(cpu_after.tv_nsec - cpu_before.tv_nsec) / 1e6;
    EXPECT_LT(cpu_ms, 50.0);
#endif
    EXPECT_TRUE(t.is_ended());
}

TEST(DriverContext, T5_1_ConcurrentSpawnWithDormantWorker) {
    fast_task::scheduler::shut_down();
    fast_task::scheduler::worker_pool_options opts;
    opts.start_with_worker_per_core = false;
    opts.min_workers = 0;
    opts.max_workers = 4;
    opts.initial_workers = 1;
    auto pool = fast_task::scheduler::worker_pool::create(opts);
    ASSERT_TRUE(eventually([&] { return pool.stats().active_workers == 1u; }));

    // Park the single worker into dormant state so dormant_workers == 1 and target == 0.
    pool.remove_workers(1);
    ASSERT_TRUE(eventually([&] {
        const auto st = pool.stats();
        return st.dormant_workers == 1u && st.target_workers == 0u;
    }));

    // Concurrently call add_workers(1) from 2 threads: both must reserve distinct capacity
    // so final live_threads == 2 and target_workers == 2.
    std::atomic<bool> go{false};
    std::thread th1([&] {
        while (!go.load(std::memory_order_acquire))
            std::this_thread::yield();
        pool.add_workers(1);
    });
    std::thread th2([&] {
        while (!go.load(std::memory_order_acquire))
            std::this_thread::yield();
        pool.add_workers(1);
    });
    go.store(true, std::memory_order_release);
    th1.join();
    th2.join();

    ASSERT_TRUE(eventually([&] {
        const auto st = pool.stats();
        return st.target_workers == 2u && st.live_threads == 2u && st.active_workers == 2u;
    }));

    // Verify 2 blocking tasks run concurrently across the 2 distinct workers.
    std::atomic<int> arrived{0};
    auto t1 = fast_task::task::create([&] {
        arrived.fetch_add(1, std::memory_order_acq_rel);
        const auto dl = fast_task::clock::now() + 2000ms;
        while (arrived.load(std::memory_order_acquire) < 2 && fast_task::clock::now() < dl)
            std::this_thread::sleep_for(1ms);
    });
    auto t2 = fast_task::task::create([&] {
        arrived.fetch_add(1, std::memory_order_acq_rel);
        const auto dl = fast_task::clock::now() + 2000ms;
        while (arrived.load(std::memory_order_acquire) < 2 && fast_task::clock::now() < dl)
            std::this_thread::sleep_for(1ms);
    });
    pool.post(t1);
    pool.post(t2);
    ASSERT_TRUE(t1.await_task_until(fast_task::clock::now() + 3000ms));
    ASSERT_TRUE(t2.await_task_until(fast_task::clock::now() + 3000ms));
    EXPECT_EQ(arrived.load(std::memory_order_acquire), 2);

    fast_task::scheduler::shut_down();
}

TEST(DriverContext, T5_2_GrowDynamicPoolFromMaxOneViaSetMinWorkers) {
    fast_task::scheduler::shut_down();
    fast_task::scheduler::worker_pool_options opts;
    opts.start_with_worker_per_core = false;
    opts.fixed_workers = false;
    opts.min_workers = 0;
    opts.max_workers = 1;
    opts.initial_workers = 1;
    opts.queue = fast_task::scheduler::queue_policy::work_stealing_lifo;
    auto pool = fast_task::scheduler::worker_pool::create(opts);
    ASSERT_TRUE(eventually([&] { return pool.stats().active_workers == 1u; }));

    // Initially max_workers == 1 uses single-worker steal no-op; growing via set_min_workers(2)
    // must restore multi_worker_steal and allow both workers to run concurrently.
    auto& storage = fast_task::scheduler::storage_of(pool);
    EXPECT_NE(storage.ops.queue.steal.fn.load(std::memory_order_acquire), storage.ops.queue.multi_worker_steal);

    pool.set_min_workers(2);
    ASSERT_TRUE(eventually([&] {
        const auto st = pool.stats();
        return st.min_workers == 2u && st.max_workers == 2u && st.active_workers == 2u;
    }));
    EXPECT_EQ(storage.ops.queue.steal.fn.load(std::memory_order_acquire), storage.ops.queue.multi_worker_steal);

    std::atomic<int> arrived{0};
    auto w1 = fast_task::task::create([&] {
        arrived.fetch_add(1, std::memory_order_acq_rel);
        const auto dl = fast_task::clock::now() + 2000ms;
        while (arrived.load(std::memory_order_acquire) < 2 && fast_task::clock::now() < dl)
            std::this_thread::sleep_for(1ms);
    });
    auto w2 = fast_task::task::create([&] {
        arrived.fetch_add(1, std::memory_order_acq_rel);
        const auto dl = fast_task::clock::now() + 2000ms;
        while (arrived.load(std::memory_order_acquire) < 2 && fast_task::clock::now() < dl)
            std::this_thread::sleep_for(1ms);
    });
    pool.post(w1);
    pool.post(w2);
    ASSERT_TRUE(w1.await_task_until(fast_task::clock::now() + 3000ms));
    ASSERT_TRUE(w2.await_task_until(fast_task::clock::now() + 3000ms));
    EXPECT_EQ(arrived.load(std::memory_order_acquire), 2);

    fast_task::scheduler::shut_down();
}

TEST(DriverContext, KB17_LocalSingleTaskPostWakesSleepingPeer) {
    fast_task::scheduler::shut_down();
    fast_task::scheduler::worker_pool_options opts;
    opts.start_with_worker_per_core = false;
    opts.fixed_workers = false;
    opts.min_workers = 2;
    opts.max_workers = 2;
    opts.initial_workers = 2;
    opts.queue = fast_task::scheduler::queue_policy::work_stealing_lifo;
    auto pool = fast_task::scheduler::worker_pool::create(opts);
    ASSERT_TRUE(eventually([&] { return pool.stats().active_workers == 2u; }));
    ASSERT_TRUE(eventually([&] {
        return fast_task::scheduler::storage_of(pool).work_event.line().sleepers() == 2u;
    }));

    std::atomic<bool> child_done{false};
    std::atomic<bool> release_parent{false};
    auto parent = fast_task::task::create([&] {
        auto child = fast_task::task::create([&] {
            child_done.store(true, std::memory_order_release);
            release_parent.store(true, std::memory_order_release);
        });
        pool.post(child);
        const auto dl = fast_task::clock::now() + 2000ms;
        while (!release_parent.load(std::memory_order_acquire) && fast_task::clock::now() < dl)
            std::this_thread::sleep_for(1ms);
    });
    pool.post(parent);
    ASSERT_TRUE(parent.await_task_until(fast_task::clock::now() + 4000ms));
    EXPECT_TRUE(release_parent.load(std::memory_order_acquire));
    EXPECT_TRUE(child_done.load(std::memory_order_acquire));

    fast_task::scheduler::shut_down();
}

TEST(DriverContext, T5_3_RetargetTaskRacingWithPoolShutdown) {
    fast_task::scheduler::shut_down();
    {
        fast_task::scheduler::worker_pool_options gopts;
        gopts.start_with_worker_per_core = false;
        gopts.min_workers = 2;
        gopts.max_workers = 4;
        gopts.initial_workers = 2;
        gopts.allow_driver_polling = true;
        fast_task::scheduler::worker_pool::configure_global(gopts);
    }
    ensure_global_workers(2);

    for (int round = 0; round < 30; ++round) {
        fast_task::scheduler::worker_pool_options opts;
        opts.start_with_worker_per_core = false;
        opts.min_workers = 1;
        opts.max_workers = 2;
        opts.initial_workers = 1;
        auto pool_b = std::make_unique<fast_task::scheduler::worker_pool>(opts);

        std::vector<fast_task::task> tasks;
        tasks.reserve(16);
        for (int i = 0; i < 16; ++i)
            tasks.push_back(fast_task::task::create([] { fast_task::this_task::yield(); }));

        // Keep pool_b's storage alive inside shutdown_pool() until binder finishes,
        // so pool_b->bind() and ~worker_pool() legitimately race on closing without UAF.
        std::atomic<bool> blocker_started{false};
        std::atomic<bool> binder_done{false};
        auto blocker = fast_task::task::create([&] {
            blocker_started.store(true, std::memory_order_release);
            while (!binder_done.load(std::memory_order_acquire))
                std::this_thread::sleep_for(1ms);
        });
        pool_b->post(blocker);
        ASSERT_TRUE(eventually([&] { return blocker_started.load(std::memory_order_acquire); }));

        fast_task::scheduler::worker_pool* raw_pool_b = pool_b.get();
        std::atomic<bool> start_race{false};
        std::thread binder([&] {
            while (!start_race.load(std::memory_order_acquire))
                std::this_thread::yield();
            for (auto& t : tasks) {
                try {
                    raw_pool_b->bind(t);
                } catch (...) {
                }
            }
            binder_done.store(true, std::memory_order_release);
        });
        std::thread destroyer([&] {
            while (!start_race.load(std::memory_order_acquire))
                std::this_thread::yield();
            pool_b.reset();
        });
        start_race.store(true, std::memory_order_release);
        binder.join();
        destroyer.join();

        for (auto& t : tasks) {
            fast_task::scheduler::start(t);
            ASSERT_TRUE(t.await_task_until(fast_task::clock::now() + 5000ms));
        }
    }

    fast_task::scheduler::await_no_tasks();
    EXPECT_EQ(fast_task::scheduler::worker_pool::global().stats().executing_tasks, 0u);
    fast_task::scheduler::shut_down();
}

TEST(DriverContext, T5_4_RetireGlobalWorkerWithDormantWorkerAndActiveTimer) {
    fast_task::scheduler::shut_down();
    {
        fast_task::scheduler::worker_pool_options gopts;
        gopts.start_with_worker_per_core = false;
        gopts.min_workers = 0;
        gopts.max_workers = 2;
        gopts.initial_workers = 2;
        gopts.allow_driver_polling = true;
        fast_task::scheduler::worker_pool::configure_global(gopts);
    }
    ensure_global_workers(2);

    auto& gpool = fast_task::scheduler::worker_pool::global();
    // Park one worker into dormant (active == 1, dormant == 1).
    gpool.remove_workers(1);
    ASSERT_TRUE(eventually([&] {
        const auto st = gpool.stats();
        return st.active_workers == 1u && st.dormant_workers == 1u;
    }));

    // Post a short timer, then retire the remaining active worker so driver must hand off / keep running.
    std::atomic<bool> timer_fired{false};
    fast_task::scheduler::schedule(
        fast_task::task::create([&] { timer_fired.store(true, std::memory_order_release); }),
        20ms
    );
    gpool.remove_workers(1);

    EXPECT_TRUE(eventually([&] { return timer_fired.load(std::memory_order_acquire); }, 1000ms));
    fast_task::scheduler::shut_down();
}

TEST(DriverContext, T5_1_ConcurrentRequestWorkersRespectsMaxWorkers) {
    fast_task::scheduler::shut_down();
    fast_task::scheduler::worker_pool_options opts;
    opts.min_workers = 1;
    opts.max_workers = 6;
    opts.initial_workers = 1;
    opts.allow_dormant_sharing = true;
    auto pool = fast_task::scheduler::worker_pool::create(opts);

    std::atomic<bool> start{false};
    std::vector<std::thread> callers;
    callers.reserve(4);
    for (int i = 0; i < 4; ++i) {
        callers.emplace_back([&] {
            while (!start.load(std::memory_order_acquire))
                std::this_thread::yield();
            for (int r = 0; r < 50; ++r) {
                pool.request_workers(4);
                const auto mid = pool.stats();
                EXPECT_LE(mid.live_threads, 6u);
                EXPECT_LE(mid.active_workers, 6u);
                EXPECT_LE(static_cast<uint32_t>(mid.active_workers) + mid.dormant_workers, 6u);
                std::this_thread::sleep_for(200us);
                pool.request_workers(1);
            }
        });
    }
    start.store(true, std::memory_order_release);
    for (auto& c : callers)
        c.join();

    const auto st = pool.stats();
    EXPECT_LE(st.live_threads, 6u);
    EXPECT_LE(st.active_workers, 6u);
    EXPECT_LE(static_cast<uint32_t>(st.active_workers) + st.dormant_workers, 6u);
    fast_task::scheduler::shut_down();
}

#if defined(FT_API_STATIC) && !defined(_WIN32)
TEST(DriverContext, IoReactorIsolatedShutdownDrainAndLeaseHandshake) {
    // Exercise the actual io_reactor::shutdown() -> backend->shutdown_drain()
    // protocol (B-01, B-03, A-02) on an isolated io_reactor_context without
    // shutting down the process-global glob.io reactor.
    {
        fast_task::io::io_reactor_context ctx;
        int poll_pipe[2]{-1, -1};
        int close_pipe[2]{-1, -1};
        ASSERT_EQ(::pipe(poll_pipe), 0);
        ASSERT_EQ(::pipe(close_pipe), 0);

        struct req_result {
            std::atomic<bool> done{false};
            std::atomic<int32_t> res{0};
        };
        static req_result* s_poll_state = nullptr;
        static req_result* s_close_state = nullptr;

        req_result poll_state;
        req_result close_state;
        s_poll_state = &poll_state;
        s_close_state = &close_state;

        fast_task::io::io_request poll_req(+[](fast_task::io::io_request* r, int32_t res, uint32_t) {
            r->mark_completed();
            if (s_poll_state) {
                s_poll_state->res.store(res, std::memory_order_release);
                s_poll_state->done.store(true, std::memory_order_release);
            }
        });
        fast_task::io::io_request close_req(+[](fast_task::io::io_request* r, int32_t res, uint32_t) {
            r->mark_completed();
            if (s_close_state) {
                s_close_state->res.store(res, std::memory_order_release);
                s_close_state->done.store(true, std::memory_order_release);
            }
        });

        {
            auto lease = fast_task::io::detail::acquire_backend(ctx, true);
            ASSERT_TRUE(static_cast<bool>(lease));
            auto* backend = static_cast<fast_task::io::detail::linux_io_backend*>(lease.get());

            auto& preq = fast_task::io::detail::linux_io_access::data(&poll_req);
            preq.opcode = fast_task::io::detail::operations::poll_add;
            preq.fd = poll_pipe[0];
            preq.mask = POLLIN;
            backend->submit(&poll_req, /*allow_spawn=*/false, /*is_resubmit=*/false);
            // Push poll_req into the active ring/epoll slot before shutdown.
            (void)lease->poll(0);

            auto& creq = fast_task::io::detail::linux_io_access::data(&close_req);
            creq.opcode = fast_task::io::detail::operations::close;
            creq.fd = close_pipe[0];
            // Keep close_req in backend queue until shutdown_drain().
            backend->submit(&close_req, /*allow_spawn=*/false, /*is_resubmit=*/false);
        }

        // Hold an active lease on another thread until stopping_bit flips.
        std::atomic<bool> holder_acquired{false};
        std::thread holder([&] {
            auto lease = fast_task::io::detail::acquire_backend(ctx, false);
            holder_acquired.store(true, std::memory_order_release);
            while (!ctx.stopped.load(std::memory_order_acquire))
                std::this_thread::yield();
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            lease.release();
        });
        while (!holder_acquired.load(std::memory_order_acquire))
            std::this_thread::yield();

        fast_task::io::io_reactor::shutdown(ctx);
        holder.join();

        EXPECT_TRUE(poll_state.done.load(std::memory_order_acquire));
        EXPECT_EQ(poll_state.res.load(std::memory_order_acquire), -ECANCELED);
        EXPECT_FALSE(poll_req.is_in_flight());

        EXPECT_TRUE(close_state.done.load(std::memory_order_acquire));
        EXPECT_EQ(close_state.res.load(std::memory_order_acquire), 0);
        EXPECT_FALSE(close_req.is_in_flight());
        errno = 0;
        EXPECT_EQ(::fcntl(close_pipe[0], F_GETFD), -1);
        EXPECT_EQ(errno, EBADF);

        EXPECT_EQ(ctx.backend.load(std::memory_order_acquire), nullptr);
        EXPECT_EQ(ctx.drain_state.load(std::memory_order_acquire), 1u);

        s_poll_state = nullptr;
        s_close_state = nullptr;
        ::close(poll_pipe[0]);
        ::close(poll_pipe[1]);
        ::close(close_pipe[1]);
    }

    // Verify shutdown() invoked while caller holds a lease defers finalize until release (A-02).
    {
        fast_task::io::io_reactor_context ctx2;
        auto lease = fast_task::io::detail::acquire_backend(ctx2, true);
        ASSERT_TRUE(static_cast<bool>(lease));
        fast_task::io::io_reactor::shutdown(ctx2);
        EXPECT_EQ(ctx2.drain_state.load(std::memory_order_acquire), 0u);
        lease.release();
        EXPECT_EQ(ctx2.drain_state.load(std::memory_order_acquire), 1u);
        EXPECT_EQ(ctx2.backend.load(std::memory_order_acquire), nullptr);
    }
}
#endif
