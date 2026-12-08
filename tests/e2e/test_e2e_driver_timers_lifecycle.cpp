// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include "e2e_helpers.hpp"
#include <atomic>
#include <chrono>
#include <fast_task.hpp>
#include <helpers.hpp>
#include <stdexcept>
#include <thread>
#include <vector>

namespace {
    using namespace std::chrono_literals;

    fast_task::scheduler::worker_pool_options make_driver_pool_opts(
        uint16_t workers,
        bool fixed,
        bool allow_driver_polling,
        bool enable_counters,
        fast_task::scheduler::idle_policy idle = fast_task::scheduler::idle_policy::wait
    ) {
        auto opts = fast_task::e2e::make_base_opts(fixed ? workers : 1, fixed ? workers : 8);
        opts.initial_workers = workers;
        opts.fixed_workers = fixed;
        opts.allow_driver_polling = allow_driver_polling;
        opts.enable_counters = enable_counters;
        opts.idle = idle;
        return opts;
    }

    fast_task::scheduler::worker_pool_options make_host_only_opts(bool allow_driver_polling, bool abort_on_shutdown = false) {
        auto opts = fast_task::e2e::make_base_opts(0, 0);
        opts.initial_workers = 0;
        opts.allow_driver_polling = allow_driver_polling;
        opts.enable_counters = false;
        opts.abort_tasks_on_shutdown = abort_on_shutdown;
        return opts;
    }
}

// ============================================================================
// Tier 1: Feature Coverage (F7: Driver, Timers, Pool & Scheduler Lifecycle)
// ============================================================================

TEST(DriverTimersLifecycleT1, SleepForAndSleepUntilOnDriverEnabledPool) {
    auto pool = fast_task::scheduler::worker_pool::create(
        make_driver_pool_opts(2, true, true, false)
    );
    ASSERT_TRUE(fast_task::e2e::wait_workers(pool, 2));

    std::atomic<int> done{0};
    const auto t0 = fast_task::clock::now();

    auto t_for = fast_task::task::create([&] {
        fast_task::this_task::sleep_for(25ms);
        done.fetch_add(1, std::memory_order_relaxed);
    });
    auto t_until = fast_task::task::create([&] {
        fast_task::this_task::sleep_until(fast_task::clock::now() + 25ms);
        done.fetch_add(1, std::memory_order_relaxed);
    });

    pool.post(t_for);
    pool.post(t_until);

    t_for.await_task();
    t_until.await_task();

    const auto elapsed = fast_task::clock::now() - t0;
    EXPECT_EQ(done.load(), 2);
    EXPECT_GE(elapsed, 15ms);
    EXPECT_TRUE(fast_task::e2e::wait_idle_for(pool));
}

TEST(DriverTimersLifecycleT1, PoolScheduleAndScheduleUntilDelayedTasks) {
    auto pool = fast_task::scheduler::worker_pool::create(
        make_driver_pool_opts(2, false, true, false)
    );
    ASSERT_TRUE(fast_task::e2e::wait_workers(pool, 2));

    std::atomic<int> ran{0};
    fast_task::time_point t1_fire{};
    fast_task::time_point t2_fire{};
    const auto start_tp = fast_task::clock::now();

    auto t1 = fast_task::task::create([&] {
        t1_fire = fast_task::clock::now();
        ran.fetch_add(1, std::memory_order_relaxed);
    });
    auto t2 = fast_task::task::create([&] {
        t2_fire = fast_task::clock::now();
        ran.fetch_add(1, std::memory_order_relaxed);
    });

    pool.schedule(t1, 30ms);
    pool.schedule_until(t2, fast_task::deadline_after(45ms));

    t1.await_task();
    t2.await_task();

    EXPECT_EQ(ran.load(), 2);
    EXPECT_GE(t1_fire - start_tp, 15ms);
    EXPECT_GE(t2_fire - start_tp, 25ms);
    EXPECT_TRUE(fast_task::e2e::wait_idle_for(pool));
}

TEST(DriverTimersLifecycleT1, DeadlineTimerTimeoutCancelAndTaskWait) {
    auto pool = fast_task::scheduler::worker_pool::create(
        make_driver_pool_opts(2, true, true, false)
    );
    ASSERT_TRUE(fast_task::e2e::wait_workers(pool, 2));

    fast_task::deadline_timer::status timeout_status{};
    fast_task::deadline_timer::status cancel_status{};

    auto timeout_task = fast_task::task::create([&] {
        fast_task::deadline_timer timer(25ms);
        timeout_status = timer.wait();
    });
    pool.post(timeout_task);
    timeout_task.await_task();
    EXPECT_EQ(timeout_status, fast_task::deadline_timer::status::timeouted);

    fast_task::deadline_timer cancel_timer(5000ms);
    auto waiter_task = fast_task::task::create([&] {
        cancel_status = cancel_timer.wait();
    });
    auto canceler_task = fast_task::task::create([&] {
        fast_task::this_task::sleep_for(20ms);
        EXPECT_GT(cancel_timer.cancel(), 0u);
    });
    pool.post(waiter_task);
    pool.post(canceler_task);

    waiter_task.await_task();
    canceler_task.await_task();

    EXPECT_EQ(cancel_status, fast_task::deadline_timer::status::canceled);
    EXPECT_TRUE(fast_task::e2e::wait_idle_for(pool));
}

TEST(DriverTimersLifecycleT1, DeadlineTimerAsyncWaitCallback) {
    // deadline_timer::async_wait(callback) dispatches its callback task via scheduler::schedule_until
    // on the global pool; ensure global pool has a worker and clean up with shut_down().
    auto& gp = fast_task::scheduler::worker_pool::global();
    if (gp.stats().target_workers == 0)
        gp.add_workers(1);

    std::atomic<bool> called{false};
    fast_task::deadline_timer::status received{};
    fast_task::manual_reset_event done;

    {
        fast_task::deadline_timer timer(25ms);
        timer.async_wait([&](fast_task::deadline_timer::status s) {
            received = s;
            called.store(true, std::memory_order_release);
            done.set();
        });
        ASSERT_TRUE(done.wait_for(3000ms));
    }

    EXPECT_TRUE(called.load(std::memory_order_acquire));
    EXPECT_EQ(received, fast_task::deadline_timer::status::timeouted);
    fast_task::scheduler::shut_down();
}

TEST(DriverTimersLifecycleT1, TickerSkipAndBurstPolicies) {
    auto pool = fast_task::scheduler::worker_pool::create(
        make_driver_pool_opts(2, true, true, false)
    );
    ASSERT_TRUE(fast_task::e2e::wait_workers(pool, 2));

    bool skip_ok = false;
    bool burst_ok = false;

    auto t_skip = fast_task::task::create([&] {
        fast_task::ticker tk(15ms, fast_task::missed_tick_policy::skip);
        EXPECT_EQ(tk.period(), std::chrono::duration_cast<fast_task::duration>(15ms));
        EXPECT_EQ(tk.policy(), fast_task::missed_tick_policy::skip);

        fast_task::this_task::sleep_for(50ms);
        tk.tick();
        const auto after_first = fast_task::clock::now();
        // Skip policy advances next_tick() to a future multiple of period.
        skip_ok = (tk.next_tick() > after_first);
        tk.tick();
    });

    auto t_burst = fast_task::task::create([&] {
        fast_task::ticker tk(15ms, fast_task::missed_tick_policy::burst);
        EXPECT_EQ(tk.policy(), fast_task::missed_tick_policy::burst);

        fast_task::this_task::sleep_for(55ms);
        const auto b0 = fast_task::clock::now();
        tk.tick();
        tk.tick();
        tk.tick();
        const auto burst_elapsed = fast_task::clock::now() - b0;
        // All 3 missed ticks should fire immediately without sleeping 45ms.
        burst_ok = (burst_elapsed < 30ms);
    });

    pool.post(t_skip);
    pool.post(t_burst);
    t_skip.await_task();
    t_burst.await_task();

    EXPECT_TRUE(skip_ok);
    EXPECT_TRUE(burst_ok);
    EXPECT_TRUE(fast_task::e2e::wait_idle_for(pool));
}

TEST(DriverTimersLifecycleT1, ExplicitStartTimerAndTimersPendingStats) {
    auto pool = fast_task::scheduler::worker_pool::create(
        make_driver_pool_opts(1, true, true, false)
    );
    ASSERT_TRUE(fast_task::e2e::wait_workers(pool, 1));

    fast_task::scheduler::explicit_start_timer();

    std::atomic<bool> fired{false};
    auto t = fast_task::task::create([&] { fired.store(true, std::memory_order_release); });
    pool.schedule(t, 120ms);

    const auto rts = fast_task::scheduler::get_runtime_stats();
    EXPECT_GE(rts.timers_pending, 1u);

    t.await_task();
    EXPECT_TRUE(fired.load(std::memory_order_acquire));
    EXPECT_TRUE(fast_task::e2e::eventually([] {
        return fast_task::scheduler::get_runtime_stats().timers_pending == 0;
    }));
    EXPECT_TRUE(fast_task::e2e::wait_idle_for(pool));
    fast_task::scheduler::shut_down();
}

TEST(DriverTimersLifecycleT1, PauseAndResumeUnderActiveWorkload) {
    auto pool = fast_task::scheduler::worker_pool::create(
        make_driver_pool_opts(2, true, true, false)
    );
    ASSERT_TRUE(fast_task::e2e::wait_workers(pool, 2));
    EXPECT_FALSE(pool.is_paused());

    pool.pause();
    EXPECT_TRUE(pool.is_paused());
    EXPECT_TRUE(pool.stats().paused);

    std::this_thread::sleep_for(30ms);

    constexpr int N = 16;
    std::atomic<int> ran{0};
    std::vector<fast_task::task> tasks;
    tasks.reserve(N);
    for (int i = 0; i < N; ++i) {
        tasks.push_back(fast_task::task::create([&] {
            ran.fetch_add(1, std::memory_order_relaxed);
        }));
        pool.post(tasks.back());
    }

    std::this_thread::sleep_for(60ms);
    EXPECT_EQ(ran.load(), 0);

    pool.resume();
    EXPECT_FALSE(pool.is_paused());
    EXPECT_FALSE(pool.stats().paused);

    for (auto& t : tasks)
        t.await_task();

    EXPECT_EQ(ran.load(), N);
    EXPECT_TRUE(fast_task::e2e::wait_idle_for(pool));
}

TEST(DriverTimersLifecycleT1, RequestStwFromNativeThreadWhilePoolExecutes) {
    auto pool = fast_task::scheduler::worker_pool::create(
        make_driver_pool_opts(3, true, true, false)
    );
    ASSERT_TRUE(fast_task::e2e::wait_workers(pool, 3));

    constexpr int kTasks = 12;
    std::atomic<int> finished{0};
    std::vector<fast_task::task> tasks;
    tasks.reserve(kTasks);
    for (int i = 0; i < kTasks; ++i) {
        tasks.push_back(fast_task::task::create([&] {
            for (int y = 0; y < 50; ++y)
                fast_task::this_task::yield();
            finished.fetch_add(1, std::memory_order_relaxed);
        }));
        pool.post(tasks.back());
    }

    std::atomic<int> stw_runs{0};
    for (int i = 0; i < 4; ++i) {
        std::this_thread::sleep_for(2ms);
        fast_task::scheduler::request_stw([&] {
            stw_runs.fetch_add(1, std::memory_order_relaxed);
        });
    }

    for (auto& t : tasks)
        t.await_task();

    EXPECT_EQ(stw_runs.load(), 4);
    EXPECT_EQ(finished.load(), kTasks);
    EXPECT_TRUE(fast_task::e2e::wait_idle_for(pool));
}

// ============================================================================
// Tier 2: Boundary & Corner Cases
// ============================================================================

TEST(DriverTimersLifecycleT2, TickerInvalidPeriodThrowsInvalidArgument) {
    EXPECT_THROW(fast_task::ticker(std::chrono::milliseconds(0)), std::invalid_argument);
    EXPECT_THROW(fast_task::ticker(std::chrono::milliseconds(-10)), std::invalid_argument);
    EXPECT_THROW(
        fast_task::ticker(std::chrono::nanoseconds(0), fast_task::missed_tick_policy::burst),
        std::invalid_argument
    );

    fast_task::ticker valid(std::chrono::milliseconds(1), fast_task::missed_tick_policy::delay);
    EXPECT_EQ(valid.period(), std::chrono::duration_cast<fast_task::duration>(1ms));
    EXPECT_EQ(valid.policy(), fast_task::missed_tick_policy::delay);
}

TEST(DriverTimersLifecycleT2, RequestStwInsideTaskThrowsInvalidNativeContext) {
    auto pool = fast_task::scheduler::worker_pool::create(
        make_driver_pool_opts(1, true, true, false)
    );
    ASSERT_TRUE(fast_task::e2e::wait_workers(pool, 1));

    bool threw_invalid_native = false;
    auto t = fast_task::task::create([&] {
        try {
            fast_task::scheduler::request_stw([] {});
        } catch (const fast_task::invalid_native_context&) {
            threw_invalid_native = true;
        }
    });
    pool.post(t);
    t.await_task();

    EXPECT_TRUE(threw_invalid_native);
    EXPECT_TRUE(fast_task::e2e::wait_idle_for(pool));
}

TEST(DriverTimersLifecycleT2, DriverDisabledPoolWaitAndBusySpinExecutePureTasksWithoutStall) {
    for (auto idle : {fast_task::scheduler::idle_policy::wait, fast_task::scheduler::idle_policy::busy_spin}) {
        auto pool = fast_task::scheduler::worker_pool::create(
            make_driver_pool_opts(2, true, false, false, idle)
        );
        ASSERT_TRUE(fast_task::e2e::wait_workers(pool, 2));

        constexpr int N = 128;
        std::atomic<int> sum{0};
        std::vector<fast_task::task> tasks;
        tasks.reserve(N);
        for (int i = 1; i <= N; ++i) {
            tasks.push_back(fast_task::task::create([i, &sum] {
                if ((i & 7) == 0)
                    fast_task::this_task::yield();
                sum.fetch_add(i, std::memory_order_relaxed);
            }));
        }
        pool.post(tasks);

        for (auto& t : tasks)
            t.await_task();

        EXPECT_EQ(sum.load(), N * (N + 1) / 2);
        EXPECT_TRUE(fast_task::e2e::wait_idle_for(pool));
    }
}

TEST(DriverTimersLifecycleT2, WorkerContextAllowDriverPollingTrueVsFalse) {
    // 1) Host-joined worker_context with allow_driver_polling = false executes pure tasks
    {
        auto pool = fast_task::scheduler::worker_pool::create(make_host_only_opts(false));
        fast_task::scheduler::worker_context_options ctx_opts;
        ctx_opts.allow_driver_polling = false;
        fast_task::scheduler::worker_context ctx(ctx_opts);
        pool.join_pool(ctx);

        constexpr int N = 24;
        std::atomic<int> ran{0};
        for (int i = 0; i < N; ++i)
            pool.post(fast_task::task::create([&] { ran.fetch_add(1, std::memory_order_relaxed); }));

        const auto deadline = fast_task::clock::now() + 5s;
        while (ran.load() < N && fast_task::clock::now() < deadline)
            ctx.poll_drained();

        EXPECT_EQ(ran.load(), N);
        pool.leave_pool(ctx);
    }

    // 2) Host-joined worker_context with allow_driver_polling = true drives timers
    {
        auto pool = fast_task::scheduler::worker_pool::create(make_host_only_opts(true));
        fast_task::scheduler::worker_context_options ctx_opts;
        ctx_opts.allow_driver_polling = true;
        fast_task::scheduler::worker_context ctx(ctx_opts);
        pool.join_pool(ctx);

        std::atomic<bool> slept{false};
        auto t = fast_task::task::create([&] {
            fast_task::this_task::sleep_for(20ms);
            slept.store(true, std::memory_order_release);
        });
        pool.post(t);

        const auto deadline = fast_task::clock::now() + 5s;
        while (!slept.load(std::memory_order_acquire) && fast_task::clock::now() < deadline)
            ctx.poll_for(5ms);

        EXPECT_TRUE(slept.load(std::memory_order_acquire));
        pool.leave_pool(ctx);
    }
}

TEST(DriverTimersLifecycleT2, DestructorAbortTasksOnShutdownTrueDropsQueuedTasks) {
    constexpr int N = 8;
    std::atomic<int> ran{0};
    std::vector<fast_task::task> tasks;
    tasks.reserve(N);

    {
        auto pool = fast_task::scheduler::worker_pool::create(make_host_only_opts(false, true));
        for (int i = 0; i < N; ++i) {
            tasks.push_back(fast_task::task::create([&] {
                ran.fetch_add(1, std::memory_order_relaxed);
            }));
            pool.post(tasks.back());
        }
        // Pool has max_workers = 0 so tasks remain queued until ~worker_pool() aborts them.
    }

    for (auto& t : tasks) {
        EXPECT_TRUE(t.is_ended());
        t.await_task();
    }
    EXPECT_EQ(ran.load(), 0);
}

TEST(DriverTimersLifecycleT2, DestructorAbortTasksOnShutdownFalseRetargetsToGlobal) {
    constexpr int N = 8;
    std::atomic<int> ran{0};
    std::vector<fast_task::task> tasks;
    tasks.reserve(N);

    {
        auto pool = fast_task::scheduler::worker_pool::create(make_host_only_opts(false, false));
        for (int i = 0; i < N; ++i) {
            tasks.push_back(fast_task::task::create([&] {
                ran.fetch_add(1, std::memory_order_relaxed);
            }));
            pool.post(tasks.back());
        }
        // ~worker_pool() with abort_tasks_on_shutdown = false retargets remaining tasks to global.
    }

    for (auto& t : tasks)
        t.await_task();

    EXPECT_EQ(ran.load(), N);
    fast_task::scheduler::shut_down();
}

TEST(DriverTimersLifecycleT2, DeadlineTimerExpiredAndNoWaiterCancel) {
    auto pool = fast_task::scheduler::worker_pool::create(
        make_driver_pool_opts(1, true, true, false)
    );
    ASSERT_TRUE(fast_task::e2e::wait_workers(pool, 1));

    fast_task::deadline_timer::status expired_status{};
    bool expired_timed_out = false;
    size_t expired_cancel_count = 999;

    size_t future_cancel_count = 999;
    bool future_timed_out = true;

    auto t = fast_task::task::create([&] {
        fast_task::deadline_timer expired_timer(0ms);
        expired_timed_out = expired_timer.timed_out();
        expired_status = expired_timer.wait();
        expired_cancel_count = expired_timer.cancel();

        fast_task::deadline_timer future_timer(10s);
        future_timed_out = future_timer.timed_out();
        future_cancel_count = future_timer.cancel();
    });
    pool.post(t);
    t.await_task();

    EXPECT_TRUE(expired_timed_out);
    EXPECT_EQ(expired_status, fast_task::deadline_timer::status::timeouted);
    EXPECT_EQ(expired_cancel_count, 0u);
    EXPECT_FALSE(future_timed_out);
    EXPECT_EQ(future_cancel_count, 0u);
    EXPECT_TRUE(fast_task::e2e::wait_idle_for(pool));
}

TEST(DriverTimersLifecycleT2, PauseResumeIdempotentWithCountersEnabled) {
    auto pool = fast_task::scheduler::worker_pool::create(
        make_driver_pool_opts(2, true, true, true)
    );
    ASSERT_TRUE(fast_task::e2e::wait_workers(pool, 2));

    pool.pause();
    pool.pause();
    EXPECT_TRUE(pool.is_paused());
    std::this_thread::sleep_for(20ms);

    constexpr int N = 10;
    std::atomic<int> ran{0};
    std::vector<fast_task::task> tasks;
    tasks.reserve(N);
    for (int i = 0; i < N; ++i) {
        tasks.push_back(fast_task::task::create([&] { ran.fetch_add(1, std::memory_order_relaxed); }));
        pool.post(tasks.back());
    }

    std::this_thread::sleep_for(50ms);
    EXPECT_EQ(ran.load(), 0);
    EXPECT_EQ(pool.stats().executing_tasks, static_cast<size_t>(N));
    EXPECT_EQ(pool.stats().in_run_tasks, 0u);

    pool.resume();
    pool.resume();
    EXPECT_FALSE(pool.is_paused());

    for (auto& t : tasks)
        t.await_task();

    EXPECT_EQ(ran.load(), N);
    EXPECT_TRUE(fast_task::e2e::wait_idle_for(pool));
    EXPECT_GE(pool.stats().completed_tasks, static_cast<uint64_t>(N));
}

// ============================================================================
// Tier 3: Cross-Feature Combinations
// ============================================================================

TEST(DriverTimersLifecycleT3, DriverDisabledComputePoolCoexistsWithDriverEnabledTimerPool) {
    auto compute_pool = fast_task::scheduler::worker_pool::create(
        make_driver_pool_opts(2, true, false, false, fast_task::scheduler::idle_policy::busy_spin)
    );
    auto timer_pool = fast_task::scheduler::worker_pool::create(
        make_driver_pool_opts(2, true, true, false, fast_task::scheduler::idle_policy::wait)
    );
    ASSERT_TRUE(fast_task::e2e::wait_workers(compute_pool, 2));
    ASSERT_TRUE(fast_task::e2e::wait_workers(timer_pool, 2));

    constexpr int kCompute = 80;
    constexpr int kTimer = 12;
    std::atomic<int> compute_done{0};
    std::atomic<int> timer_done{0};
    std::atomic<int> migrated_done{0};

    std::vector<fast_task::task> all_tasks;
    all_tasks.reserve(kCompute + kTimer + 8);

    for (int i = 0; i < kCompute; ++i) {
        auto t = fast_task::task::create([&] {
            compute_done.fetch_add(1, std::memory_order_relaxed);
        });
        compute_pool.post(t);
        all_tasks.push_back(std::move(t));
    }

    for (int i = 0; i < kTimer; ++i) {
        auto t = fast_task::task::create([&] {
            fast_task::this_task::sleep_for(15ms);
            timer_done.fetch_add(1, std::memory_order_relaxed);
        });
        timer_pool.post(t);
        all_tasks.push_back(std::move(t));
    }

    for (int i = 0; i < 8; ++i) {
        auto t = fast_task::task::create([&] {
            fast_task::this_task::switch_to(timer_pool);
            fast_task::this_task::sleep_for(10ms);
            fast_task::this_task::switch_to(compute_pool);
            migrated_done.fetch_add(1, std::memory_order_relaxed);
        });
        compute_pool.post(t);
        all_tasks.push_back(std::move(t));
    }

    for (auto& t : all_tasks)
        t.await_task();

    EXPECT_EQ(compute_done.load(), kCompute);
    EXPECT_EQ(timer_done.load(), kTimer);
    EXPECT_EQ(migrated_done.load(), 8);
    EXPECT_TRUE(fast_task::e2e::wait_idle_for(compute_pool));
    EXPECT_TRUE(fast_task::e2e::wait_idle_for(timer_pool));
}

TEST(DriverTimersLifecycleT3, MixedTimersPauseResumeAndStwOnFixedCountersDisabled) {
    auto pool = fast_task::scheduler::worker_pool::create(
        make_driver_pool_opts(3, true, true, false)
    );
    ASSERT_TRUE(fast_task::e2e::wait_workers(pool, 3));

    std::atomic<int> scheduled_ran{0};
    std::atomic<int> timer_ran{0};

    auto s1 = fast_task::task::create([&] { scheduled_ran.fetch_add(1, std::memory_order_relaxed); });
    auto s2 = fast_task::task::create([&] { scheduled_ran.fetch_add(1, std::memory_order_relaxed); });
    pool.schedule(s1, 25ms);
    pool.schedule(s2, 40ms);

    pool.pause();
    auto w1 = fast_task::task::create([&] {
        fast_task::deadline_timer dt(15ms);
        if (dt.wait() == fast_task::deadline_timer::status::timeouted)
            timer_ran.fetch_add(1, std::memory_order_relaxed);
    });
    pool.post(w1);

    std::atomic<bool> stw_ran{false};
    fast_task::scheduler::request_stw([&] { stw_ran.store(true, std::memory_order_relaxed); });
    EXPECT_TRUE(stw_ran.load());

    pool.resume();
    s1.await_task();
    s2.await_task();
    w1.await_task();

    EXPECT_EQ(scheduled_ran.load(), 2);
    EXPECT_EQ(timer_ran.load(), 1);
    EXPECT_TRUE(fast_task::e2e::wait_idle_for(pool));
}

TEST(DriverTimersLifecycleT3, SleepForOnDynamicAndFixedPoolsCountersEnabledAndDisabled) {
    for (bool fixed : {true, false}) {
        for (bool counters : {true, false}) {
            auto pool = fast_task::scheduler::worker_pool::create(
                make_driver_pool_opts(2, fixed, true, counters)
            );
            ASSERT_TRUE(fast_task::e2e::wait_workers(pool, 2));

            std::atomic<int> done{0};
            auto t1 = fast_task::task::create([&] {
                fast_task::this_task::sleep_for(20ms);
                done.fetch_add(1, std::memory_order_relaxed);
            });
            auto t2 = fast_task::task::create([&] {
                fast_task::this_task::sleep_until(fast_task::clock::now() + 20ms);
                done.fetch_add(1, std::memory_order_relaxed);
            });

            pool.post(t1);
            pool.post(t2);
            t1.await_task();
            t2.await_task();

            EXPECT_EQ(done.load(), 2);
            EXPECT_TRUE(fast_task::e2e::wait_idle_for(pool));

            const auto st = pool.stats();
            EXPECT_EQ(st.fixed_workers, fixed);
            EXPECT_EQ(st.counters_enabled, counters);
            if (!counters) {
                EXPECT_EQ(st.completed_tasks, 0u);
                EXPECT_EQ(st.executing_tasks, 0u);
                EXPECT_EQ(st.in_run_tasks, 0u);
            } else {
                EXPECT_GE(st.completed_tasks, 2u);
            }
        }
    }
}
