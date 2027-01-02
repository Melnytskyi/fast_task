// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <stdexcept>
#include <thread>
#include <vector>

#include <fast_task.hpp>
#include <helpers.hpp>

#include "e2e_helpers.hpp"

namespace {
    using fast_task::e2e::eventually;
    using fast_task::e2e::make_base_opts;
    using fast_task::e2e::wait_idle_for;
    using fast_task::e2e::wait_workers;
    using fast_task::scheduler::idle_policy;
    using fast_task::scheduler::queue_policy;
    using fast_task::scheduler::worker_balancer;
    using fast_task::scheduler::worker_context;
    using fast_task::scheduler::worker_pool;
    using fast_task::scheduler::worker_pool_options;

    worker_pool_options make_disabled_opts(uint16_t workers, bool fixed = false) {
        auto o = make_base_opts(workers == 0 ? 0 : 1, std::max<uint16_t>(workers, 1));
        o.fixed_workers = fixed;
        o.initial_workers = workers;
        o.enable_counters = false;
        return o;
    }

    worker_pool_options make_enabled_opts(uint16_t workers, bool fixed = false) {
        auto o = make_base_opts(workers == 0 ? 0 : 1, std::max<uint16_t>(workers, 1));
        o.fixed_workers = fixed;
        o.initial_workers = workers;
        o.enable_counters = true;
        return o;
    }

    struct max_running_tasks_guard {
        size_t prev;

        explicit max_running_tasks_guard(size_t val)
            : prev(fast_task::task::max_running_tasks.exchange(val, std::memory_order_acq_rel)) {}

        ~max_running_tasks_guard() {
            fast_task::task::max_running_tasks.store(prev, std::memory_order_release);
        }

        max_running_tasks_guard(const max_running_tasks_guard&) = delete;
        max_running_tasks_guard& operator=(const max_running_tasks_guard&) = delete;
    };

    fast_task::task_coro<int> yielding_coro_value(int value) {
        co_await fast_task::this_task::async_yield();
        co_return value;
    }
} // namespace

// ===========================================================================
// Tier 1: Feature Coverage — Counter-Disabled Mode (F3)
// ===========================================================================

TEST(E2ECounters, DisabledStatsReportZeroBeforeDuringAndAfterWorkload) {
    auto pool = worker_pool::create(make_disabled_opts(2));
    EXPECT_TRUE(wait_workers(pool, 2));

    {
        const auto st = pool.stats();
        EXPECT_FALSE(st.counters_enabled);
        EXPECT_EQ(st.executing_tasks, 0u);
        EXPECT_EQ(st.in_run_tasks, 0u);
        EXPECT_EQ(st.completed_tasks, 0u);
    }

    fast_task::manual_reset_event gate;
    std::atomic<bool> entered{false};
    auto t = fast_task::task::create([&] {
        entered.store(true, std::memory_order_release);
        gate.wait();
    });
    pool.post(t);

    EXPECT_TRUE(eventually([&entered] { return entered.load(std::memory_order_acquire); }));
    {
        const auto st = pool.stats();
        EXPECT_FALSE(st.counters_enabled);
        EXPECT_EQ(st.executing_tasks, 0u);
        EXPECT_EQ(st.in_run_tasks, 0u);
        EXPECT_EQ(st.completed_tasks, 0u);
    }

    gate.set();
    EXPECT_TRUE(wait_idle_for(pool));
    t.await_task();

    const auto st = pool.stats();
    EXPECT_FALSE(st.counters_enabled);
    EXPECT_EQ(st.executing_tasks, 0u);
    EXPECT_EQ(st.in_run_tasks, 0u);
    EXPECT_EQ(st.completed_tasks, 0u);
}

TEST(E2ECounters, DisabledWaitIdleReturnsFalseWhileBlockedAndTrueAfterUnblock) {
    auto pool = worker_pool::create(make_disabled_opts(2));
    EXPECT_TRUE(wait_workers(pool, 2));

    // In counter-disabled mode, an active executing task keeps burst `busy == 1`
    // so wait_idle() returns false until the burst finishes.
    std::atomic<bool> release{false};
    fast_task::manual_reset_event started;
    std::atomic<bool> finished{false};

    pool.post(fast_task::task::create([&] {
        started.set();
        while (!release.load(std::memory_order_acquire))
            std::this_thread::yield();
        finished.store(true, std::memory_order_release);
    }));

    EXPECT_TRUE(started.wait_for(std::chrono::seconds(5)));
    EXPECT_FALSE(pool.wait_idle(fast_task::deadline_after(std::chrono::milliseconds(30))));
    EXPECT_FALSE(finished.load(std::memory_order_acquire));

    release.store(true, std::memory_order_release);
    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_TRUE(finished.load(std::memory_order_acquire));
}

TEST(E2ECounters, DisabledNestedChildSpawnKeepsWaitIdleFalseUntilChainFinishes) {
    auto pool = worker_pool::create(make_disabled_opts(1, true));
    EXPECT_TRUE(wait_workers(pool, 1));

    std::atomic<bool> child_release{false};
    std::atomic<bool> parent_exited{false};
    std::atomic<bool> child_started{false};
    std::atomic<bool> child_done{false};

    pool.post(fast_task::task::create([&] {
        pool.post(fast_task::task::create([&] {
            child_started.store(true, std::memory_order_release);
            while (!child_release.load(std::memory_order_acquire))
                std::this_thread::yield();
            child_done.store(true, std::memory_order_release);
        }));
        parent_exited.store(true, std::memory_order_release);
    }));

    EXPECT_TRUE(eventually([&] {
        return parent_exited.load(std::memory_order_acquire) &&
               child_started.load(std::memory_order_acquire);
    }));

    EXPECT_FALSE(pool.wait_idle(fast_task::deadline_after(std::chrono::milliseconds(30))));
    EXPECT_FALSE(child_done.load(std::memory_order_acquire));

    child_release.store(true, std::memory_order_release);
    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_TRUE(child_done.load(std::memory_order_acquire));
}

TEST(E2ECounters, DisabledQuiescenceAcrossFixedDynamicQueueAndIdlePolicies) {
    struct case_cfg {
        uint16_t workers;
        bool fixed;
        queue_policy queue;
        idle_policy idle;
    };
    const case_cfg cases[] = {
        {1, true, queue_policy::work_stealing_lifo, idle_policy::wait},
        {2, true, queue_policy::work_stealing_lifo, idle_policy::busy_spin},
        {1, true, queue_policy::priority_fifo, idle_policy::wait},
        {2, true, queue_policy::priority_fifo, idle_policy::busy_spin},
        {2, false, queue_policy::work_stealing_lifo, idle_policy::wait},
        {2, false, queue_policy::priority_fifo, idle_policy::busy_spin},
    };

    for (const auto& c : cases) {
        auto opts = make_disabled_opts(c.workers, c.fixed);
        opts.queue = c.queue;
        opts.idle = c.idle;

        auto pool = worker_pool::create(opts);
        EXPECT_TRUE(wait_workers(pool, c.workers));

        std::atomic<bool> release{false};
        std::atomic<bool> active{false};
        pool.post(fast_task::task::create([&] {
            active.store(true, std::memory_order_release);
            while (!release.load(std::memory_order_acquire))
                std::this_thread::yield();
        }));
        EXPECT_TRUE(eventually([&active] { return active.load(std::memory_order_acquire); }));
        EXPECT_FALSE(pool.wait_idle(fast_task::deadline_after(std::chrono::milliseconds(25))));

        release.store(true, std::memory_order_release);
        EXPECT_TRUE(wait_idle_for(pool));

        std::atomic<int> batch_done{0};
        for (int i = 0; i < 64; ++i)
            pool.post(fast_task::task::create([&batch_done] {
                batch_done.fetch_add(1, std::memory_order_relaxed);
            }));

        EXPECT_TRUE(wait_idle_for(pool));
        EXPECT_EQ(batch_done.load(), 64);

        const auto st = pool.stats();
        EXPECT_FALSE(st.counters_enabled);
        EXPECT_EQ(st.executing_tasks, 0u);
        EXPECT_EQ(st.in_run_tasks, 0u);
        EXPECT_EQ(st.completed_tasks, 0u);
    }
}

TEST(E2ECounters, DisabledMaxRunningTasksDoesNotHang) {
    max_running_tasks_guard guard(2);

    auto pool = worker_pool::create(make_disabled_opts(2));
    EXPECT_TRUE(wait_workers(pool, 2));

    constexpr int N = 24;
    std::atomic<int> ran{0};
    for (int i = 0; i < N; ++i) {
        pool.post(fast_task::task::create([&ran] {
            fast_task::this_task::yield();
            ran.fetch_add(1, std::memory_order_relaxed);
        }));
    }

    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_EQ(ran.load(), N);
}

TEST(E2ECounters, DisabledMultiProducerWorkloadQuiescesWithZeroCounters) {
    auto pool = worker_pool::create(make_disabled_opts(4, true));
    EXPECT_TRUE(wait_workers(pool, 4));

    constexpr int num_threads = 4;
    constexpr int per_thread = 250;
    std::atomic<int> ran{0};
    std::vector<std::thread> producers;
    for (int t = 0; t < num_threads; ++t) {
        producers.emplace_back([&] {
            for (int i = 0; i < per_thread; ++i)
                pool.post(fast_task::task::create([&ran] { ran.fetch_add(1, std::memory_order_relaxed); }));
        });
    }
    for (auto& th : producers)
        th.join();

    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_EQ(ran.load(), num_threads * per_thread);

    const auto st = pool.stats();
    EXPECT_FALSE(st.counters_enabled);
    EXPECT_EQ(st.executing_tasks, 0u);
    EXPECT_EQ(st.in_run_tasks, 0u);
    EXPECT_EQ(st.completed_tasks, 0u);
}

// ===========================================================================
// Tier 1: Feature Coverage — Counter-Enabled Mode (F4)
// ===========================================================================

TEST(E2ECounters, EnabledTracksExecutingInRunAndCompletedLinearizably) {
    auto pool = worker_pool::create(make_enabled_opts(1));
    EXPECT_TRUE(wait_workers(pool, 1));
    ASSERT_TRUE(pool.stats().counters_enabled);

    fast_task::manual_reset_event in_body_ev;
    std::atomic<bool> release{false};
    auto gated = fast_task::task::create([&] {
        in_body_ev.set();
        while (!release.load(std::memory_order_acquire))
            std::this_thread::yield();
    });

    pool.bind(gated);
    EXPECT_EQ(pool.stats().executing_tasks, 0u);
    EXPECT_EQ(pool.stats().in_run_tasks, 0u);
    EXPECT_EQ(pool.stats().completed_tasks, 0u);

    pool.post(gated);
    EXPECT_TRUE(in_body_ev.wait_for(std::chrono::seconds(5)));
    EXPECT_TRUE(eventually([&pool] {
        const auto st = pool.stats();
        return st.executing_tasks == 1u && st.in_run_tasks == 1u && st.completed_tasks == 0u;
    }));

    release.store(true, std::memory_order_release);
    gated.await_task();
    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_TRUE(eventually([&pool] {
        const auto st = pool.stats();
        return st.executing_tasks == 0u && st.in_run_tasks == 0u && st.completed_tasks == 1u;
    }));
}

TEST(E2ECounters, EnabledBlockedTaskKeepsExecutingButReleasesInRun) {
    auto pool = worker_pool::create(make_enabled_opts(1));
    EXPECT_TRUE(wait_workers(pool, 1));

    fast_task::manual_reset_event gate;
    fast_task::manual_reset_event entered;
    pool.post(fast_task::task::create([&] {
        entered.set();
        gate.wait();
    }));

    EXPECT_TRUE(entered.wait_for(std::chrono::seconds(5)));
    EXPECT_TRUE(eventually([&pool] {
        const auto st = pool.stats();
        return st.executing_tasks == 1u && st.in_run_tasks == 0u && st.completed_tasks == 0u;
    }));
    EXPECT_FALSE(pool.wait_idle(fast_task::deadline_after(std::chrono::milliseconds(25))));

    gate.set();
    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_TRUE(eventually([&pool] {
        const auto st = pool.stats();
        return st.executing_tasks == 0u && st.in_run_tasks == 0u && st.completed_tasks == 1u;
    }));
}

TEST(E2ECounters, EnabledYieldingTasksPreserveExactTotals) {
    auto pool = worker_pool::create(make_enabled_opts(3));
    EXPECT_TRUE(wait_workers(pool, 3));

    constexpr int N = 100;
    for (int i = 0; i < N; ++i) {
        pool.post(fast_task::task::create([] {
            for (int y = 0; y < 5; ++y)
                fast_task::this_task::yield();
        }));
    }

    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_TRUE(eventually([&pool] {
        const auto st = pool.stats();
        return st.executing_tasks == 0u && st.in_run_tasks == 0u && st.completed_tasks == N;
    }));
}

TEST(E2ECounters, EnabledForeignWorkerContextFoldsOnLeavePool) {
    auto opts = make_enabled_opts(0, false);
    opts.min_workers = 0;
    opts.max_workers = 1;
    auto pool = worker_pool::create(opts);

    constexpr int N = 25;
    std::atomic<int> ran{0};

    {
        worker_context ctx;
        pool.join_pool(ctx);
        for (int i = 0; i < N; ++i)
            pool.post(fast_task::task::create([&ran] { ran.fetch_add(1, std::memory_order_relaxed); }));
        while (ran.load(std::memory_order_acquire) < N)
            ctx.poll_drained();
        pool.leave_pool(ctx);
    }

    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_TRUE(eventually([&pool] {
        const auto st = pool.stats();
        return st.executing_tasks == 0u && st.in_run_tasks == 0u && st.completed_tasks == N;
    }));
}

TEST(E2ECounters, EnabledCrossPoolSwitchToTransfersAccounting) {
    auto a = worker_pool::create(make_enabled_opts(1));
    auto b = worker_pool::create(make_enabled_opts(1));
    EXPECT_TRUE(wait_workers(a, 1));
    EXPECT_TRUE(wait_workers(b, 1));

    constexpr int N = 20;
    fast_task::latch done(N);
    for (int i = 0; i < N; ++i) {
        a.post(fast_task::task::create([&b, &done] {
            fast_task::this_task::switch_to(b);
            EXPECT_EQ(&fast_task::this_task::current_pool(), &b);
            done.count_down();
        }));
    }

    EXPECT_TRUE(done.wait_for(std::chrono::seconds(5)));
    EXPECT_TRUE(wait_idle_for(a));
    EXPECT_TRUE(wait_idle_for(b));
    EXPECT_TRUE(eventually([&a, &b] {
        const auto sa = a.stats();
        const auto sb = b.stats();
        return sa.executing_tasks == 0u &&
               sa.in_run_tasks == 0u &&
               sb.executing_tasks == 0u &&
               sb.in_run_tasks == 0u &&
               sb.completed_tasks == N;
    }));
}

TEST(E2ECounters, EnabledDynamicScaleUpAndDownRetirementFolding) {
    auto opts = make_base_opts(1, 4);
    opts.initial_workers = 1;
    opts.enable_counters = true;
    auto pool = worker_pool::create(opts);
    EXPECT_TRUE(wait_workers(pool, 1));

    for (int i = 0; i < 40; ++i)
        pool.post(fast_task::task::create([] {}));
    EXPECT_TRUE(wait_idle_for(pool));

    pool.add_workers(3);
    EXPECT_TRUE(wait_workers(pool, 4));
    for (int i = 0; i < 80; ++i)
        pool.post(fast_task::task::create([] { fast_task::this_task::yield(); }));
    EXPECT_TRUE(wait_idle_for(pool));

    pool.remove_workers(3);
    EXPECT_TRUE(wait_workers(pool, 1));
    for (int i = 0; i < 40; ++i)
        pool.post(fast_task::task::create([] {}));
    EXPECT_TRUE(wait_idle_for(pool));

    EXPECT_TRUE(eventually([&pool] {
        const auto st = pool.stats();
        return st.executing_tasks == 0u && st.in_run_tasks == 0u && st.completed_tasks == 160u;
    }));
}

TEST(E2ECounters, EnabledRuntimeStatsAggregatesMultiplePools) {
    auto p1 = worker_pool::create(make_enabled_opts(2));
    auto p2 = worker_pool::create(make_enabled_opts(2));
    EXPECT_TRUE(wait_workers(p1, 2));
    EXPECT_TRUE(wait_workers(p2, 2));

    fast_task::manual_reset_event gate;
    fast_task::latch started(5);

    for (int i = 0; i < 3; ++i) {
        p1.post(fast_task::task::create([&] {
            started.count_down();
            gate.wait();
        }));
    }
    for (int i = 0; i < 2; ++i) {
        p2.post(fast_task::task::create([&] {
            started.count_down();
            gate.wait();
        }));
    }

    EXPECT_TRUE(started.wait_for(std::chrono::seconds(5)));
    EXPECT_TRUE(eventually([&] {
        return p1.stats().executing_tasks == 3u && p2.stats().executing_tasks == 2u;
    }));
    EXPECT_GE(fast_task::scheduler::get_runtime_stats().executing_tasks, 5u);

    gate.set();
    EXPECT_TRUE(wait_idle_for(p1));
    EXPECT_TRUE(wait_idle_for(p2));
    EXPECT_TRUE(eventually([&] {
        const auto s1 = p1.stats();
        const auto s2 = p2.stats();
        return s1.executing_tasks == 0u && s1.completed_tasks == 3u &&
               s2.executing_tasks == 0u && s2.completed_tasks == 2u;
    }));
}

// ===========================================================================
// Tier 2: Boundary & Negative Cases (F3 & F4)
// ===========================================================================

TEST(E2ECounters, DisabledRejectsHillClimbBalancer) {
    auto opts = make_disabled_opts(2);
    opts.balancer = worker_balancer::hill_climb;
    EXPECT_THROW((void)worker_pool::create(opts), std::invalid_argument);
}

TEST(E2ECounters, RuntimeCounterToggleContracts) {
    worker_pool_options defaults;
    EXPECT_TRUE(defaults.enable_counters);
    EXPECT_TRUE(fast_task::scheduler::worker_pool_stats{}.counters_enabled);

    auto default_opts = make_base_opts(0, 1);
    auto default_pool = worker_pool::create(default_opts);
    EXPECT_TRUE(default_pool.stats().counters_enabled);

    auto disabled_opts = make_base_opts(0, 1);
    disabled_opts.enable_counters = false;
    auto disabled_pool = worker_pool::create(disabled_opts);
    EXPECT_FALSE(disabled_pool.stats().counters_enabled);
}

TEST(E2ECounters, DisabledWaitIdleOnEmptyPoolsReturnsTrueImmediately) {
    auto host_only = worker_pool::create(make_disabled_opts(0, true));
    EXPECT_TRUE(wait_idle_for(host_only, std::chrono::milliseconds(100)));

    auto single = worker_pool::create(make_disabled_opts(1, true));
    EXPECT_TRUE(wait_workers(single, 1));
    EXPECT_TRUE(wait_idle_for(single, std::chrono::milliseconds(100)));
}

TEST(E2ECounters, DisabledWaitIdleWithPastDeadlineWhileTaskBlockedReturnsFalse) {
    auto pool = worker_pool::create(make_disabled_opts(1));
    EXPECT_TRUE(wait_workers(pool, 1));

    std::atomic<bool> release{false};
    fast_task::manual_reset_event started;
    pool.post(fast_task::task::create([&] {
        started.set();
        while (!release.load(std::memory_order_acquire))
            std::this_thread::yield();
    }));

    EXPECT_TRUE(started.wait_for(std::chrono::seconds(5)));
    EXPECT_FALSE(pool.wait_idle(fast_task::clock::now() - std::chrono::milliseconds(10)));

    release.store(true, std::memory_order_release);
    EXPECT_TRUE(wait_idle_for(pool));
}

TEST(E2ECounters, DisabledPausedPoolWithQueuedTasksWaitIdleReturnsFalse) {
    auto pool = worker_pool::create(make_disabled_opts(1));
    EXPECT_TRUE(wait_workers(pool, 1));

    pool.pause();
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    std::atomic<int> ran{0};
    for (int i = 0; i < 3; ++i)
        pool.post(fast_task::task::create([&ran] { ran.fetch_add(1, std::memory_order_relaxed); }));

    EXPECT_FALSE(pool.wait_idle(fast_task::deadline_after(std::chrono::milliseconds(30))));
    EXPECT_EQ(ran.load(), 0);

    pool.resume();
    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_EQ(ran.load(), 3);
}

TEST(E2ECounters, DisabledWaitIdleWithQueuedWorkOnHostOnlyPoolReturnsFalseUntilPolled) {
    auto opts = make_disabled_opts(0, true);
    auto pool = worker_pool::create(opts);

    worker_context ctx;
    pool.join_pool(ctx);

    std::atomic<bool> ran{false};
    pool.post(fast_task::task::create([&ran] { ran.store(true, std::memory_order_release); }));

    EXPECT_FALSE(pool.wait_idle(fast_task::deadline_after(std::chrono::milliseconds(20))));
    EXPECT_FALSE(ran.load(std::memory_order_acquire));

    while (!ran.load(std::memory_order_acquire))
        ctx.poll_drained();
    pool.leave_pool(ctx);

    EXPECT_TRUE(wait_idle_for(pool));
}

TEST(E2ECounters, EnabledEmptyPoolReportsZeroCounters) {
    auto pool = worker_pool::create(make_enabled_opts(2));
    EXPECT_TRUE(wait_workers(pool, 2));
    EXPECT_TRUE(wait_idle_for(pool));

    const auto st = pool.stats();
    EXPECT_TRUE(st.counters_enabled);
    EXPECT_EQ(st.executing_tasks, 0u);
    EXPECT_EQ(st.in_run_tasks, 0u);
    EXPECT_EQ(st.completed_tasks, 0u);
}

TEST(E2ECounters, EnabledTaskThrowingExceptionUpdatesCountersCleanly) {
    auto pool = worker_pool::create(make_enabled_opts(1));
    EXPECT_TRUE(wait_workers(pool, 1));

    std::exception_ptr captured;
    fast_task::set_unhandled_exception_handler(
        [](std::exception_ptr e, void* ud) noexcept {
            *static_cast<std::exception_ptr*>(ud) = std::move(e);
        },
        &captured
    );
    auto t = fast_task::task::create([] { throw std::runtime_error("e2e counter exception"); });
    pool.post(t);
    t.await_task();
    fast_task::reset_unhandled_exception_handler();

    EXPECT_NE(captured, nullptr);
    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_TRUE(eventually([&pool] {
        const auto st = pool.stats();
        return st.executing_tasks == 0u && st.in_run_tasks == 0u && st.completed_tasks == 1u;
    }));
}

TEST(E2ECounters, EnabledCancelledQueuedTaskUpdatesCountersCleanly) {
    auto pool = worker_pool::create(make_enabled_opts(1));
    EXPECT_TRUE(wait_workers(pool, 1));

    pool.pause();
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    auto t = fast_task::task::create([] {
        fast_task::this_task::check_cancellation();
    });
    pool.post(t);
    t.notify_cancel();
    pool.resume();
    t.await_task();

    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_TRUE(eventually([&pool] {
        const auto st = pool.stats();
        return st.executing_tasks == 0u && st.in_run_tasks == 0u && st.completed_tasks == 1u;
    }));
}

TEST(E2ECounters, EnabledBurstAboveBatchThresholdFlushesCompleted) {
    auto pool = worker_pool::create(make_enabled_opts(1));
    EXPECT_TRUE(wait_workers(pool, 1));

    constexpr int N = 256;
    for (int i = 0; i < N; ++i)
        pool.post(fast_task::task::create([] {}));

    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_TRUE(eventually([&pool] {
        const auto st = pool.stats();
        return st.executing_tasks == 0u && st.in_run_tasks == 0u && st.completed_tasks == N;
    }));
}

TEST(E2ECounters, DisabledSemaphoreStartsAtZeroAndBlocksUntilThresholdRaised) {
    auto pool = worker_pool::create(make_disabled_opts(2));
    EXPECT_TRUE(wait_workers(pool, 2));

    fast_task::semaphore sem;
    EXPECT_FALSE(sem.try_lock());

    std::atomic<bool> entered{false};
    std::atomic<bool> acquired{false};
    pool.post(fast_task::task::create([&] {
        entered.store(true, std::memory_order_release);
        sem.lock();
        acquired.store(true, std::memory_order_release);
        sem.release();
    }));

    EXPECT_TRUE(eventually([&entered] { return entered.load(std::memory_order_acquire); }));
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    EXPECT_FALSE(acquired.load(std::memory_order_acquire));

    sem.set_max_threshold(1);
    EXPECT_TRUE(eventually([&acquired] { return acquired.load(std::memory_order_acquire); }));
    EXPECT_TRUE(wait_idle_for(pool));
}

TEST(E2ECounters, EnabledHostOnlyZeroPoolTracksCompletedViaForeignContext) {
    auto opts = make_enabled_opts(0, true);
    opts.min_workers = 0;
    opts.max_workers = 0;
    opts.initial_workers = 0;
    auto pool = worker_pool::create(opts);

    {
        const auto init_st = pool.stats();
        EXPECT_TRUE(init_st.fixed_workers);
        EXPECT_TRUE(init_st.counters_enabled);
        EXPECT_EQ(init_st.target_workers, 0u);
        EXPECT_EQ(init_st.active_workers, 0u);
        EXPECT_EQ(init_st.executing_tasks, 0u);
        EXPECT_EQ(init_st.in_run_tasks, 0u);
        EXPECT_EQ(init_st.completed_tasks, 0u);
    }

    constexpr int N = 16;
    std::atomic<int> ran{0};

    {
        worker_context ctx;
        pool.join_pool(ctx);
        for (int i = 0; i < N; ++i) {
            pool.post(fast_task::task::create([&ran] {
                ran.fetch_add(1, std::memory_order_relaxed);
            }));
        }
        while (ran.load(std::memory_order_acquire) < N)
            ctx.poll_drained();
        pool.leave_pool(ctx);
    }

    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_TRUE(eventually([&pool] {
        const auto st = pool.stats();
        return st.counters_enabled &&
               st.executing_tasks == 0u &&
               st.in_run_tasks == 0u &&
               st.completed_tasks == N;
    }));
}

// ===========================================================================
// Tier 3: Cross-Feature Combinations (F3 & F4)
// ===========================================================================

TEST(E2ECounters, EnabledAndDisabledPoolsCoexistWithIndependentAccounting) {
    auto enabled_pool = worker_pool::create(make_enabled_opts(2, true));
    auto disabled_pool = worker_pool::create(make_disabled_opts(2, false));
    EXPECT_TRUE(wait_workers(enabled_pool, 2));
    EXPECT_TRUE(wait_workers(disabled_pool, 2));

    fast_task::manual_reset_event gate;
    std::atomic<bool> disabled_release{false};
    fast_task::latch both_started(4);

    for (int i = 0; i < 2; ++i) {
        enabled_pool.post(fast_task::task::create([&] {
            both_started.count_down();
            gate.wait();
        }));
        disabled_pool.post(fast_task::task::create([&] {
            both_started.count_down();
            while (!disabled_release.load(std::memory_order_acquire))
                std::this_thread::yield();
        }));
    }

    EXPECT_TRUE(both_started.wait_for(std::chrono::seconds(5)));
    EXPECT_TRUE(eventually([&] { return enabled_pool.stats().executing_tasks == 2u; }));
    EXPECT_EQ(disabled_pool.stats().executing_tasks, 0u);
    EXPECT_FALSE(enabled_pool.wait_idle(fast_task::deadline_after(std::chrono::milliseconds(20))));
    EXPECT_FALSE(disabled_pool.wait_idle(fast_task::deadline_after(std::chrono::milliseconds(20))));

    gate.set();
    disabled_release.store(true, std::memory_order_release);
    EXPECT_TRUE(wait_idle_for(enabled_pool));
    EXPECT_TRUE(wait_idle_for(disabled_pool));

    EXPECT_TRUE(eventually([&] {
        const auto se = enabled_pool.stats();
        const auto sd = disabled_pool.stats();
        return se.counters_enabled &&
               se.executing_tasks == 0u &&
               se.in_run_tasks == 0u &&
               se.completed_tasks == 2u &&
               !sd.counters_enabled &&
               sd.executing_tasks == 0u &&
               sd.in_run_tasks == 0u &&
               sd.completed_tasks == 0u;
    }));
}

TEST(E2ECounters, DisabledCombinedWithFixedWorkersPriorityFifoBusySpinAndSemaphore) {
    auto opts = make_disabled_opts(2, true);
    opts.queue = queue_policy::priority_fifo;
    opts.idle = idle_policy::busy_spin;

    auto pool = worker_pool::create(opts);
    EXPECT_TRUE(wait_workers(pool, 2));

    fast_task::semaphore sem;
    sem.set_max_threshold(4);

    constexpr int N = 120;
    std::atomic<int> done{0};
    for (int i = 0; i < N; ++i) {
        const auto prio = (i % 3 == 0) ? fast_task::task_priority::low
                        : (i % 3 == 1) ? fast_task::task_priority::normal
                                       : fast_task::task_priority::high;
        pool.post(fast_task::task::create(
            [&sem, &done] {
                sem.lock();
                fast_task::this_task::yield();
                done.fetch_add(1, std::memory_order_relaxed);
                sem.release();
            },
            prio
        ));
    }

    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_EQ(done.load(), N);
    const auto st = pool.stats();
    EXPECT_TRUE(st.fixed_workers);
    EXPECT_FALSE(st.counters_enabled);
    EXPECT_EQ(st.completed_tasks, 0u);
}

TEST(E2ECounters, EnabledFixedPoolWithHostWorkerContextAndCoroutines) {
    auto pool = worker_pool::create(make_enabled_opts(2, true));
    EXPECT_TRUE(wait_workers(pool, 2));

    worker_context ctx;
    pool.join_pool(ctx);

    constexpr int num_coros = 10;
    std::vector<fast_task::task_coro<int>> coros;
    coros.reserve(num_coros);
    for (int i = 0; i < num_coros; ++i) {
        coros.push_back(yielding_coro_value(i + 1));
        pool.post(coros.back().get_task());
    }

    int sum = 0;
    for (int i = 0; i < num_coros; ++i) {
        while (!coros[i]->is_ended())
            ctx.poll_drained();
        sum += coros[i].sync_get();
    }

    pool.leave_pool(ctx);
    EXPECT_EQ(sum, (num_coros * (num_coros + 1)) / 2);
    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_TRUE(eventually([&pool] {
        const auto st = pool.stats();
        return st.fixed_workers &&
               st.counters_enabled &&
               st.executing_tasks == 0u &&
               st.in_run_tasks == 0u &&
               st.completed_tasks == num_coros;
    }));
}

TEST(E2ECounters, EnabledConcurrentProducersWithDynamicResizing) {
    auto opts = make_base_opts(1, 4);
    opts.initial_workers = 1;
    opts.enable_counters = true;
    auto pool = worker_pool::create(opts);
    EXPECT_TRUE(wait_workers(pool, 1));

    constexpr int per_producer = 150;
    std::atomic<int> done{0};

    std::thread p1([&] {
        for (int i = 0; i < per_producer; ++i)
            pool.post(fast_task::task::create([&done] {
                fast_task::this_task::yield();
                done.fetch_add(1, std::memory_order_relaxed);
            }));
    });
    std::thread p2([&] {
        for (int i = 0; i < per_producer; ++i)
            pool.post(fast_task::task::create([&done] {
                done.fetch_add(1, std::memory_order_relaxed);
            }));
    });

    pool.request_workers(4);
    EXPECT_TRUE(wait_workers(pool, 4));
    pool.request_workers(1);

    p1.join();
    p2.join();

    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_EQ(done.load(), per_producer * 2);
    EXPECT_TRUE(eventually([&pool] {
        const auto st = pool.stats();
        return st.executing_tasks == 0u &&
               st.in_run_tasks == 0u &&
               st.completed_tasks == static_cast<uint64_t>(per_producer * 2);
    }));
}

TEST(E2ECounters, DisabledQuiescenceDetectsConcurrentPoolTransitions) {
    auto p1 = worker_pool::create(make_disabled_opts(2, true));
    auto p2 = worker_pool::create(make_disabled_opts(2, true));
    EXPECT_TRUE(wait_workers(p1, 2));
    EXPECT_TRUE(wait_workers(p2, 2));

    std::atomic<int> done{0};
    constexpr int kPairs = 80;
    for (int i = 0; i < kPairs; ++i) {
        p1.post(fast_task::task::create([&p2, &done] {
            p2.post(fast_task::task::create([&done] {
                fast_task::this_task::yield();
                done.fetch_add(1, std::memory_order_relaxed);
            }));
        }));
    }

    EXPECT_TRUE(wait_idle_for(p1));
    EXPECT_TRUE(wait_idle_for(p2));
    EXPECT_EQ(done.load(std::memory_order_acquire), kPairs);
}
