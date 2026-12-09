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
    using fast_task::scheduler::pool_affinity_mode;
    using fast_task::scheduler::queue_policy;
    using fast_task::scheduler::worker_balancer;
    using fast_task::scheduler::worker_context;
    using fast_task::scheduler::worker_pool;
    using fast_task::scheduler::worker_pool_options;

    worker_pool_options make_fixed_opts(uint16_t workers) {
        auto o = make_base_opts(1, UINT16_MAX);
        o.fixed_workers = true;
        o.initial_workers = workers;
        return o;
    }

    unsigned hw_cores_clamped_min1() {
        const unsigned c = std::thread::hardware_concurrency();
        return c == 0 ? 1u : c;
    }
} // namespace

// ===========================================================================
// Tier 1: Feature Coverage (F1 & F2)
// ===========================================================================

TEST(E2EFixedWorkers, DefaultOptionIsFalse) {
    worker_pool_options raw;
    EXPECT_FALSE(raw.fixed_workers);

    auto opts = make_base_opts(1, 2);
    auto pool = worker_pool::create(opts);
    EXPECT_FALSE(pool.stats().fixed_workers);
    // initial_workers == 0 and start_with_worker_per_core == false spawns lazily on first post().
    EXPECT_EQ(pool.stats().active_workers, 0u);

    std::atomic<bool> ran{false};
    pool.post(fast_task::task::create([&ran] { ran.store(true, std::memory_order_release); }));
    EXPECT_TRUE(wait_workers(pool, 1));
    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_TRUE(ran.load(std::memory_order_acquire));
}

TEST(E2EFixedWorkers, InitialWorkersOverridesStartWithWorkerPerCore) {
    auto opts = make_base_opts(1, 8);
    opts.fixed_workers = true;
    opts.initial_workers = 2;
    opts.start_with_worker_per_core = true;

    auto pool = worker_pool::create(opts);
    EXPECT_TRUE(wait_workers(pool, 2));

    const auto st = pool.stats();
    EXPECT_TRUE(st.fixed_workers);
    EXPECT_EQ(st.min_workers, 2u);
    EXPECT_EQ(st.max_workers, 2u);
    EXPECT_EQ(st.target_workers, 2u);
    EXPECT_EQ(st.active_workers, 2u);

    std::atomic<int> done{0};
    for (int i = 0; i < 32; ++i)
        pool.post(fast_task::task::create([&done] { done.fetch_add(1, std::memory_order_relaxed); }));

    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_EQ(done.load(), 32);
}

TEST(E2EFixedWorkers, ZeroInitialWithPerCoreClampsToMinMax) {
    auto opts = make_base_opts(1, 3);
    opts.fixed_workers = true;
    opts.initial_workers = 0;
    opts.start_with_worker_per_core = true;

    const uint16_t expected = static_cast<uint16_t>(std::clamp(hw_cores_clamped_min1(), 1u, 3u));
    auto pool = worker_pool::create(opts);
    EXPECT_TRUE(wait_workers(pool, expected));

    const auto st = pool.stats();
    EXPECT_TRUE(st.fixed_workers);
    EXPECT_EQ(st.min_workers, expected);
    EXPECT_EQ(st.max_workers, expected);
    EXPECT_EQ(st.target_workers, expected);

    EXPECT_TRUE(wait_idle_for(pool));
}

TEST(E2EFixedWorkers, ZeroInitialWithSingleMaxPerCoreClampsToOne) {
    auto opts = make_base_opts(0, 1);
    opts.fixed_workers = true;
    opts.initial_workers = 0;
    opts.start_with_worker_per_core = true;

    auto pool = worker_pool::create(opts);
    EXPECT_TRUE(wait_workers(pool, 1));

    const auto st = pool.stats();
    EXPECT_TRUE(st.fixed_workers);
    EXPECT_EQ(st.min_workers, 1u);
    EXPECT_EQ(st.max_workers, 1u);
    EXPECT_EQ(st.target_workers, 1u);

    std::atomic<bool> ran{false};
    pool.post(fast_task::task::create([&ran] { ran.store(true); }));
    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_TRUE(ran.load());
}

TEST(E2EFixedWorkers, ZeroInitialWithoutPerCoreUsesMinWorkers) {
    auto opts = make_base_opts(3, 6);
    opts.fixed_workers = true;
    opts.initial_workers = 0;
    opts.start_with_worker_per_core = false;

    auto pool = worker_pool::create(opts);
    EXPECT_TRUE(wait_workers(pool, 3));

    const auto st = pool.stats();
    EXPECT_TRUE(st.fixed_workers);
    EXPECT_EQ(st.min_workers, 3u);
    EXPECT_EQ(st.max_workers, 3u);
    EXPECT_EQ(st.target_workers, 3u);

    std::atomic<int> count{0};
    for (int i = 0; i < 60; ++i)
        pool.post(fast_task::task::create([&count] { count.fetch_add(1, std::memory_order_relaxed); }));

    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_EQ(count.load(), 60);
}

TEST(E2EFixedWorkers, SingleFixedPoolExecutesBatchAndYields) {
    auto pool = worker_pool::create(make_fixed_opts(1));
    EXPECT_TRUE(wait_workers(pool, 1));

    const auto st = pool.stats();
    EXPECT_TRUE(st.fixed_workers);
    EXPECT_EQ(st.min_workers, 1u);
    EXPECT_EQ(st.max_workers, 1u);
    EXPECT_EQ(st.target_workers, 1u);

    constexpr int N = 200;
    std::atomic<int> ran{0};
    for (int i = 0; i < N; ++i) {
        pool.post(fast_task::task::create([&ran, i] {
            if ((i % 4) == 0)
                fast_task::this_task::yield();
            ran.fetch_add(1, std::memory_order_relaxed);
        }));
    }

    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_EQ(ran.load(), N);
}

TEST(E2EFixedWorkers, MultiFixedPoolConcurrentExecution) {
    auto pool = worker_pool::create(make_fixed_opts(4));
    EXPECT_TRUE(wait_workers(pool, 4));

    const auto st = pool.stats();
    EXPECT_TRUE(st.fixed_workers);
    EXPECT_EQ(st.min_workers, 4u);
    EXPECT_EQ(st.max_workers, 4u);
    EXPECT_EQ(st.target_workers, 4u);

    constexpr int N = 500;
    fast_task::latch done(N);
    std::atomic<int> sum{0};
    for (int i = 1; i <= N; ++i) {
        pool.post(fast_task::task::create([&done, &sum, i] {
            sum.fetch_add(i, std::memory_order_relaxed);
            done.count_down();
        }));
    }

    EXPECT_TRUE(done.wait_for(std::chrono::seconds(5)));
    EXPECT_EQ(sum.load(), (N * (N + 1)) / 2);
    EXPECT_TRUE(wait_idle_for(pool));
}

TEST(E2EFixedWorkers, DynamicPoolAllowsAllFiveMutators) {
    auto opts = make_base_opts(1, 4);
    opts.fixed_workers = false;
    opts.initial_workers = 1;

    auto pool = worker_pool::create(opts);
    EXPECT_TRUE(wait_workers(pool, 1));
    EXPECT_FALSE(pool.stats().fixed_workers);

    EXPECT_NO_THROW(pool.add_workers(2));
    EXPECT_TRUE(eventually([&pool] { return pool.stats().target_workers == 3u; }));
    EXPECT_TRUE(wait_workers(pool, 3));

    EXPECT_NO_THROW(pool.request_workers(4));
    EXPECT_TRUE(eventually([&pool] { return pool.stats().target_workers == 4u; }));
    EXPECT_TRUE(wait_workers(pool, 4));

    EXPECT_NO_THROW(pool.remove_workers(1));
    EXPECT_TRUE(eventually([&pool] { return pool.stats().target_workers == 3u; }));

    EXPECT_NO_THROW(pool.set_min_workers(2));
    EXPECT_EQ(pool.stats().min_workers, 2u);

    EXPECT_NO_THROW(pool.set_max_workers(3));
    EXPECT_EQ(pool.stats().max_workers, 3u);
    EXPECT_TRUE(wait_workers(pool, 3));

    std::atomic<int> done{0};
    for (int i = 0; i < 30; ++i)
        pool.post(fast_task::task::create([&done] { done.fetch_add(1, std::memory_order_relaxed); }));
    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_EQ(done.load(), 30);
}

TEST(E2EFixedWorkers, AllFiveMutatorsThrowLogicErrorAndPreserveState) {
    auto pool = worker_pool::create(make_fixed_opts(2));
    EXPECT_TRUE(wait_workers(pool, 2));

    EXPECT_THROW(pool.set_min_workers(1), std::logic_error);
    EXPECT_THROW(pool.set_max_workers(4), std::logic_error);
    EXPECT_THROW(pool.request_workers(3), std::logic_error);
    EXPECT_THROW(pool.add_workers(1), std::logic_error);
    EXPECT_THROW(pool.remove_workers(1), std::logic_error);

    const auto st = pool.stats();
    EXPECT_TRUE(st.fixed_workers);
    EXPECT_EQ(st.min_workers, 2u);
    EXPECT_EQ(st.max_workers, 2u);
    EXPECT_EQ(st.target_workers, 2u);
    EXPECT_EQ(st.active_workers, 2u);

    std::atomic<int> ran{0};
    for (int i = 0; i < 20; ++i)
        pool.post(fast_task::task::create([&ran] { ran.fetch_add(1, std::memory_order_relaxed); }));
    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_EQ(ran.load(), 20);
}

TEST(E2EFixedWorkers, HostOnlyZeroFixedPoolExecutesViaWorkerContext) {
    auto opts = make_base_opts(0, 4);
    opts.fixed_workers = true;
    opts.initial_workers = 0;
    opts.start_with_worker_per_core = false;

    auto pool = worker_pool::create(opts);
    const auto st = pool.stats();
    EXPECT_TRUE(st.fixed_workers);
    EXPECT_EQ(st.min_workers, 0u);
    EXPECT_EQ(st.max_workers, 0u);
    EXPECT_EQ(st.target_workers, 0u);
    EXPECT_EQ(st.active_workers, 0u);

    constexpr int N = 16;
    std::atomic<int> ran{0};
    std::vector<fast_task::task> tasks;
    tasks.reserve(N);
    for (int i = 0; i < N; ++i)
        tasks.push_back(fast_task::task::create([&ran] { ran.fetch_add(1, std::memory_order_relaxed); }));
    pool.post(std::span<const fast_task::task>(tasks));

    worker_context ctx;
    pool.join_pool(ctx);
    EXPECT_EQ(pool.stats().foreign_workers, 1u);
    while (ran.load(std::memory_order_acquire) < N)
        ctx.poll_drained();
    pool.leave_pool(ctx);

    EXPECT_EQ(ran.load(), N);
    EXPECT_TRUE(wait_idle_for(pool));
}

TEST(E2EFixedWorkers, PauseAndResumePreservesFixedWorkerCount) {
    auto pool = worker_pool::create(make_fixed_opts(2));
    EXPECT_TRUE(wait_workers(pool, 2));

    pool.pause();
    EXPECT_TRUE(pool.is_paused());
    EXPECT_TRUE(pool.stats().paused);
    std::this_thread::sleep_for(std::chrono::milliseconds(20));

    std::atomic<int> ran{0};
    for (int i = 0; i < 12; ++i)
        pool.post(fast_task::task::create([&ran] { ran.fetch_add(1, std::memory_order_relaxed); }));

    std::this_thread::sleep_for(std::chrono::milliseconds(40));
    EXPECT_EQ(ran.load(), 0);
    EXPECT_EQ(pool.stats().target_workers, 2u);

    pool.resume();
    EXPECT_FALSE(pool.is_paused());
    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_EQ(ran.load(), 12);
    EXPECT_EQ(pool.stats().target_workers, 2u);
    EXPECT_EQ(pool.stats().active_workers, 2u);
}

TEST(E2EFixedWorkers, StatsRemainInvariantUnderSustainedBurstLoad) {
    auto pool = worker_pool::create(make_fixed_opts(3));
    EXPECT_TRUE(wait_workers(pool, 3));

    constexpr int bursts = 10;
    constexpr int per_burst = 50;
    std::atomic<int> completed{0};

    for (int b = 0; b < bursts; ++b) {
        for (int i = 0; i < per_burst; ++i) {
            pool.post(fast_task::task::create([&completed] {
                completed.fetch_add(1, std::memory_order_relaxed);
            }));
        }
        const auto st = pool.stats();
        EXPECT_TRUE(st.fixed_workers);
        EXPECT_EQ(st.min_workers, 3u);
        EXPECT_EQ(st.max_workers, 3u);
        EXPECT_EQ(st.target_workers, 3u);
        EXPECT_LE(st.active_workers, 3u);
    }

    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_EQ(completed.load(), bursts * per_burst);
}

TEST(E2EFixedWorkers, AcceptsCompatibleFixedCombinations) {
    const queue_policy queues[] = {queue_policy::work_stealing_lifo, queue_policy::priority_fifo};
    const idle_policy idles[] = {idle_policy::wait, idle_policy::busy_spin};

    for (queue_policy qp : queues) {
        for (idle_policy ip : idles) {
            auto opts = make_fixed_opts(2);
            opts.queue = qp;
            opts.idle = ip;
            opts.balancer = worker_balancer::none;
            opts.allow_dormant_sharing = false;
            opts.affinity.mode = pool_affinity_mode::mask;
            opts.affinity.cpus = {0};

            auto pool = worker_pool::create(opts);
            EXPECT_TRUE(wait_workers(pool, 2));

            const auto st = pool.stats();
            EXPECT_TRUE(st.fixed_workers);
            EXPECT_EQ(st.queue, qp);
            EXPECT_EQ(st.idle, ip);
            EXPECT_EQ(st.min_workers, 2u);
            EXPECT_EQ(st.max_workers, 2u);

            std::atomic<int> done{0};
            for (int i = 0; i < 16; ++i)
                pool.post(fast_task::task::create([&done] { done.fetch_add(1, std::memory_order_relaxed); }));

            EXPECT_TRUE(wait_idle_for(pool));
            EXPECT_EQ(done.load(), 16);
        }
    }
}

TEST(E2EFixedWorkers, FixedPoolMutatorsThrowBeforeAndAfterTasks) {
    auto opts = make_fixed_opts(2);
    opts.enable_counters = false;
    auto pool = worker_pool::create(opts);
    EXPECT_TRUE(wait_workers(pool, 2));

    auto expect_all_throw = [&] {
        EXPECT_THROW(pool.set_min_workers(1), std::logic_error);
        EXPECT_THROW(pool.set_max_workers(3), std::logic_error);
        EXPECT_THROW(pool.request_workers(2), std::logic_error);
        EXPECT_THROW(pool.add_workers(1), std::logic_error);
        EXPECT_THROW(pool.remove_workers(1), std::logic_error);
    };

    expect_all_throw();

    std::atomic<int> done{0};
    for (int i = 0; i < 24; ++i) {
        pool.post(fast_task::task::create([&done] {
            fast_task::this_task::yield();
            done.fetch_add(1, std::memory_order_relaxed);
        }));
    }
    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_EQ(done.load(), 24);

    expect_all_throw();

    const auto st = pool.stats();
    EXPECT_TRUE(st.fixed_workers);
    EXPECT_EQ(st.min_workers, 2u);
    EXPECT_EQ(st.max_workers, 2u);
    EXPECT_EQ(st.target_workers, 2u);
    EXPECT_EQ(st.active_workers, 2u);
}

// ===========================================================================
// Tier 2: Boundary & Negative Cases (F1 & F2)
// ===========================================================================

TEST(E2EFixedWorkers, RejectsHillClimbBalancer) {
    auto opts = make_fixed_opts(2);
    opts.balancer = worker_balancer::hill_climb;
    EXPECT_THROW((void)worker_pool::create(opts), std::invalid_argument);
}

TEST(E2EFixedWorkers, RejectsAllowDormantSharing) {
    auto opts = make_fixed_opts(2);
    opts.allow_dormant_sharing = true;
    EXPECT_THROW((void)worker_pool::create(opts), std::invalid_argument);
}

TEST(E2EFixedWorkers, RejectsHillClimbAndDormantSharingCombined) {
    auto opts = make_fixed_opts(1);
    opts.balancer = worker_balancer::hill_climb;
    opts.allow_dormant_sharing = true;
    EXPECT_THROW((void)worker_pool::create(opts), std::invalid_argument);
}

TEST(E2EFixedWorkers, RejectsRoundRobinAffinityWithEmptyCpus) {
    auto opts = make_fixed_opts(2);
    opts.affinity.mode = pool_affinity_mode::round_robin;
    opts.affinity.cpus.clear();
    EXPECT_THROW((void)worker_pool::create(opts), std::invalid_argument);
}

TEST(E2EFixedWorkers, MutatorsThrowEvenWithNoOpValuesOnSingleFixed) {
    auto pool = worker_pool::create(make_fixed_opts(1));
    EXPECT_TRUE(wait_workers(pool, 1));

    EXPECT_THROW(pool.set_min_workers(1), std::logic_error);
    EXPECT_THROW(pool.set_max_workers(1), std::logic_error);
    EXPECT_THROW(pool.request_workers(1), std::logic_error);
    EXPECT_THROW(pool.add_workers(0), std::logic_error);
    EXPECT_THROW(pool.remove_workers(0), std::logic_error);

    EXPECT_EQ(pool.stats().target_workers, 1u);
    EXPECT_TRUE(wait_idle_for(pool));
}

TEST(E2EFixedWorkers, MutatorsThrowOnHostOnlyZeroFixedPool) {
    auto opts = make_base_opts(0, 4);
    opts.fixed_workers = true;
    opts.initial_workers = 0;
    auto pool = worker_pool::create(opts);

    EXPECT_THROW(pool.set_min_workers(0), std::logic_error);
    EXPECT_THROW(pool.set_max_workers(0), std::logic_error);
    EXPECT_THROW(pool.request_workers(0), std::logic_error);
    EXPECT_THROW(pool.add_workers(1), std::logic_error);
    EXPECT_THROW(pool.remove_workers(1), std::logic_error);

    EXPECT_EQ(pool.stats().target_workers, 0u);
    EXPECT_EQ(pool.stats().active_workers, 0u);
}

TEST(E2EFixedWorkers, ZeroMinMaxWithPerCoreClampsToHostOnlyZero) {
    auto opts = make_base_opts(0, 0);
    opts.fixed_workers = true;
    opts.initial_workers = 0;
    opts.start_with_worker_per_core = true;

    auto pool = worker_pool::create(opts);
    const auto st = pool.stats();
    EXPECT_TRUE(st.fixed_workers);
    EXPECT_EQ(st.min_workers, 0u);
    EXPECT_EQ(st.max_workers, 0u);
    EXPECT_EQ(st.target_workers, 0u);
    EXPECT_EQ(st.active_workers, 0u);
    EXPECT_TRUE(wait_idle_for(pool));
}

TEST(E2EFixedWorkers, EqualMinMaxWithoutPerCoreResolvesToExactCount) {
    auto opts = make_base_opts(2, 2);
    opts.fixed_workers = true;
    opts.initial_workers = 0;
    opts.start_with_worker_per_core = false;

    auto pool = worker_pool::create(opts);
    EXPECT_TRUE(wait_workers(pool, 2));
    const auto st = pool.stats();
    EXPECT_EQ(st.min_workers, 2u);
    EXPECT_EQ(st.max_workers, 2u);
    EXPECT_EQ(st.target_workers, 2u);
    EXPECT_TRUE(wait_idle_for(pool));
}

TEST(E2EFixedWorkers, InitialWorkersClampsMinAndMaxToInitial) {
    auto opts = make_base_opts(1, 6);
    opts.fixed_workers = true;
    opts.initial_workers = 3;

    auto pool = worker_pool::create(opts);
    EXPECT_TRUE(wait_workers(pool, 3));
    const auto st = pool.stats();
    EXPECT_EQ(st.min_workers, 3u);
    EXPECT_EQ(st.max_workers, 3u);
    EXPECT_EQ(st.target_workers, 3u);
    EXPECT_TRUE(wait_idle_for(pool));
}

TEST(E2EFixedWorkers, ForeignWorkerContextAllowedOnSingleFixedPool) {
    auto pool = worker_pool::create(make_fixed_opts(1));
    EXPECT_TRUE(wait_workers(pool, 1));

    worker_context ctx;
    pool.join_pool(ctx);
    EXPECT_EQ(pool.stats().foreign_workers, 1u);
    EXPECT_EQ(pool.stats().target_workers, 1u);

    std::atomic<int> ran{0};
    for (int i = 0; i < 24; ++i)
        pool.post(fast_task::task::create([&ran] { ran.fetch_add(1, std::memory_order_relaxed); }));

    while (ran.load(std::memory_order_acquire) < 24)
        ctx.poll_drained();

    pool.leave_pool(ctx);
    EXPECT_EQ(pool.stats().foreign_workers, 0u);
    EXPECT_EQ(pool.stats().active_workers, 1u);
    EXPECT_TRUE(wait_idle_for(pool));
}

TEST(E2EFixedWorkers, PerCoreClampsUpToMinWhenMinExceedsHardwareCores) {
    const unsigned cores = hw_cores_clamped_min1();
    if (cores > 16u)
        GTEST_SKIP() << "Skipping high-core clamping test to avoid spawning >18 threads";

    const uint16_t min_w = static_cast<uint16_t>(cores + 2u);
    const uint16_t max_w = static_cast<uint16_t>(cores + 4u);
    auto opts = make_base_opts(min_w, max_w);
    opts.fixed_workers = true;
    opts.initial_workers = 0;
    opts.start_with_worker_per_core = true;

    auto pool = worker_pool::create(opts);
    EXPECT_TRUE(wait_workers(pool, min_w));
    const auto st = pool.stats();
    EXPECT_EQ(st.min_workers, min_w);
    EXPECT_EQ(st.max_workers, min_w);
    EXPECT_EQ(st.target_workers, min_w);
    EXPECT_TRUE(wait_idle_for(pool));
}

TEST(E2EFixedWorkers, ConcurrentMutatorCallsThrowSafelyUnderLoad) {
    auto pool = worker_pool::create(make_fixed_opts(2));
    EXPECT_TRUE(wait_workers(pool, 2));

    std::atomic<bool> stop{false};
    std::atomic<int> tasks_done{0};
    std::atomic<int> exceptions_caught{0};

    std::vector<std::thread> mutators;
    for (int t = 0; t < 4; ++t) {
        mutators.emplace_back([&, t] {
            while (!stop.load(std::memory_order_relaxed)) {
                try {
                    switch (t % 5) {
                    case 0:
                        pool.add_workers(1);
                        break;
                    case 1:
                        pool.remove_workers(1);
                        break;
                    case 2:
                        pool.request_workers(4);
                        break;
                    case 3:
                        pool.set_min_workers(1);
                        break;
                    default:
                        pool.set_max_workers(4);
                        break;
                    }
                } catch (const std::logic_error&) {
                    exceptions_caught.fetch_add(1, std::memory_order_relaxed);
                }
            }
        });
    }

    for (int i = 0; i < 200; ++i) {
        pool.post(fast_task::task::create([&tasks_done] {
            fast_task::this_task::yield();
            tasks_done.fetch_add(1, std::memory_order_relaxed);
        }));
    }

    EXPECT_TRUE(wait_idle_for(pool));
    while (exceptions_caught.load(std::memory_order_relaxed) == 0)
        std::this_thread::yield();
    stop.store(true, std::memory_order_relaxed);
    for (auto& th : mutators)
        th.join();

    EXPECT_EQ(tasks_done.load(), 200);
    EXPECT_GT(exceptions_caught.load(), 0);
    EXPECT_EQ(pool.stats().target_workers, 2u);
}

// ===========================================================================
// Tier 3: Cross-Feature Combinations (F1 & F2)
// ===========================================================================

TEST(E2EFixedWorkers, CombinedPriorityFifoBusySpinAndCountersDisabled) {
    auto opts = make_fixed_opts(1);
    opts.queue = queue_policy::priority_fifo;
    opts.idle = idle_policy::busy_spin;
    opts.enable_counters = false;
    opts.allow_driver_polling = false;

    auto pool = worker_pool::create(opts);
    EXPECT_TRUE(wait_workers(pool, 1));

    const auto st = pool.stats();
    EXPECT_TRUE(st.fixed_workers);
    EXPECT_FALSE(st.counters_enabled);
    EXPECT_EQ(st.queue, queue_policy::priority_fifo);
    EXPECT_EQ(st.idle, idle_policy::busy_spin);
    EXPECT_EQ(st.target_workers, 1u);

    pool.pause();
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    std::vector<int> order;
    fast_task::native::spin_lock order_lock;

    auto low_task = fast_task::task::create(
        [&] {
            fast_task::lock_guard g(order_lock);
            order.push_back(1);
        },
        nullptr,
        fast_task::no_deadline,
        fast_task::task_priority::low
    );
    auto high_task = fast_task::task::create(
        [&] {
            fast_task::lock_guard g(order_lock);
            order.push_back(2);
        },
        nullptr,
        fast_task::no_deadline,
        fast_task::task_priority::high
    );

    pool.post(low_task);
    pool.post(high_task);
    pool.resume();

    EXPECT_TRUE(wait_idle_for(pool));
    ASSERT_EQ(order.size(), 2u);
    EXPECT_EQ(order[0], 2);
    EXPECT_EQ(order[1], 1);
}

TEST(E2EFixedWorkers, MultipleFixedAndDynamicPoolsCoexistAndSwitchTasks) {
    auto single_opts = make_fixed_opts(1);
    single_opts.queue = queue_policy::priority_fifo;
    single_opts.enable_counters = false;

    auto multi_opts = make_fixed_opts(3);
    multi_opts.queue = queue_policy::work_stealing_lifo;
    multi_opts.enable_counters = false;

    auto dyn_opts = make_base_opts(1, 3);
    dyn_opts.fixed_workers = false;
    dyn_opts.initial_workers = 1;
    dyn_opts.enable_counters = false;

    auto single_pool = worker_pool::create(single_opts);
    auto multi_pool = worker_pool::create(multi_opts);
    auto dyn_pool = worker_pool::create(dyn_opts);

    EXPECT_TRUE(wait_workers(single_pool, 1));
    EXPECT_TRUE(wait_workers(multi_pool, 3));
    EXPECT_TRUE(wait_workers(dyn_pool, 1));

    constexpr int N = 24;
    std::atomic<int> arrived_final{0};
    fast_task::latch done(N);

    for (int i = 0; i < N; ++i) {
        single_pool.post(fast_task::task::create([&] {
            EXPECT_EQ(&fast_task::this_task::current_pool(), &single_pool);
            fast_task::this_task::switch_to(multi_pool);
            EXPECT_EQ(&fast_task::this_task::current_pool(), &multi_pool);
            fast_task::this_task::switch_to(dyn_pool);
            EXPECT_EQ(&fast_task::this_task::current_pool(), &dyn_pool);
            arrived_final.fetch_add(1, std::memory_order_relaxed);
            done.count_down();
        }));
    }

    EXPECT_TRUE(done.wait_for(std::chrono::seconds(5)));
    EXPECT_EQ(arrived_final.load(), N);
    EXPECT_TRUE(wait_idle_for(single_pool));
    EXPECT_TRUE(wait_idle_for(multi_pool));
    EXPECT_TRUE(wait_idle_for(dyn_pool));
}

TEST(E2EFixedWorkers, FixedPoolWithHostWorkerContextAndSynchronizedTasks) {
    auto opts = make_fixed_opts(2);
    opts.queue = queue_policy::work_stealing_lifo;
    auto pool = worker_pool::create(opts);
    EXPECT_TRUE(wait_workers(pool, 2));

    worker_context ctx;
    pool.join_pool(ctx);

    fast_task::manual_reset_event gate;
    constexpr int N = 16;
    fast_task::latch arrived(N);
    std::atomic<int> completed{0};

    for (int i = 0; i < N; ++i) {
        pool.post(fast_task::task::create([&] {
            arrived.count_down();
            gate.wait();
            fast_task::this_task::yield();
            completed.fetch_add(1, std::memory_order_relaxed);
        }));
    }

    EXPECT_TRUE(arrived.wait_for(std::chrono::seconds(5)));
    gate.set();
    while (completed.load(std::memory_order_acquire) < N)
        ctx.poll_drained();

    pool.leave_pool(ctx);
    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_EQ(completed.load(), N);
}

TEST(E2EFixedWorkers, RepeatedCreateAndDestroyAcrossFixedScales) {
    const uint16_t scales[] = {1, 2, 0};
    for (int iter = 0; iter < 9; ++iter) {
        const uint16_t w = scales[iter % 3];
        auto opts = make_base_opts(w, w);
        opts.fixed_workers = true;
        opts.initial_workers = w;
        opts.enable_counters = false;

        auto pool = worker_pool::create(opts);
        EXPECT_TRUE(wait_workers(pool, w));

        std::atomic<int> ran{0};
        for (int j = 0; j < 8; ++j)
            pool.post(fast_task::task::create([&ran] { ran.fetch_add(1, std::memory_order_relaxed); }));

        if (w == 0) {
            worker_context ctx;
            pool.join_pool(ctx);
            while (ran.load(std::memory_order_acquire) < 8)
                ctx.poll_drained();
            pool.leave_pool(ctx);
        }

        EXPECT_TRUE(wait_idle_for(pool));
        EXPECT_EQ(ran.load(), 8);
    }
}
