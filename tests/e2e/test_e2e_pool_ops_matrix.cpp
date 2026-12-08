// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <fast_task.hpp>
#include <helpers.hpp>
#include "e2e_helpers.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <thread>
#include <tuple>
#include <vector>

namespace {
    using fast_task::e2e::eventually;
    using fast_task::e2e::make_base_opts;
    using fast_task::e2e::wait_idle_for;
    using fast_task::e2e::wait_workers;
    using fast_task::scheduler::idle_policy;
    using fast_task::scheduler::queue_policy;
    using fast_task::scheduler::worker_context;
    using fast_task::scheduler::worker_context_options;
    using fast_task::scheduler::worker_pool;
    using fast_task::scheduler::worker_pool_options;

    enum class WorkerScale : uint8_t {
        single_fixed,
        multi_fixed,
        dynamic
    };

    using PoolConfig = std::tuple<queue_policy, idle_policy, WorkerScale, bool, bool>;

    struct UnpackedPoolConfig {
        queue_policy queue;
        idle_policy idle;
        WorkerScale scale;
        bool enable_counters;
        bool allow_driver_polling;
    };

    UnpackedPoolConfig unpack(const PoolConfig& cfg) noexcept {
        return UnpackedPoolConfig{
            std::get<0>(cfg),
            std::get<1>(cfg),
            std::get<2>(cfg),
            std::get<3>(cfg),
            std::get<4>(cfg)
        };
    }

    uint16_t expected_initial_workers(WorkerScale scale) noexcept {
        switch (scale) {
        case WorkerScale::single_fixed:
            return 1;
        case WorkerScale::multi_fixed:
            return 4;
        case WorkerScale::dynamic:
            return 2;
        }
        return 1;
    }

    worker_pool_options make_matrix_opts(const UnpackedPoolConfig& cfg) {
        worker_pool_options opts;
        switch (cfg.scale) {
        case WorkerScale::single_fixed:
            opts = make_base_opts(1, 1);
            opts.fixed_workers = true;
            opts.initial_workers = 1;
            break;
        case WorkerScale::multi_fixed:
            opts = make_base_opts(4, 4);
            opts.fixed_workers = true;
            opts.initial_workers = 4;
            break;
        case WorkerScale::dynamic:
            opts = make_base_opts(2, 6);
            opts.fixed_workers = false;
            opts.initial_workers = 2;
            break;
        }
        opts.queue = cfg.queue;
        opts.idle = cfg.idle;
        opts.enable_counters = cfg.enable_counters;
        opts.allow_driver_polling = cfg.allow_driver_polling;
        return opts;
    }

    std::string pool_config_name(const ::testing::TestParamInfo<PoolConfig>& info) {
        const auto cfg = unpack(info.param);
        std::string name;
        name += (cfg.queue == queue_policy::work_stealing_lifo) ? "ws_lifo" : "prio_fifo";
        name += "_";
        name += (cfg.idle == idle_policy::wait) ? "wait" : "busy_spin";
        name += "_";
        switch (cfg.scale) {
        case WorkerScale::single_fixed:
            name += "single_fixed";
            break;
        case WorkerScale::multi_fixed:
            name += "multi_fixed";
            break;
        case WorkerScale::dynamic:
            name += "dynamic";
            break;
        }
        name += cfg.enable_counters ? "_cnt_on" : "_cnt_off";
        name += cfg.allow_driver_polling ? "_drv_on" : "_drv_off";
        return name;
    }
} // namespace

class PoolOpsMatrixTest : public ::testing::TestWithParam<PoolConfig> {};

TEST_P(PoolOpsMatrixTest, BurstPostAndWaitIdle) {
    const auto cfg = unpack(GetParam());

    constexpr size_t kBatchCount = 160;
    constexpr size_t kSingleCount = 80;
    constexpr size_t kTotalCount = kBatchCount + kSingleCount;
    constexpr uint64_t kExpectedSum = (kTotalCount * (kTotalCount + 1)) / 2;

    std::atomic<size_t> executed{0};
    std::atomic<uint64_t> sum{0};

    {
        auto pool = worker_pool::create(make_matrix_opts(cfg));
        ASSERT_TRUE(wait_workers(pool, expected_initial_workers(cfg.scale)));

        const auto init_stats = pool.stats();
        EXPECT_EQ(init_stats.queue, cfg.queue);
        EXPECT_EQ(init_stats.idle, cfg.idle);
        EXPECT_EQ(init_stats.fixed_workers, cfg.scale != WorkerScale::dynamic);
        EXPECT_EQ(init_stats.counters_enabled, cfg.enable_counters);

        std::vector<fast_task::task> batch;
        batch.reserve(kBatchCount);
        for (size_t i = 1; i <= kBatchCount; ++i) {
            batch.push_back(fast_task::task::create([&executed, &sum, i] {
                sum.fetch_add(i, std::memory_order_relaxed);
                executed.fetch_add(1, std::memory_order_release);
            }));
        }
        pool.post(std::span<const fast_task::task>(batch));

        for (size_t i = kBatchCount + 1; i <= kTotalCount; ++i) {
            pool.post(fast_task::task::create([&executed, &sum, i] {
                sum.fetch_add(i, std::memory_order_relaxed);
                executed.fetch_add(1, std::memory_order_release);
            }));
        }

        EXPECT_TRUE(wait_idle_for(pool, std::chrono::seconds(5)));
        EXPECT_EQ(executed.load(std::memory_order_acquire), kTotalCount);
        EXPECT_EQ(sum.load(std::memory_order_acquire), kExpectedSum);

        const auto idle_stats = pool.stats();
        EXPECT_EQ(idle_stats.executing_tasks, 0u);
        EXPECT_EQ(idle_stats.in_run_tasks, 0u);
        if (cfg.enable_counters)
            EXPECT_GE(idle_stats.completed_tasks, kTotalCount);
        else
            EXPECT_EQ(idle_stats.completed_tasks, 0u);
    }
}

TEST_P(PoolOpsMatrixTest, MultiProducerWithStackfulYields) {
    const auto cfg = unpack(GetParam());

    constexpr int kProducers = 4;
    constexpr int kParentsPerProducer = 40;
    constexpr int kExpectedCompleted = kProducers * kParentsPerProducer * 2;

    std::atomic<int> completed{0};
    {
        auto pool = worker_pool::create(make_matrix_opts(cfg));
        ASSERT_TRUE(wait_workers(pool, expected_initial_workers(cfg.scale)));

        std::vector<std::thread> producers;
        producers.reserve(kProducers);
        for (int p = 0; p < kProducers; ++p) {
            producers.emplace_back([&pool, &completed] {
                for (int i = 0; i < kParentsPerProducer; ++i) {
                    pool.post(fast_task::task::create([&pool, &completed] {
                        fast_task::this_task::yield();
                        pool.post(fast_task::task::create([&completed] {
                            fast_task::this_task::yield();
                            completed.fetch_add(1, std::memory_order_release);
                        }));
                        fast_task::this_task::yield();
                        completed.fetch_add(1, std::memory_order_release);
                    }));
                }
            });
        }
        for (auto& th : producers)
            th.join();

        EXPECT_TRUE(wait_idle_for(pool, std::chrono::seconds(5)));
        EXPECT_EQ(completed.load(std::memory_order_acquire), kExpectedCompleted);
    }
}

TEST_P(PoolOpsMatrixTest, StaggeredIdleWakeupCycles) {
    const auto cfg = unpack(GetParam());

    constexpr int kRounds = 5;
    constexpr int kTasksPerRound = 40;

    std::atomic<int> total_done{0};
    {
        auto pool = worker_pool::create(make_matrix_opts(cfg));
        ASSERT_TRUE(wait_workers(pool, expected_initial_workers(cfg.scale)));

        for (int r = 0; r < kRounds; ++r) {
            std::atomic<int> round_done{0};
            for (int i = 0; i < kTasksPerRound; ++i) {
                pool.post(fast_task::task::create([&round_done, &total_done] {
                    round_done.fetch_add(1, std::memory_order_release);
                    total_done.fetch_add(1, std::memory_order_release);
                }));
            }
            ASSERT_TRUE(wait_idle_for(pool, std::chrono::seconds(5)));
            EXPECT_EQ(round_done.load(std::memory_order_acquire), kTasksPerRound);
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
    }
    EXPECT_EQ(total_done.load(std::memory_order_acquire), kRounds * kTasksPerRound);
}

INSTANTIATE_TEST_SUITE_P(
    FullWorkerPoolOpsMatrix,
    PoolOpsMatrixTest,
    ::testing::Combine(
        ::testing::Values(queue_policy::work_stealing_lifo, queue_policy::priority_fifo),
        ::testing::Values(idle_policy::wait, idle_policy::busy_spin),
        ::testing::Values(WorkerScale::single_fixed, WorkerScale::multi_fixed, WorkerScale::dynamic),
        ::testing::Values(true, false),
        ::testing::Values(true, false)
    ),
    pool_config_name
);

// ---------------------------------------------------------------------------
// Non-parameterized F5 tests (Tiers 1-2)
// ---------------------------------------------------------------------------

TEST(PoolOpsStrategies, PriorityFifoRespectsTaskPriorities) {
    auto run_case = [](bool counters_enabled) {
        auto opts = make_base_opts(1, 1);
        opts.fixed_workers = true;
        opts.initial_workers = 1;
        opts.queue = queue_policy::priority_fifo;
        opts.enable_counters = counters_enabled;

        std::vector<int> execution_order;
        fast_task::native::spin_lock order_lock;

        auto pool = worker_pool::create(opts);
        ASSERT_TRUE(wait_workers(pool, 1));

        pool.pause();
        ASSERT_TRUE(pool.is_paused());
        std::this_thread::sleep_for(std::chrono::milliseconds(20));

        auto post_prio = [&](fast_task::task_priority prio, int tag) {
            auto t = fast_task::task::create([&execution_order, &order_lock, tag] {
                fast_task::lock_guard<fast_task::native::spin_lock> g(order_lock);
                execution_order.push_back(tag);
            });
            t.set_priority(prio);
            pool.post(std::move(t));
        };

        // Post lowest-to-highest, plus two same-priority tasks to verify FIFO within class.
        post_prio(fast_task::task_priority::background, 1);
        post_prio(fast_task::task_priority::low, 2);
        post_prio(fast_task::task_priority::normal, 3);
        post_prio(fast_task::task_priority::normal, 4);
        post_prio(fast_task::task_priority::high, 5);
        post_prio(fast_task::task_priority::semi_realtime, 6);

        EXPECT_TRUE(execution_order.empty());
        pool.resume();
        ASSERT_TRUE(wait_idle_for(pool, std::chrono::seconds(5)));

        const std::vector<int> expected{6, 5, 3, 4, 2, 1};
        EXPECT_EQ(execution_order, expected);
    };

    run_case(false);
    run_case(true);
}

TEST(PoolOpsStrategies, WorkStealingLifoStealsAcrossMultiFixedWorkers) {
    auto run_case = [](bool counters_enabled) {
        auto opts = make_base_opts(4, 4);
        opts.fixed_workers = true;
        opts.initial_workers = 4;
        opts.queue = queue_policy::work_stealing_lifo;
        opts.enable_counters = counters_enabled;

        fast_task::native::spin_lock set_lock;
        std::set<std::thread::id> worker_threads;
        constexpr int kChildren = 64;
        std::atomic<int> done{0};

        {
            auto pool = worker_pool::create(opts);
            ASSERT_TRUE(wait_workers(pool, 4));

            // One task seeds all children onto its local work-stealing deque while
            // workers keep each other briefly busy so idle siblings must steal.
            pool.post(fast_task::task::create([&] {
                for (int i = 0; i < kChildren; ++i) {
                    pool.post(fast_task::task::create([&] {
                        {
                            fast_task::lock_guard<fast_task::native::spin_lock> g(set_lock);
                            worker_threads.insert(std::this_thread::get_id());
                        }
                        std::this_thread::sleep_for(std::chrono::microseconds(500));
                        done.fetch_add(1, std::memory_order_release);
                    }));
                }
            }));

            ASSERT_TRUE(wait_idle_for(pool, std::chrono::seconds(5)));
            EXPECT_EQ(done.load(std::memory_order_acquire), kChildren);
        }

        EXPECT_GE(worker_threads.size(), 2u);
    };

    run_case(false);
    run_case(true);
}

TEST(PoolOpsStrategies, HostOnlySingleFixedPolledViaWorkerContext) {
    auto run_poll_for_case = [](queue_policy qp, bool counters_enabled) {
        auto opts = make_base_opts(0, 0);
        opts.fixed_workers = true;
        opts.initial_workers = 0;
        opts.queue = qp;
        opts.enable_counters = counters_enabled;

        auto pool = worker_pool::create(opts);
        EXPECT_EQ(pool.stats().target_workers, 0u);
        EXPECT_EQ(pool.stats().active_workers, 0u);
        EXPECT_TRUE(pool.stats().fixed_workers);
        EXPECT_EQ(pool.stats().counters_enabled, counters_enabled);

        worker_context ctx(worker_context_options{});
        pool.join_pool(ctx);

        constexpr int kTasks = 32;
        std::atomic<int> ran{0};
        for (int i = 0; i < kTasks; ++i) {
            auto t = fast_task::task::create([&ran] {
                ran.fetch_add(1, std::memory_order_release);
            });
            if (qp == queue_policy::priority_fifo)
                t.set_priority(static_cast<fast_task::task_priority>(i % 7));
            pool.post(std::move(t));
        }

        const auto deadline = fast_task::clock::now() + std::chrono::seconds(5);
        while (ran.load(std::memory_order_acquire) < kTasks && fast_task::clock::now() < deadline)
            ctx.poll_for(std::chrono::milliseconds(10));

        EXPECT_EQ(ran.load(std::memory_order_acquire), kTasks);
        pool.leave_pool(ctx);
        EXPECT_TRUE(wait_idle_for(pool, std::chrono::seconds(5)));
    };

    auto run_poll_all_case = [](queue_policy qp, bool counters_enabled) {
        auto opts = make_base_opts(0, 0);
        opts.fixed_workers = true;
        opts.initial_workers = 0;
        opts.queue = qp;
        opts.enable_counters = counters_enabled;

        fast_task::latch joined(1);
        std::atomic<bool> poll_exited{false};
        constexpr int kTasks = 48;
        std::atomic<int> ran{0};

        std::optional<worker_pool> pool;
        pool.emplace(opts);
        worker_pool* raw_pool = &pool.value();

        std::thread host([&] {
            worker_context ctx(worker_context_options{});
            raw_pool->join_pool(ctx);
            joined.count_down();
            ctx.poll_all();
            raw_pool->leave_pool(ctx);
            poll_exited.store(true, std::memory_order_release);
        });

        joined.wait();

        for (int i = 0; i < kTasks; ++i) {
            pool->post(fast_task::task::create([&ran] {
                ran.fetch_add(1, std::memory_order_release);
            }));
        }

        EXPECT_TRUE(eventually([&] { return ran.load(std::memory_order_acquire) == kTasks; }));
        EXPECT_TRUE(wait_idle_for(*pool, std::chrono::seconds(5)));

        // Closing the pool stops poll_all() cleanly.
        pool.reset();
        host.join();
        EXPECT_TRUE(poll_exited.load(std::memory_order_acquire));
    };

    for (queue_policy qp : {queue_policy::work_stealing_lifo, queue_policy::priority_fifo}) {
        run_poll_for_case(qp, false);
        run_poll_all_case(qp, false);
        run_poll_for_case(qp, true);
        run_poll_all_case(qp, true);
    }
}

TEST(PoolOpsStrategies, DynamicPoolScalesDuringLoadWithBothQueueAndIdlePolicies) {
    auto run_case = [](queue_policy qp, idle_policy ip, bool counters_enabled) {
        auto opts = make_base_opts(1, 6);
        opts.fixed_workers = false;
        opts.initial_workers = 1;
        opts.queue = qp;
        opts.idle = ip;
        opts.enable_counters = counters_enabled;

        auto pool = worker_pool::create(opts);
        ASSERT_TRUE(wait_workers(pool, 1));
        EXPECT_FALSE(pool.stats().fixed_workers);

        pool.add_workers(3);
        ASSERT_TRUE(eventually([&] {
            const auto st = pool.stats();
            return st.target_workers == 4 && st.active_workers == 4;
        }));

        std::atomic<int> phase1{0};
        for (int i = 0; i < 120; ++i) {
            pool.post(fast_task::task::create([&phase1] {
                fast_task::this_task::yield();
                phase1.fetch_add(1, std::memory_order_release);
            }));
        }
        ASSERT_TRUE(wait_idle_for(pool, std::chrono::seconds(5)));
        EXPECT_EQ(phase1.load(std::memory_order_acquire), 120);

        pool.remove_workers(2);
        ASSERT_TRUE(eventually([&] {
            const auto st = pool.stats();
            return st.target_workers == 2 && st.active_workers == 2;
        }));

        std::atomic<int> phase2{0};
        for (int i = 0; i < 80; ++i) {
            pool.post(fast_task::task::create([&phase2] {
                phase2.fetch_add(1, std::memory_order_release);
            }));
        }
        ASSERT_TRUE(wait_idle_for(pool, std::chrono::seconds(5)));
        EXPECT_EQ(phase2.load(std::memory_order_acquire), 80);
    };

    run_case(queue_policy::priority_fifo, idle_policy::busy_spin, false);
    run_case(queue_policy::work_stealing_lifo, idle_policy::wait, false);
    run_case(queue_policy::priority_fifo, idle_policy::busy_spin, true);
    run_case(queue_policy::work_stealing_lifo, idle_policy::wait, true);
}

TEST(PoolOpsStrategies, PauseAndResumeAcrossMatrixVariants) {
    auto run_variant = [](queue_policy qp, idle_policy ip, WorkerScale scale, bool counters_enabled) {
        UnpackedPoolConfig cfg{qp, ip, scale, counters_enabled, true};
        auto pool = worker_pool::create(make_matrix_opts(cfg));
        ASSERT_TRUE(wait_workers(pool, expected_initial_workers(scale)));

        pool.pause();
        EXPECT_TRUE(pool.is_paused());
        EXPECT_TRUE(pool.stats().paused);
        std::this_thread::sleep_for(std::chrono::milliseconds(20));

        constexpr int kTasks = 24;
        std::atomic<int> ran{0};
        for (int i = 0; i < kTasks; ++i) {
            pool.post(fast_task::task::create([&ran] {
                ran.fetch_add(1, std::memory_order_release);
            }));
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(25));
        EXPECT_EQ(ran.load(std::memory_order_acquire), 0);

        pool.resume();
        EXPECT_FALSE(pool.is_paused());
        ASSERT_TRUE(wait_idle_for(pool, std::chrono::seconds(5)));
        EXPECT_EQ(ran.load(std::memory_order_acquire), kTasks);
    };

    for (queue_policy qp : {queue_policy::work_stealing_lifo, queue_policy::priority_fifo}) {
        for (idle_policy ip : {idle_policy::wait, idle_policy::busy_spin}) {
            for (WorkerScale sc : {WorkerScale::single_fixed, WorkerScale::multi_fixed, WorkerScale::dynamic}) {
                run_variant(qp, ip, sc, false);
                run_variant(qp, ip, sc, true);
            }
        }
    }
}

TEST(PoolOpsStrategies, BusySpinSingleAndMultiFixedExecution) {
    for (WorkerScale sc : {WorkerScale::single_fixed, WorkerScale::multi_fixed}) {
        for (bool counters : {false, true}) {
            UnpackedPoolConfig cfg{
                queue_policy::work_stealing_lifo,
                idle_policy::busy_spin,
                sc,
                counters,
                false
            };
            auto pool = worker_pool::create(make_matrix_opts(cfg));
            ASSERT_TRUE(wait_workers(pool, expected_initial_workers(sc)));

            constexpr int kTasks = 80;
            std::atomic<int> done{0};
            for (int i = 0; i < kTasks; ++i) {
                pool.post(fast_task::task::create([&done] {
                    fast_task::this_task::yield();
                    done.fetch_add(1, std::memory_order_relaxed);
                }));
            }

            ASSERT_TRUE(wait_idle_for(pool, std::chrono::seconds(5)));
            EXPECT_EQ(done.load(std::memory_order_acquire), kTasks);
            const auto st = pool.stats();
            EXPECT_EQ(st.idle, idle_policy::busy_spin);
            EXPECT_TRUE(st.fixed_workers);
            EXPECT_EQ(st.counters_enabled, counters);
            if (counters)
                EXPECT_GE(st.completed_tasks, static_cast<uint64_t>(kTasks));
            else
                EXPECT_EQ(st.completed_tasks, 0u);
        }
    }
}

TEST(PoolOpsStrategies, PostSpanAndDirectRoutingAcrossPolicies) {
    for (queue_policy qp : {queue_policy::work_stealing_lifo, queue_policy::priority_fifo}) {
        for (WorkerScale sc : {WorkerScale::single_fixed, WorkerScale::multi_fixed, WorkerScale::dynamic}) {
            UnpackedPoolConfig cfg{qp, idle_policy::wait, sc, true, false};
            auto pool = worker_pool::create(make_matrix_opts(cfg));
            ASSERT_TRUE(wait_workers(pool, expected_initial_workers(sc)));

            constexpr int kSpanTasks = 20;
            constexpr int kDirectTasks = 10;
            std::atomic<int> ran{0};

            std::vector<fast_task::task> span_tasks;
            span_tasks.reserve(kSpanTasks);
            for (int i = 0; i < kSpanTasks; ++i)
                span_tasks.push_back(fast_task::task::create([&ran] { ran.fetch_add(1, std::memory_order_relaxed); }));
            pool.post(std::span<const fast_task::task>(span_tasks));

            for (int i = 0; i < kDirectTasks; ++i)
                pool.post(fast_task::task::create([&ran] { ran.fetch_add(1, std::memory_order_relaxed); }));

            ASSERT_TRUE(wait_idle_for(pool, std::chrono::seconds(5)));
            EXPECT_EQ(ran.load(std::memory_order_acquire), kSpanTasks + kDirectTasks);
            EXPECT_GE(pool.stats().completed_tasks, static_cast<uint64_t>(kSpanTasks + kDirectTasks));
        }
    }
}

TEST(PoolOpsStrategies, EmptyPoolWaitIdleAcrossStrategies) {
    for (queue_policy qp : {queue_policy::work_stealing_lifo, queue_policy::priority_fifo}) {
        for (idle_policy ip : {idle_policy::wait, idle_policy::busy_spin}) {
            for (WorkerScale sc : {WorkerScale::single_fixed, WorkerScale::multi_fixed, WorkerScale::dynamic}) {
                for (bool counters : {false, true}) {
                    UnpackedPoolConfig cfg{qp, ip, sc, counters, false};
                    auto pool = worker_pool::create(make_matrix_opts(cfg));
                    ASSERT_TRUE(wait_workers(pool, expected_initial_workers(sc)));
                    EXPECT_TRUE(wait_idle_for(pool, std::chrono::milliseconds(200)));
                    EXPECT_EQ(pool.stats().executing_tasks, 0u);
                    EXPECT_EQ(pool.stats().in_run_tasks, 0u);
                    EXPECT_EQ(pool.stats().completed_tasks, 0u);
                }
            }
        }
    }
}

TEST(PoolOpsStrategies, HostOnlyBusySpinPolledViaWorkerContext) {
    auto run_poll_for = [](queue_policy qp, bool counters_enabled) {
        auto opts = make_base_opts(0, 0);
        opts.fixed_workers = true;
        opts.initial_workers = 0;
        opts.queue = qp;
        opts.idle = idle_policy::busy_spin;
        opts.enable_counters = counters_enabled;

        auto pool = worker_pool::create(opts);
        EXPECT_EQ(pool.stats().idle, idle_policy::busy_spin);
        EXPECT_EQ(pool.stats().active_workers, 0u);

        worker_context ctx(worker_context_options{});
        pool.join_pool(ctx);

        constexpr int kTasks = 24;
        std::atomic<int> ran{0};
        for (int i = 0; i < kTasks; ++i) {
            pool.post(fast_task::task::create([&ran] {
                ran.fetch_add(1, std::memory_order_release);
            }));
        }

        const auto deadline = fast_task::clock::now() + std::chrono::seconds(5);
        while (ran.load(std::memory_order_acquire) < kTasks && fast_task::clock::now() < deadline)
            ctx.poll_for(std::chrono::milliseconds(5));

        EXPECT_EQ(ran.load(std::memory_order_acquire), kTasks);
        pool.leave_pool(ctx);
        EXPECT_TRUE(wait_idle_for(pool, std::chrono::seconds(5)));
    };

    auto run_poll_all = [](queue_policy qp, bool counters_enabled) {
        auto opts = make_base_opts(0, 0);
        opts.fixed_workers = true;
        opts.initial_workers = 0;
        opts.queue = qp;
        opts.idle = idle_policy::busy_spin;
        opts.enable_counters = counters_enabled;

        fast_task::latch joined(1);
        std::atomic<bool> poll_exited{false};
        constexpr int kTasks = 32;
        std::atomic<int> ran{0};

        std::optional<worker_pool> pool;
        pool.emplace(opts);
        worker_pool* raw_pool = &pool.value();

        std::thread host([&] {
            worker_context ctx(worker_context_options{});
            raw_pool->join_pool(ctx);
            joined.count_down();
            ctx.poll_all();
            raw_pool->leave_pool(ctx);
            poll_exited.store(true, std::memory_order_release);
        });

        joined.wait();
        for (int i = 0; i < kTasks; ++i) {
            pool->post(fast_task::task::create([&ran] {
                ran.fetch_add(1, std::memory_order_release);
            }));
        }

        EXPECT_TRUE(eventually([&] { return ran.load(std::memory_order_acquire) == kTasks; }));
        EXPECT_TRUE(wait_idle_for(*pool, std::chrono::seconds(5)));
        pool.reset();
        host.join();
        EXPECT_TRUE(poll_exited.load(std::memory_order_acquire));
    };

    for (queue_policy qp : {queue_policy::work_stealing_lifo, queue_policy::priority_fifo}) {
        run_poll_for(qp, false);
        run_poll_all(qp, false);
        run_poll_for(qp, true);
        run_poll_all(qp, true);
    }
}

TEST(PoolOpsStrategies, PostEmptyTaskAndEmptySpanAcrossPolicies) {
    for (queue_policy qp : {queue_policy::work_stealing_lifo, queue_policy::priority_fifo}) {
        UnpackedPoolConfig cfg{qp, idle_policy::wait, WorkerScale::single_fixed, true, false};
        auto pool = worker_pool::create(make_matrix_opts(cfg));
        ASSERT_TRUE(wait_workers(pool, 1));

        fast_task::task empty_task;
        pool.post(empty_task);
        pool.post(fast_task::task{});

        std::vector<fast_task::task> empty_vec;
        pool.post(std::span<const fast_task::task>(empty_vec));

        std::atomic<int> valid_ran{0};
        std::vector<fast_task::task> mixed;
        mixed.push_back(fast_task::task{});
        mixed.push_back(fast_task::task::create([&valid_ran] { valid_ran.fetch_add(1, std::memory_order_relaxed); }));
        mixed.push_back(fast_task::task{});
        pool.post(std::span<const fast_task::task>(mixed));

        ASSERT_TRUE(wait_idle_for(pool, std::chrono::seconds(5)));
        EXPECT_EQ(valid_ran.load(std::memory_order_acquire), 1);
        EXPECT_EQ(pool.stats().completed_tasks, 1u);
    }
}

TEST(PoolOpsStrategies, PriorityFifoYieldPreservesAllCompletion) {
    for (WorkerScale sc : {WorkerScale::single_fixed, WorkerScale::multi_fixed}) {
        UnpackedPoolConfig cfg{queue_policy::priority_fifo, idle_policy::wait, sc, true, false};
        auto pool = worker_pool::create(make_matrix_opts(cfg));
        ASSERT_TRUE(wait_workers(pool, expected_initial_workers(sc)));

        constexpr int kTasks = 48;
        std::atomic<int> done{0};
        for (int i = 0; i < kTasks; ++i) {
            auto t = fast_task::task::create([&done] {
                for (int y = 0; y < 4; ++y)
                    fast_task::this_task::yield();
                done.fetch_add(1, std::memory_order_relaxed);
            });
            t.set_priority(static_cast<fast_task::task_priority>(i % 7));
            pool.post(std::move(t));
        }

        ASSERT_TRUE(wait_idle_for(pool, std::chrono::seconds(5)));
        EXPECT_EQ(done.load(std::memory_order_acquire), kTasks);
        EXPECT_EQ(pool.stats().executing_tasks, 0u);
        EXPECT_EQ(pool.stats().in_run_tasks, 0u);
        EXPECT_EQ(pool.stats().completed_tasks, static_cast<uint64_t>(kTasks));
    }
}

TEST(PoolOpsStrategies, SingleFixedNoStealSelfPostExecution) {
    for (queue_policy qp : {queue_policy::work_stealing_lifo, queue_policy::priority_fifo}) {
        UnpackedPoolConfig cfg{qp, idle_policy::busy_spin, WorkerScale::single_fixed, false, false};
        auto pool = worker_pool::create(make_matrix_opts(cfg));
        ASSERT_TRUE(wait_workers(pool, 1));

        constexpr int kChain = 30;
        std::atomic<int> count{0};
        auto post_next = [&](auto& self, int remaining) -> void {
            if (remaining <= 0)
                return;
            pool.post(fast_task::task::create([&count, &self, remaining] {
                count.fetch_add(1, std::memory_order_relaxed);
                self(self, remaining - 1);
            }));
        };
        post_next(post_next, kChain);

        ASSERT_TRUE(wait_idle_for(pool, std::chrono::seconds(5)));
        EXPECT_EQ(count.load(std::memory_order_acquire), kChain);
    }
}
