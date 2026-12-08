// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <stdexcept>
#include <thread>
#include <vector>

#include <helpers.hpp>
#include <fast_task/interrupt.hpp>

namespace {
    template <class Pred>
    bool eventually(Pred&& pred, std::chrono::milliseconds limit = std::chrono::seconds(5)) {
        const auto deadline = fast_task::clock::now() + limit;
        while (fast_task::clock::now() < deadline) {
            if (pred())
                return true;
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        return pred();
    }

    fast_task::scheduler::worker_pool_options fixed_options(uint16_t workers) {
        fast_task::scheduler::worker_pool_options opts;
        opts.fixed_workers = true;
        opts.initial_workers = workers;
        opts.start_with_worker_per_core = false;
        opts.min_workers = workers;
        opts.max_workers = workers;
        return opts;
    }

    void wait_active(fast_task::scheduler::worker_pool& pool, uint16_t expected) {
        ASSERT_TRUE(eventually([&pool, expected] {
            return pool.stats().active_workers >= expected;
        })) << "pool did not reach " << expected << " active workers";
    }
}

TEST(PoolOptionsAndOps, DefaultsAndStatsReadbacks) {
    fast_task::scheduler::worker_pool_options defaults;
    EXPECT_FALSE(defaults.fixed_workers);
    EXPECT_TRUE(defaults.enable_counters);
    EXPECT_TRUE(fast_task::scheduler::worker_pool_stats{}.counters_enabled);

    {
        auto opts = fixed_options(2);
        opts.enable_counters = false;
        auto pool = fast_task::scheduler::worker_pool::create(opts);
        const auto st = pool.stats();
        EXPECT_TRUE(st.fixed_workers);
        EXPECT_FALSE(st.counters_enabled);
        EXPECT_EQ(st.min_workers, 2u);
        EXPECT_EQ(st.max_workers, 2u);
        EXPECT_EQ(st.target_workers, 2u);
    }

    {
        fast_task::scheduler::worker_pool_options opts;
        opts.fixed_workers = false;
        opts.enable_counters = true;
        opts.start_with_worker_per_core = false;
        opts.min_workers = 1;
        opts.initial_workers = 1;
        auto pool = fast_task::scheduler::worker_pool::create(opts);
        const auto st = pool.stats();
        EXPECT_FALSE(st.fixed_workers);
        EXPECT_TRUE(st.counters_enabled);
    }

    fast_task::scheduler::shut_down();
}

TEST(PoolOptionsAndOps, RejectsIncompatibleOptions) {
    {
        fast_task::scheduler::worker_pool_options opts;
        opts.fixed_workers = true;
        opts.balancer = fast_task::scheduler::worker_balancer::hill_climb;
        opts.start_with_worker_per_core = false;
        opts.initial_workers = 2;
        EXPECT_THROW(fast_task::scheduler::worker_pool::create(opts), std::invalid_argument);
        fast_task::scheduler::shut_down();
        EXPECT_THROW(fast_task::scheduler::worker_pool::configure_global(opts), std::invalid_argument);
    }

    {
        fast_task::scheduler::worker_pool_options opts;
        opts.fixed_workers = true;
        opts.allow_dormant_sharing = true;
        opts.start_with_worker_per_core = false;
        opts.initial_workers = 2;
        EXPECT_THROW(fast_task::scheduler::worker_pool::create(opts), std::invalid_argument);
        fast_task::scheduler::shut_down();
        EXPECT_THROW(fast_task::scheduler::worker_pool::configure_global(opts), std::invalid_argument);
    }

    {
        fast_task::scheduler::worker_pool_options opts;
        opts.fixed_workers = false;
        opts.enable_counters = false;
        opts.balancer = fast_task::scheduler::worker_balancer::hill_climb;
        opts.start_with_worker_per_core = false;
        opts.initial_workers = 2;
        EXPECT_THROW(fast_task::scheduler::worker_pool::create(opts), std::invalid_argument);
        fast_task::scheduler::shut_down();
        EXPECT_THROW(fast_task::scheduler::worker_pool::configure_global(opts), std::invalid_argument);
    }

    fast_task::scheduler::shut_down();
}

TEST(PoolOptionsAndOps, FixedWorkerResolutionAndMutationGuards) {
    // initial_workers > 0 wins and clamps min/max to fixed_count
    {
        fast_task::scheduler::worker_pool_options opts;
        opts.fixed_workers = true;
        opts.min_workers = 1;
        opts.max_workers = 10;
        opts.initial_workers = 3;
        opts.start_with_worker_per_core = true;
        auto pool = fast_task::scheduler::worker_pool::create(opts);
        wait_active(pool, 3);

        const auto st = pool.stats();
        EXPECT_TRUE(st.fixed_workers);
        EXPECT_EQ(st.min_workers, 3u);
        EXPECT_EQ(st.max_workers, 3u);
        EXPECT_EQ(st.target_workers, 3u);

        EXPECT_THROW(pool.set_min_workers(1), std::logic_error);
        EXPECT_THROW(pool.set_max_workers(6), std::logic_error);
        EXPECT_THROW(pool.request_workers(1), std::logic_error);
        EXPECT_THROW(pool.add_workers(1), std::logic_error);
        EXPECT_THROW(pool.remove_workers(1), std::logic_error);

        const auto after = pool.stats();
        EXPECT_EQ(after.min_workers, 3u);
        EXPECT_EQ(after.max_workers, 3u);
        EXPECT_EQ(after.target_workers, 3u);
    }

    // start_with_worker_per_core clamps hardware_concurrency between min_workers and max_workers
    {
        unsigned cores = std::thread::hardware_concurrency();
        if (cores == 0)
            cores = 1;
        const uint16_t min_w = 1;
        const uint16_t max_w = 2;
        const uint16_t expected = static_cast<uint16_t>(std::clamp(cores, unsigned{min_w}, unsigned{max_w}));

        fast_task::scheduler::worker_pool_options opts;
        opts.fixed_workers = true;
        opts.initial_workers = 0;
        opts.start_with_worker_per_core = true;
        opts.min_workers = min_w;
        opts.max_workers = max_w;
        auto pool = fast_task::scheduler::worker_pool::create(opts);
        wait_active(pool, expected);
        const auto st = pool.stats();
        EXPECT_EQ(st.min_workers, expected);
        EXPECT_EQ(st.max_workers, expected);
        EXPECT_EQ(st.target_workers, expected);
    }

    // initial_workers == 0 && start_with_worker_per_core == false resolves to min_workers (including 0)
    {
        fast_task::scheduler::worker_pool_options opts;
        opts.fixed_workers = true;
        opts.initial_workers = 0;
        opts.start_with_worker_per_core = false;
        opts.min_workers = 0;
        opts.max_workers = 4;
        auto pool = fast_task::scheduler::worker_pool::create(opts);
        const auto st = pool.stats();
        EXPECT_TRUE(st.fixed_workers);
        EXPECT_EQ(st.min_workers, 0u);
        EXPECT_EQ(st.max_workers, 0u);
        EXPECT_EQ(st.target_workers, 0u);
        EXPECT_EQ(st.active_workers, 0u);

        EXPECT_THROW(pool.add_workers(1), std::logic_error);
        EXPECT_THROW(pool.set_max_workers(2), std::logic_error);

        // Host worker_context drives work on a 0-worker single_fixed pool
        fast_task::scheduler::worker_context ctx;
        pool.join_pool(ctx);
        std::atomic<int> ran{0};
        pool.post(fast_task::task::create([&ran] { ran.fetch_add(1); }));
        EXPECT_EQ(ctx.poll(1), 1u);
        EXPECT_EQ(ran.load(), 1);
        pool.leave_pool(ctx);
    }

    fast_task::scheduler::shut_down();
}

TEST(PoolOptionsAndOps, LazyGlobalFixedSpawnWithOtherActivePoolAndJoinedContext) {
    fast_task::scheduler::shut_down();

    // Keep an active user pool alive so threads_manager::total_active() != 0
    auto other_pool = fast_task::scheduler::worker_pool::create(fixed_options(1));
    wait_active(other_pool, 1);

    fast_task::scheduler::worker_pool_options gopts;
    gopts.fixed_workers = true;
    gopts.initial_workers = 3;
    gopts.min_workers = 1;
    gopts.max_workers = 8;
    gopts.start_with_worker_per_core = false;
    fast_task::scheduler::worker_pool::configure_global(gopts);

    auto& gpool = fast_task::scheduler::worker_pool::global();
    EXPECT_TRUE(gpool.stats().fixed_workers);
    EXPECT_EQ(gpool.stats().target_workers, 0u);
    EXPECT_EQ(gpool.stats().min_workers, 3u);
    EXPECT_EQ(gpool.stats().max_workers, 3u);

    // Join a host context so gpool.threads.live() != 0 while target_workers == 0
    fast_task::scheduler::worker_context host_ctx;
    gpool.join_pool(host_ctx);
    EXPECT_EQ(gpool.stats().live_threads, 1u);
    EXPECT_EQ(gpool.stats().target_workers, 0u);

    std::atomic<int> done{0};
    constexpr int N = 12;
    for (int i = 0; i < N; ++i)
        fast_task::scheduler::start(fast_task::task::create([&done] { done.fetch_add(1, std::memory_order_relaxed); }));

    EXPECT_TRUE(eventually([&done] { return done.load(std::memory_order_acquire) == N; }));
    EXPECT_EQ(gpool.stats().target_workers, 3u);
    wait_active(gpool, 3);

    gpool.leave_pool(host_ctx);
    fast_task::scheduler::shut_down();

    // Also test lazy global fixed spawn via worker_pool::global().post(...)
    fast_task::scheduler::worker_pool::configure_global(gopts);
    EXPECT_EQ(gpool.stats().target_workers, 0u);
    std::atomic<int> post_done{0};
    gpool.post(fast_task::task::create([&post_done] { post_done.fetch_add(1); }));
    EXPECT_TRUE(eventually([&post_done] { return post_done.load() == 1; }));
    EXPECT_EQ(gpool.stats().target_workers, 3u);

    fast_task::scheduler::shut_down();
}

TEST(PoolOptionsAndOps, StrategyMatrixExecution) {
    struct StrategyCase {
        fast_task::scheduler::queue_policy queue;
        fast_task::scheduler::idle_policy idle;
        bool fixed;
        uint16_t workers;
        bool allow_driver;
        bool enable_counters;
    };

    std::vector<StrategyCase> cases;
    for (auto q : {fast_task::scheduler::queue_policy::work_stealing_lifo, fast_task::scheduler::queue_policy::priority_fifo}) {
        for (auto idle : {fast_task::scheduler::idle_policy::wait, fast_task::scheduler::idle_policy::busy_spin}) {
            for (bool allow_driver : {true, false}) {
                cases.push_back({q, idle, true, 1, allow_driver, false});
                cases.push_back({q, idle, true, 3, allow_driver, false});
                cases.push_back({q, idle, false, 2, allow_driver, false});
                cases.push_back({q, idle, true, 1, allow_driver, true});
                cases.push_back({q, idle, true, 3, allow_driver, true});
                cases.push_back({q, idle, false, 2, allow_driver, true});
            }
        }
    }

    for (const auto& c : cases) {
        fast_task::scheduler::worker_pool_options opts;
        opts.queue = c.queue;
        opts.idle = c.idle;
        opts.fixed_workers = c.fixed;
        opts.initial_workers = c.workers;
        opts.start_with_worker_per_core = false;
        opts.min_workers = c.fixed ? c.workers : 1;
        opts.max_workers = c.fixed ? c.workers : 4;
        opts.allow_driver_polling = c.allow_driver;
        opts.enable_counters = c.enable_counters;

        auto pool = fast_task::scheduler::worker_pool::create(opts);
        wait_active(pool, c.workers);

        constexpr int N = 64;
        std::atomic<int> count{0};
        for (int i = 0; i < N; ++i) {
            pool.post(fast_task::task::create([&count] {
                count.fetch_add(1, std::memory_order_relaxed);
            }));
        }

        EXPECT_TRUE(eventually([&count] { return count.load(std::memory_order_acquire) == N; }));
        EXPECT_TRUE(pool.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
        EXPECT_EQ(count.load(), N);
    }

    fast_task::scheduler::shut_down();
}

TEST(PoolOptionsAndOps, BusySpinHostWaitersWakeStressAndPauseResume) {
    for (auto q : {fast_task::scheduler::queue_policy::work_stealing_lifo, fast_task::scheduler::queue_policy::priority_fifo}) {
        for (bool allow_driver : {true, false}) {
            fast_task::scheduler::worker_pool_options opts;
            opts.queue = q;
            opts.idle = fast_task::scheduler::idle_policy::busy_spin;
            opts.fixed_workers = true;
            opts.initial_workers = 0;
            opts.min_workers = 0;
            opts.max_workers = 0;
            opts.start_with_worker_per_core = false;
            opts.allow_driver_polling = allow_driver;

            auto pool = fast_task::scheduler::worker_pool::create(opts);

            // Stress host_waiters Dekker check across next_until & poll_until
            constexpr int Rounds = 300;
            std::atomic<int> executed{0};
            std::atomic<int> ready_round{0};
            std::atomic<bool> stop{false};

            std::thread host([&] {
                fast_task::scheduler::worker_context ctx({.allow_driver_polling = allow_driver});
                pool.join_pool(ctx);
                for (int r = 0; r < Rounds; ++r) {
                    ready_round.store(r + 1, std::memory_order_release);
                    const auto deadline = fast_task::clock::now() + std::chrono::seconds(5);
                    if ((r & 1) == 0) {
                        ASSERT_TRUE(ctx.next_until(deadline)) << "missed wakeup in next_until at round " << r;
                    } else {
                        ASSERT_EQ(ctx.poll_until(1, deadline), 1u) << "missed wakeup in poll_until at round " << r;
                    }
                }
                stop.store(true, std::memory_order_release);
                pool.leave_pool(ctx);
            });

            for (int r = 0; r < Rounds; ++r) {
                while (ready_round.load(std::memory_order_acquire) < r + 1)
                    std::this_thread::yield();
                if ((r & 3) == 0)
                    std::this_thread::sleep_for(std::chrono::microseconds(50));
                pool.post(fast_task::task::create([&executed] {
                    executed.fetch_add(1, std::memory_order_relaxed);
                }));
            }

            host.join();
            EXPECT_TRUE(stop.load());
            EXPECT_EQ(executed.load(), Rounds);
        }
    }

    // Verify busy_spin pause/resume uses dormant_event cleanly without disturbing host_waiters
    {
        auto opts = fixed_options(2);
        opts.idle = fast_task::scheduler::idle_policy::busy_spin;
        opts.allow_driver_polling = false;
        auto pool = fast_task::scheduler::worker_pool::create(opts);
        wait_active(pool, 2);

        pool.pause();
        std::this_thread::sleep_for(std::chrono::milliseconds(30));

        std::atomic<int> ran{0};
        for (int i = 0; i < 8; ++i)
            pool.post(fast_task::task::create([&ran] { ran.fetch_add(1); }));

        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        EXPECT_EQ(ran.load(), 0);

        pool.resume();
        EXPECT_TRUE(eventually([&ran] { return ran.load() == 8; }));
    }

    fast_task::scheduler::shut_down();
}

TEST(PoolOptionsAndOps, JoinedHostSingleTaskWsEnqueueWakesWorkers) {
    for (auto idle : {fast_task::scheduler::idle_policy::wait, fast_task::scheduler::idle_policy::busy_spin}) {
        for (uint16_t workers : {uint16_t{1}, uint16_t{2}, uint16_t{4}}) {
            auto opts = fixed_options(workers);
            opts.queue = fast_task::scheduler::queue_policy::work_stealing_lifo;
            opts.idle = idle;
            opts.allow_driver_polling = false;
            auto pool = fast_task::scheduler::worker_pool::create(opts);
            wait_active(pool, workers);

            fast_task::scheduler::worker_context host_ctx;
            pool.join_pool(host_ctx);

            // Joined host thread (!is_task_thread) posts 1 task at a time from inside its joined thread
            // without calling host_ctx.poll(): workers must wake/steal and execute every single task.
            constexpr int Rounds = 40;
            for (int r = 0; r < Rounds; ++r) {
                std::atomic<bool> done{false};
                pool.post(fast_task::task::create([&done] {
                    done.store(true, std::memory_order_release);
                }));
                ASSERT_TRUE(eventually([&done] { return done.load(std::memory_order_acquire); }, std::chrono::seconds(2)))
                    << "single-task joined-host ws_enqueue stalled for idle="
                    << static_cast<int>(idle) << " workers=" << workers << " round=" << r;
            }

            pool.leave_pool(host_ctx);
        }
    }

    fast_task::scheduler::shut_down();
}

TEST(PoolOptionsAndOps, LazyGlobalFixedPostFromJoinedHostSpawnsWorkers) {
    fast_task::scheduler::shut_down();

    fast_task::scheduler::worker_pool_options gopts;
    gopts.fixed_workers = true;
    gopts.initial_workers = 4;
    gopts.min_workers = 1;
    gopts.max_workers = 8;
    gopts.start_with_worker_per_core = false;

    // 1. post(task) from a joined host_ctx thread (host_ctx never polls)
    {
        fast_task::scheduler::worker_pool::configure_global(gopts);
        auto& gpool = fast_task::scheduler::worker_pool::global();
        fast_task::scheduler::worker_context host_ctx;
        gpool.join_pool(host_ctx);
        ASSERT_EQ(gpool.stats().live_threads, 1u);
        ASSERT_EQ(gpool.stats().target_workers, 0u);

        std::atomic<bool> ran{false};
        gpool.post(fast_task::task::create([&ran] {
            ran.store(true, std::memory_order_release);
        }));

        EXPECT_TRUE(eventually([&ran] { return ran.load(std::memory_order_acquire); }, std::chrono::seconds(2)))
            << "global().post(task) from joined host_ctx failed to spawn fixed workers";
        EXPECT_EQ(gpool.stats().target_workers, 4u);
        wait_active(gpool, 4);

        gpool.leave_pool(host_ctx);
        fast_task::scheduler::shut_down();
    }

    // 2. post(span) from a joined host_ctx thread (host_ctx never polls)
    {
        fast_task::scheduler::worker_pool::configure_global(gopts);
        auto& gpool = fast_task::scheduler::worker_pool::global();
        fast_task::scheduler::worker_context host_ctx;
        gpool.join_pool(host_ctx);
        ASSERT_EQ(gpool.stats().live_threads, 1u);
        ASSERT_EQ(gpool.stats().target_workers, 0u);

        std::atomic<int> done{0};
        std::array<fast_task::task, 3> batch{
            fast_task::task::create([&done] { done.fetch_add(1, std::memory_order_release); }),
            fast_task::task::create([&done] { done.fetch_add(1, std::memory_order_release); }),
            fast_task::task::create([&done] { done.fetch_add(1, std::memory_order_release); }),
        };
        gpool.post(std::span<const fast_task::task>(batch));

        EXPECT_TRUE(eventually([&done] { return done.load(std::memory_order_acquire) == 3; }, std::chrono::seconds(2)))
            << "global().post(span) from joined host_ctx failed to spawn fixed workers";
        EXPECT_EQ(gpool.stats().target_workers, 4u);
        wait_active(gpool, 4);

        gpool.leave_pool(host_ctx);
        fast_task::scheduler::shut_down();
    }
}

TEST(PoolOptionsAndOps, LazyGlobalDynamicPostWithJoinedHostSpawnsWorker) {
    fast_task::scheduler::shut_down();

    fast_task::scheduler::worker_pool_options gopts;
    gopts.fixed_workers = false;
    gopts.initial_workers = 2;
    gopts.min_workers = 1;
    gopts.max_workers = 4;
    gopts.start_with_worker_per_core = false;
    fast_task::scheduler::worker_pool::configure_global(gopts);

    auto& gpool = fast_task::scheduler::worker_pool::global();
    fast_task::scheduler::worker_context host_ctx;
    gpool.join_pool(host_ctx);
    ASSERT_EQ(gpool.stats().live_threads, 1u);
    ASSERT_EQ(gpool.stats().target_workers, 0u);
    ASSERT_EQ(gpool.stats().active_workers, 0u);

    std::atomic<bool> ran{false};
    std::thread external([&gpool, &ran] {
        gpool.post(fast_task::task::create([&ran] {
            ran.store(true, std::memory_order_release);
        }));
    });
    external.join();

    EXPECT_TRUE(eventually([&ran] { return ran.load(std::memory_order_acquire); }, std::chrono::seconds(2)))
        << "dynamic global().post() with joined host_ctx failed to spawn worker";
    EXPECT_GE(gpool.stats().target_workers, 1u);
    wait_active(gpool, 1);

    gpool.leave_pool(host_ctx);
    fast_task::scheduler::shut_down();
}

TEST(PoolOptionsAndOps, WorkStealingChildSpawnWakesIdlePeerWorker) {
    for (auto idle : {fast_task::scheduler::idle_policy::wait, fast_task::scheduler::idle_policy::busy_spin}) {
        auto opts = fixed_options(2);
        opts.queue = fast_task::scheduler::queue_policy::work_stealing_lifo;
        opts.idle = idle;
        opts.allow_driver_polling = false;
        auto pool = fast_task::scheduler::worker_pool::create(opts);
        wait_active(pool, 2);

        for (int round = 0; round < 10; ++round) {
            // Let both workers settle into idle (wait or busy_spin_until)
            std::this_thread::sleep_for(std::chrono::milliseconds(5));

            std::atomic<int> children_done{0};
            std::atomic<int> stolen{0};
            std::atomic<bool> parent_timed_out{false};
            std::atomic<bool> parent_done{false};

            pool.post(fast_task::task::create([&] {
                const auto parent_tid = std::this_thread::get_id();
                for (int c = 0; c < 4; ++c) {
                    pool.post(fast_task::task::create([&, parent_tid] {
                        if (std::this_thread::get_id() != parent_tid)
                            stolen.fetch_add(1, std::memory_order_release);
                        children_done.fetch_add(1, std::memory_order_release);
                    }));
                }

                // Wait (bounded) for the idle peer worker to wake and steal >= 1 child
                const auto deadline = fast_task::clock::now() + std::chrono::seconds(1);
                while (stolen.load(std::memory_order_acquire) == 0) {
                    if (fast_task::clock::now() >= deadline) {
                        parent_timed_out.store(true, std::memory_order_release);
                        break;
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                }
                parent_done.store(true, std::memory_order_release);
            }));

            ASSERT_TRUE(eventually([&] {
                return parent_done.load(std::memory_order_acquire) &&
                       children_done.load(std::memory_order_acquire) == 4;
            }, std::chrono::seconds(3)))
                << "children did not complete for idle=" << static_cast<int>(idle) << " round=" << round;
            EXPECT_FALSE(parent_timed_out.load(std::memory_order_acquire))
                << "peer worker failed to wake and steal child task for idle="
                << static_cast<int>(idle) << " round=" << round;
            EXPECT_GE(stolen.load(std::memory_order_acquire), 1)
                << "no child stolen by peer worker for idle=" << static_cast<int>(idle) << " round=" << round;
        }
    }

    fast_task::scheduler::shut_down();
}

TEST(PoolOptionsAndOps, PostFastAndFallbackPaths) {
    auto pool_a = fast_task::scheduler::worker_pool::create(fixed_options(2));
    auto pool_b = fast_task::scheduler::worker_pool::create(fixed_options(2));
    wait_active(pool_a, 2);
    wait_active(pool_b, 2);

    // 1. Created tasks posted via post(task&&) and post(const task&)
    std::atomic<int> count_a{0};
    auto t1 = fast_task::task::create([&count_a] { count_a.fetch_add(1); });
    auto t2 = fast_task::task::create([&count_a] { count_a.fetch_add(1); });
    pool_a.post(std::move(t1));
    pool_a.post(t2);
    EXPECT_TRUE(eventually([&count_a] { return count_a.load() == 2; }));

    // 2. Task pre-bound to pool_a, then posted to pool_b (fallback / retarget check)
    std::atomic<int> count_b{0};
    auto t3 = fast_task::task::create([&count_b] {
        count_b.fetch_add(1);
    });
    pool_a.bind(t3);
    pool_b.post(std::move(t3));
    EXPECT_TRUE(eventually([&count_b] { return count_b.load() == 1; }));

    // 3. Span post with empty task{} elements interspersed
    std::atomic<int> span_count{0};
    std::array<fast_task::task, 5> batch{
        fast_task::task{},
        fast_task::task::create([&span_count] { span_count.fetch_add(1); }),
        fast_task::task{},
        fast_task::task::create([&span_count] { span_count.fetch_add(1); }),
        fast_task::task::create([&span_count] { span_count.fetch_add(1); }),
    };
    pool_b.post(std::span<const fast_task::task>(batch));
    EXPECT_TRUE(eventually([&span_count] { return span_count.load() == 3; }));

    // 4. Empty span & empty task are safe no-ops
    pool_a.post(fast_task::task{});
    pool_a.post(std::span<const fast_task::task>{});

    fast_task::scheduler::shut_down();
}

TEST(PoolOptionsAndOps, ConcurrentPoolLifecycleAndRuntimeStatsStress) {
    std::atomic<bool> stop{false};
    std::atomic<size_t> stats_polls{0};

    std::thread stats_poller([&] {
        while (!stop.load(std::memory_order_acquire)) {
            auto rt = fast_task::scheduler::get_runtime_stats();
            (void)rt.active_pools;
            stats_polls.fetch_add(1, std::memory_order_relaxed);
            std::this_thread::yield();
        }
    });

    constexpr int Workers = 3;
    constexpr int Iterations = 40;
    std::vector<std::thread> churners;
    churners.reserve(Workers);
    for (int w = 0; w < Workers; ++w) {
        churners.emplace_back([w] {
            for (int i = 0; i < Iterations; ++i) {
                auto opts = fixed_options(1);
                opts.allow_driver_polling = ((w + i) % 2) == 0;
                auto p1 = fast_task::scheduler::worker_pool::create(opts);
                auto p2 = fast_task::scheduler::worker_pool::create(opts);

                std::atomic<int> ran{0};
                auto t = fast_task::task::create([&ran, &p2] {
                    p2.post(fast_task::task::create([&ran] {
                        ran.fetch_add(1, std::memory_order_release);
                    }));
                });
                p1.post(std::move(t));
                EXPECT_TRUE(eventually([&ran] { return ran.load(std::memory_order_acquire) == 1; }));
                EXPECT_TRUE(p1.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
                EXPECT_TRUE(p2.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
            }
        });
    }

    for (auto& th : churners)
        th.join();
    stop.store(true, std::memory_order_release);
    stats_poller.join();

    EXPECT_GT(stats_polls.load(), 0u);
    fast_task::scheduler::shut_down();
}

TEST(PoolOptionsAndOps, DormantBorrowConcurrentDualBorrowersWakeCascade) {
    fast_task::scheduler::shut_down();

    fast_task::scheduler::worker_pool_options lender_opts;
    lender_opts.initial_workers = 4;
    lender_opts.start_with_worker_per_core = false;
    lender_opts.min_workers = 0;
    lender_opts.max_workers = 4;
    lender_opts.allow_dormant_sharing = true;
    auto lender = fast_task::scheduler::worker_pool::create(lender_opts);
    wait_active(lender, 4);
    lender.remove_workers(4);
    ASSERT_TRUE(eventually([&lender] {
        const auto st = lender.stats();
        return st.dormant_workers == 4 && st.active_workers == 0;
    }));

    fast_task::scheduler::worker_pool_options borrower_opts;
    borrower_opts.initial_workers = 1;
    borrower_opts.start_with_worker_per_core = false;
    borrower_opts.min_workers = 0;
    borrower_opts.max_workers = 2;
    auto b1 = fast_task::scheduler::worker_pool::create(borrower_opts);
    auto b2 = fast_task::scheduler::worker_pool::create(borrower_opts);
    wait_active(b1, 1);
    wait_active(b2, 1);

    for (int round = 0; round < 20; ++round) {
        ASSERT_TRUE(eventually([&] {
            const auto lst = lender.stats();
            return lst.dormant_workers == 4 && lst.borrowed_out == 0 &&
                   b1.stats().borrowed_in == 0 && b2.stats().borrowed_in == 0;
        })) << "lender/borrowers did not settle before round=" << round;

        std::atomic<int> ready{0};
        std::atomic<bool> b1_extra{false};
        std::atomic<bool> b2_extra{false};
        std::atomic<bool> b1_done{false};
        std::atomic<bool> b2_done{false};

        b1.post(fast_task::task::create([&] {
            fast_task::interrupt_unsafe_region no_preempt;
            ready.fetch_add(1, std::memory_order_acq_rel);
            const auto sync_deadline = fast_task::clock::now() + std::chrono::seconds(1);
            while (ready.load(std::memory_order_acquire) < 2 && fast_task::clock::now() < sync_deadline)
                std::this_thread::yield();

            b1.post(fast_task::task::create([&] {
                b1_extra.store(true, std::memory_order_release);
            }));

            const auto deadline = fast_task::clock::now() + std::chrono::milliseconds(1500);
            while (!b1_extra.load(std::memory_order_acquire) && fast_task::clock::now() < deadline)
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            b1_done.store(true, std::memory_order_release);
        }));

        b2.post(fast_task::task::create([&] {
            fast_task::interrupt_unsafe_region no_preempt;
            ready.fetch_add(1, std::memory_order_acq_rel);
            const auto sync_deadline = fast_task::clock::now() + std::chrono::seconds(1);
            while (ready.load(std::memory_order_acquire) < 2 && fast_task::clock::now() < sync_deadline)
                std::this_thread::yield();

            b2.post(fast_task::task::create([&] {
                b2_extra.store(true, std::memory_order_release);
            }));

            const auto deadline = fast_task::clock::now() + std::chrono::milliseconds(1500);
            while (!b2_extra.load(std::memory_order_acquire) && fast_task::clock::now() < deadline)
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            b2_done.store(true, std::memory_order_release);
        }));

        ASSERT_TRUE(eventually([&] {
            return b1_done.load(std::memory_order_acquire) && b2_done.load(std::memory_order_acquire);
        }, std::chrono::seconds(3)))
            << "borrower tasks did not finish at round=" << round;
        EXPECT_TRUE(b1_extra.load(std::memory_order_acquire))
            << "b1_extra stranded at round=" << round;
        EXPECT_TRUE(b2_extra.load(std::memory_order_acquire))
            << "b2_extra stranded at round=" << round;
    }

    fast_task::scheduler::shut_down();
}

TEST(PoolOptionsAndOps, DormantBorrowVsHomePostWakeCascade) {
    fast_task::scheduler::shut_down();

    fast_task::scheduler::worker_pool_options lender_opts;
    lender_opts.initial_workers = 4;
    lender_opts.start_with_worker_per_core = false;
    lender_opts.min_workers = 0;
    lender_opts.max_workers = 4;
    lender_opts.allow_dormant_sharing = true;
    auto lender = fast_task::scheduler::worker_pool::create(lender_opts);
    wait_active(lender, 4);
    lender.remove_workers(4);
    ASSERT_TRUE(eventually([&lender] {
        const auto st = lender.stats();
        return st.dormant_workers == 4 && st.active_workers == 0;
    }));

    fast_task::scheduler::worker_pool_options borrower_opts;
    borrower_opts.initial_workers = 1;
    borrower_opts.start_with_worker_per_core = false;
    borrower_opts.min_workers = 0;
    borrower_opts.max_workers = 2;
    auto b1 = fast_task::scheduler::worker_pool::create(borrower_opts);
    wait_active(b1, 1);

    for (int round = 0; round < 20; ++round) {
        ASSERT_TRUE(eventually([&] {
            const auto lst = lender.stats();
            return lst.dormant_workers == 4 && lst.active_workers == 0 &&
                   lst.borrowed_out == 0 && b1.stats().borrowed_in == 0;
        })) << "lender/borrower did not settle before round=" << round;

        std::atomic<bool> blocker_ready{false};
        std::atomic<bool> go{false};
        std::atomic<bool> b1_extra{false};
        std::atomic<bool> b1_done{false};
        std::atomic<bool> l_task_done{false};

        b1.post(fast_task::task::create([&] {
            fast_task::interrupt_unsafe_region no_preempt;
            blocker_ready.store(true, std::memory_order_release);
            const auto sync_deadline = fast_task::clock::now() + std::chrono::seconds(1);
            while (!go.load(std::memory_order_acquire) && fast_task::clock::now() < sync_deadline)
                std::this_thread::yield();

            b1.post(fast_task::task::create([&] {
                b1_extra.store(true, std::memory_order_release);
            }));

            const auto deadline = fast_task::clock::now() + std::chrono::milliseconds(1500);
            while (!b1_extra.load(std::memory_order_acquire) && fast_task::clock::now() < deadline)
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            b1_done.store(true, std::memory_order_release);
        }));

        ASSERT_TRUE(eventually([&] {
            return blocker_ready.load(std::memory_order_acquire);
        }, std::chrono::seconds(2)));

        go.store(true, std::memory_order_release);
        lender.post(fast_task::task::create([&] {
            l_task_done.store(true, std::memory_order_release);
        }));

        ASSERT_TRUE(eventually([&] {
            return b1_done.load(std::memory_order_acquire) && l_task_done.load(std::memory_order_acquire);
        }, std::chrono::seconds(3)))
            << "concurrent borrow vs home post stalled at round=" << round
            << " b1_extra=" << b1_extra.load() << " l_task_done=" << l_task_done.load();
        EXPECT_TRUE(b1_extra.load(std::memory_order_acquire))
            << "b1_extra stranded at round=" << round;
        EXPECT_TRUE(l_task_done.load(std::memory_order_acquire))
            << "lender task stranded at round=" << round;
    }

    fast_task::scheduler::shut_down();
}

TEST(PoolOptionsAndOps, LazyGlobalDynamicScheduleUntilWithJoinedHostSpawnsWorker) {
    fast_task::scheduler::shut_down();

    fast_task::scheduler::worker_pool_options gopts;
    gopts.fixed_workers = false;
    gopts.initial_workers = 2;
    gopts.min_workers = 1;
    gopts.max_workers = 4;
    gopts.start_with_worker_per_core = false;
    fast_task::scheduler::worker_pool::configure_global(gopts);

    auto& gpool = fast_task::scheduler::worker_pool::global();
    fast_task::scheduler::worker_context host_ctx;
    gpool.join_pool(host_ctx);
    ASSERT_EQ(gpool.stats().live_threads, 1u);
    ASSERT_EQ(gpool.stats().target_workers, 0u);
    ASSERT_EQ(gpool.stats().active_workers, 0u);

    std::atomic<bool> ran{false};
    gpool.schedule_until(
        fast_task::task::create([&ran] {
            ran.store(true, std::memory_order_release);
        }),
        fast_task::clock::now() + std::chrono::milliseconds(20)
    );

    EXPECT_TRUE(eventually([&ran] { return ran.load(std::memory_order_acquire); }, std::chrono::seconds(2)))
        << "dynamic global().schedule_until() with joined host_ctx failed to spawn worker";
    EXPECT_GE(gpool.stats().target_workers, 1u);
    wait_active(gpool, 1);

    gpool.leave_pool(host_ctx);
    fast_task::scheduler::shut_down();
}

TEST(PoolOptionsAndOps, ExplicitGlobalZeroInitialMinOneSameThreadPostSpawnsWorker) {
    fast_task::scheduler::shut_down();

    fast_task::scheduler::worker_pool_options gopts;
    gopts.fixed_workers = false;
    gopts.initial_workers = 0;
    gopts.min_workers = 1;
    gopts.max_workers = 4;
    gopts.start_with_worker_per_core = false;

    // 1. Same-thread post() with joined host_ctx (no host polling)
    {
        fast_task::scheduler::worker_pool::configure_global(gopts);
        auto& gpool = fast_task::scheduler::worker_pool::global();
        fast_task::scheduler::worker_context host_ctx;
        gpool.join_pool(host_ctx);
        ASSERT_EQ(gpool.stats().live_threads, 1u);
        ASSERT_EQ(gpool.stats().target_workers, 0u);
        ASSERT_EQ(gpool.stats().active_workers, 0u);

        std::atomic<bool> ran{false};
        gpool.post(fast_task::task::create([&ran] {
            ran.store(true, std::memory_order_release);
        }));

        EXPECT_TRUE(eventually([&ran] { return ran.load(std::memory_order_acquire); }, std::chrono::seconds(2)))
            << "explicit global(initial=0, min=1) same-thread post() with joined host_ctx failed to spawn worker";
        EXPECT_GE(gpool.stats().target_workers, 1u);
        wait_active(gpool, 1);

        gpool.leave_pool(host_ctx);
        fast_task::scheduler::shut_down();
    }

    // 2. Same-thread schedule_until() with joined host_ctx (no host polling)
    {
        fast_task::scheduler::worker_pool::configure_global(gopts);
        auto& gpool = fast_task::scheduler::worker_pool::global();
        fast_task::scheduler::worker_context host_ctx;
        gpool.join_pool(host_ctx);
        ASSERT_EQ(gpool.stats().live_threads, 1u);
        ASSERT_EQ(gpool.stats().target_workers, 0u);
        ASSERT_EQ(gpool.stats().active_workers, 0u);

        std::atomic<bool> ran{false};
        gpool.schedule_until(
            fast_task::task::create([&ran] {
                ran.store(true, std::memory_order_release);
            }),
            fast_task::clock::now() + std::chrono::milliseconds(20)
        );

        EXPECT_TRUE(eventually([&ran] { return ran.load(std::memory_order_acquire); }, std::chrono::seconds(2)))
            << "explicit global(initial=0, min=1) schedule_until() with joined host_ctx failed to spawn worker";
        EXPECT_GE(gpool.stats().target_workers, 1u);
        wait_active(gpool, 1);

        gpool.leave_pool(host_ctx);
        fast_task::scheduler::shut_down();
    }
}
