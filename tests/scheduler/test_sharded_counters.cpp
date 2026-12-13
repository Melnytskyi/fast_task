// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <atomic>
#include <chrono>
#include <stdexcept>
#include <thread>
#include <vector>

#include <fast_task.hpp>
#include <helpers.hpp>

namespace {
    using fast_task::scheduler::idle_policy;
    using fast_task::scheduler::queue_policy;
    using fast_task::scheduler::worker_balancer;
    using fast_task::scheduler::worker_context;
    using fast_task::scheduler::worker_pool;
    using fast_task::scheduler::worker_pool_options;

    worker_pool_options make_opts(
        uint16_t initial,
        uint16_t min_w,
        uint16_t max_w,
        bool enable_counters,
        queue_policy q = queue_policy::work_stealing_lifo,
        idle_policy i = idle_policy::wait,
        bool fixed = false
    ) {
        worker_pool_options o;
        o.initial_workers = initial;
        o.min_workers = min_w;
        o.max_workers = max_w;
        o.start_with_worker_per_core = false;
        o.enable_counters = enable_counters;
        o.queue = q;
        o.idle = i;
        o.fixed_workers = fixed;
        return o;
    }

    template <class Pred>
    bool eventually(Pred&& pred, std::chrono::milliseconds limit = std::chrono::seconds(5)) {
        const auto deadline = fast_task::clock::now() + limit;
        if (pred())
            return true;
        for (int spin = 0; spin < 64 && fast_task::clock::now() < deadline; ++spin) {
            std::this_thread::yield();
            if (pred())
                return true;
        }
        auto backoff = std::chrono::microseconds(50);
        while (fast_task::clock::now() < deadline) {
            std::this_thread::sleep_for(backoff);
            if (pred())
                return true;
            if (backoff < std::chrono::microseconds(1000)) {
                const auto doubled = backoff * 2;
                backoff = doubled < std::chrono::microseconds(1000)
                              ? doubled
                              : std::chrono::microseconds(1000);
            }
        }
        return pred();
    }

    struct max_running_guard {
        size_t prev;
        explicit max_running_guard(size_t val)
            : prev(fast_task::task::max_running_tasks.exchange(val, std::memory_order_acq_rel)) {}
        ~max_running_guard() {
            fast_task::task::max_running_tasks.store(prev, std::memory_order_release);
        }
        max_running_guard(const max_running_guard&) = delete;
        max_running_guard& operator=(const max_running_guard&) = delete;
    };
} // namespace

TEST(ShardedCounters, MultiWorkerAndExternalProducerAccuracy) {
    for (auto q : {queue_policy::work_stealing_lifo, queue_policy::priority_fifo}) {
        for (bool fixed : {false, true}) {
            auto opts = make_opts(3, fixed ? 3 : 1, 3, true, q, idle_policy::wait, fixed);
            opts.inherit_pool_on_spawn = true;
            auto pool = worker_pool::create(opts);
            ASSERT_TRUE(eventually([&pool] { return pool.stats().active_workers >= 3u; }));

            constexpr int kProducers = 4;
            constexpr int kPerProducer = 120;
            constexpr int kChildrenPerParent = 2;
            std::atomic<int> executed{0};

            std::vector<std::thread> producers;
            producers.reserve(kProducers);
            for (int p = 0; p < kProducers; ++p) {
                producers.emplace_back([&pool, &executed] {
                    for (int i = 0; i < kPerProducer; ++i) {
                        pool.post(fast_task::task::create([&executed] {
                            executed.fetch_add(1, std::memory_order_relaxed);
                            for (int c = 0; c < kChildrenPerParent; ++c) {
                                fast_task::scheduler::start(fast_task::task::create([&executed] {
                                    executed.fetch_add(1, std::memory_order_relaxed);
                                }));
                            }
                            fast_task::this_task::yield();
                        }));
                    }
                });
            }
            for (auto& th : producers)
                th.join();

            ASSERT_TRUE(pool.wait_idle(fast_task::clock::now() + std::chrono::seconds(10)));
            const int expected = kProducers * kPerProducer * (1 + kChildrenPerParent);
            EXPECT_EQ(executed.load(std::memory_order_acquire), expected);

            const auto st = pool.stats();
            EXPECT_TRUE(st.counters_enabled);
            EXPECT_EQ(st.executing_tasks, 0u);
            EXPECT_EQ(st.in_run_tasks, 0u);
            EXPECT_EQ(st.completed_tasks, static_cast<uint64_t>(expected));
        }
    }
    fast_task::scheduler::shut_down();
}

TEST(ShardedCounters, WorkerLeaveFoldsCountersAndReusesSlots) {
    for (auto q : {queue_policy::work_stealing_lifo, queue_policy::priority_fifo}) {
        auto pool = worker_pool::create(make_opts(1, 1, 6, true, q, idle_policy::wait, false));
        ASSERT_TRUE(eventually([&pool] { return pool.stats().active_workers == 1u; }));

        uint64_t total_expected = 0;
        for (int i = 0; i < 40; ++i)
            pool.post(fast_task::task::create([] {}));
        total_expected += 40;
        ASSERT_TRUE(pool.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));

        pool.add_workers(3);
        ASSERT_TRUE(eventually([&pool] { return pool.stats().active_workers == 4u; }));
        for (int i = 0; i < 80; ++i)
            pool.post(fast_task::task::create([] { fast_task::this_task::yield(); }));
        total_expected += 80;
        ASSERT_TRUE(pool.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));

        pool.remove_workers(3);
        ASSERT_TRUE(eventually([&pool] { return pool.stats().active_workers == 1u; }));

        // Reuse slots after retirement.
        pool.add_workers(2);
        ASSERT_TRUE(eventually([&pool] { return pool.stats().active_workers == 3u; }));
        for (int i = 0; i < 60; ++i)
            pool.post(fast_task::task::create([] {}));
        total_expected += 60;
        ASSERT_TRUE(pool.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));

        // Foreign host worker_context joins, drains, and folds on leave.
        {
            worker_context ctx;
            pool.join_pool(ctx);
            for (int i = 0; i < 20; ++i)
                pool.post(fast_task::task::create([] {}));
            total_expected += 20;
            while (pool.stats().completed_tasks < total_expected)
                ctx.poll_drained();
            pool.leave_pool(ctx);
        }

        ASSERT_TRUE(pool.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
        const auto st = pool.stats();
        EXPECT_EQ(st.executing_tasks, 0u);
        EXPECT_EQ(st.in_run_tasks, 0u);
        EXPECT_EQ(st.completed_tasks, total_expected);
    }
    fast_task::scheduler::shut_down();
}

TEST(ShardedCounters, LinearizableZeroDetectionNoFalseZeros) {
    auto pool = worker_pool::create(make_opts(3, 3, 3, true, queue_policy::work_stealing_lifo, idle_policy::wait, true));
    ASSERT_TRUE(eventually([&pool] { return pool.stats().active_workers == 3u; }));

    fast_task::manual_reset_event gate;
    std::atomic<bool> sentinel_entered{false};
    auto sentinel = fast_task::task::create([&] {
        sentinel_entered.store(true, std::memory_order_release);
        gate.wait();
    });
    pool.post(sentinel);
    ASSERT_TRUE(eventually([&] { return sentinel_entered.load(std::memory_order_acquire); }));

    // Sentinel is blocked: executing >= 1, in_run == 0, wait_idle must fail.
    EXPECT_TRUE(eventually([&] {
        const auto st = pool.stats();
        return st.executing_tasks == 1u && st.in_run_tasks == 0u;
    }));
    EXPECT_FALSE(pool.wait_idle(fast_task::clock::now() + std::chrono::milliseconds(15)));

    // Run overlapping churn on remaining workers while observing executing_tasks >= 1.
    std::atomic<bool> stop_churn{false};
    std::thread churn([&] {
        while (!stop_churn.load(std::memory_order_relaxed)) {
            pool.post(fast_task::task::create([] {}));
            std::this_thread::yield();
        }
    });
    for (int i = 0; i < 200; ++i) {
        EXPECT_GE(pool.stats().executing_tasks, 1u);
    }
    stop_churn.store(true, std::memory_order_relaxed);
    churn.join();

    gate.set();
    sentinel.await_task();
    ASSERT_TRUE(pool.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
    EXPECT_EQ(pool.stats().executing_tasks, 0u);
    EXPECT_EQ(pool.stats().in_run_tasks, 0u);
    fast_task::scheduler::shut_down();
}

TEST(ShardedCounters, CrossPoolSwitchToAndSetPoolInRunBalance) {
    auto a_ws = worker_pool::create(make_opts(2, 2, 2, true, queue_policy::work_stealing_lifo, idle_policy::wait, true));
    auto b_pf = worker_pool::create(make_opts(2, 2, 2, true, queue_policy::priority_fifo, idle_policy::wait, true));
    auto c_dis = worker_pool::create(make_opts(2, 2, 2, false, queue_policy::work_stealing_lifo, idle_policy::wait, true));

    constexpr int kN = 30;
    fast_task::latch done(kN * 2);
    for (int i = 0; i < kN; ++i) {
        a_ws.post(fast_task::task::create([&] {
            fast_task::this_task::switch_to(b_pf);
            EXPECT_EQ(&fast_task::this_task::current_pool(), &b_pf);
            fast_task::this_task::set_pool(c_dis);
            fast_task::this_task::yield();
            EXPECT_EQ(&fast_task::this_task::current_pool(), &c_dis);
            done.count_down();
        }));
        c_dis.post(fast_task::task::create([&] {
            fast_task::this_task::switch_to(a_ws);
            EXPECT_EQ(&fast_task::this_task::current_pool(), &a_ws);
            done.count_down();
        }));
    }

    ASSERT_TRUE(done.wait_for(std::chrono::seconds(5)));
    ASSERT_TRUE(a_ws.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
    ASSERT_TRUE(b_pf.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
    ASSERT_TRUE(c_dis.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));

    EXPECT_EQ(a_ws.stats().executing_tasks, 0u);
    EXPECT_EQ(a_ws.stats().in_run_tasks, 0u);
    EXPECT_EQ(a_ws.stats().completed_tasks, static_cast<uint64_t>(kN));
    EXPECT_EQ(b_pf.stats().executing_tasks, 0u);
    EXPECT_EQ(b_pf.stats().in_run_tasks, 0u);
    EXPECT_EQ(b_pf.stats().completed_tasks, 0u);
    EXPECT_EQ(c_dis.stats().executing_tasks, 0u);
    EXPECT_EQ(c_dis.stats().in_run_tasks, 0u);
    EXPECT_EQ(c_dis.stats().completed_tasks, 0u);

    fast_task::scheduler::shut_down();
}

TEST(ShardedCounters, GlobalPriorityFifoRegistryReuseAndAwaitEndTasks) {
    fast_task::scheduler::shut_down();
    auto gopts = make_opts(2, 2, 2, true, queue_policy::priority_fifo, idle_policy::wait, true);
    worker_pool::configure_global(gopts);

    std::atomic<int> done{0};
    for (int i = 0; i < 32; ++i)
        fast_task::scheduler::start(fast_task::task::create([&] { done.fetch_add(1, std::memory_order_relaxed); }));

    fast_task::scheduler::await_no_tasks();
    EXPECT_EQ(done.load(), 32);

    std::atomic<bool> inner_waited{false};
    auto parent = fast_task::task::create([&] {
        for (int i = 0; i < 8; ++i)
            fast_task::scheduler::start(fast_task::task::create([&] { done.fetch_add(1, std::memory_order_relaxed); }));
        fast_task::scheduler::await_end_tasks();
        inner_waited.store(true, std::memory_order_release);
    });
    fast_task::scheduler::start(parent);
    parent.await_task();
    EXPECT_TRUE(inner_waited.load());
    EXPECT_EQ(done.load(), 40);

    fast_task::scheduler::await_no_tasks();
    const auto gst = worker_pool::global().stats();
    EXPECT_EQ(gst.executing_tasks, 0u);
    EXPECT_EQ(gst.in_run_tasks, 0u);
    EXPECT_EQ(gst.completed_tasks, 41u);
    fast_task::scheduler::shut_down();
}

TEST(ShardedCounters, RetargetVsCompletionNoCounterLeakOrHang) {
    auto poolA = worker_pool::create(make_opts(1, 1, 1, true, queue_policy::work_stealing_lifo, idle_policy::busy_spin, true));
    auto poolB = worker_pool::create(make_opts(1, 1, 1, true, queue_policy::work_stealing_lifo, idle_policy::wait, true));
    ASSERT_TRUE(eventually([&poolA] { return poolA.stats().active_workers == 1u; }));
    ASSERT_TRUE(eventually([&poolB] { return poolB.stats().active_workers == 1u; }));

    constexpr int kIters = 4000;
    for (int i = 0; i < kIters; ++i) {
        auto tp = fast_task::task::create([] {});
        poolA.post(tp);
        while (!tp.is_ended())
            std::this_thread::yield();
        poolB.bind(tp);
    }

    ASSERT_TRUE(poolA.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
    ASSERT_TRUE(poolB.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
    const auto stA = poolA.stats();
    const auto stB = poolB.stats();
    EXPECT_EQ(stA.executing_tasks, 0u);
    EXPECT_EQ(stA.in_run_tasks, 0u);
    EXPECT_EQ(stB.executing_tasks, 0u);
    EXPECT_EQ(stB.in_run_tasks, 0u);
    EXPECT_EQ(stA.completed_tasks + stB.completed_tasks, static_cast<uint64_t>(kIters));
    fast_task::scheduler::shut_down();
}

TEST(ShardedCounters, DisabledCountersStatsReportZerosAndRejectHillClimb) {
    auto bad_opts = make_opts(1, 1, 2, false);
    bad_opts.balancer = worker_balancer::hill_climb;
    EXPECT_THROW((void)worker_pool::create(bad_opts), std::invalid_argument);

    for (auto q : {queue_policy::work_stealing_lifo, queue_policy::priority_fifo}) {
        for (bool fixed : {false, true}) {
            auto pool = worker_pool::create(make_opts(2, fixed ? 2 : 1, 2, false, q, idle_policy::wait, fixed));
            ASSERT_TRUE(eventually([&pool] { return pool.stats().active_workers == 2u; }));

            const auto before = pool.stats();
            EXPECT_FALSE(before.counters_enabled);
            EXPECT_EQ(before.executing_tasks, 0u);
            EXPECT_EQ(before.in_run_tasks, 0u);
            EXPECT_EQ(before.completed_tasks, 0u);

            fast_task::manual_reset_event gate;
            std::atomic<bool> entered{false};
            pool.post(fast_task::task::create([&] {
                entered.store(true, std::memory_order_release);
                gate.wait();
            }));
            ASSERT_TRUE(eventually([&] { return entered.load(std::memory_order_acquire); }));

            const auto during = pool.stats();
            EXPECT_FALSE(during.counters_enabled);
            EXPECT_EQ(during.executing_tasks, 0u);
            EXPECT_EQ(during.in_run_tasks, 0u);
            EXPECT_EQ(during.completed_tasks, 0u);

            gate.set();
            ASSERT_TRUE(pool.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
            const auto after = pool.stats();
            EXPECT_FALSE(after.counters_enabled);
            EXPECT_EQ(after.executing_tasks, 0u);
            EXPECT_EQ(after.in_run_tasks, 0u);
            EXPECT_EQ(after.completed_tasks, 0u);
        }
    }
    fast_task::scheduler::shut_down();
}

TEST(ShardedCounters, DisabledCountersQuiescenceAndBurstBusy) {
    for (auto q : {queue_policy::work_stealing_lifo, queue_policy::priority_fifo}) {
        for (auto idle : {idle_policy::wait, idle_policy::busy_spin}) {
            auto pool = worker_pool::create(make_opts(1, 1, 1, false, q, idle, true));
            ASSERT_TRUE(eventually([&pool] { return pool.stats().active_workers == 1u; }));

            std::atomic<bool> entered{false};
            std::atomic<bool> release{false};
            auto cpu_task = fast_task::task::create([&] {
                entered.store(true, std::memory_order_release);
                while (!release.load(std::memory_order_acquire))
                    std::this_thread::yield();
            });
            pool.post(cpu_task);
            ASSERT_TRUE(eventually([&] { return entered.load(std::memory_order_acquire); }));

            // Active burst keeps busy == 1, so wait_idle must time out.
            EXPECT_FALSE(pool.wait_idle(fast_task::clock::now() + std::chrono::milliseconds(15)));

            release.store(true, std::memory_order_release);
            EXPECT_TRUE(pool.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
            cpu_task.await_task();
        }
    }

    // Host worker_context on a disabled pool + global timer await_no_tasks.
    {
        auto host_pool = worker_pool::create(make_opts(0, 0, 1, false, queue_policy::work_stealing_lifo, idle_policy::wait, false));
        worker_context ctx;
        host_pool.join_pool(ctx);
        std::atomic<int> host_done{0};
        for (int i = 0; i < 16; ++i)
            host_pool.post(fast_task::task::create([&] { host_done.fetch_add(1, std::memory_order_relaxed); }));
        ctx.poll_drained();
        EXPECT_EQ(host_done.load(), 16);
        host_pool.leave_pool(ctx);
        EXPECT_TRUE(host_pool.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
    }

    fast_task::scheduler::shut_down();
    auto gopts = make_opts(2, 2, 2, false, queue_policy::priority_fifo, idle_policy::wait, true);
    worker_pool::configure_global(gopts);
    std::atomic<int> timed_done{0};
    auto timed = fast_task::task::create([&] { timed_done.fetch_add(1, std::memory_order_relaxed); });
    fast_task::scheduler::schedule(timed, std::chrono::milliseconds(10));
    fast_task::scheduler::await_no_tasks();
    EXPECT_EQ(timed_done.load(), 1);
    fast_task::scheduler::shut_down();
}

TEST(ShardedCounters, DisabledCountersDormantBorrowUsesBusyCount) {
    auto lender_opts = make_opts(3, 1, 3, false);
    lender_opts.allow_dormant_sharing = true;
    auto lender = worker_pool::create(lender_opts);
    ASSERT_TRUE(eventually([&lender] { return lender.stats().active_workers == 3u; }));
    lender.remove_workers(2);
    ASSERT_TRUE(eventually([&lender] { return lender.stats().dormant_workers >= 2u; }));

    auto borrower_opts = make_opts(1, 1, 3, false);
    auto borrower = worker_pool::create(borrower_opts);
    ASSERT_TRUE(eventually([&borrower] { return borrower.stats().active_workers == 1u; }));

    std::atomic<bool> release_busy{false};
    std::mutex busy_mtx;
    std::condition_variable busy_cv;
    bool in_busy = false;
    borrower.post(fast_task::task::create([&] {
        {
            std::lock_guard<std::mutex> lk(busy_mtx);
            in_busy = true;
        }
        busy_cv.notify_one();
        while (!release_busy.load(std::memory_order_acquire))
            std::this_thread::yield();
    }));
    {
        std::unique_lock<std::mutex> lk(busy_mtx);
        ASSERT_TRUE(busy_cv.wait_for(lk, std::chrono::seconds(5), [&] { return in_busy; }));
    }

    std::atomic<int> extra_done{0};
    std::vector<fast_task::task> extra_tasks;
    extra_tasks.reserve(8);
    for (int i = 0; i < 8; ++i) {
        auto t = fast_task::task::create([&] { extra_done.fetch_add(1, std::memory_order_relaxed); });
        borrower.post(t);
        extra_tasks.push_back(std::move(t));
    }

    // A borrowed dormant worker must complete the extra tasks even while borrower's own worker is CPU-busy.
    for (auto& t : extra_tasks)
        EXPECT_TRUE(t.await_task_for(std::chrono::seconds(10)));
    EXPECT_EQ(extra_done.load(std::memory_order_acquire), 8);

    release_busy.store(true, std::memory_order_release);
    EXPECT_TRUE(borrower.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
    EXPECT_TRUE(lender.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
    fast_task::scheduler::shut_down();
}

TEST(ShardedCounters, DisabledCountersMaxRunningTasksBypass) {
    fast_task::scheduler::shut_down();
    worker_pool::configure_global(make_opts(2, 2, 2, false, queue_policy::work_stealing_lifo, idle_policy::wait, true));

    max_running_guard limit(1);
    std::atomic<int> done{0};
    std::vector<fast_task::task> tasks;
    for (int i = 0; i < 8; ++i) {
        auto t = fast_task::task::create([&] {
            fast_task::this_task::sleep_for(std::chrono::milliseconds(5));
            done.fetch_add(1, std::memory_order_relaxed);
        });
        tasks.push_back(t);
        fast_task::scheduler::start(t);
    }
    for (auto& t : tasks)
        t.await_task();
    fast_task::scheduler::await_no_tasks();
    EXPECT_EQ(done.load(), 8);
    fast_task::scheduler::shut_down();
}

namespace {
    void verify_cross_pool_handoff_quiescence(bool enable_counters) {
        fast_task::scheduler::shut_down();
        worker_pool::configure_global(make_opts(1, 1, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true));
        auto pool0 = worker_pool::create(make_opts(1, 1, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true));
        ASSERT_TRUE(eventually([&pool0] { return pool0.stats().active_workers == 1u; }));

        constexpr int kRounds = 150;
        std::atomic<int> pool0_done{0};
        for (int r = 0; r < kRounds; ++r) {
            fast_task::scheduler::start(fast_task::task::create([&pool0, &pool0_done] {
                pool0.post(fast_task::task::create([&pool0_done] {
                    std::this_thread::yield();
                    pool0_done.fetch_add(1, std::memory_order_release);
                }));
            }));
            fast_task::scheduler::await_no_tasks();
            ASSERT_EQ(pool0_done.load(std::memory_order_acquire), r + 1);
        }

        std::atomic<int> end_done{0};
        for (int r = 0; r < kRounds; ++r) {
            std::atomic<int> observed_after_wait{0};
            auto parent = fast_task::task::create([&pool0, &end_done, &observed_after_wait] {
                pool0.post(fast_task::task::create([&end_done] {
                    std::this_thread::yield();
                    end_done.fetch_add(1, std::memory_order_release);
                }));
                fast_task::scheduler::await_end_tasks();
                observed_after_wait.store(end_done.load(std::memory_order_acquire), std::memory_order_release);
            });
            fast_task::scheduler::start(parent);
            parent.await_task();
            ASSERT_EQ(observed_after_wait.load(std::memory_order_acquire), r + 1);
        }
        fast_task::scheduler::await_no_tasks();
        fast_task::scheduler::shut_down();
    }
} // namespace

TEST(ShardedCounters, CrossPoolHandoffAwaitNoTasksAndAwaitEndTasks) {
    verify_cross_pool_handoff_quiescence(true);
    verify_cross_pool_handoff_quiescence(false);

    // Multi-worker self_pool task-context await_end_tasks with counters disabled.
    fast_task::scheduler::shut_down();
    auto pool = worker_pool::create(make_opts(3, 3, 3, false, queue_policy::work_stealing_lifo, idle_policy::wait, true));
    ASSERT_TRUE(eventually([&pool] { return pool.stats().active_workers == 3u; }));

    for (int r = 0; r < 60; ++r) {
        std::atomic<int> siblings_done{0};
        std::atomic<int> observed{0};
        auto parent = fast_task::task::create([&pool, &siblings_done, &observed] {
            for (int c = 0; c < 6; ++c) {
                pool.post(fast_task::task::create([&siblings_done] {
                    std::this_thread::yield();
                    siblings_done.fetch_add(1, std::memory_order_release);
                }));
            }
            fast_task::scheduler::await_end_tasks();
            observed.store(siblings_done.load(std::memory_order_acquire), std::memory_order_release);
        });
        pool.post(parent);
        parent.await_task();
        ASSERT_EQ(observed.load(std::memory_order_acquire), 6);
    }
    ASSERT_TRUE(pool.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
    fast_task::scheduler::shut_down();
}

TEST(ShardedCounters, WorkerLeaveWithLocalTasksNoFalseQuiescence) {
    fast_task::scheduler::shut_down();
    auto pool = worker_pool::create(make_opts(1, 1, 2, false, queue_policy::work_stealing_lifo, idle_policy::wait, false));
    ASSERT_TRUE(eventually([&pool] { return pool.stats().active_workers == 1u; }));

    constexpr int kRounds = 80;
    std::atomic<int> total_done{0};
    int expected_total = 0;

    for (int r = 0; r < kRounds; ++r) {
        worker_context ctx;
        pool.join_pool(ctx);
        for (int i = 0; i < 8; ++i) {
            pool.post(fast_task::task::create([&total_done] {
                total_done.fetch_add(1, std::memory_order_release);
            }));
        }
        expected_total += 8;

        // Race leave_pool() (requeuing local_tasks) against wait_idle() / await_no_tasks().
        std::thread waiter([&pool, &total_done, expected_total, r] {
            if ((r & 1) == 0)
                ASSERT_TRUE(pool.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
            else
                fast_task::scheduler::await_no_tasks();
            EXPECT_EQ(total_done.load(std::memory_order_acquire), expected_total);
        });
        pool.leave_pool(ctx);
        waiter.join();
        ASSERT_EQ(total_done.load(std::memory_order_acquire), expected_total);
    }

    fast_task::scheduler::shut_down();
}

TEST(ShardedCounters, SingleFixedWorkStealingPollPartialLocalTasksVisibility) {
    fast_task::scheduler::shut_down();
    auto pool = worker_pool::create(make_opts(0, 0, 1, false, queue_policy::work_stealing_lifo, idle_policy::wait, true));
    worker_context ctx;
    pool.join_pool(ctx);

    std::atomic<bool> child_ran{false};
    pool.post(fast_task::task::create([&pool, &child_ran] {
        pool.post(fast_task::task::create([&child_ran] {
            child_ran.store(true, std::memory_order_release);
        }));
    }));

    const size_t ran = ctx.poll(1);
    EXPECT_EQ(ran, 1u);
    EXPECT_FALSE(child_ran.load(std::memory_order_acquire));
    EXPECT_FALSE(pool.wait_idle(fast_task::clock::now() + std::chrono::milliseconds(10)));
    EXPECT_FALSE(child_ran.load(std::memory_order_acquire));

    ctx.poll_drained();
    EXPECT_TRUE(child_ran.load(std::memory_order_acquire));
    EXPECT_TRUE(pool.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));

    pool.leave_pool(ctx);
    fast_task::scheduler::shut_down();
}

namespace {
    void verify_await_end_tasks_livelock_and_timer(bool enable_counters) {
        fast_task::scheduler::shut_down();
        {
            auto poolA = worker_pool::create(make_opts(1, 1, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true));
            auto poolB = worker_pool::create(make_opts(1, 1, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true));
            ASSERT_TRUE(eventually([&poolA] { return poolA.stats().active_workers == 1u; }));
            ASSERT_TRUE(eventually([&poolB] { return poolB.stats().active_workers == 1u; }));

            std::atomic<bool> a_entered{false};
            std::atomic<bool> release{false};
            auto ta = fast_task::task::create([&] {
                a_entered.store(true, std::memory_order_release);
                while (!release.load(std::memory_order_acquire))
                    std::this_thread::yield();
            });
            poolA.post(ta);
            ASSERT_TRUE(eventually([&] { return a_entered.load(std::memory_order_acquire); }));

            std::atomic<bool> obs_done{false};
            auto obs = fast_task::task::create([&] {
                fast_task::scheduler::await_end_tasks();
                obs_done.store(true, std::memory_order_release);
            });
            poolB.post(obs);

            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            EXPECT_FALSE(obs_done.load(std::memory_order_acquire));

            release.store(true, std::memory_order_release);
            ASSERT_TRUE(ta.await_task_for(std::chrono::seconds(5)));
            ASSERT_TRUE(obs.await_task_for(std::chrono::seconds(5)));
            EXPECT_TRUE(obs_done.load(std::memory_order_acquire));
            EXPECT_LE(obs.get_counter_context_switch(), 10u);
        }

        fast_task::scheduler::shut_down();
        worker_pool::configure_global(make_opts(1, 1, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true));
        auto p_main = worker_pool::create(make_opts(2, 2, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true));
        auto p_dis = worker_pool::create(make_opts(2, 2, 2, false, queue_policy::work_stealing_lifo, idle_policy::wait, true));
        auto p_obs = worker_pool::create(make_opts(1, 1, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true));
        ASSERT_TRUE(eventually([&p_main] { return p_main.stats().active_workers == 2u; }));
        ASSERT_TRUE(eventually([&p_dis] { return p_dis.stats().active_workers == 2u; }));
        ASSERT_TRUE(eventually([&p_obs] { return p_obs.stats().active_workers == 1u; }));

        constexpr int kRounds = 40;
        for (int r = 0; r < kRounds; ++r) {
            std::atomic<int> workers_done{0};
            std::atomic<int> observed{0};
            std::vector<fast_task::task> tasks;
            tasks.reserve(4);
            for (int i = 0; i < 4; ++i) {
                auto t = fast_task::task::create([&p_dis, &p_main, &workers_done] {
                    fast_task::this_task::switch_to(p_dis);
                    fast_task::this_task::sleep_for(std::chrono::microseconds(200));
                    fast_task::this_task::switch_to(p_main);
                    workers_done.fetch_add(1, std::memory_order_release);
                });
                tasks.push_back(t);
                p_main.post(t);
            }

            auto obs = fast_task::task::create([&workers_done, &observed] {
                fast_task::scheduler::await_end_tasks();
                observed.store(workers_done.load(std::memory_order_acquire), std::memory_order_release);
            });
            p_obs.post(obs);

            ASSERT_TRUE(obs.await_task_for(std::chrono::seconds(5)));
            for (auto& t : tasks)
                ASSERT_TRUE(t.await_task_for(std::chrono::seconds(5)));
            EXPECT_EQ(observed.load(std::memory_order_acquire), 4);
            fast_task::scheduler::await_no_tasks();
        }
        fast_task::scheduler::shut_down();
    }
} // namespace

TEST(ShardedCounters, AwaitEndTasksNoSelfWakeupLivelockAndTimerProgress) {
    verify_await_end_tasks_livelock_and_timer(true);
    verify_await_end_tasks_livelock_and_timer(false);
}

TEST(ShardedCounters, IdleWorkerContextRetargetWakesWaitIdle) {
    fast_task::scheduler::shut_down();
    auto poolA = worker_pool::create(make_opts(1, 1, 1, true, queue_policy::work_stealing_lifo, idle_policy::wait, true));
    auto poolB = worker_pool::create(make_opts(1, 1, 1, true, queue_policy::work_stealing_lifo, idle_policy::wait, true));
    ASSERT_TRUE(eventually([&poolA] { return poolA.stats().active_workers == 1u; }));
    ASSERT_TRUE(eventually([&poolB] { return poolB.stats().active_workers == 1u; }));

    fast_task::manual_reset_event gate;
    std::atomic<bool> entered{false};
    auto t = fast_task::task::create([&] {
        entered.store(true, std::memory_order_release);
        gate.wait();
    });
    poolA.post(t);
    ASSERT_TRUE(eventually([&] {
        const auto st = poolA.stats();
        return entered.load(std::memory_order_acquire) && st.executing_tasks == 1u && st.in_run_tasks == 0u;
    }));

    worker_context ctx;
    poolA.join_pool(ctx);

    std::atomic<bool> waiting_started{false};
    std::atomic<bool> wait_ok{false};
    std::chrono::milliseconds elapsed{0};
    std::thread waiter([&] {
        waiting_started.store(true, std::memory_order_release);
        const auto t0 = fast_task::clock::now();
        wait_ok.store(poolA.wait_idle(t0 + std::chrono::seconds(5)), std::memory_order_release);
        elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(fast_task::clock::now() - t0);
    });

    ASSERT_TRUE(eventually([&] { return waiting_started.load(std::memory_order_acquire); }));
    std::this_thread::sleep_for(std::chrono::milliseconds(10));

    // Idle joined worker_context on poolA retargets t to poolB -> must wake poolA.wait_idle immediately.
    poolB.bind(t);

    waiter.join();
    EXPECT_TRUE(wait_ok.load(std::memory_order_acquire));
    EXPECT_LT(elapsed.count(), 1000);

    gate.set();
    ASSERT_TRUE(t.await_task_for(std::chrono::seconds(5)));
    poolA.leave_pool(ctx);
    ASSERT_TRUE(poolA.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
    ASSERT_TRUE(poolB.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
    fast_task::scheduler::shut_down();
}

TEST(ShardedCounters, AwaitNoTasksWaitsForActiveAwaitEndTasksInDisabledMode) {
    fast_task::scheduler::shut_down();
    worker_pool::configure_global(make_opts(1, 1, 1, false, queue_policy::work_stealing_lifo, idle_policy::wait, true));
    auto poolA = worker_pool::create(make_opts(1, 1, 1, false, queue_policy::work_stealing_lifo, idle_policy::wait, true));
    auto observer_pool = worker_pool::create(make_opts(1, 1, 1, false, queue_policy::work_stealing_lifo, idle_policy::wait, true));
    ASSERT_TRUE(eventually([&poolA] { return poolA.stats().active_workers == 1u; }));
    ASSERT_TRUE(eventually([&observer_pool] { return observer_pool.stats().active_workers == 1u; }));

    constexpr int kRounds = 25;
    for (int r = 0; r < kRounds; ++r) {
        std::atomic<bool> release{false};
        std::atomic<bool> a_entered{false};
        std::atomic<bool> a_done{false};
        std::atomic<bool> obs_entered{false};
        std::atomic<bool> obs_done{false};

        poolA.post(fast_task::task::create([&] {
            a_entered.store(true, std::memory_order_release);
            while (!release.load(std::memory_order_acquire))
                std::this_thread::yield();
            a_done.store(true, std::memory_order_release);
        }));
        ASSERT_TRUE(eventually([&] { return a_entered.load(std::memory_order_acquire); }));

        observer_pool.post(fast_task::task::create([&] {
            obs_entered.store(true, std::memory_order_release);
            fast_task::scheduler::await_end_tasks();
            obs_done.store(true, std::memory_order_release);
        }));
        ASSERT_TRUE(eventually([&] { return obs_entered.load(std::memory_order_acquire); }));

        std::thread releaser([&] {
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
            release.store(true, std::memory_order_release);
        });

        fast_task::scheduler::await_no_tasks();
        EXPECT_TRUE(a_done.load(std::memory_order_acquire));
        EXPECT_TRUE(obs_done.load(std::memory_order_acquire));
        releaser.join();
    }

    fast_task::scheduler::shut_down();
}

namespace {
    void verify_await_end_tasks_notify_cancel(bool enable_counters) {
        // 1. Single-worker cross-pool Probe15 pattern.
        {
            fast_task::scheduler::shut_down();
            auto poolA = worker_pool::create(make_opts(1, 1, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true));
            auto poolB = worker_pool::create(make_opts(1, 1, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true));
            ASSERT_TRUE(eventually([&poolA] { return poolA.stats().active_workers == 1u; }));
            ASSERT_TRUE(eventually([&poolB] { return poolB.stats().active_workers == 1u; }));

            constexpr int kRounds = 12;
            for (int r = 0; r < kRounds; ++r) {
                std::atomic<bool> a_entered{false};
                std::atomic<bool> release{false};
                auto ta = fast_task::task::create([&] {
                    a_entered.store(true, std::memory_order_release);
                    while (!release.load(std::memory_order_acquire))
                        std::this_thread::yield();
                });
                poolA.post(ta);
                ASSERT_TRUE(eventually([&] { return a_entered.load(std::memory_order_acquire); }));

                std::atomic<bool> obs_entered{false};
                std::atomic<bool> obs_done{false};
                auto obs = fast_task::task::create([&] {
                    obs_entered.store(true, std::memory_order_release);
                    fast_task::scheduler::await_end_tasks();
                    obs_done.store(true, std::memory_order_release);
                });
                poolB.post(obs);
                ASSERT_TRUE(eventually([&] { return obs_entered.load(std::memory_order_acquire); }));

                if ((r & 1) != 0)
                    std::this_thread::sleep_for(std::chrono::milliseconds(2));
                obs.notify_cancel();
                if ((r & 1) != 0)
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));

                release.store(true, std::memory_order_release);
                ASSERT_TRUE(ta.await_task_for(std::chrono::seconds(5)));
                ASSERT_TRUE(obs.await_task_for(std::chrono::seconds(5)));
                EXPECT_TRUE(obs.is_cancellation_requested());
                EXPECT_TRUE(obs_done.load(std::memory_order_acquire));
                fast_task::scheduler::await_no_tasks();
            }
            fast_task::scheduler::shut_down();
        }

        // 2. Multi-worker Probe9B pattern across work_stealing_lifo and priority_fifo.
        for (auto q : {queue_policy::work_stealing_lifo, queue_policy::priority_fifo}) {
            fast_task::scheduler::shut_down();
            auto poolA = worker_pool::create(make_opts(2, 2, 2, enable_counters, q, idle_policy::wait, true));
            auto poolB = worker_pool::create(make_opts(2, 2, 2, enable_counters, q, idle_policy::wait, true));
            ASSERT_TRUE(eventually([&poolA] { return poolA.stats().active_workers == 2u; }));
            ASSERT_TRUE(eventually([&poolB] { return poolB.stats().active_workers == 2u; }));

            constexpr int kRounds = 10;
            for (int r = 0; r < kRounds; ++r) {
                std::atomic<int> entered_count{0};
                std::atomic<bool> release{false};
                std::vector<fast_task::task> spinners;
                spinners.reserve(2);
                for (int i = 0; i < 2; ++i) {
                    auto t = fast_task::task::create([&] {
                        entered_count.fetch_add(1, std::memory_order_release);
                        while (!release.load(std::memory_order_acquire))
                            std::this_thread::yield();
                    });
                    spinners.push_back(t);
                    poolA.post(t);
                }
                for (int i = 0; i < 4; ++i)
                    poolA.post(fast_task::task::create([] { std::this_thread::yield(); }));
                ASSERT_TRUE(eventually([&] { return entered_count.load(std::memory_order_acquire) == 2; }));

                std::atomic<bool> obs_entered{false};
                std::atomic<bool> obs_done{false};
                auto obs = fast_task::task::create([&] {
                    obs_entered.store(true, std::memory_order_release);
                    fast_task::scheduler::await_end_tasks();
                    obs_done.store(true, std::memory_order_release);
                });
                poolB.post(obs);
                ASSERT_TRUE(eventually([&] { return obs_entered.load(std::memory_order_acquire); }));

                std::this_thread::sleep_for(std::chrono::milliseconds(1));
                obs.notify_cancel();
                std::this_thread::sleep_for(std::chrono::milliseconds(1));

                release.store(true, std::memory_order_release);
                for (auto& t : spinners)
                    ASSERT_TRUE(t.await_task_for(std::chrono::seconds(5)));
                ASSERT_TRUE(obs.await_task_for(std::chrono::seconds(5)));
                EXPECT_TRUE(obs.is_cancellation_requested());
                EXPECT_TRUE(obs_done.load(std::memory_order_acquire));
                fast_task::scheduler::await_no_tasks();
            }
            fast_task::scheduler::shut_down();
        }
    }

    fast_task::task_coro<int> coro_await_task(fast_task::task target, std::atomic<bool>& entered) {
        entered.store(true, std::memory_order_release);
        co_await target;
        co_return 1;
    }

    fast_task::task_coro<int> coro_cv_async_wait(
        fast_task::mutex& mut,
        fast_task::condition_variable& cv,
        std::atomic<bool>& ready,
        std::atomic<bool>& entered
    ) {
        co_await mut.async_lock();
        std::unique_lock<fast_task::mutex> lk(mut, std::adopt_lock);
        entered.store(true, std::memory_order_release);
        while (!ready.load(std::memory_order_acquire))
            co_await cv.async_wait(lk);
        co_return 1;
    }

    fast_task::task_coro<int> coro_mutex_async_lock(fast_task::mutex& mut, std::atomic<bool>& entered) {
        entered.store(true, std::memory_order_release);
        co_await mut.async_lock();
        mut.unlock();
        co_return 1;
    }

    fast_task::task_coro<int> coro_event_async_wait(fast_task::auto_reset_event& ev, std::atomic<bool>& entered) {
        entered.store(true, std::memory_order_release);
        co_await ev.async_wait();
        co_return 1;
    }

    fast_task::task_coro<bool> coro_cv_async_wait_until(
        fast_task::mutex& mut,
        fast_task::condition_variable& cv,
        std::chrono::microseconds timeout_dur,
        std::atomic<bool>& entered,
        std::atomic<bool>& acquired_after
    ) {
        co_await mut.async_lock();
        std::unique_lock<fast_task::mutex> lk(mut, std::adopt_lock);
        entered.store(true, std::memory_order_release);
        const bool ok = co_await cv.async_wait_for(lk, timeout_dur);
        acquired_after.store(lk.owns_lock() && mut.is_own(), std::memory_order_release);
        co_return ok;
    }
} // namespace

TEST(ShardedCounters, AwaitEndTasksNotifyCancelNoUafOrHang) {
    verify_await_end_tasks_notify_cancel(true);
    verify_await_end_tasks_notify_cancel(false);
}

TEST(ShardedCounters, FutexUnboundedWaitAndEnterNotifyCancelNoUafOrRace) {
    fast_task::scheduler::shut_down();
    auto pool = worker_pool::create(make_opts(2, 2, 2, false, queue_policy::work_stealing_lifo, idle_policy::wait, true));
    ASSERT_TRUE(eventually([&pool] { return pool.stats().active_workers == 2u; }));

    // 1. wait_on_address: notify_cancel() while waiting on target task, then re-wait on a second event.
    for (int r = 0; r < 40; ++r) {
        fast_task::manual_reset_event gate1;
        fast_task::manual_reset_event gate2;
        std::atomic<bool> target_entered{false};
        auto target = fast_task::task::create([&] {
            target_entered.store(true, std::memory_order_release);
            gate1.wait();
        });
        pool.post(target);
        ASSERT_TRUE(eventually([&] { return target_entered.load(std::memory_order_acquire); }));

        std::atomic<bool> waiter_entered{false};
        std::atomic<bool> phase2_done{false};
        auto waiter = fast_task::task::create([&] {
            waiter_entered.store(true, std::memory_order_release);
            target.await_task();
            gate2.wait();
            phase2_done.store(true, std::memory_order_release);
        });
        pool.post(waiter);
        ASSERT_TRUE(eventually([&] { return waiter_entered.load(std::memory_order_acquire); }));

        if ((r & 1) != 0)
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        waiter.notify_cancel();
        gate1.set();
        gate2.set();

        ASSERT_TRUE(target.await_task_for(std::chrono::seconds(5)));
        ASSERT_TRUE(waiter.await_task_for(std::chrono::seconds(5)));
        EXPECT_TRUE(phase2_done.load(std::memory_order_acquire));
    }

    // 2. unlock_and_wait: condition_variable::wait() + notify_cancel() racing with notify_all(), followed by second cv.wait().
    for (int r = 0; r < 40; ++r) {
        fast_task::mutex mut1;
        fast_task::condition_variable cv1;
        std::atomic<bool> ready1{false};
        fast_task::mutex mut2;
        fast_task::condition_variable cv2;
        std::atomic<bool> ready2{false};
        std::atomic<bool> waiter_entered{false};
        std::atomic<bool> done{false};

        auto waiter = fast_task::task::create([&] {
            {
                std::unique_lock<fast_task::mutex> lk(mut1);
                waiter_entered.store(true, std::memory_order_release);
                cv1.wait(lk, [&] { return ready1.load(std::memory_order_acquire); });
            }
            {
                std::unique_lock<fast_task::mutex> lk(mut2);
                cv2.wait(lk, [&] { return ready2.load(std::memory_order_acquire); });
            }
            done.store(true, std::memory_order_release);
        });
        pool.post(waiter);
        ASSERT_TRUE(eventually([&] { return waiter_entered.load(std::memory_order_acquire); }));

        if ((r & 1) != 0)
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        waiter.notify_cancel();
        {
            std::lock_guard<fast_task::mutex> lk(mut1);
            ready1.store(true, std::memory_order_release);
        }
        cv1.notify_all();
        {
            std::lock_guard<fast_task::mutex> lk(mut2);
            ready2.store(true, std::memory_order_release);
        }
        cv2.notify_all();

        ASSERT_TRUE(waiter.await_task_for(std::chrono::seconds(5)));
        EXPECT_TRUE(done.load(std::memory_order_acquire));
    }

    // 3. Unbounded enter_* paths (self_remove + needs_awake_check) under notify_cancel() races.
    for (int r = 0; r < 25; ++r) {
        // 3a. enter_wait_on_address (co_await target)
        {
            fast_task::manual_reset_event gate;
            auto target = fast_task::task::create([&] { gate.wait(); });
            pool.post(target);
            std::atomic<bool> entered{false};
            auto c = coro_await_task(target, entered);
            auto ct = c.get_task();
            pool.post(ct);
            ASSERT_TRUE(eventually([&] { return entered.load(std::memory_order_acquire); }));
            if ((r & 1) != 0)
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            ct.notify_cancel();
            gate.set();
            ASSERT_TRUE(target.await_task_for(std::chrono::seconds(5)));
            ASSERT_TRUE(ct.await_task_for(std::chrono::seconds(5)));
        }

        // 3b. enter_unlock_and_wait (co_await cv.async_wait)
        {
            fast_task::mutex mut;
            fast_task::condition_variable cv;
            std::atomic<bool> ready{false};
            std::atomic<bool> entered{false};
            {
                auto c = coro_cv_async_wait(mut, cv, ready, entered);
                auto ct = c.get_task();
                pool.post(ct);
                ASSERT_TRUE(eventually([&] { return entered.load(std::memory_order_acquire) && cv.has_waiters(); }));
                if ((r & 1) != 0)
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                ct.notify_cancel();
                if (!ct.await_task_for(std::chrono::milliseconds(20))) {
                    ct.notify_cancel();
                    ASSERT_TRUE(ct.await_task_for(std::chrono::seconds(5)));
                }
            }
            ASSERT_TRUE(eventually([&] { return !cv.has_waiters(); }));
        }

        // 3c. enter_wait_on_address_lock (co_await mut.async_lock) while mut is held by host
        {
            fast_task::mutex mut;
            std::unique_lock<fast_task::mutex> host_lk(mut);
            std::atomic<bool> entered{false};
            {
                auto c = coro_mutex_async_lock(mut, entered);
                auto ct = c.get_task();
                pool.post(ct);
                ASSERT_TRUE(eventually([&] { return entered.load(std::memory_order_acquire); }));
                if ((r & 1) != 0)
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                ct.notify_cancel();
                if (!ct.await_task_for(std::chrono::milliseconds(20))) {
                    ct.notify_cancel();
                    ASSERT_TRUE(ct.await_task_for(std::chrono::seconds(5)));
                }
            }
            host_lk.unlock();
        }

        // 3d. enter_wait_on_address_lock (co_await auto_reset_event::async_wait) racing notify_cancel vs set()
        {
            fast_task::auto_reset_event ev;
            std::atomic<bool> entered{false};
            auto c = coro_event_async_wait(ev, entered);
            auto ct = c.get_task();
            pool.post(ct);
            ASSERT_TRUE(eventually([&] { return entered.load(std::memory_order_acquire); }));
            if ((r & 1) != 0)
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            ct.notify_cancel();
            ev.set();
            ASSERT_TRUE(ct.await_task_for(std::chrono::seconds(5)));
        }
    }

    // 4. condition_variable::async_wait_until timeout relock (time_end preserved across enter_wait_on_address_lock).
    for (int r = 0; r < 10; ++r) {
        fast_task::mutex mut;
        fast_task::condition_variable cv;
        std::atomic<bool> entered{false};
        std::atomic<bool> acquired_after{false};
        auto c = coro_cv_async_wait_until(mut, cv, std::chrono::microseconds(100), entered, acquired_after);
        auto ct = c.get_task();
        pool.post(ct);
        ASSERT_TRUE(ct.await_task_for(std::chrono::seconds(5)));
        EXPECT_TRUE(entered.load(std::memory_order_acquire));
        EXPECT_TRUE(acquired_after.load(std::memory_order_acquire));
        EXPECT_FALSE(c.sync_get());
    }

    ASSERT_TRUE(pool.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
    fast_task::scheduler::shut_down();
}

namespace {
    fast_task::task_coro<int> coro_mut_async_lock_flag(
        fast_task::mutex& mut,
        std::atomic<bool>& entered,
        std::atomic<bool>& resumed
    ) {
        entered.store(true, std::memory_order_release);
        co_await mut.async_lock();
        resumed.store(true, std::memory_order_release);
        mut.unlock();
        co_return 1;
    }

    fast_task::task_coro<int> coro_cv_async_wait_flag(
        fast_task::mutex& mut,
        fast_task::condition_variable& cv,
        std::atomic<bool>& entered,
        std::atomic<bool>& resumed
    ) {
        co_await mut.async_lock();
        std::unique_lock<fast_task::mutex> lk(mut, std::adopt_lock);
        entered.store(true, std::memory_order_release);
        co_await cv.async_wait(lk);
        resumed.store(true, std::memory_order_release);
        co_return 1;
    }

    fast_task::task_coro<int> coro_event_async_wait_flag(
        fast_task::auto_reset_event& ev,
        std::atomic<bool>& entered,
        std::atomic<bool>& resumed
    ) {
        entered.store(true, std::memory_order_release);
        co_await ev.async_wait();
        resumed.store(true, std::memory_order_release);
        co_return 1;
    }

    fast_task::task_coro<int> coro_rw_read_lock_flag(
        fast_task::rw_mutex& rw,
        std::atomic<bool>& entered,
        std::atomic<bool>& resumed
    ) {
        entered.store(true, std::memory_order_release);
        co_await rw.async_read_lock();
        resumed.store(true, std::memory_order_release);
        rw.read_unlock();
        co_return 1;
    }

    fast_task::task_coro<int> coro_rw_write_lock_flag(
        fast_task::rw_mutex& rw,
        std::atomic<bool>& entered,
        std::atomic<bool>& resumed
    ) {
        entered.store(true, std::memory_order_release);
        co_await rw.async_write_lock();
        resumed.store(true, std::memory_order_release);
        rw.write_unlock();
        co_return 1;
    }

    fast_task::task_coro<int> coro_sem_async_lock_flag(
        fast_task::semaphore& sem,
        std::atomic<bool>& entered,
        std::atomic<bool>& resumed
    ) {
        entered.store(true, std::memory_order_release);
        co_await sem.async_lock();
        resumed.store(true, std::memory_order_release);
        sem.release();
        co_return 1;
    }

    fast_task::task_coro<int> coro_lim_async_lock_flag(
        fast_task::limiter& lim,
        std::atomic<bool>& entered,
        std::atomic<bool>& resumed
    ) {
        entered.store(true, std::memory_order_release);
        co_await lim.async_lock();
        resumed.store(true, std::memory_order_release);
        lim.unlock();
        co_return 1;
    }

    fast_task::task_coro<bool> coro_lim_reentrant(fast_task::limiter& lim) {
        co_await lim.async_lock();
        bool threw = false;
        try {
            co_await lim.async_lock();
        } catch (const std::logic_error&) {
            threw = true;
        }
        lim.unlock();
        co_return threw;
    }

    template <class T>
    fast_task::task_coro<bool> coro_try_lock_zero(T& prim) {
        co_return co_await prim.async_try_lock_for(std::chrono::milliseconds(0));
    }

    fast_task::task_coro<bool> coro_rw_try_read_zero(fast_task::rw_mutex& rw) {
        co_return co_await rw.async_try_read_lock_for(std::chrono::milliseconds(0));
    }

    fast_task::task_coro<bool> coro_rw_try_write_zero(fast_task::rw_mutex& rw) {
        co_return co_await rw.async_try_write_lock_for(std::chrono::milliseconds(0));
    }

    fast_task::task_coro<bool> coro_mut_try_lock_for(fast_task::mutex& mut, std::chrono::microseconds dur) {
        const bool ok = co_await mut.async_try_lock_for(dur);
        if (ok)
            mut.unlock();
        co_return ok;
    }

    void verify_coro_abort_no_leak_or_signal_loss(bool enable_counters) {
        fast_task::scheduler::shut_down();
        auto pool = worker_pool::create(make_opts(2, 2, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true));
        ASSERT_TRUE(eventually([&pool] { return pool.stats().active_workers == 2u; }));

        // Det-1: co_await mut.async_lock() + set_timeout()
        {
            fast_task::mutex mut;
            std::unique_lock<fast_task::mutex> host_lk(mut);
            std::atomic<bool> entered{false};
            std::atomic<bool> resumed{false};
            auto c = coro_mut_async_lock_flag(mut, entered, resumed);
            auto ct = c.get_task();
            pool.post(ct);
            ASSERT_TRUE(eventually([&] { return entered.load(std::memory_order_acquire); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
            ct.set_timeout(fast_task::clock::now() + std::chrono::milliseconds(2));
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            host_lk.unlock();
            ASSERT_TRUE(ct.await_task_for(std::chrono::seconds(5)));
            EXPECT_FALSE(resumed.load(std::memory_order_acquire));
            EXPECT_FALSE(mut.is_locked());
            mut.lock();
            mut.unlock();
        }

        // Det-2a: co_await cv.async_wait(lk) + cv.notify_one() while mut contended (cv_relock_override) + set_timeout()
        {
            fast_task::mutex mut;
            fast_task::condition_variable cv;
            std::atomic<bool> entered{false};
            std::atomic<bool> resumed{false};
            auto c = coro_cv_async_wait_flag(mut, cv, entered, resumed);
            auto ct = c.get_task();
            pool.post(ct);
            ASSERT_TRUE(eventually([&] { return entered.load(std::memory_order_acquire) && cv.has_waiters(); }));

            {
                std::unique_lock<fast_task::mutex> host_lk(mut);
                cv.notify_one();
                ASSERT_TRUE(eventually([&] { return !cv.has_waiters(); }));
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
                ct.set_timeout(fast_task::clock::now() + std::chrono::milliseconds(2));
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
            ASSERT_TRUE(ct.await_task_for(std::chrono::seconds(5)));
            EXPECT_FALSE(resumed.load(std::memory_order_acquire));
            EXPECT_FALSE(mut.is_locked());
            EXPECT_FALSE(cv.has_waiters());
        }

        // Det-2b: co_await cv.async_wait(lk) + cv.notify_one() + contended mut unlock vs notify_cancel()
        for (int r = 0; r < 100; ++r) {
            fast_task::mutex mut;
            fast_task::condition_variable cv;
            std::atomic<bool> entered{false};
            std::atomic<bool> resumed{false};
            auto c = coro_cv_async_wait_flag(mut, cv, entered, resumed);
            auto ct = c.get_task();
            pool.post(ct);
            ASSERT_TRUE(eventually([&] { return entered.load(std::memory_order_acquire) && cv.has_waiters(); }));

            {
                std::unique_lock<fast_task::mutex> host_lk(mut);
                cv.notify_one();
                ASSERT_TRUE(eventually([&] { return !cv.has_waiters(); }));
                if ((r & 1) != 0)
                    std::this_thread::yield();
                ct.notify_cancel();
            }
            ASSERT_TRUE(ct.await_task_for(std::chrono::seconds(5)));
            EXPECT_FALSE(mut.is_locked());
            EXPECT_FALSE(cv.has_waiters());
        }

        // Det-3: co_await auto_reset_event::async_wait() + set_timeout()
        {
            fast_task::auto_reset_event ev;
            std::atomic<bool> entered{false};
            std::atomic<bool> resumed{false};
            auto c = coro_event_async_wait_flag(ev, entered, resumed);
            auto ct = c.get_task();
            pool.post(ct);
            ASSERT_TRUE(eventually([&] { return entered.load(std::memory_order_acquire); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
            ct.set_timeout(fast_task::clock::now() + std::chrono::milliseconds(2));
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            ev.set();
            ASSERT_TRUE(ct.await_task_for(std::chrono::seconds(5)));
            EXPECT_FALSE(resumed.load(std::memory_order_acquire));
            EXPECT_TRUE(ev.try_wait());
        }

        // Det-4: rw_mutex async_read_lock & async_write_lock + set_timeout()
        {
            fast_task::rw_mutex rw;
            {
                std::atomic<bool> entered{false};
                std::atomic<bool> resumed{false};
                rw.write_lock();
                auto c = coro_rw_read_lock_flag(rw, entered, resumed);
                auto ct = c.get_task();
                pool.post(ct);
                ASSERT_TRUE(eventually([&] { return entered.load(std::memory_order_acquire); }));
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
                ct.set_timeout(fast_task::clock::now() + std::chrono::milliseconds(2));
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
                rw.write_unlock();
                ASSERT_TRUE(ct.await_task_for(std::chrono::seconds(5)));
                EXPECT_FALSE(resumed.load(std::memory_order_acquire));
                EXPECT_FALSE(rw.is_read_locked());
                EXPECT_FALSE(rw.is_write_locked());
            }
            rw.write_lock();
            rw.write_unlock();

            {
                std::atomic<bool> entered{false};
                std::atomic<bool> resumed{false};
                rw.read_lock();
                auto c = coro_rw_write_lock_flag(rw, entered, resumed);
                auto ct = c.get_task();
                pool.post(ct);
                ASSERT_TRUE(eventually([&] { return entered.load(std::memory_order_acquire); }));
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
                ct.set_timeout(fast_task::clock::now() + std::chrono::milliseconds(2));
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
                rw.read_unlock();
                ASSERT_TRUE(ct.await_task_for(std::chrono::seconds(5)));
                EXPECT_FALSE(resumed.load(std::memory_order_acquire));
                EXPECT_FALSE(rw.is_read_locked());
                EXPECT_FALSE(rw.is_write_locked());
            }
            rw.read_lock();
            rw.read_unlock();
        }

        // Det-5: semaphore::async_lock + set_timeout()
        {
            fast_task::semaphore sem;
            sem.set_max_threshold(1);
            sem.lock();
            std::atomic<bool> entered{false};
            std::atomic<bool> resumed{false};
            auto c = coro_sem_async_lock_flag(sem, entered, resumed);
            auto ct = c.get_task();
            pool.post(ct);
            ASSERT_TRUE(eventually([&] { return entered.load(std::memory_order_acquire); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
            ct.set_timeout(fast_task::clock::now() + std::chrono::milliseconds(2));
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            sem.release();
            ASSERT_TRUE(ct.await_task_for(std::chrono::seconds(5)));
            EXPECT_FALSE(resumed.load(std::memory_order_acquire));
            EXPECT_TRUE(sem.try_lock());
            sem.release();
        }

        // Det-6: limiter::async_lock + set_timeout() & reentrancy check
        {
            fast_task::limiter lim;
            lim.set_max_threshold(1);
            lim.lock();
            std::atomic<bool> entered{false};
            std::atomic<bool> resumed{false};
            auto c = coro_lim_async_lock_flag(lim, entered, resumed);
            auto ct = c.get_task();
            pool.post(ct);
            ASSERT_TRUE(eventually([&] { return entered.load(std::memory_order_acquire); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
            ct.set_timeout(fast_task::clock::now() + std::chrono::milliseconds(2));
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            lim.unlock();
            ASSERT_TRUE(ct.await_task_for(std::chrono::seconds(5)));
            EXPECT_FALSE(resumed.load(std::memory_order_acquire));
            EXPECT_FALSE(lim.is_locked());
            EXPECT_TRUE(lim.try_lock());
            lim.unlock();

            auto rc = coro_lim_reentrant(lim);
            auto rct = rc.get_task();
            pool.post(rct);
            ASSERT_TRUE(rct.await_task_for(std::chrono::seconds(5)));
            EXPECT_TRUE(rc.sync_get());
            EXPECT_FALSE(lim.is_locked());
        }

        // Det-7: async_try_lock_for(0ms) already-expired deadline on contended primitives
        {
            fast_task::mutex mut;
            std::unique_lock<fast_task::mutex> lk(mut);
            auto c = coro_try_lock_zero(mut);
            auto ct = c.get_task();
            pool.post(ct);
            ASSERT_TRUE(ct.await_task_for(std::chrono::seconds(5)));
            EXPECT_FALSE(c.sync_get());
        }
        {
            fast_task::rw_mutex rw;
            {
                fast_task::write_lock wl(rw);
                auto cr = coro_rw_try_read_zero(rw);
                auto crt = cr.get_task();
                pool.post(crt);
                ASSERT_TRUE(crt.await_task_for(std::chrono::seconds(5)));
                EXPECT_FALSE(cr.sync_get());
            }
            {
                fast_task::read_lock rl(rw);
                auto cw = coro_rw_try_write_zero(rw);
                auto cwt = cw.get_task();
                pool.post(cwt);
                ASSERT_TRUE(cwt.await_task_for(std::chrono::seconds(5)));
                EXPECT_FALSE(cw.sync_get());
            }
        }
        {
            fast_task::semaphore sem;
            sem.set_max_threshold(1);
            sem.lock();
            auto c = coro_try_lock_zero(sem);
            auto ct = c.get_task();
            pool.post(ct);
            ASSERT_TRUE(ct.await_task_for(std::chrono::seconds(5)));
            EXPECT_FALSE(c.sync_get());
            sem.release();
        }
        {
            fast_task::limiter lim;
            lim.set_max_threshold(1);
            lim.lock();
            auto c = coro_try_lock_zero(lim);
            auto ct = c.get_task();
            pool.post(ct);
            ASSERT_TRUE(ct.await_task_for(std::chrono::seconds(5)));
            EXPECT_FALSE(c.sync_get());
            lim.unlock();
        }

        ASSERT_TRUE(pool.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
        fast_task::scheduler::shut_down();
    }

    void verify_multi_waiter_replacement_and_races(bool enable_counters) {
        fast_task::scheduler::shut_down();
        auto pool = worker_pool::create(make_opts(4, 4, 4, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true));
        ASSERT_TRUE(eventually([&pool] { return pool.stats().active_workers == 4u; }));

        // 1. Multi-waiter head-expired replacement on mutex
        {
            fast_task::mutex mut;
            std::unique_lock<fast_task::mutex> host_lk(mut);
            std::atomic<bool> e1{false}, r1{false}, e2{false}, r2{false};
            auto c1 = coro_mut_async_lock_flag(mut, e1, r1);
            auto t1 = c1.get_task();
            pool.post(t1);
            ASSERT_TRUE(eventually([&] { return e1.load(std::memory_order_acquire); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(2));

            auto c2 = coro_mut_async_lock_flag(mut, e2, r2);
            auto t2 = c2.get_task();
            pool.post(t2);
            ASSERT_TRUE(eventually([&] { return e2.load(std::memory_order_acquire); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(2));

            t1.set_timeout(fast_task::clock::now() + std::chrono::milliseconds(2));
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            host_lk.unlock();

            ASSERT_TRUE(t1.await_task_for(std::chrono::seconds(5)));
            ASSERT_TRUE(t2.await_task_for(std::chrono::seconds(5)));
            EXPECT_FALSE(r1.load(std::memory_order_acquire));
            EXPECT_TRUE(r2.load(std::memory_order_acquire));
            EXPECT_FALSE(mut.is_locked());
        }

        // 2. Multi-waiter head-expired replacement on auto_reset_event
        {
            fast_task::auto_reset_event ev;
            std::atomic<bool> e1{false}, r1{false}, e2{false}, r2{false};
            auto c1 = coro_event_async_wait_flag(ev, e1, r1);
            auto t1 = c1.get_task();
            pool.post(t1);
            ASSERT_TRUE(eventually([&] { return e1.load(std::memory_order_acquire); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(2));

            auto c2 = coro_event_async_wait_flag(ev, e2, r2);
            auto t2 = c2.get_task();
            pool.post(t2);
            ASSERT_TRUE(eventually([&] { return e2.load(std::memory_order_acquire); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(2));

            t1.set_timeout(fast_task::clock::now() + std::chrono::milliseconds(2));
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            ev.set();

            ASSERT_TRUE(t1.await_task_for(std::chrono::seconds(5)));
            ASSERT_TRUE(t2.await_task_for(std::chrono::seconds(5)));
            EXPECT_FALSE(r1.load(std::memory_order_acquire));
            EXPECT_TRUE(r2.load(std::memory_order_acquire));
        }

        // 3. Multi-waiter head-expired replacement on semaphore & limiter
        {
            fast_task::semaphore sem;
            sem.set_max_threshold(1);
            sem.lock();
            std::atomic<bool> e1{false}, r1{false}, e2{false}, r2{false};
            auto c1 = coro_sem_async_lock_flag(sem, e1, r1);
            auto t1 = c1.get_task();
            pool.post(t1);
            ASSERT_TRUE(eventually([&] { return e1.load(std::memory_order_acquire); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(2));

            auto c2 = coro_sem_async_lock_flag(sem, e2, r2);
            auto t2 = c2.get_task();
            pool.post(t2);
            ASSERT_TRUE(eventually([&] { return e2.load(std::memory_order_acquire); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(2));

            t1.set_timeout(fast_task::clock::now() + std::chrono::milliseconds(2));
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            sem.release();

            ASSERT_TRUE(t1.await_task_for(std::chrono::seconds(5)));
            ASSERT_TRUE(t2.await_task_for(std::chrono::seconds(5)));
            EXPECT_FALSE(r1.load(std::memory_order_acquire));
            EXPECT_TRUE(r2.load(std::memory_order_acquire));
            EXPECT_TRUE(sem.try_lock());
            sem.release();
        }
        {
            fast_task::limiter lim;
            lim.set_max_threshold(1);
            lim.lock();
            std::atomic<bool> e1{false}, r1{false}, e2{false}, r2{false};
            auto c1 = coro_lim_async_lock_flag(lim, e1, r1);
            auto t1 = c1.get_task();
            pool.post(t1);
            ASSERT_TRUE(eventually([&] { return e1.load(std::memory_order_acquire); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(2));

            auto c2 = coro_lim_async_lock_flag(lim, e2, r2);
            auto t2 = c2.get_task();
            pool.post(t2);
            ASSERT_TRUE(eventually([&] { return e2.load(std::memory_order_acquire); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(2));

            t1.set_timeout(fast_task::clock::now() + std::chrono::milliseconds(2));
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            lim.unlock();

            ASSERT_TRUE(t1.await_task_for(std::chrono::seconds(5)));
            ASSERT_TRUE(t2.await_task_for(std::chrono::seconds(5)));
            EXPECT_FALSE(r1.load(std::memory_order_acquire));
            EXPECT_TRUE(r2.load(std::memory_order_acquire));
            EXPECT_FALSE(lim.is_locked());
        }

        // 4. Multi-waiter head-expired replacement on condition_variable::notify_one()
        {
            fast_task::mutex mut;
            fast_task::condition_variable cv;
            std::atomic<bool> e1{false}, r1{false}, e2{false}, r2{false};
            auto c1 = coro_cv_async_wait_flag(mut, cv, e1, r1);
            auto t1 = c1.get_task();
            pool.post(t1);
            ASSERT_TRUE(eventually([&] { return e1.load(std::memory_order_acquire) && cv.has_waiters(); }));

            auto c2 = coro_cv_async_wait_flag(mut, cv, e2, r2);
            auto t2 = c2.get_task();
            pool.post(t2);
            ASSERT_TRUE(eventually([&] { return e2.load(std::memory_order_acquire); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(2));

            t1.set_timeout(fast_task::clock::now() + std::chrono::milliseconds(2));
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            cv.notify_one();

            ASSERT_TRUE(t1.await_task_for(std::chrono::seconds(5)));
            ASSERT_TRUE(t2.await_task_for(std::chrono::seconds(5)));
            EXPECT_FALSE(r1.load(std::memory_order_acquire));
            EXPECT_TRUE(r2.load(std::memory_order_acquire));
            EXPECT_FALSE(mut.is_locked());
            EXPECT_FALSE(cv.has_waiters());
        }

        // 5. rw_mutex writer-skipped fallback to waiting readers & replacement to second writer
        {
            fast_task::rw_mutex rw;
            rw.read_lock();
            std::atomic<bool> ew{false}, rw_res{false}, er1{false}, rr1{false}, er2{false}, rr2{false};
            auto cw = coro_rw_write_lock_flag(rw, ew, rw_res);
            auto tw = cw.get_task();
            pool.post(tw);
            ASSERT_TRUE(eventually([&] { return ew.load(std::memory_order_acquire); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(3));

            auto cr1 = coro_rw_read_lock_flag(rw, er1, rr1);
            auto tr1 = cr1.get_task();
            auto cr2 = coro_rw_read_lock_flag(rw, er2, rr2);
            auto tr2 = cr2.get_task();
            pool.post(tr1);
            pool.post(tr2);
            ASSERT_TRUE(eventually([&] { return er1.load(std::memory_order_acquire) && er2.load(std::memory_order_acquire); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(3));

            tw.set_timeout(fast_task::clock::now() + std::chrono::milliseconds(2));
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            rw.read_unlock();

            ASSERT_TRUE(tw.await_task_for(std::chrono::seconds(5)));
            ASSERT_TRUE(tr1.await_task_for(std::chrono::seconds(5)));
            ASSERT_TRUE(tr2.await_task_for(std::chrono::seconds(5)));
            EXPECT_FALSE(rw_res.load(std::memory_order_acquire));
            EXPECT_TRUE(rr1.load(std::memory_order_acquire));
            EXPECT_TRUE(rr2.load(std::memory_order_acquire));
            EXPECT_FALSE(rw.is_read_locked());
            EXPECT_FALSE(rw.is_write_locked());
        }
        {
            fast_task::rw_mutex rw;
            rw.write_lock();
            std::atomic<bool> e1{false}, r1{false}, e2{false}, r2{false};
            auto c1 = coro_rw_write_lock_flag(rw, e1, r1);
            auto t1 = c1.get_task();
            pool.post(t1);
            ASSERT_TRUE(eventually([&] { return e1.load(std::memory_order_acquire); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(2));

            auto c2 = coro_rw_write_lock_flag(rw, e2, r2);
            auto t2 = c2.get_task();
            pool.post(t2);
            ASSERT_TRUE(eventually([&] { return e2.load(std::memory_order_acquire); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(2));

            t1.set_timeout(fast_task::clock::now() + std::chrono::milliseconds(2));
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            rw.write_unlock();

            ASSERT_TRUE(t1.await_task_for(std::chrono::seconds(5)));
            ASSERT_TRUE(t2.await_task_for(std::chrono::seconds(5)));
            EXPECT_FALSE(r1.load(std::memory_order_acquire));
            EXPECT_TRUE(r2.load(std::memory_order_acquire));
            EXPECT_FALSE(rw.is_write_locked());
        }

        // 6. Race stress: unlock/set vs notify_cancel across mutex, auto_reset_event, rw_mutex, semaphore, limiter
        for (int r = 0; r < 400; ++r) {
            fast_task::mutex mut;
            std::unique_lock<fast_task::mutex> host_lk(mut);
            std::atomic<bool> entered{false}, resumed{false};
            auto c = coro_mut_async_lock_flag(mut, entered, resumed);
            auto ct = c.get_task();
            pool.post(ct);
            ASSERT_TRUE(eventually([&] { return entered.load(std::memory_order_acquire); }));
            if ((r & 1) != 0)
                std::this_thread::yield();
            host_lk.unlock();
            ct.notify_cancel();
            ASSERT_TRUE(ct.await_task_for(std::chrono::seconds(5)));
            ASSERT_FALSE(mut.is_locked());
        }
        for (int r = 0; r < 400; ++r) {
            fast_task::auto_reset_event ev;
            std::atomic<bool> entered{false}, resumed{false};
            auto c = coro_event_async_wait_flag(ev, entered, resumed);
            auto ct = c.get_task();
            pool.post(ct);
            ASSERT_TRUE(eventually([&] { return entered.load(std::memory_order_acquire); }));
            if ((r & 1) != 0)
                std::this_thread::yield();
            ev.set();
            ct.notify_cancel();
            ASSERT_TRUE(ct.await_task_for(std::chrono::seconds(5)));
            ASSERT_TRUE(resumed.load(std::memory_order_acquire) || ev.try_wait());
        }
        for (int r = 0; r < 200; ++r) {
            fast_task::rw_mutex rw;
            rw.write_lock();
            std::atomic<bool> entered{false}, resumed{false};
            auto c = (r & 1) ? coro_rw_write_lock_flag(rw, entered, resumed)
                             : coro_rw_read_lock_flag(rw, entered, resumed);
            auto ct = c.get_task();
            pool.post(ct);
            ASSERT_TRUE(eventually([&] { return entered.load(std::memory_order_acquire); }));
            rw.write_unlock();
            ct.notify_cancel();
            ASSERT_TRUE(ct.await_task_for(std::chrono::seconds(5)));
            ASSERT_FALSE(rw.is_read_locked());
            ASSERT_FALSE(rw.is_write_locked());
        }
        for (int r = 0; r < 200; ++r) {
            fast_task::semaphore sem;
            sem.set_max_threshold(1);
            sem.lock();
            std::atomic<bool> entered{false}, resumed{false};
            auto c = coro_sem_async_lock_flag(sem, entered, resumed);
            auto ct = c.get_task();
            pool.post(ct);
            ASSERT_TRUE(eventually([&] { return entered.load(std::memory_order_acquire); }));
            sem.release();
            ct.notify_cancel();
            ASSERT_TRUE(ct.await_task_for(std::chrono::seconds(5)));
            ASSERT_TRUE(sem.try_lock());
            sem.release();
        }
        for (int r = 0; r < 200; ++r) {
            fast_task::limiter lim;
            lim.set_max_threshold(1);
            lim.lock();
            std::atomic<bool> entered{false}, resumed{false};
            auto c = coro_lim_async_lock_flag(lim, entered, resumed);
            auto ct = c.get_task();
            pool.post(ct);
            ASSERT_TRUE(eventually([&] { return entered.load(std::memory_order_acquire); }));
            lim.unlock();
            ct.notify_cancel();
            ASSERT_TRUE(ct.await_task_for(std::chrono::seconds(5)));
            ASSERT_FALSE(lim.is_locked());
        }

        // 7. cancel_or_wait_node multi-requeue contention (competing stealers + timed waits + notify_cancel)
        {
            fast_task::mutex mut;
            std::atomic<bool> stop_steal{false};
            std::thread stealer([&] {
                while (!stop_steal.load(std::memory_order_relaxed)) {
                    if (mut.try_lock()) {
                        std::this_thread::yield();
                        mut.unlock();
                    }
                    std::this_thread::yield();
                }
            });
            for (int r = 0; r < 150; ++r) {
                auto c = coro_mut_try_lock_for(mut, std::chrono::microseconds(150));
                auto ct = c.get_task();
                pool.post(ct);
                if ((r & 3) == 0)
                    ct.notify_cancel();
                ASSERT_TRUE(ct.await_task_for(std::chrono::seconds(5)));
            }
            stop_steal.store(true, std::memory_order_relaxed);
            stealer.join();
            EXPECT_FALSE(mut.is_locked());
        }

        ASSERT_TRUE(pool.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
        fast_task::scheduler::shut_down();
    }

    size_t test_futex_bucket_index(const void* addr) noexcept {
        size_t h = reinterpret_cast<size_t>(addr);
        h ^= (h >> 20) ^ (h >> 12);
        return (h ^ (h >> 7) ^ (h >> 4)) & 0xFFF;
    }

    fast_task::task_coro<int> coro_ab_ba_cv_wait(
        fast_task::mutex& mut,
        fast_task::condition_variable& cv,
        int rounds
    ) {
        for (int i = 0; i < rounds; ++i) {
            co_await mut.async_lock();
            std::unique_lock<fast_task::mutex> lk(mut, std::adopt_lock);
            (void)co_await cv.async_wait_for(lk, std::chrono::milliseconds(1));
        }
        co_return 1;
    }

    fast_task::task_coro<int> coro_ab_ba_mut_contend(
        fast_task::mutex& mut,
        std::atomic<bool>& stop
    ) {
        while (!stop.load(std::memory_order_acquire)) {
            co_await mut.async_lock();
            mut.unlock();
        }
        co_return 1;
    }

    void verify_futex_two_bucket_no_abba(bool enable_counters) {
        fast_task::scheduler::shut_down();
        auto pool = worker_pool::create(make_opts(4, 4, 4, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true));
        ASSERT_TRUE(eventually([&pool] { return pool.stats().active_workers == 4u; }));

        struct alignas(64) PaddedMut {
            fast_task::mutex m;
        };
        struct alignas(64) PaddedCv {
            fast_task::condition_variable cv;
        };
        std::vector<PaddedMut> muts(64);
        std::vector<PaddedCv> cvs(64);

        size_t lt_cv_idx = 0, lt_mut_idx = 0;
        size_t gt_cv_idx = 0, gt_mut_idx = 0;
        bool found_lt = false, found_gt = false;
        for (size_t i = 0; i < cvs.size() && (!found_lt || !found_gt); ++i) {
            const size_t b_cv = test_futex_bucket_index(&cvs[i].cv);
            for (size_t j = 0; j < muts.size(); ++j) {
                const size_t b_m = test_futex_bucket_index(&muts[j].m);
                if (!found_lt && b_cv < b_m) {
                    lt_cv_idx = i;
                    lt_mut_idx = j;
                    found_lt = true;
                }
                if (!found_gt && b_cv > b_m) {
                    gt_cv_idx = i;
                    gt_mut_idx = j;
                    found_gt = true;
                }
                if (found_lt && found_gt)
                    break;
            }
        }
        ASSERT_TRUE(found_lt);
        ASSERT_TRUE(found_gt);

        const std::pair<size_t, size_t> pairs[] = {
            {lt_cv_idx, lt_mut_idx},
            {gt_cv_idx, gt_mut_idx},
        };

        for (auto [ci, mi] : pairs) {
            auto& cv = cvs[ci].cv;
            auto& mut = muts[mi].m;

            // 1. Stackless (enter_unlock_and_wait_until + enter_wait_on_address_lock) AB-BA stress
            {
                std::atomic<bool> stop{false};
                std::vector<fast_task::task_coro<int>> coros;
                std::vector<fast_task::task> tasks;
                for (int k = 0; k < 6; ++k) {
                    coros.push_back(coro_ab_ba_cv_wait(mut, cv, 40));
                    tasks.push_back(coros.back().get_task());
                }
                std::vector<std::thread> stealers;
                for (int s = 0; s < 2; ++s) {
                    stealers.emplace_back([&] {
                        while (!stop.load(std::memory_order_acquire)) {
                            if (mut.try_lock()) {
                                std::this_thread::yield();
                                mut.unlock();
                            }
                            cv.notify_all();
                            std::this_thread::yield();
                        }
                    });
                }
                for (auto& t : tasks)
                    pool.post(t);
                for (auto& t : tasks)
                    ASSERT_TRUE(t.await_task_for(std::chrono::seconds(15)));
                stop.store(true, std::memory_order_release);
                for (auto& th : stealers)
                    th.join();
                cv.notify_all();
                EXPECT_FALSE(mut.is_locked());
                EXPECT_FALSE(cv.has_waiters());
            }

            // 2. Stackfull (unlock_and_wait_until + coroutine mut contenders + stealer) AB-BA stress
            {
                std::atomic<bool> stop{false};
                std::vector<fast_task::task> sf_tasks;
                for (int k = 0; k < 4; ++k) {
                    auto t = fast_task::task::create([&mut, &cv] {
                        for (int r = 0; r < 30; ++r) {
                            std::unique_lock<fast_task::mutex> lk(mut);
                            (void)cv.wait_for(lk, std::chrono::milliseconds(1));
                        }
                    });
                    sf_tasks.push_back(t);
                }
                std::vector<fast_task::task_coro<int>> mut_coros;
                std::vector<fast_task::task> mut_tasks;
                for (int k = 0; k < 4; ++k) {
                    mut_coros.push_back(coro_ab_ba_mut_contend(mut, stop));
                    mut_tasks.push_back(mut_coros.back().get_task());
                }
                std::vector<std::thread> stealers;
                for (int s = 0; s < 2; ++s) {
                    stealers.emplace_back([&] {
                        while (!stop.load(std::memory_order_acquire)) {
                            if (mut.try_lock()) {
                                std::this_thread::yield();
                                mut.unlock();
                            }
                            cv.notify_all();
                            std::this_thread::yield();
                        }
                    });
                }
                for (auto& t : mut_tasks)
                    pool.post(t);
                for (auto& t : sf_tasks)
                    pool.post(t);
                for (auto& t : sf_tasks)
                    ASSERT_TRUE(t.await_task_for(std::chrono::seconds(15)));
                stop.store(true, std::memory_order_release);
                for (auto& th : stealers)
                    th.join();
                for (auto& t : mut_tasks)
                    ASSERT_TRUE(t.await_task_for(std::chrono::seconds(15)));
                cv.notify_all();
                EXPECT_FALSE(mut.is_locked());
                EXPECT_FALSE(cv.has_waiters());
            }
        }

        ASSERT_TRUE(pool.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
        fast_task::scheduler::shut_down();
    }

    fast_task::task_coro<bool> coro_event_wait_for(
        fast_task::auto_reset_event& ev,
        std::chrono::milliseconds dur
    ) {
        co_return co_await ev.async_wait_for(dur);
    }

    void verify_multipass_pre_released_waiter_bit(bool enable_counters) {
        fast_task::scheduler::shut_down();
        auto pool = worker_pool::create(make_opts(4, 4, 4, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true));
        ASSERT_TRUE(eventually([&pool] { return pool.stats().active_workers == 4u; }));

        // 1. condition_variable::notify_one() where Pass 1 skips expired head and Pass 2 drains last waiter
        {
            fast_task::mutex mut;
            fast_task::condition_variable cv;
            std::atomic<bool> e1{false}, r1{false}, e2{false}, r2{false};
            auto c1 = coro_cv_async_wait_flag(mut, cv, e1, r1);
            auto t1 = c1.get_task();
            pool.post(t1);
            ASSERT_TRUE(eventually([&] { return e1.load(std::memory_order_acquire) && cv.has_waiters(); }));

            auto c2 = coro_cv_async_wait_flag(mut, cv, e2, r2);
            auto t2 = c2.get_task();
            pool.post(t2);
            ASSERT_TRUE(eventually([&] { return e2.load(std::memory_order_acquire); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(2));

            t1.set_timeout(fast_task::clock::now() + std::chrono::milliseconds(2));
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            cv.notify_one();

            ASSERT_TRUE(t1.await_task_for(std::chrono::seconds(5)));
            ASSERT_TRUE(t2.await_task_for(std::chrono::seconds(5)));
            EXPECT_FALSE(r1.load(std::memory_order_acquire));
            EXPECT_TRUE(r2.load(std::memory_order_acquire));
            EXPECT_FALSE(mut.is_locked());
            EXPECT_FALSE(cv.has_waiters());
        }

        // 2. condition_variable::notify_one() where BOTH waiters expired across Pass 1 and Pass 2
        {
            fast_task::mutex mut;
            fast_task::condition_variable cv;
            std::atomic<bool> e1{false}, r1{false}, e2{false}, r2{false};
            auto c1 = coro_cv_async_wait_flag(mut, cv, e1, r1);
            auto t1 = c1.get_task();
            auto c2 = coro_cv_async_wait_flag(mut, cv, e2, r2);
            auto t2 = c2.get_task();
            pool.post(t1);
            pool.post(t2);
            ASSERT_TRUE(eventually([&] { return e1.load(std::memory_order_acquire) && e2.load(std::memory_order_acquire) && cv.has_waiters(); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(2));

            t1.set_timeout(fast_task::clock::now() + std::chrono::milliseconds(2));
            t2.set_timeout(fast_task::clock::now() + std::chrono::milliseconds(2));
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            cv.notify_one();

            ASSERT_TRUE(t1.await_task_for(std::chrono::seconds(5)));
            ASSERT_TRUE(t2.await_task_for(std::chrono::seconds(5)));
            EXPECT_FALSE(r1.load(std::memory_order_acquire));
            EXPECT_FALSE(r2.load(std::memory_order_acquire));
            EXPECT_FALSE(mut.is_locked());
            EXPECT_FALSE(cv.has_waiters());

            // Subsequent wait + notify_one works cleanly
            std::atomic<bool> e3{false}, r3{false};
            auto c3 = coro_cv_async_wait_flag(mut, cv, e3, r3);
            auto t3 = c3.get_task();
            pool.post(t3);
            ASSERT_TRUE(eventually([&] { return e3.load(std::memory_order_acquire) && cv.has_waiters(); }));
            cv.notify_one();
            ASSERT_TRUE(t3.await_task_for(std::chrono::seconds(5)));
            EXPECT_TRUE(r3.load(std::memory_order_acquire));
            EXPECT_FALSE(cv.has_waiters());
        }

        // 3. mutex::unlock() multi-pass pre_released with concurrent try_lock() bargers never clobbers owner bits
        for (int round = 0; round < 15; ++round) {
            fast_task::mutex mut;
            std::unique_lock<fast_task::mutex> host_lk(mut);
            std::atomic<bool> e1{false}, r1{false}, e2{false}, r2{false};
            auto c1 = coro_mut_async_lock_flag(mut, e1, r1);
            auto t1 = c1.get_task();
            pool.post(t1);
            ASSERT_TRUE(eventually([&] { return e1.load(std::memory_order_acquire); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(1));

            auto c2 = coro_mut_async_lock_flag(mut, e2, r2);
            auto t2 = c2.get_task();
            pool.post(t2);
            ASSERT_TRUE(eventually([&] { return e2.load(std::memory_order_acquire); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(1));

            t1.set_timeout(fast_task::clock::now() + std::chrono::milliseconds(1));
            std::this_thread::sleep_for(std::chrono::milliseconds(2));

            std::atomic<bool> stop_barge{false};
            std::thread barger([&] {
                while (!stop_barge.load(std::memory_order_acquire)) {
                    if (mut.try_lock()) {
                        EXPECT_TRUE(mut.is_own());
                        std::this_thread::yield();
                        mut.unlock();
                    }
                }
            });

            host_lk.unlock();
            ASSERT_TRUE(t1.await_task_for(std::chrono::seconds(5)));
            ASSERT_TRUE(t2.await_task_for(std::chrono::seconds(5)));
            stop_barge.store(true, std::memory_order_release);
            barger.join();
            EXPECT_FALSE(r1.load(std::memory_order_acquire));
            EXPECT_TRUE(r2.load(std::memory_order_acquire));
            EXPECT_FALSE(mut.is_locked());
        }

        // 4. auto_reset_event timed-out wait_for followed by signaled wait_for
        {
            fast_task::auto_reset_event ev;
            auto c_miss = coro_event_wait_for(ev, std::chrono::milliseconds(0));
            auto t_miss = c_miss.get_task();
            pool.post(t_miss);
            ASSERT_TRUE(t_miss.await_task_for(std::chrono::seconds(5)));
            EXPECT_FALSE(c_miss.sync_get());

            ev.set();
            auto c_hit = coro_event_wait_for(ev, std::chrono::milliseconds(50));
            auto t_hit = c_hit.get_task();
            pool.post(t_hit);
            ASSERT_TRUE(t_hit.await_task_for(std::chrono::seconds(5)));
            EXPECT_TRUE(c_hit.sync_get());
        }

        ASSERT_TRUE(pool.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
        fast_task::scheduler::shut_down();
    }

    void verify_closed_pool_fallback_and_retarget(bool enable_counters, bool pool_a_counters) {
        fast_task::scheduler::shut_down();

        // 1. repro_pool_shutdown_fallback: abort_tasks_on_shutdown = false, sleep_for outlives scoped pool
        for (int round = 0; round < 2; ++round) {
            std::atomic<bool> started{false};
            std::atomic<bool> finished{false};
            fast_task::task t;
            {
                auto opts = make_opts(2, 2, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
                opts.abort_tasks_on_shutdown = false;
                auto pool = worker_pool::create(opts);
                ASSERT_TRUE(eventually([&pool] { return pool.stats().active_workers == 2u; }));

                t = fast_task::task::create([&started, &finished] {
                    started.store(true, std::memory_order_release);
                    fast_task::this_task::sleep_for(std::chrono::milliseconds(15));
                    finished.store(true, std::memory_order_release);
                });
                pool.post(t);
                ASSERT_TRUE(eventually([&started] { return started.load(std::memory_order_acquire); }));
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }

            ASSERT_TRUE(t.await_task_for(std::chrono::seconds(3)));
            EXPECT_TRUE(finished.load(std::memory_order_acquire));

            fast_task::scheduler::await_no_tasks();
            const auto rstats = fast_task::scheduler::get_runtime_stats();
            EXPECT_EQ(rstats.executing_tasks, 0u);
            EXPECT_EQ(rstats.in_run_tasks, 0u);
            fast_task::scheduler::shut_down();
        }

        // 2. repro_edge1: abort_tasks_on_shutdown = true, stackfull cv.wait outlives scoped pool
        for (int round = 0; round < 2; ++round) {
            fast_task::mutex mut;
            fast_task::condition_variable cv;
            std::atomic<bool> waiting{false};
            std::atomic<bool> finished{false};
            bool ready = false;
            fast_task::task sf;
            {
                auto opts = make_opts(2, 2, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
                opts.abort_tasks_on_shutdown = true;
                auto pool = worker_pool::create(opts);
                ASSERT_TRUE(eventually([&pool] { return pool.stats().active_workers == 2u; }));

                sf = fast_task::task::create([&mut, &cv, &waiting, &finished, &ready] {
                    std::unique_lock<fast_task::mutex> lk(mut);
                    waiting.store(true, std::memory_order_release);
                    cv.wait(lk, [&ready] { return ready; });
                    finished.store(true, std::memory_order_release);
                });
                pool.post(sf);
                ASSERT_TRUE(eventually([&waiting, &cv] {
                    return waiting.load(std::memory_order_acquire) && cv.has_waiters();
                }));
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }

            {
                std::unique_lock<fast_task::mutex> lk(mut);
                ready = true;
            }
            cv.notify_all();

            ASSERT_TRUE(sf.await_task_for(std::chrono::seconds(3)));
            EXPECT_TRUE(finished.load(std::memory_order_acquire));

            fast_task::scheduler::await_no_tasks();
            const auto rstats = fast_task::scheduler::get_runtime_stats();
            EXPECT_EQ(rstats.executing_tasks, 0u);
            EXPECT_EQ(rstats.in_run_tasks, 0u);
            fast_task::scheduler::shut_down();
        }

        // 3. retarget_task on a closed-pool suspended task (poolB.bind(t) after poolA closes)
        for (bool abort_on_close : {false, true}) {
            auto opts_b = make_opts(2, 2, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
            auto pool_b = worker_pool::create(opts_b);
            ASSERT_TRUE(eventually([&pool_b] { return pool_b.stats().active_workers == 2u; }));

            fast_task::mutex mut;
            fast_task::condition_variable cv;
            std::atomic<bool> waiting{false};
            std::atomic<bool> ran_on_pool_b{false};
            bool ready = false;
            fast_task::task t;

            {
                auto opts_a = make_opts(2, 2, 2, pool_a_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
                opts_a.abort_tasks_on_shutdown = abort_on_close;
                auto pool_a = worker_pool::create(opts_a);
                ASSERT_TRUE(eventually([&pool_a] { return pool_a.stats().active_workers == 2u; }));

                t = fast_task::task::create([&mut, &cv, &waiting, &ran_on_pool_b, &ready, &pool_b] {
                    std::unique_lock<fast_task::mutex> lk(mut);
                    waiting.store(true, std::memory_order_release);
                    cv.wait(lk, [&ready] { return ready; });
                    ran_on_pool_b.store(&fast_task::this_task::current_pool() == &pool_b, std::memory_order_release);
                });
                pool_a.post(t);
                ASSERT_TRUE(eventually([&waiting, &cv] {
                    return waiting.load(std::memory_order_acquire) && cv.has_waiters();
                }));
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }

            pool_b.bind(t);
            if (enable_counters)
                EXPECT_EQ(pool_b.stats().executing_tasks, 1u);

            {
                std::unique_lock<fast_task::mutex> lk(mut);
                ready = true;
            }
            cv.notify_all();

            ASSERT_TRUE(t.await_task_for(std::chrono::seconds(3)));
            EXPECT_TRUE(ran_on_pool_b.load(std::memory_order_acquire));
            ASSERT_TRUE(pool_b.wait_idle(fast_task::clock::now() + std::chrono::seconds(3)));
            EXPECT_EQ(pool_b.stats().executing_tasks, 0u);
            EXPECT_EQ(pool_b.stats().in_run_tasks, 0u);
            EXPECT_EQ(fast_task::scheduler::get_runtime_stats().executing_tasks, 0u);
            fast_task::scheduler::await_no_tasks();
        }

        fast_task::scheduler::shut_down();
    }

    void verify_global_starvation_with_other_pool(bool enable_counters) {
        fast_task::scheduler::shut_down();

        // 1. Suspended task on closing poolA falls back to global_storage() while poolB is active
        {
            auto pool_b = worker_pool::create(make_opts(2, 2, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true));
            ASSERT_TRUE(eventually([&pool_b] { return pool_b.stats().active_workers == 2u; }));

            std::atomic<bool> started{false};
            std::atomic<bool> finished{false};
            fast_task::task t;
            {
                auto opts_a = make_opts(1, 1, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
                opts_a.abort_tasks_on_shutdown = false;
                auto pool_a = worker_pool::create(opts_a);
                ASSERT_TRUE(eventually([&pool_a] { return pool_a.stats().active_workers == 1u; }));

                t = fast_task::task::create([&started, &finished] {
                    started.store(true, std::memory_order_release);
                    fast_task::this_task::sleep_for(std::chrono::milliseconds(30));
                    finished.store(true, std::memory_order_release);
                });
                pool_a.post(t);
                ASSERT_TRUE(eventually([&started] { return started.load(std::memory_order_acquire); }));
            }

            ASSERT_TRUE(t.await_task_for(std::chrono::seconds(3)));
            EXPECT_TRUE(finished.load(std::memory_order_acquire));
            fast_task::scheduler::await_no_tasks();
        }

        // 2. Queued task migrated by shutdown_pool(abort=false) runs on global_storage() while poolB is active
        fast_task::scheduler::shut_down();
        {
            auto pool_b = worker_pool::create(make_opts(2, 2, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true));
            ASSERT_TRUE(eventually([&pool_b] { return pool_b.stats().active_workers == 2u; }));

            std::atomic<bool> ran{false};
            fast_task::task t;
            {
                auto opts_a = make_opts(0, 0, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, false);
                opts_a.abort_tasks_on_shutdown = false;
                auto pool_a = worker_pool::create(opts_a);
                t = fast_task::task::create([&ran] { ran.store(true, std::memory_order_release); });
                pool_a.post(t);
            }
            ASSERT_TRUE(t.await_task_for(std::chrono::seconds(3)));
            EXPECT_TRUE(ran.load(std::memory_order_acquire));
            fast_task::scheduler::await_no_tasks();
        }

        fast_task::scheduler::shut_down();
    }

    void verify_race_start_vs_retarget(bool enable_counters) {
        fast_task::scheduler::shut_down();

        auto pool_a = worker_pool::create(make_opts(2, 2, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true));
        auto pool_b = worker_pool::create(make_opts(2, 2, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true));
        ASSERT_TRUE(eventually([&pool_a, &pool_b] {
            return pool_a.stats().active_workers == 2u && pool_b.stats().active_workers == 2u;
        }));

        for (int round = 0; round < 150; ++round) {
            std::atomic<int> runs{0};
            auto t = fast_task::task::create([&runs] { runs.fetch_add(1, std::memory_order_acq_rel); });
            pool_a.bind(t);

            std::atomic<int> ready{0};
            std::atomic<bool> go{false};
            std::thread starter([&] {
                ready.fetch_add(1, std::memory_order_acq_rel);
                while (!go.load(std::memory_order_acquire))
                    std::this_thread::yield();
                fast_task::scheduler::start(t);
            });
            std::thread retargeter([&] {
                ready.fetch_add(1, std::memory_order_acq_rel);
                while (!go.load(std::memory_order_acquire))
                    std::this_thread::yield();
                pool_b.bind(t);
            });
            while (ready.load(std::memory_order_acquire) < 2)
                std::this_thread::yield();
            go.store(true, std::memory_order_release);
            starter.join();
            retargeter.join();

            ASSERT_TRUE(t.await_task_for(std::chrono::seconds(3)));
            EXPECT_EQ(runs.load(std::memory_order_acquire), 1);
        }

        for (int round = 0; round < 100; ++round) {
            std::atomic<int> runs{0};
            auto t = fast_task::task::create([&runs] { runs.fetch_add(1, std::memory_order_acq_rel); });

            std::atomic<int> ready{0};
            std::atomic<bool> go{false};
            std::thread poster([&] {
                ready.fetch_add(1, std::memory_order_acq_rel);
                while (!go.load(std::memory_order_acquire))
                    std::this_thread::yield();
                pool_a.post(t);
            });
            std::thread retargeter([&] {
                ready.fetch_add(1, std::memory_order_acq_rel);
                while (!go.load(std::memory_order_acquire))
                    std::this_thread::yield();
                pool_b.bind(t);
            });
            while (ready.load(std::memory_order_acquire) < 2)
                std::this_thread::yield();
            go.store(true, std::memory_order_release);
            poster.join();
            retargeter.join();

            ASSERT_TRUE(t.await_task_for(std::chrono::seconds(3)));
            EXPECT_EQ(runs.load(std::memory_order_acquire), 1);
        }

        ASSERT_TRUE(pool_a.wait_idle(fast_task::clock::now() + std::chrono::seconds(3)));
        ASSERT_TRUE(pool_b.wait_idle(fast_task::clock::now() + std::chrono::seconds(3)));
        EXPECT_EQ(pool_a.stats().executing_tasks, 0u);
        EXPECT_EQ(pool_b.stats().executing_tasks, 0u);
        EXPECT_EQ(pool_a.stats().in_run_tasks, 0u);
        EXPECT_EQ(pool_b.stats().in_run_tasks, 0u);
        EXPECT_EQ(fast_task::scheduler::get_runtime_stats().executing_tasks, 0u);

        fast_task::scheduler::shut_down();
    }

    void verify_race_shutdown_0w_vs_start(bool enable_counters) {
        fast_task::scheduler::shut_down();

        {
            auto g = fast_task::task::create([] {});
            worker_pool::global().post(g);
            ASSERT_TRUE(g.await_task_for(std::chrono::seconds(3)));
        }

        for (int round = 0; round < 100; ++round) {
            auto opts = make_opts(0, 0, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, false);
            opts.abort_tasks_on_shutdown = false;
            auto* pool_a = new worker_pool(opts);

            constexpr int T = 4;
            constexpr int N = 4;
            std::vector<fast_task::task> tasks(T * N);
            for (int i = 0; i < T * N; ++i) {
                tasks[i] = fast_task::task::create([] {});
                pool_a->bind(tasks[i]);
            }

            std::atomic<int> ready{0};
            std::atomic<bool> go{false};
            std::vector<std::thread> threads;
            threads.reserve(T);
            for (int th = 0; th < T; ++th) {
                threads.emplace_back([&, th] {
                    ready.fetch_add(1, std::memory_order_acq_rel);
                    while (!go.load(std::memory_order_acquire))
                        std::this_thread::yield();
                    for (int j = 0; j < N; ++j)
                        fast_task::scheduler::start(tasks[th * N + j]);
                });
            }
            while (ready.load(std::memory_order_acquire) < T)
                std::this_thread::yield();
            go.store(true, std::memory_order_release);
            delete pool_a;
            for (auto& th : threads)
                th.join();

            for (int i = 0; i < T * N; ++i) {
                ASSERT_TRUE(tasks[i].await_task_for(std::chrono::seconds(3)))
                    << "round=" << round << " i=" << i;
            }
        }

        // Also verify abort_tasks_on_shutdown=true does not underflow global executing_tasks
        {
            auto opts = make_opts(0, 0, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, false);
            opts.abort_tasks_on_shutdown = true;
            std::vector<fast_task::task> aborted(8);
            {
                auto pool_a = worker_pool::create(opts);
                for (auto& t : aborted) {
                    t = fast_task::task::create([] {});
                    pool_a.post(t);
                }
            }
            for (auto& t : aborted)
                ASSERT_TRUE(t.await_task_for(std::chrono::seconds(3)));
            EXPECT_EQ(worker_pool::global().stats().executing_tasks, 0u);
        }

        fast_task::scheduler::await_no_tasks();
        EXPECT_EQ(fast_task::scheduler::get_runtime_stats().executing_tasks, 0u);
        fast_task::scheduler::shut_down();
    }

    void verify_double_post_and_start_guards(bool enable_counters) {
        fast_task::scheduler::shut_down();

        auto pool_a = worker_pool::create(make_opts(2, 2, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true));
        auto pool_b = worker_pool::create(make_opts(2, 2, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true));
        ASSERT_TRUE(eventually([&pool_a, &pool_b] {
            return pool_a.stats().active_workers == 2u && pool_b.stats().active_workers == 2u;
        }));

        // 1) Re-post after completion must be ignored
        {
            std::atomic<int> runs{0};
            auto t = fast_task::task::create([&runs] { runs.fetch_add(1, std::memory_order_acq_rel); });
            pool_a.post(t);
            ASSERT_TRUE(t.await_task_for(std::chrono::seconds(3)));
            pool_a.post(t);
            ASSERT_TRUE(pool_a.wait_idle(fast_task::clock::now() + std::chrono::seconds(2)));
            EXPECT_EQ(runs.load(std::memory_order_acquire), 1);
        }

        // 2) Re-post while queued (paused pool) or running must be ignored
        {
            pool_a.pause();
            std::atomic<int> runs{0};
            auto t = fast_task::task::create([&runs] { runs.fetch_add(1, std::memory_order_acq_rel); });
            pool_a.post(t);
            pool_b.post(t);
            pool_a.post(t);
            pool_a.resume();
            ASSERT_TRUE(t.await_task_for(std::chrono::seconds(3)));
            ASSERT_TRUE(pool_a.wait_idle(fast_task::clock::now() + std::chrono::seconds(2)));
            ASSERT_TRUE(pool_b.wait_idle(fast_task::clock::now() + std::chrono::seconds(2)));
            EXPECT_EQ(runs.load(std::memory_order_acquire), 1);
        }

        // 3) Concurrent pool_a.post(t) vs pool_b.post(t)
        for (int round = 0; round < 200; ++round) {
            std::atomic<int> runs{0};
            auto t = fast_task::task::create([&runs] { runs.fetch_add(1, std::memory_order_acq_rel); });
            std::atomic<int> ready{0};
            std::atomic<bool> go{false};
            std::thread ta([&] {
                ready.fetch_add(1, std::memory_order_acq_rel);
                while (!go.load(std::memory_order_acquire)) {}
                pool_a.post(t);
            });
            std::thread tb([&] {
                ready.fetch_add(1, std::memory_order_acq_rel);
                while (!go.load(std::memory_order_acquire)) {}
                pool_b.post(t);
            });
            while (ready.load(std::memory_order_acquire) < 2) {}
            go.store(true, std::memory_order_release);
            ta.join();
            tb.join();
            ASSERT_TRUE(t.await_task_for(std::chrono::seconds(3))) << "round=" << round;
            EXPECT_EQ(runs.load(std::memory_order_acquire), 1) << "round=" << round;
        }

        // 4) Concurrent scheduler::start(t) vs pool_b.post(t)
        for (int round = 0; round < 200; ++round) {
            std::atomic<int> runs{0};
            auto t = fast_task::task::create([&runs] { runs.fetch_add(1, std::memory_order_acq_rel); });
            pool_a.bind(t);
            std::atomic<int> ready{0};
            std::atomic<bool> go{false};
            std::thread ta([&] {
                ready.fetch_add(1, std::memory_order_acq_rel);
                while (!go.load(std::memory_order_acquire)) {}
                fast_task::scheduler::start(t);
            });
            std::thread tb([&] {
                ready.fetch_add(1, std::memory_order_acq_rel);
                while (!go.load(std::memory_order_acquire)) {}
                pool_b.post(t);
            });
            while (ready.load(std::memory_order_acquire) < 2) {}
            go.store(true, std::memory_order_release);
            ta.join();
            tb.join();
            ASSERT_TRUE(t.await_task_for(std::chrono::seconds(3))) << "round=" << round;
            EXPECT_EQ(runs.load(std::memory_order_acquire), 1) << "round=" << round;
        }

        ASSERT_TRUE(pool_a.wait_idle(fast_task::clock::now() + std::chrono::seconds(2)));
        ASSERT_TRUE(pool_b.wait_idle(fast_task::clock::now() + std::chrono::seconds(2)));
        fast_task::scheduler::await_no_tasks();
        EXPECT_EQ(fast_task::scheduler::get_runtime_stats().executing_tasks, 0u);
        fast_task::scheduler::shut_down();
    }

    void verify_aba_pool_slot_reuse_accounting(bool enable_counters) {
        fast_task::scheduler::shut_down();

        std::atomic<bool> t1_started{false};
        std::atomic<bool> t1_finished{false};
        fast_task::task t1;

        fast_task::mutex cv_mut;
        fast_task::condition_variable cv_wait;
        std::atomic<bool> t_cv_waiting{false};
        std::atomic<bool> t_cv_finished{false};
        bool cv_go = false;
        fast_task::task t_cv;

        uint32_t slot_a = UINT32_MAX;
        {
            auto opts_a = make_opts(1, 1, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
            opts_a.abort_tasks_on_shutdown = false;
            auto pool_a = worker_pool::create(opts_a);
            slot_a = pool_a.stats().ordinal;
            ASSERT_TRUE(eventually([&pool_a] { return pool_a.stats().active_workers == 1u; }));

            t1 = fast_task::task::create([&] {
                t1_started.store(true, std::memory_order_release);
                fast_task::this_task::sleep_for(std::chrono::milliseconds(50));
                t1_finished.store(true, std::memory_order_release);
            });
            t_cv = fast_task::task::create([&] {
                std::unique_lock<fast_task::mutex> lk(cv_mut);
                t_cv_waiting.store(true, std::memory_order_release);
                cv_wait.wait(lk, [&] { return cv_go; });
                t_cv_finished.store(true, std::memory_order_release);
            });
            pool_a.post(t1);
            pool_a.post(t_cv);
            ASSERT_TRUE(eventually([&] {
                return t1_started.load(std::memory_order_acquire) &&
                       t_cv_waiting.load(std::memory_order_acquire) &&
                       cv_wait.has_waiters();
            }));
        }

        auto opts_c = make_opts(1, 1, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
        opts_c.abort_tasks_on_shutdown = false;
        auto pool_c = worker_pool::create(opts_c);
        ASSERT_TRUE(eventually([&pool_c] { return pool_c.stats().active_workers == 1u; }));
        ASSERT_EQ(pool_c.stats().ordinal, slot_a);

        // Retarget t_cv onto pool_c while t_cv still holds stale generation from pool_a
        pool_c.bind(t_cv);
        {
            std::unique_lock<fast_task::mutex> lk(cv_mut);
            cv_go = true;
        }
        cv_wait.notify_all();

        ASSERT_TRUE(t1.await_task_for(std::chrono::seconds(3)));
        ASSERT_TRUE(t_cv.await_task_for(std::chrono::seconds(3)));
        EXPECT_TRUE(t1_finished.load(std::memory_order_acquire));
        EXPECT_TRUE(t_cv_finished.load(std::memory_order_acquire));
        ASSERT_TRUE(pool_c.wait_idle(fast_task::clock::now() + std::chrono::seconds(2)));

        if (enable_counters) {
            fast_task::mutex mut2;
            fast_task::condition_variable cv2;
            std::atomic<bool> t2_waiting{false};
            bool ready2 = false;
            auto t2 = fast_task::task::create([&] {
                std::unique_lock<fast_task::mutex> lk(mut2);
                t2_waiting.store(true, std::memory_order_release);
                cv2.wait(lk, [&] { return ready2; });
            });
            pool_c.post(t2);
            ASSERT_TRUE(eventually([&] {
                return t2_waiting.load(std::memory_order_acquire) && cv2.has_waiters();
            }));
            EXPECT_EQ(pool_c.stats().executing_tasks, 1u);
            EXPECT_FALSE(pool_c.wait_idle(fast_task::clock::now() + std::chrono::milliseconds(15)));

            {
                std::unique_lock<fast_task::mutex> lk(mut2);
                ready2 = true;
            }
            cv2.notify_all();
            ASSERT_TRUE(t2.await_task_for(std::chrono::seconds(3)));
            ASSERT_TRUE(pool_c.wait_idle(fast_task::clock::now() + std::chrono::seconds(2)));
            EXPECT_EQ(pool_c.stats().executing_tasks, 0u);
        }

        fast_task::scheduler::await_no_tasks();
        EXPECT_EQ(fast_task::scheduler::get_runtime_stats().executing_tasks, 0u);
        fast_task::scheduler::shut_down();
    }

    void verify_non_driver_pool_close_pending_timer(bool enable_counters) {
        fast_task::scheduler::shut_down();

        // Case A: Peer pool has allow_driver_polling = false
        {
            auto opts_b = make_opts(2, 2, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
            opts_b.allow_driver_polling = false;
            auto pool_b = worker_pool::create(opts_b);
            ASSERT_TRUE(eventually([&pool_b] { return pool_b.stats().active_workers == 2u; }));

            std::atomic<bool> started{false};
            std::atomic<bool> finished{false};
            fast_task::task t;
            {
                auto opts_a = make_opts(1, 1, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
                opts_a.allow_driver_polling = false;
                opts_a.abort_tasks_on_shutdown = false;
                auto pool_a = worker_pool::create(opts_a);
                t = fast_task::task::create([&] {
                    started.store(true, std::memory_order_release);
                    fast_task::this_task::sleep_for(std::chrono::milliseconds(35));
                    finished.store(true, std::memory_order_release);
                });
                pool_a.post(t);
                ASSERT_TRUE(eventually([&] { return started.load(std::memory_order_acquire); }));
            }

            EXPECT_TRUE(eventually([&] { return finished.load(std::memory_order_acquire); }, std::chrono::seconds(3)));
            ASSERT_TRUE(t.await_task_for(std::chrono::seconds(2)));
            fast_task::scheduler::await_no_tasks();
            fast_task::scheduler::shut_down();
        }

        // Case B: Peer pool has allow_driver_polling = true, 0 workers, and an idle joined host worker_context
        {
            auto opts_b = make_opts(0, 0, 4, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, false);
            opts_b.allow_driver_polling = true;
            auto pool_b = worker_pool::create(opts_b);
            worker_context idle_host_ctx;
            pool_b.join_pool(idle_host_ctx);

            std::atomic<bool> started{false};
            std::atomic<bool> finished{false};
            fast_task::task t;
            {
                auto opts_a = make_opts(1, 1, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
                opts_a.allow_driver_polling = false;
                opts_a.abort_tasks_on_shutdown = false;
                auto pool_a = worker_pool::create(opts_a);
                t = fast_task::task::create([&] {
                    started.store(true, std::memory_order_release);
                    fast_task::this_task::sleep_for(std::chrono::milliseconds(35));
                    finished.store(true, std::memory_order_release);
                });
                pool_a.post(t);
                ASSERT_TRUE(eventually([&] { return started.load(std::memory_order_acquire); }));
            }

            EXPECT_TRUE(eventually([&] { return finished.load(std::memory_order_acquire); }, std::chrono::seconds(3)));
            pool_b.leave_pool(idle_host_ctx);
            ASSERT_TRUE(t.await_task_for(std::chrono::seconds(2)));
            fast_task::scheduler::await_no_tasks();
            fast_task::scheduler::shut_down();
        }
    }

    void verify_zero_worker_dynamic_pool_wakeups(bool enable_counters) {
        fast_task::scheduler::shut_down();

        auto pool_a = worker_pool::create(make_opts(1, 1, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true));
        ASSERT_TRUE(eventually([&pool_a] { return pool_a.stats().active_workers == 1u; }));

        // 1) this_task::switch_to into a 0-worker dynamic pool
        {
            auto pool_b = worker_pool::create(make_opts(0, 0, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, false));
            ASSERT_EQ(pool_b.stats().live_threads, 0u);
            std::atomic<bool> ran_on_b{false};
            auto t = fast_task::task::create([&] {
                fast_task::this_task::switch_to(pool_b);
                ran_on_b.store(&fast_task::this_task::current_pool() == &pool_b, std::memory_order_release);
            });
            pool_a.post(t);
            ASSERT_TRUE(t.await_task_for(std::chrono::seconds(3)));
            EXPECT_TRUE(ran_on_b.load(std::memory_order_acquire));
            EXPECT_TRUE(pool_b.wait_idle(fast_task::clock::now() + std::chrono::seconds(2)));
        }

        // 2) bind + scheduler::schedule timer expiry into a 0-worker dynamic pool
        {
            auto pool_b = worker_pool::create(make_opts(0, 0, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, false));
            ASSERT_EQ(pool_b.stats().live_threads, 0u);
            std::atomic<bool> ran_on_b{false};
            auto t = fast_task::task::create([&] {
                ran_on_b.store(&fast_task::this_task::current_pool() == &pool_b, std::memory_order_release);
            });
            pool_b.bind(t);
            fast_task::scheduler::schedule(t, std::chrono::milliseconds(10));
            ASSERT_TRUE(t.await_task_for(std::chrono::seconds(3)));
            EXPECT_TRUE(ran_on_b.load(std::memory_order_acquire));
            EXPECT_TRUE(pool_b.wait_idle(fast_task::clock::now() + std::chrono::seconds(2)));
        }

        // 3) bind while suspended on auto_reset_event -> ev.set() into a 0-worker dynamic pool
        {
            auto pool_b = worker_pool::create(make_opts(0, 0, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, false));
            ASSERT_EQ(pool_b.stats().live_threads, 0u);
            fast_task::auto_reset_event ev;
            std::atomic<bool> waiting{false};
            std::atomic<bool> resumed_on_b{false};
            auto t = fast_task::task::create([&] {
                waiting.store(true, std::memory_order_release);
                ev.wait();
                resumed_on_b.store(&fast_task::this_task::current_pool() == &pool_b, std::memory_order_release);
            });
            pool_a.post(t);
            ASSERT_TRUE(eventually([&] { return waiting.load(std::memory_order_acquire); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
            pool_b.bind(t);
            ev.set();
            ASSERT_TRUE(t.await_task_for(std::chrono::seconds(3)));
            EXPECT_TRUE(resumed_on_b.load(std::memory_order_acquire));
            EXPECT_TRUE(pool_b.wait_idle(fast_task::clock::now() + std::chrono::seconds(2)));
        }

        // 4) Cold timer wake (driver flush_cold) into a 0-worker dynamic pool when counters enabled
        if (enable_counters) {
            std::atomic<bool> blocker_in{false};
            std::atomic<bool> release_blocker{false};
            auto blocker = fast_task::task::create([&] {
                blocker_in.store(true, std::memory_order_release);
                while (!release_blocker.load(std::memory_order_acquire))
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
            });
            pool_a.post(blocker);
            ASSERT_TRUE(eventually([&] { return blocker_in.load(std::memory_order_acquire); }));

            auto pool_b = worker_pool::create(make_opts(0, 0, 2, true, queue_policy::work_stealing_lifo, idle_policy::wait, false));
            ASSERT_EQ(pool_b.stats().live_threads, 0u);
            std::atomic<bool> ran_on_b{false};
            auto cold_t = fast_task::task::create([&] {
                ran_on_b.store(&fast_task::this_task::current_pool() == &pool_b, std::memory_order_release);
            });
            {
                max_running_guard limit_guard(1);
                pool_b.bind(cold_t);
                fast_task::scheduler::schedule(cold_t, std::chrono::milliseconds(20));
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
            }
            release_blocker.store(true, std::memory_order_release);
            ASSERT_TRUE(blocker.await_task_for(std::chrono::seconds(3)));
            ASSERT_TRUE(cold_t.await_task_for(std::chrono::seconds(3)));
            EXPECT_TRUE(ran_on_b.load(std::memory_order_acquire));
            EXPECT_TRUE(pool_b.wait_idle(fast_task::clock::now() + std::chrono::seconds(2)));
        }

        fast_task::scheduler::await_no_tasks();
        EXPECT_EQ(fast_task::scheduler::get_runtime_stats().executing_tasks, 0u);
        fast_task::scheduler::shut_down();
    }

    void verify_non_driver_pool_close_with_idle_global_host_context(bool enable_counters) {
        fast_task::scheduler::shut_down();

        worker_pool_options gopts;
        gopts.min_workers = 0;
        gopts.max_workers = 4;
        gopts.initial_workers = 0;
        gopts.start_with_worker_per_core = false;
        gopts.fixed_workers = false;
        gopts.enable_counters = enable_counters;
        worker_pool::configure_global(gopts);

        worker_context idle_global_ctx;
        worker_pool::global().join_pool(idle_global_ctx);
        ASSERT_EQ(worker_pool::global().stats().live_threads, 1u);
        ASSERT_EQ(worker_pool::global().stats().active_workers, 0u);

        std::atomic<bool> started{false};
        std::atomic<bool> finished{false};
        fast_task::task t;
        {
            auto opts_a = make_opts(1, 1, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
            opts_a.allow_driver_polling = false;
            opts_a.abort_tasks_on_shutdown = false;
            auto pool_a = worker_pool::create(opts_a);
            t = fast_task::task::create([&] {
                started.store(true, std::memory_order_release);
                fast_task::this_task::sleep_for(std::chrono::milliseconds(30));
                finished.store(true, std::memory_order_release);
            });
            pool_a.post(t);
            ASSERT_TRUE(eventually([&] { return started.load(std::memory_order_acquire); }));
        }

        EXPECT_TRUE(eventually([&] { return finished.load(std::memory_order_acquire); }, std::chrono::seconds(3)));
        worker_pool::global().leave_pool(idle_global_ctx);
        ASSERT_TRUE(t.await_task_for(std::chrono::seconds(2)));

        fast_task::scheduler::await_no_tasks();
        EXPECT_EQ(fast_task::scheduler::get_runtime_stats().executing_tasks, 0u);
        fast_task::scheduler::shut_down();

        worker_pool_options default_gopts;
        default_gopts.enable_counters = enable_counters;
        worker_pool::configure_global(default_gopts);
        fast_task::scheduler::shut_down();
    }

    void verify_dynamic_driver_scale_down_handoff(bool enable_counters) {
        fast_task::scheduler::shut_down();

        // 4a: Non-global dynamic driver pool scales to 0 while its own task sleeps on timer
        {
            ASSERT_EQ(worker_pool::global().stats().active_workers, 0u);
            auto opts_b = make_opts(1, 0, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, false);
            opts_b.allow_driver_polling = true;
            auto pool_b = worker_pool::create(opts_b);
            ASSERT_TRUE(eventually([&pool_b] { return pool_b.stats().active_workers == 1u; }));

            std::atomic<bool> sleeping{false};
            std::atomic<bool> woke{false};
            auto t = fast_task::task::create([&] {
                sleeping.store(true, std::memory_order_release);
                fast_task::this_task::sleep_for(std::chrono::milliseconds(35));
                woke.store(true, std::memory_order_release);
            });
            pool_b.post(t);
            ASSERT_TRUE(eventually([&] { return sleeping.load(std::memory_order_acquire); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(2));

            pool_b.remove_workers(1);
            ASSERT_TRUE(eventually([&pool_b] { return pool_b.stats().active_workers == 0u; }));
            EXPECT_TRUE(eventually([&] { return woke.load(std::memory_order_acquire); }, std::chrono::seconds(3)));
            ASSERT_TRUE(t.await_task_for(std::chrono::seconds(2)));
            EXPECT_TRUE(pool_b.wait_idle(fast_task::clock::now() + std::chrono::seconds(2)));
            fast_task::scheduler::await_no_tasks();
            fast_task::scheduler::shut_down();
        }

        // 4b: Global pool configured min=0, initial=1 scales to 0 while its own task sleeps on timer
        {
            worker_pool_options gopts;
            gopts.min_workers = 0;
            gopts.max_workers = 4;
            gopts.initial_workers = 1;
            gopts.start_with_worker_per_core = false;
            gopts.fixed_workers = false;
            gopts.enable_counters = enable_counters;
            worker_pool::configure_global(gopts);

            std::atomic<bool> sleeping{false};
            std::atomic<bool> woke{false};
            auto t = fast_task::task::create([&] {
                sleeping.store(true, std::memory_order_release);
                fast_task::this_task::sleep_for(std::chrono::milliseconds(35));
                woke.store(true, std::memory_order_release);
            });
            worker_pool::global().post(t);
            ASSERT_TRUE(eventually([&] { return sleeping.load(std::memory_order_acquire); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(2));

            worker_pool::global().remove_workers(1);
            EXPECT_TRUE(eventually([&] { return woke.load(std::memory_order_acquire); }, std::chrono::seconds(3)));
            EXPECT_TRUE(eventually([] { return worker_pool::global().stats().active_workers == 0u; }, std::chrono::seconds(3)));
            ASSERT_TRUE(t.await_task_for(std::chrono::seconds(2)));

            fast_task::scheduler::await_no_tasks();
            fast_task::scheduler::shut_down();
            worker_pool_options default_gopts;
            default_gopts.enable_counters = enable_counters;
            worker_pool::configure_global(default_gopts);
            fast_task::scheduler::shut_down();
        }

        // 4c: Non-driver peer pool has pending timer while dynamic driver pool scales to 0
        {
            ASSERT_EQ(worker_pool::global().stats().active_workers, 0u);
            auto opts_a = make_opts(1, 1, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
            opts_a.allow_driver_polling = false;
            auto pool_a = worker_pool::create(opts_a);

            auto opts_b = make_opts(1, 0, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, false);
            opts_b.allow_driver_polling = true;
            auto pool_b = worker_pool::create(opts_b);

            ASSERT_TRUE(eventually([&pool_a, &pool_b] {
                return pool_a.stats().active_workers == 1u && pool_b.stats().active_workers == 1u;
            }));

            std::atomic<bool> sleeping{false};
            std::atomic<bool> woke{false};
            auto t = fast_task::task::create([&] {
                sleeping.store(true, std::memory_order_release);
                fast_task::this_task::sleep_for(std::chrono::milliseconds(35));
                woke.store(true, std::memory_order_release);
            });
            pool_a.post(t);
            ASSERT_TRUE(eventually([&] { return sleeping.load(std::memory_order_acquire); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(2));

            pool_b.remove_workers(1);
            ASSERT_TRUE(eventually([&pool_b] { return pool_b.stats().active_workers == 0u; }));
            EXPECT_TRUE(pool_a.wait_idle(fast_task::clock::now() + std::chrono::seconds(3)));
            EXPECT_TRUE(woke.load(std::memory_order_acquire));
            ASSERT_TRUE(t.await_task_for(std::chrono::seconds(2)));

            fast_task::scheduler::await_no_tasks();
            fast_task::scheduler::shut_down();
        }

        // 4d: Dynamic driver pool scales to 0 while global has fixed_workers=true, initial=0 (cannot spawn)
        {
            worker_pool_options gopts;
            gopts.min_workers = 0;
            gopts.max_workers = 0;
            gopts.initial_workers = 0;
            gopts.start_with_worker_per_core = false;
            gopts.fixed_workers = true;
            gopts.enable_counters = enable_counters;
            worker_pool::configure_global(gopts);

            auto opts_a = make_opts(1, 1, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
            opts_a.allow_driver_polling = false;
            auto pool_a = worker_pool::create(opts_a);

            auto opts_b = make_opts(1, 0, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, false);
            opts_b.allow_driver_polling = true;
            auto pool_b = worker_pool::create(opts_b);

            ASSERT_TRUE(eventually([&pool_a, &pool_b] {
                return pool_a.stats().active_workers == 1u && pool_b.stats().active_workers == 1u;
            }));

            std::atomic<bool> sleeping{false};
            std::atomic<bool> woke{false};
            auto t = fast_task::task::create([&] {
                sleeping.store(true, std::memory_order_release);
                fast_task::this_task::sleep_for(std::chrono::milliseconds(35));
                woke.store(true, std::memory_order_release);
            });
            pool_a.post(t);
            ASSERT_TRUE(eventually([&] { return sleeping.load(std::memory_order_acquire); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(2));

            pool_b.remove_workers(1);
            EXPECT_TRUE(pool_a.wait_idle(fast_task::clock::now() + std::chrono::seconds(3)));
            EXPECT_TRUE(woke.load(std::memory_order_acquire));
            EXPECT_TRUE(eventually([&pool_b] { return pool_b.stats().active_workers == 0u; }, std::chrono::seconds(3)));
            ASSERT_TRUE(t.await_task_for(std::chrono::seconds(2)));

            fast_task::scheduler::await_no_tasks();
            fast_task::scheduler::shut_down();
            worker_pool_options default_gopts;
            default_gopts.enable_counters = enable_counters;
            worker_pool::configure_global(default_gopts);
            fast_task::scheduler::shut_down();
        }
    }

    void verify_driver_handoff_to_sleeping_peer_and_retirement(bool enable_counters) {
        fast_task::scheduler::shut_down();

        // Pattern 4c: dynamic driver pool scales to 0 while peer driver pool is asleep on work_event
        for (int iter = 0; iter < 10; ++iter) {
            worker_pool_options gopts = make_opts(0, 0, 0, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
            gopts.allow_driver_polling = true;
            worker_pool::configure_global(gopts);

            auto opts_a = make_opts(1, 1, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
            opts_a.allow_driver_polling = false;
            auto pool_a = worker_pool::create(opts_a);

            auto opts_b = make_opts(1, 0, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, false);
            opts_b.allow_driver_polling = true;
            auto pool_b = worker_pool::create(opts_b);

            auto opts_c = make_opts(1, 1, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
            opts_c.allow_driver_polling = true;
            auto pool_c = worker_pool::create(opts_c);

            ASSERT_TRUE(eventually([&] {
                return pool_a.stats().active_workers == 1u &&
                       pool_b.stats().active_workers == 1u &&
                       pool_c.stats().active_workers == 1u;
            }));

            std::atomic<bool> b_done{false};
            auto tb = fast_task::task::create([&] {
                fast_task::this_task::sleep_for(std::chrono::milliseconds(4));
                b_done.store(true, std::memory_order_release);
            });
            pool_b.post(tb);
            ASSERT_TRUE(eventually([&] { return b_done.load(std::memory_order_acquire); }));

            std::atomic<bool> a_done{false};
            auto ta = fast_task::task::create([&] {
                fast_task::this_task::sleep_for(std::chrono::milliseconds(5));
                a_done.store(true, std::memory_order_release);
            });
            std::thread shrinker([&] { pool_b.remove_workers(1); });
            pool_a.post(ta);
            shrinker.join();

            ASSERT_TRUE(ta.await_task_for(std::chrono::seconds(2)));
            EXPECT_TRUE(a_done.load(std::memory_order_acquire));

            fast_task::scheduler::await_no_tasks();
            fast_task::scheduler::shut_down();
            worker_pool_options default_gopts;
            default_gopts.enable_counters = enable_counters;
            worker_pool::configure_global(default_gopts);
            fast_task::scheduler::shut_down();
        }

        // Pattern 3b: ephemeral driver pool destruction churn while global is asleep and pool_a calls wait_idle
        {
            worker_pool_options gopts = make_opts(1, 0, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, false);
            gopts.allow_driver_polling = true;
            worker_pool::configure_global(gopts);
            worker_pool::global().add_workers(1);

            auto opts_a = make_opts(1, 1, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
            opts_a.allow_driver_polling = false;
            auto pool_a = worker_pool::create(opts_a);
            ASSERT_TRUE(eventually([&] {
                return worker_pool::global().stats().active_workers == 1u &&
                       pool_a.stats().active_workers == 1u;
            }));

            std::atomic<bool> stop{false};
            std::thread churner([&] {
                for (int i = 0; i < 15 && !stop.load(std::memory_order_relaxed); ++i) {
                    auto opts_tmp = make_opts(1, 1, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
                    opts_tmp.allow_driver_polling = true;
                    auto tmp = worker_pool::create(opts_tmp);
                    auto tt = fast_task::task::create([] {
                        fast_task::this_task::sleep_for(std::chrono::milliseconds(2));
                    });
                    tmp.post(tt);
                    tt.await_task_for(std::chrono::seconds(2));
                }
            });

            for (int i = 0; i < 15; ++i) {
                auto t = fast_task::task::create([] {
                    fast_task::this_task::sleep_for(std::chrono::milliseconds(4));
                });
                pool_a.post(t);
                EXPECT_TRUE(pool_a.wait_idle(fast_task::clock::now() + std::chrono::seconds(2)));
                ASSERT_TRUE(t.await_task_for(std::chrono::seconds(2)));
            }
            stop.store(true, std::memory_order_release);
            churner.join();

            fast_task::scheduler::await_no_tasks();
            fast_task::scheduler::shut_down();
            worker_pool_options default_gopts;
            default_gopts.enable_counters = enable_counters;
            worker_pool::configure_global(default_gopts);
            fast_task::scheduler::shut_down();
        }

        // Pattern 2a: concurrent request_workers(0/1) + pause/resume vs non-driver pool timers
        {
            worker_pool_options gopts = make_opts(0, 0, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, false);
            gopts.allow_driver_polling = true;
            worker_pool::configure_global(gopts);

            auto opts_a = make_opts(2, 2, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
            opts_a.allow_driver_polling = false;
            auto pool_a = worker_pool::create(opts_a);

            auto opts_b = make_opts(1, 0, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, false);
            opts_b.allow_driver_polling = true;
            auto pool_b = worker_pool::create(opts_b);

            ASSERT_TRUE(eventually([&] {
                return pool_a.stats().active_workers == 2u && pool_b.stats().active_workers == 1u;
            }));

            std::atomic<bool> stop{false};
            std::thread mutator([&] {
                for (int r = 0; r < 50 && !stop.load(std::memory_order_relaxed); ++r) {
                    pool_b.request_workers((r % 2 == 0) ? 0 : 1);
                    if (r % 7 == 0) {
                        pool_b.pause();
                        std::this_thread::sleep_for(std::chrono::microseconds(200));
                        pool_b.resume();
                    }
                    std::this_thread::sleep_for(std::chrono::microseconds(150));
                }
                pool_b.resume();
                pool_b.request_workers(0);
            });

            std::vector<fast_task::task> timers;
            timers.reserve(25);
            for (int i = 0; i < 25; ++i) {
                auto t = fast_task::task::create([] {
                    fast_task::this_task::sleep_for(std::chrono::milliseconds(3));
                });
                timers.push_back(t);
                pool_a.post(t);
                std::this_thread::sleep_for(std::chrono::microseconds(300));
            }
            stop.store(true, std::memory_order_release);
            mutator.join();

            for (auto& t : timers)
                EXPECT_TRUE(t.await_task_for(std::chrono::seconds(3)));

            fast_task::scheduler::await_no_tasks();
            fast_task::scheduler::shut_down();
            worker_pool_options default_gopts;
            default_gopts.enable_counters = enable_counters;
            worker_pool::configure_global(default_gopts);
            fast_task::scheduler::shut_down();
        }
    }

    void verify_wake_driver_candidate_host_context_waiters(bool enable_counters) {
        fast_task::scheduler::shut_down();

        // Pattern 5a: non-driver host worker_context waiting on global (min=0, initial=0)
        {
            worker_pool_options gopts = make_opts(0, 0, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, false);
            gopts.allow_driver_polling = true;
            worker_pool::configure_global(gopts);

            auto opts_a = make_opts(1, 1, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
            opts_a.allow_driver_polling = false;
            auto pool_a = worker_pool::create(opts_a);

            std::atomic<bool> host_waiting{false};
            std::atomic<bool> stop_host{false};
            std::atomic<bool> host_exited{false};
            std::thread host([&] {
                fast_task::scheduler::worker_context_options copts;
                copts.allow_driver_polling = false;
                worker_context ctx(copts);
                worker_pool::global().join_pool(ctx);
                host_waiting.store(true, std::memory_order_release);
                while (!stop_host.load(std::memory_order_acquire))
                    (void)ctx.next_until(fast_task::clock::now() + std::chrono::milliseconds(25));
                host_exited.store(true, std::memory_order_release);
            });
            ASSERT_TRUE(eventually([&] { return host_waiting.load(std::memory_order_acquire); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(15));

            std::atomic<bool> done{false};
            auto t = fast_task::task::create([&] {
                fast_task::this_task::sleep_for(std::chrono::milliseconds(20));
                done.store(true, std::memory_order_release);
            });
            pool_a.post(t);

            EXPECT_TRUE(eventually([&] { return done.load(std::memory_order_acquire); }, std::chrono::seconds(2)));
            stop_host.store(true, std::memory_order_release);
            while (!host_exited.load(std::memory_order_acquire)) {
                worker_pool::global().post(fast_task::task::create([] {}));
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            host.join();
            ASSERT_TRUE(t.await_task_for(std::chrono::seconds(2)));

            fast_task::scheduler::await_no_tasks();
            fast_task::scheduler::shut_down();
            worker_pool_options default_gopts;
            default_gopts.enable_counters = enable_counters;
            worker_pool::configure_global(default_gopts);
            fast_task::scheduler::shut_down();
        }

        // Pattern 5b: non-driver host worker_context waiting on dormant pool_b (global max_limit==0)
        {
            worker_pool_options gopts = make_opts(0, 0, 0, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
            gopts.allow_driver_polling = true;
            worker_pool::configure_global(gopts);

            auto opts_a = make_opts(1, 1, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
            opts_a.allow_driver_polling = false;
            auto pool_a = worker_pool::create(opts_a);

            auto opts_b = make_opts(1, 0, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, false);
            opts_b.allow_driver_polling = true;
            auto pool_b = worker_pool::create(opts_b);
            ASSERT_TRUE(eventually([&] { return pool_b.stats().active_workers == 1u; }));
            pool_b.remove_workers(1);
            ASSERT_TRUE(eventually([&] {
                return pool_b.stats().active_workers == 0u && pool_b.stats().dormant_workers == 1u;
            }));

            std::atomic<bool> host_waiting{false};
            std::atomic<bool> stop_host{false};
            std::atomic<bool> host_exited{false};
            std::thread host([&] {
                fast_task::scheduler::worker_context_options copts;
                copts.allow_driver_polling = false;
                worker_context ctx(copts);
                pool_b.join_pool(ctx);
                host_waiting.store(true, std::memory_order_release);
                while (!stop_host.load(std::memory_order_acquire))
                    (void)ctx.next_until(fast_task::clock::now() + std::chrono::milliseconds(25));
                host_exited.store(true, std::memory_order_release);
            });
            ASSERT_TRUE(eventually([&] { return host_waiting.load(std::memory_order_acquire); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(15));

            std::atomic<bool> done{false};
            auto t = fast_task::task::create([&] {
                fast_task::this_task::sleep_for(std::chrono::milliseconds(20));
                done.store(true, std::memory_order_release);
            });
            pool_a.post(t);

            EXPECT_TRUE(eventually([&] { return done.load(std::memory_order_acquire); }, std::chrono::seconds(2)));
            stop_host.store(true, std::memory_order_release);
            while (!host_exited.load(std::memory_order_acquire)) {
                pool_b.post(fast_task::task::create([] {}));
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            host.join();
            ASSERT_TRUE(t.await_task_for(std::chrono::seconds(2)));

            fast_task::scheduler::await_no_tasks();
            fast_task::scheduler::shut_down();
            worker_pool_options default_gopts;
            default_gopts.enable_counters = enable_counters;
            worker_pool::configure_global(default_gopts);
            fast_task::scheduler::shut_down();
        }

        // Pattern 5c: driver-capable host worker_context waiting in next_until(now + 500ms) before timer arrives
        {
            worker_pool_options gopts = make_opts(0, 0, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, false);
            gopts.allow_driver_polling = true;
            worker_pool::configure_global(gopts);

            auto opts_a = make_opts(1, 1, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
            opts_a.allow_driver_polling = false;
            auto pool_a = worker_pool::create(opts_a);

            std::atomic<bool> host_waiting{false};
            std::atomic<bool> stop_host{false};
            std::atomic<bool> host_exited{false};
            std::thread host([&] {
                fast_task::scheduler::worker_context_options copts;
                copts.allow_driver_polling = true;
                worker_context ctx(copts);
                worker_pool::global().join_pool(ctx);
                host_waiting.store(true, std::memory_order_release);
                while (!stop_host.load(std::memory_order_acquire))
                    (void)ctx.next_until(fast_task::clock::now() + std::chrono::milliseconds(25));
                host_exited.store(true, std::memory_order_release);
            });
            ASSERT_TRUE(eventually([&] { return host_waiting.load(std::memory_order_acquire); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(15));

            std::atomic<bool> done{false};
            auto t = fast_task::task::create([&] {
                fast_task::this_task::sleep_for(std::chrono::milliseconds(20));
                done.store(true, std::memory_order_release);
            });
            pool_a.post(t);

            EXPECT_TRUE(eventually([&] { return done.load(std::memory_order_acquire); }, std::chrono::seconds(2)));
            stop_host.store(true, std::memory_order_release);
            while (!host_exited.load(std::memory_order_acquire)) {
                worker_pool::global().post(fast_task::task::create([] {}));
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            host.join();
            ASSERT_TRUE(t.await_task_for(std::chrono::seconds(2)));

            fast_task::scheduler::await_no_tasks();
            fast_task::scheduler::shut_down();
            worker_pool_options default_gopts;
            default_gopts.enable_counters = enable_counters;
            worker_pool::configure_global(default_gopts);
            fast_task::scheduler::shut_down();
        }

        // Pattern 5d: active pool_b + non-driver host worker_context on pool_b (notify_all path)
        {
            worker_pool_options gopts = make_opts(0, 0, 0, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
            gopts.allow_driver_polling = true;
            worker_pool::configure_global(gopts);

            auto opts_a = make_opts(1, 1, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
            opts_a.allow_driver_polling = false;
            auto pool_a = worker_pool::create(opts_a);

            auto opts_b = make_opts(1, 1, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
            opts_b.allow_driver_polling = true;
            auto pool_b = worker_pool::create(opts_b);
            ASSERT_TRUE(eventually([&] { return pool_b.stats().active_workers == 1u; }));

            std::atomic<bool> host_waiting{false};
            std::atomic<bool> stop_host{false};
            std::atomic<bool> host_exited{false};
            std::thread host([&] {
                fast_task::scheduler::worker_context_options copts;
                copts.allow_driver_polling = false;
                worker_context ctx(copts);
                pool_b.join_pool(ctx);
                host_waiting.store(true, std::memory_order_release);
                while (!stop_host.load(std::memory_order_acquire))
                    (void)ctx.next_until(fast_task::clock::now() + std::chrono::milliseconds(25));
                host_exited.store(true, std::memory_order_release);
            });
            ASSERT_TRUE(eventually([&] { return host_waiting.load(std::memory_order_acquire); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(15));

            std::atomic<bool> done{false};
            auto t = fast_task::task::create([&] {
                fast_task::this_task::sleep_for(std::chrono::milliseconds(20));
                done.store(true, std::memory_order_release);
            });
            pool_a.post(t);

            EXPECT_TRUE(eventually([&] { return done.load(std::memory_order_acquire); }, std::chrono::seconds(2)));
            stop_host.store(true, std::memory_order_release);
            while (!host_exited.load(std::memory_order_acquire)) {
                pool_b.post(fast_task::task::create([] {}));
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            host.join();
            ASSERT_TRUE(t.await_task_for(std::chrono::seconds(2)));

            fast_task::scheduler::await_no_tasks();
            fast_task::scheduler::shut_down();
            worker_pool_options default_gopts;
            default_gopts.enable_counters = enable_counters;
            worker_pool::configure_global(default_gopts);
            fast_task::scheduler::shut_down();
        }
    }

    void verify_host_driver_waiter_exit_handoff(bool enable_counters) {
        fast_task::scheduler::shut_down();

        // Pattern 1a: driver-capable host worker_context exits next_until/poll_until on timeout (< timer deadline)
        for (bool use_dormant_user_pool : {false, true}) {
            for (bool use_poll_until : {false, true}) {
                if (use_dormant_user_pool) {
                    auto gopts = make_opts(0, 0, 0, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
                    gopts.allow_driver_polling = true;
                    worker_pool::configure_global(gopts);
                } else {
                    auto gopts = make_opts(0, 0, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, false);
                    gopts.allow_driver_polling = true;
                    worker_pool::configure_global(gopts);
                }

                fast_task::scheduler::explicit_start_timer();
                auto opts_a = make_opts(1, 1, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
                opts_a.allow_driver_polling = false;
                auto pool_a = worker_pool::create(opts_a);

                std::unique_ptr<worker_pool> pool_b;
                if (use_dormant_user_pool) {
                    auto opts_b = make_opts(1, 0, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, false);
                    opts_b.allow_driver_polling = true;
                    pool_b = std::make_unique<worker_pool>(opts_b);
                    ASSERT_TRUE(eventually([&] { return pool_b->stats().active_workers == 1u; }));
                    pool_b->remove_workers(1);
                    ASSERT_TRUE(eventually([&] {
                        return pool_b->stats().active_workers == 0u && pool_b->stats().dormant_workers == 1u;
                    }));
                }
                worker_pool& target = use_dormant_user_pool ? *pool_b : worker_pool::global();

                std::atomic<bool> host_waiting{false};
                std::thread host([&] {
                    fast_task::scheduler::worker_context_options copts;
                    copts.allow_driver_polling = true;
                    worker_context ctx(copts);
                    target.join_pool(ctx);
                    host_waiting.store(true, std::memory_order_release);
                    const auto dl = fast_task::clock::now() + std::chrono::milliseconds(6);
                    if (use_poll_until)
                        (void)ctx.poll_until(1, dl);
                    else
                        (void)ctx.next_until(dl);
                    target.leave_pool(ctx);
                });
                ASSERT_TRUE(eventually([&] { return host_waiting.load(std::memory_order_acquire); }));
                std::this_thread::sleep_for(std::chrono::milliseconds(2));

                std::atomic<bool> timer_done{false};
                auto t = fast_task::task::create([&] {
                    fast_task::this_task::sleep_for(std::chrono::milliseconds(12));
                    timer_done.store(true, std::memory_order_release);
                });
                pool_a.post(t);

                host.join();
                const bool completed = eventually([&] { return timer_done.load(std::memory_order_acquire); }, std::chrono::seconds(2));
                if (!completed) {
                    if (use_dormant_user_pool)
                        target.add_workers(1);
                    else
                        target.post(fast_task::task::create([] {}));
                }
                EXPECT_TRUE(completed);
                EXPECT_TRUE(t.await_task_for(std::chrono::seconds(2)));

                fast_task::scheduler::await_no_tasks();
                fast_task::scheduler::shut_down();
            }
        }

        // Pattern 1b: driver-capable host worker_context exits poll_until/next_until via task satisfaction while timer is pending
        for (bool use_next_until : {false, true}) {
            auto gopts = make_opts(0, 0, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, false);
            gopts.allow_driver_polling = true;
            worker_pool::configure_global(gopts);

            auto opts_a = make_opts(1, 1, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
            opts_a.allow_driver_polling = false;
            auto pool_a = worker_pool::create(opts_a);

            auto opts_b = make_opts(0, 0, 0, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
            opts_b.allow_driver_polling = true;
            auto pool_b = worker_pool::create(opts_b);

            for (int r = 0; r < 3; ++r) {
                std::atomic<bool> host_waiting{false};
                std::thread host([&] {
                    fast_task::scheduler::worker_context_options copts;
                    copts.allow_driver_polling = true;
                    worker_context ctx(copts);
                    pool_b.join_pool(ctx);
                    host_waiting.store(true, std::memory_order_release);
                    const auto dl = fast_task::clock::now() + std::chrono::milliseconds(500);
                    if (use_next_until)
                        (void)ctx.next_until(dl);
                    else
                        (void)ctx.poll_until(1, dl);
                    pool_b.leave_pool(ctx);
                });
                ASSERT_TRUE(eventually([&] { return host_waiting.load(std::memory_order_acquire); }));
                std::this_thread::sleep_for(std::chrono::milliseconds(2));

                std::atomic<bool> timer_done{false};
                auto t = fast_task::task::create([&] {
                    fast_task::this_task::sleep_for(std::chrono::milliseconds(12));
                    timer_done.store(true, std::memory_order_release);
                });
                pool_a.post(t);
                std::this_thread::sleep_for(std::chrono::microseconds(100));
                pool_b.post(fast_task::task::create([] {}));
                host.join();

                const bool completed = eventually([&] { return timer_done.load(std::memory_order_acquire); }, std::chrono::seconds(2));
                if (!completed)
                    worker_pool::global().add_workers(1);
                EXPECT_TRUE(completed);
                EXPECT_TRUE(t.await_task_for(std::chrono::seconds(2)));
                if (!completed)
                    break;
            }

            fast_task::scheduler::await_no_tasks();
            fast_task::scheduler::shut_down();
        }

        // Pattern 1c-subtle: mixed driver_host_waiters (short timeouts + exits) + non_driver_host_waiters churn
        for (bool dormant_user : {false, true}) {
            if (dormant_user) {
                auto gopts = make_opts(0, 0, 0, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
                gopts.allow_driver_polling = true;
                worker_pool::configure_global(gopts);
            } else {
                auto gopts = make_opts(0, 0, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, false);
                gopts.allow_driver_polling = true;
                worker_pool::configure_global(gopts);
            }

            auto opts_a = make_opts(1, 1, 1, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, true);
            opts_a.allow_driver_polling = false;
            auto pool_a = worker_pool::create(opts_a);

            std::unique_ptr<worker_pool> pool_b;
            if (dormant_user) {
                auto opts_b = make_opts(1, 0, 2, enable_counters, queue_policy::work_stealing_lifo, idle_policy::wait, false);
                opts_b.allow_driver_polling = true;
                pool_b = std::make_unique<worker_pool>(opts_b);
                ASSERT_TRUE(eventually([&] { return pool_b->stats().active_workers == 1u; }));
                pool_b->remove_workers(1);
                ASSERT_TRUE(eventually([&] {
                    return pool_b->stats().active_workers == 0u && pool_b->stats().dormant_workers == 1u;
                }));
            }
            worker_pool& target = dormant_user ? *pool_b : worker_pool::global();

            std::atomic<bool> stop{false};
            std::thread nd_host([&] {
                fast_task::scheduler::worker_context_options copts;
                copts.allow_driver_polling = false;
                while (!stop.load(std::memory_order_acquire)) {
                    worker_context ctx(copts);
                    target.join_pool(ctx);
                    (void)ctx.next_until(fast_task::clock::now() + std::chrono::milliseconds(3));
                    target.leave_pool(ctx);
                }
            });
            std::thread d_host([&] {
                fast_task::scheduler::worker_context_options copts;
                copts.allow_driver_polling = true;
                while (!stop.load(std::memory_order_acquire)) {
                    worker_context ctx(copts);
                    target.join_pool(ctx);
                    (void)ctx.next_until(fast_task::clock::now() + std::chrono::milliseconds(2));
                    target.leave_pool(ctx);
                }
            });

            std::vector<fast_task::task> timers;
            timers.reserve(10);
            for (int i = 0; i < 10; ++i) {
                auto t = fast_task::task::create([] {
                    fast_task::this_task::sleep_for(std::chrono::milliseconds(5));
                });
                timers.push_back(t);
                pool_a.post(t);
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            stop.store(true, std::memory_order_release);
            nd_host.join();
            d_host.join();

            for (auto& t : timers)
                EXPECT_TRUE(t.await_task_for(std::chrono::seconds(2)));

            fast_task::scheduler::await_no_tasks();
            fast_task::scheduler::shut_down();
        }

        worker_pool_options default_gopts;
        default_gopts.enable_counters = enable_counters;
        worker_pool::configure_global(default_gopts);
        fast_task::scheduler::shut_down();
    }
} // namespace

TEST(ShardedCounters, CoroutineAbortNoLockLeakOrSignalLoss) {
    verify_coro_abort_no_leak_or_signal_loss(true);
    verify_coro_abort_no_leak_or_signal_loss(false);
}

TEST(ShardedCounters, MultiWaiterHeadCancelledReplacementAndRaces) {
    verify_multi_waiter_replacement_and_races(true);
    verify_multi_waiter_replacement_and_races(false);
}

TEST(ShardedCounters, FutexTwoBucketGuardNoAbBaDeadlock) {
    verify_futex_two_bucket_no_abba(true);
    verify_futex_two_bucket_no_abba(false);
}

TEST(ShardedCounters, MultiPassPreReleasedWaiterBitClear) {
    verify_multipass_pre_released_waiter_bit(true);
    verify_multipass_pre_released_waiter_bit(false);
}

TEST(ShardedCounters, ClosedPoolFallbackAndRetargetAccounting) {
    verify_closed_pool_fallback_and_retarget(true, true);
    verify_closed_pool_fallback_and_retarget(true, false);
    verify_closed_pool_fallback_and_retarget(false, true);
    verify_closed_pool_fallback_and_retarget(false, false);
}

TEST(ShardedCounters, GlobalFallbackNotStarvedByActivePool) {
    verify_global_starvation_with_other_pool(true);
    verify_global_starvation_with_other_pool(false);
}

TEST(ShardedCounters, RaceStartAndPostVsRetargetNoCounterLeak) {
    verify_race_start_vs_retarget(true);
    verify_race_start_vs_retarget(false);
}

TEST(ShardedCounters, RaceZeroWorkerShutdownVsStartNoLostTasks) {
    verify_race_shutdown_0w_vs_start(true);
    verify_race_shutdown_0w_vs_start(false);
}

TEST(ShardedCounters, DoublePostAndStartGuards) {
    verify_double_post_and_start_guards(true);
    verify_double_post_and_start_guards(false);
}

TEST(ShardedCounters, AbaPoolSlotReuseNoCounterUnderflow) {
    verify_aba_pool_slot_reuse_accounting(true);
    verify_aba_pool_slot_reuse_accounting(false);
}

TEST(ShardedCounters, NonDriverPoolClosePendingTimerWithIdleHostContext) {
    verify_non_driver_pool_close_pending_timer(true);
    verify_non_driver_pool_close_pending_timer(false);
}

TEST(ShardedCounters, ZeroWorkerDynamicPoolWakeups) {
    verify_zero_worker_dynamic_pool_wakeups(true);
    verify_zero_worker_dynamic_pool_wakeups(false);
}

TEST(ShardedCounters, NonDriverPoolClosePendingTimerWithIdleGlobalHostContext) {
    verify_non_driver_pool_close_with_idle_global_host_context(true);
    verify_non_driver_pool_close_with_idle_global_host_context(false);
}

TEST(ShardedCounters, DynamicDriverPoolScaleDownDriverHandoff) {
    verify_dynamic_driver_scale_down_handoff(true);
    verify_dynamic_driver_scale_down_handoff(false);
}

TEST(ShardedCounters, DriverHandoffToSleepingPeerAndRetirement) {
    verify_driver_handoff_to_sleeping_peer_and_retirement(true);
    verify_driver_handoff_to_sleeping_peer_and_retirement(false);
}

TEST(ShardedCounters, WakeDriverCandidateHostContextWaiters) {
    verify_wake_driver_candidate_host_context_waiters(true);
    verify_wake_driver_candidate_host_context_waiters(false);
}

TEST(ShardedCounters, HostDriverWaiterExitHandoffAndSubtleRaces) {
    verify_host_driver_waiter_exit_handoff(true);
    verify_host_driver_waiter_exit_handoff(false);
}
