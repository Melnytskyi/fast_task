// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include "e2e_helpers.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <fast_task.hpp>
#include <helpers.hpp>
#include <list>
#include <stdexcept>
#include <thread>
#include <vector>

namespace {
    using namespace std::chrono_literals;
}

TEST(GlobalConfigE2E, LazyFixedGlobalPoolSpawnsOnFirstStartAndRejectsMutators) {
    fast_task::scheduler::shut_down();

    auto opts = fast_task::e2e::make_base_opts(1, 8);
    opts.fixed_workers = true;
    opts.initial_workers = 3;
    opts.enable_counters = false;
    fast_task::scheduler::worker_pool::configure_global(opts);

    auto& gp = fast_task::scheduler::worker_pool::global();
    EXPECT_TRUE(gp.is_global());

    // Lazy spawn: no worker threads exist until first scheduler::start().
    const auto pre = gp.stats();
    EXPECT_TRUE(pre.fixed_workers);
    EXPECT_EQ(pre.min_workers, 3u);
    EXPECT_EQ(pre.max_workers, 3u);
    EXPECT_EQ(pre.target_workers, 0u);
    EXPECT_EQ(pre.active_workers, 0u);

    // Mutators are forbidden on fixed_workers pools both before and after start.
    EXPECT_THROW(gp.set_min_workers(2), std::logic_error);
    EXPECT_THROW(gp.set_max_workers(4), std::logic_error);
    EXPECT_THROW(gp.request_workers(2), std::logic_error);
    EXPECT_THROW(gp.add_workers(1), std::logic_error);
    EXPECT_THROW(gp.remove_workers(1), std::logic_error);

    constexpr int N = 18;
    std::atomic<int> done{0};
    std::vector<fast_task::task> tasks;
    tasks.reserve(N);
    for (int i = 0; i < N; ++i) {
        tasks.push_back(fast_task::task::create([&] {
            fast_task::this_task::yield();
            done.fetch_add(1, std::memory_order_relaxed);
        }));
    }
    fast_task::scheduler::start(tasks);
    fast_task::scheduler::await_no_tasks();

    EXPECT_EQ(done.load(), N);
    EXPECT_TRUE(fast_task::e2e::wait_workers(gp, 3));
    const auto post = gp.stats();
    EXPECT_TRUE(post.fixed_workers);
    EXPECT_EQ(post.target_workers, 3u);
    EXPECT_EQ(post.active_workers, 3u);

    EXPECT_THROW(gp.set_min_workers(1), std::logic_error);
    EXPECT_THROW(gp.set_max_workers(6), std::logic_error);
    EXPECT_THROW(gp.request_workers(1), std::logic_error);
    EXPECT_THROW(gp.add_workers(1), std::logic_error);
    EXPECT_THROW(gp.remove_workers(1), std::logic_error);

    fast_task::e2e::shutdown_and_reset_global();
}

TEST(GlobalConfigE2E, CountersDisabledBatchStartAndAwaitVariants) {
    fast_task::scheduler::shut_down();

    auto opts = fast_task::e2e::make_base_opts(2, 4);
    opts.fixed_workers = true;
    opts.initial_workers = 2;
    opts.enable_counters = false;
    fast_task::scheduler::worker_pool::configure_global(opts);

    constexpr int kVecCount = 64;
    std::atomic<int> vec_done{0};
    std::vector<fast_task::task> vec_tasks;
    vec_tasks.reserve(kVecCount);
    for (int i = 0; i < kVecCount; ++i) {
        vec_tasks.push_back(fast_task::task::create([&] {
            vec_done.fetch_add(1, std::memory_order_relaxed);
        }));
    }
    fast_task::scheduler::start(vec_tasks);
    fast_task::scheduler::await_no_tasks();
    EXPECT_EQ(vec_done.load(), kVecCount);

    constexpr int kListCount = 32;
    std::atomic<int> list_done{0};
    std::list<fast_task::task> list_tasks;
    for (int i = 0; i < kListCount; ++i) {
        list_tasks.push_back(fast_task::task::create([&] {
            list_done.fetch_add(1, std::memory_order_relaxed);
        }));
    }
    fast_task::scheduler::start(list_tasks);
    fast_task::scheduler::await_end_tasks();
    EXPECT_EQ(list_done.load(), kListCount);

    const auto st = fast_task::scheduler::worker_pool::global().stats();
    EXPECT_FALSE(st.counters_enabled);
    EXPECT_EQ(st.executing_tasks, 0u);
    EXPECT_EQ(st.in_run_tasks, 0u);
    EXPECT_EQ(st.completed_tasks, 0u);

    const auto rts = fast_task::scheduler::get_runtime_stats();
    EXPECT_EQ(rts.executing_tasks, 0u);
    EXPECT_EQ(rts.in_run_tasks, 0u);

    fast_task::e2e::shutdown_and_reset_global();
}

TEST(GlobalConfigE2E, ConfigureGlobalForcesAllowDriverPollingTrue) {
    fast_task::scheduler::shut_down();

    auto opts = fast_task::e2e::make_base_opts(1, 2);
    opts.fixed_workers = true;
    opts.initial_workers = 2;
    opts.enable_counters = false;
    // Explicitly request false; configure_global must override to true so timers always progress.
    opts.allow_driver_polling = false;
    fast_task::scheduler::worker_pool::configure_global(opts);

    std::atomic<int> timer_ok{0};
    auto t_sleep = fast_task::task::create([&] {
        fast_task::this_task::sleep_for(25ms);
        timer_ok.fetch_add(1, std::memory_order_relaxed);
    });
    auto t_dt = fast_task::task::create([&] {
        fast_task::deadline_timer dt(20ms);
        if (dt.wait() == fast_task::deadline_timer::status::timeouted)
            timer_ok.fetch_add(1, std::memory_order_relaxed);
    });
    auto t_sched = fast_task::task::create([&] {
        timer_ok.fetch_add(1, std::memory_order_relaxed);
    });

    fast_task::scheduler::start(t_sleep);
    fast_task::scheduler::start(t_dt);
    fast_task::scheduler::schedule(t_sched, 30ms);
    fast_task::scheduler::await_no_tasks();

    EXPECT_EQ(timer_ok.load(), 3);

    fast_task::e2e::shutdown_and_reset_global();
}

TEST(GlobalConfigE2E, ConfigureGlobalThrowsLogicErrorWhenActiveOrNonPristine) {
    fast_task::scheduler::shut_down();

    auto opts = fast_task::e2e::make_base_opts(1, 2);
    opts.enable_counters = false;
    fast_task::scheduler::worker_pool::configure_global(opts);

    // Start work on global pool so it is no longer pristine.
    std::atomic<bool> ran{false};
    fast_task::scheduler::start(fast_task::task::create([&] {
        fast_task::this_task::sleep_for(20ms);
        ran.store(true, std::memory_order_release);
    }));

    EXPECT_THROW(
        fast_task::scheduler::worker_pool::configure_global(fast_task::e2e::make_base_opts(1, 2)),
        std::logic_error
    );

    fast_task::scheduler::await_no_tasks();
    EXPECT_TRUE(ran.load(std::memory_order_acquire));

    // Workers remain live/dormant after await_no_tasks(), so pool is still non-pristine.
    EXPECT_THROW(
        fast_task::scheduler::worker_pool::configure_global(fast_task::e2e::make_base_opts(1, 2)),
        std::logic_error
    );

    // After shut_down(), global pool is pristine again and reconfiguration succeeds.
    fast_task::scheduler::shut_down();
    EXPECT_NO_THROW(
        fast_task::scheduler::worker_pool::configure_global(opts)
    );

    fast_task::e2e::shutdown_and_reset_global();
}

TEST(GlobalConfigE2E, ConfigureGlobalRejectsIncompatibleOptionsWithInvalidArgument) {
    fast_task::scheduler::shut_down();

    // fixed_workers + hill_climb -> std::invalid_argument
    {
        auto opts = fast_task::e2e::make_base_opts(1, 4);
        opts.fixed_workers = true;
        opts.initial_workers = 2;
        opts.balancer = fast_task::scheduler::worker_balancer::hill_climb;
        EXPECT_THROW(fast_task::scheduler::worker_pool::configure_global(opts), std::invalid_argument);
    }

    // fixed_workers + allow_dormant_sharing -> std::invalid_argument
    {
        auto opts = fast_task::e2e::make_base_opts(1, 4);
        opts.fixed_workers = true;
        opts.initial_workers = 2;
        opts.enable_counters = false;
        opts.allow_dormant_sharing = true;
        EXPECT_THROW(fast_task::scheduler::worker_pool::configure_global(opts), std::invalid_argument);
    }

    // !enable_counters + hill_climb -> std::invalid_argument
    {
        auto opts = fast_task::e2e::make_base_opts(1, 4);
        opts.fixed_workers = false;
        opts.enable_counters = false;
        opts.balancer = fast_task::scheduler::worker_balancer::hill_climb;
        EXPECT_THROW(fast_task::scheduler::worker_pool::configure_global(opts), std::invalid_argument);
    }

    // round_robin affinity with empty cpus -> std::invalid_argument
    {
        auto opts = fast_task::e2e::make_base_opts(1, 4);
        opts.enable_counters = false;
        opts.affinity.mode = fast_task::scheduler::pool_affinity_mode::round_robin;
        opts.affinity.cpus.clear();
        EXPECT_THROW(fast_task::scheduler::worker_pool::configure_global(opts), std::invalid_argument);
    }

    fast_task::e2e::shutdown_and_reset_global();
}

TEST(GlobalConfigE2E, RepeatedConfigureStartAwaitShutdownCycles) {
    fast_task::scheduler::shut_down();

    for (int iter = 0; iter < 5; ++iter) {
        auto opts = fast_task::e2e::make_base_opts(1, 4);
        opts.fixed_workers = (iter % 2 == 0);
        opts.initial_workers = opts.fixed_workers ? 2 : 1;
        opts.enable_counters = (iter % 2 == 1);
        opts.queue = (iter % 2 == 0)
            ? fast_task::scheduler::queue_policy::work_stealing_lifo
            : fast_task::scheduler::queue_policy::priority_fifo;
        opts.idle = (iter % 3 == 0)
            ? fast_task::scheduler::idle_policy::busy_spin
            : fast_task::scheduler::idle_policy::wait;

        fast_task::scheduler::worker_pool::configure_global(opts);

        constexpr int kBatch = 40;
        std::atomic<int> completed{0};
        std::vector<fast_task::task> tasks;
        tasks.reserve(kBatch);
        for (int i = 0; i < kBatch; ++i) {
            tasks.push_back(fast_task::task::create([i, &completed] {
                if ((i & 3) == 0)
                    fast_task::this_task::sleep_for(2ms);
                else
                    fast_task::this_task::yield();
                completed.fetch_add(1, std::memory_order_relaxed);
            }));
        }

        fast_task::scheduler::start(tasks);
        fast_task::scheduler::await_no_tasks();
        EXPECT_EQ(completed.load(), kBatch);

        fast_task::scheduler::shut_down();
    }

    fast_task::e2e::shutdown_and_reset_global();
}

TEST(GlobalConfigE2E, GlobalScheduleAndScheduleUntilCountersDisabledAndEnabled) {
    fast_task::scheduler::shut_down();

    // 1) Counters disabled
    {
        auto opts = fast_task::e2e::make_base_opts(1, 4);
        opts.fixed_workers = true;
        opts.initial_workers = 2;
        opts.enable_counters = false;
        fast_task::scheduler::worker_pool::configure_global(opts);

        std::atomic<int> done{0};
        auto t1 = fast_task::task::create([&] { done.fetch_add(1, std::memory_order_relaxed); });
        auto t2 = fast_task::task::create([&] { done.fetch_add(1, std::memory_order_relaxed); });

        fast_task::scheduler::schedule(t1, 20ms);
        fast_task::scheduler::schedule_until(t2, fast_task::deadline_after(35ms));
        fast_task::scheduler::await_no_tasks();

        EXPECT_EQ(done.load(), 2);
        const auto st = fast_task::scheduler::worker_pool::global().stats();
        EXPECT_FALSE(st.counters_enabled);
        EXPECT_EQ(st.completed_tasks, 0u);

        fast_task::scheduler::shut_down();
    }

    // 2) Counters enabled
    {
        auto opts = fast_task::e2e::make_base_opts(1, 4);
        opts.fixed_workers = true;
        opts.initial_workers = 2;
        opts.enable_counters = true;
        fast_task::scheduler::worker_pool::configure_global(opts);

        std::atomic<int> done{0};
        auto t1 = fast_task::task::create([&] { done.fetch_add(1, std::memory_order_relaxed); });
        auto t2 = fast_task::task::create([&] { done.fetch_add(1, std::memory_order_relaxed); });

        fast_task::scheduler::schedule(t1, 20ms);
        fast_task::scheduler::schedule_until(t2, fast_task::deadline_after(35ms));
        fast_task::scheduler::await_no_tasks();

        EXPECT_EQ(done.load(), 2);
        const auto st = fast_task::scheduler::worker_pool::global().stats();
        EXPECT_TRUE(st.counters_enabled);
        EXPECT_GE(st.completed_tasks, 2u);
    }

    fast_task::e2e::shutdown_and_reset_global();
}

TEST(GlobalConfigE2E, ConfigureGlobalEnableCountersTrueContract) {
    fast_task::scheduler::shut_down();

    for (bool counters : {false, true}) {
        auto opts = fast_task::e2e::make_base_opts(1, 2);
        opts.fixed_workers = true;
        opts.initial_workers = 1;
        opts.enable_counters = counters;

        EXPECT_NO_THROW(fast_task::scheduler::worker_pool::configure_global(opts));
        EXPECT_EQ(fast_task::scheduler::worker_pool::global().stats().counters_enabled, counters);

        std::atomic<bool> ran{false};
        fast_task::scheduler::start(fast_task::task::create([&] {
            ran.store(true, std::memory_order_release);
        }));
        fast_task::scheduler::await_no_tasks();
        EXPECT_TRUE(ran.load(std::memory_order_acquire));

        const auto st = fast_task::scheduler::worker_pool::global().stats();
        EXPECT_EQ(st.counters_enabled, counters);
        EXPECT_EQ(st.executing_tasks, 0u);
        EXPECT_EQ(st.in_run_tasks, 0u);
        if (counters)
            EXPECT_GE(st.completed_tasks, 1u);
        else
            EXPECT_EQ(st.completed_tasks, 0u);

        fast_task::scheduler::shut_down();
    }

    fast_task::e2e::shutdown_and_reset_global();
}

TEST(GlobalConfigE2E, GlobalStartWithWorkerPerCoreFixedResolution) {
    fast_task::scheduler::shut_down();

    auto opts = fast_task::e2e::make_base_opts(1, 4);
    opts.fixed_workers = true;
    opts.initial_workers = 0;
    opts.start_with_worker_per_core = true;
    opts.enable_counters = false;
    fast_task::scheduler::worker_pool::configure_global(opts);

    const uint16_t hw = static_cast<uint16_t>(std::max(1u, std::thread::hardware_concurrency()));
    const uint16_t expected = std::clamp<uint16_t>(hw, 1u, 4u);

    std::atomic<bool> ran{false};
    fast_task::scheduler::start(fast_task::task::create([&] {
        ran.store(true, std::memory_order_release);
    }));
    fast_task::scheduler::await_no_tasks();

    EXPECT_TRUE(ran.load(std::memory_order_acquire));
    auto& gp = fast_task::scheduler::worker_pool::global();
    EXPECT_TRUE(fast_task::e2e::wait_workers(gp, expected));
    const auto st = gp.stats();
    EXPECT_TRUE(st.fixed_workers);
    EXPECT_EQ(st.min_workers, expected);
    EXPECT_EQ(st.max_workers, expected);
    EXPECT_EQ(st.target_workers, expected);
    EXPECT_EQ(st.active_workers, expected);

    fast_task::e2e::shutdown_and_reset_global();
}
