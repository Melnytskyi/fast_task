// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include "e2e_helpers.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <fast_task.hpp>
#include <helpers.hpp>
#include <numeric>
#include <stdexcept>
#include <thread>
#include <vector>

namespace {
    using namespace std::chrono_literals;

    fast_task::scheduler::worker_pool_options make_scenario_pool_opts(
        uint16_t min_w,
        uint16_t max_w,
        uint16_t initial_w,
        bool fixed,
        bool enable_counters,
        fast_task::scheduler::queue_policy queue = fast_task::scheduler::queue_policy::work_stealing_lifo,
        fast_task::scheduler::idle_policy idle = fast_task::scheduler::idle_policy::wait,
        bool allow_driver_polling = true
    ) {
        auto opts = fast_task::e2e::make_base_opts(min_w, max_w);
        opts.initial_workers = initial_w;
        opts.fixed_workers = fixed;
        opts.enable_counters = enable_counters;
        opts.queue = queue;
        opts.idle = idle;
        opts.allow_driver_polling = allow_driver_polling;
        return opts;
    }

    fast_task::task_coro<int64_t> sum_slice_on_pool(
        fast_task::scheduler::worker_pool& pool,
        const std::vector<int64_t>& data,
        size_t begin,
        size_t end
    ) {
        co_await fast_task::this_task::async_switch_to(pool);
        int64_t total = 0;
        for (size_t i = begin; i < end; ++i)
            total += data[i];
        co_return total;
    }
}

// ============================================================================
// Scenario 1: Multi-stage MapReduce pipeline over bounded_channel + latch
//             on fixed counter-disabled pools (work_stealing_lifo + busy_spin)
// ============================================================================
TEST(E2EScenarios, Scenario1_MapReducePipelineFixedCountersDisabled) {
    auto map_pool = fast_task::scheduler::worker_pool::create(make_scenario_pool_opts(
        3, 3, 3, true, false,
        fast_task::scheduler::queue_policy::work_stealing_lifo,
        fast_task::scheduler::idle_policy::wait,
        false
    ));
    auto reduce_pool = fast_task::scheduler::worker_pool::create(make_scenario_pool_opts(
        2, 2, 2, true, false,
        fast_task::scheduler::queue_policy::work_stealing_lifo,
        fast_task::scheduler::idle_policy::busy_spin,
        false
    ));
    ASSERT_TRUE(fast_task::e2e::wait_workers(map_pool, 3));
    ASSERT_TRUE(fast_task::e2e::wait_workers(reduce_pool, 2));

    constexpr int kTotalItems = 256;
    constexpr int kMappers = 8;
    constexpr int kShufflers = 2;
    constexpr int kReducers = 2;
    constexpr int kChunk = kTotalItems / kMappers;

    fast_task::bounded_channel<int> map_to_shuffle(32);
    fast_task::bounded_channel<int> shard0(16);
    fast_task::bounded_channel<int> shard1(16);

    fast_task::latch map_done(kMappers);
    fast_task::latch shuffle_done(kShufflers);
    fast_task::latch reduce_done(kReducers);

    int64_t partial_sums[kReducers] = {0, 0};

    // Map stage on map_pool
    for (int m = 0; m < kMappers; ++m) {
        map_pool.post(fast_task::task::create([&, m] {
            const int start = m * kChunk + 1;
            const int end = start + kChunk;
            for (int v = start; v < end; ++v) {
                const int mapped = v * 3 + 1;
                EXPECT_TRUE(map_to_shuffle.send(mapped));
            }
            map_done.count_down();
        }));
    }

    // Coordinator closes map_to_shuffle after all mappers finish
    map_pool.post(fast_task::task::create([&] {
        map_done.wait();
        map_to_shuffle.close();
    }));

    // Shuffle stage on map_pool routes into partitioned shard channels
    for (int s = 0; s < kShufflers; ++s) {
        map_pool.post(fast_task::task::create([&] {
            while (auto item = map_to_shuffle.recv()) {
                if ((*item & 1) == 0)
                    EXPECT_TRUE(shard0.send(*item));
                else
                    EXPECT_TRUE(shard1.send(*item));
            }
            shuffle_done.count_down();
        }));
    }

    // Coordinator closes shard channels after shuffle drains
    reduce_pool.post(fast_task::task::create([&] {
        shuffle_done.wait();
        shard0.close();
        shard1.close();
    }));

    // Reduce stage on busy_spin reduce_pool
    reduce_pool.post(fast_task::task::create([&] {
        int64_t acc = 0;
        while (auto item = shard0.recv())
            acc += *item;
        partial_sums[0] = acc;
        reduce_done.count_down();
    }));
    reduce_pool.post(fast_task::task::create([&] {
        int64_t acc = 0;
        while (auto item = shard1.recv())
            acc += *item;
        partial_sums[1] = acc;
        reduce_done.count_down();
    }));

    reduce_done.wait();

    int64_t expected_sum = 0;
    for (int v = 1; v <= kTotalItems; ++v)
        expected_sum += static_cast<int64_t>(v * 3 + 1);

    EXPECT_EQ(partial_sums[0] + partial_sums[1], expected_sum);
    EXPECT_TRUE(fast_task::e2e::wait_idle_for(map_pool));
    EXPECT_TRUE(fast_task::e2e::wait_idle_for(reduce_pool));

    EXPECT_FALSE(map_pool.stats().counters_enabled);
    EXPECT_EQ(map_pool.stats().completed_tasks, 0u);
    EXPECT_FALSE(reduce_pool.stats().counters_enabled);
    EXPECT_EQ(reduce_pool.stats().completed_tasks, 0u);
}

// ============================================================================
// Scenario 2: Priority-aware request router on priority_fifo fixed pool
//             with rate_limiter, limiter, and deadline_timer
// ============================================================================
TEST(E2EScenarios, Scenario2_PriorityRequestRouterWithRateLimiterAndDeadlines) {
    auto router_pool = fast_task::scheduler::worker_pool::create(make_scenario_pool_opts(
        2, 2, 2, true, false,
        fast_task::scheduler::queue_policy::priority_fifo,
        fast_task::scheduler::idle_policy::wait,
        true
    ));
    ASSERT_TRUE(fast_task::e2e::wait_workers(router_pool, 2));

    fast_task::rate_limiter rl(500.0, 8);
    fast_task::limiter concurrency_cap;
    concurrency_cap.set_max_threshold(2);

    constexpr int kHigh = 6;
    constexpr int kNormal = 6;
    constexpr int kBackground = 6;

    std::atomic<int> high_done{0};
    std::atomic<int> normal_done{0};
    std::atomic<int> background_done{0};
    std::atomic<int> timed_out_count{0};
    std::atomic<int> canceled_count{0};
    std::atomic<int> seq{0};
    int first_high_seq = -1;
    int last_bg_seq = -1;
    fast_task::mutex order_mtx;

    fast_task::latch all_done(kHigh + kNormal + kBackground + 3);

    // Pause briefly so all priority tasks enter the priority_fifo queue before dispatch
    router_pool.pause();
    std::this_thread::sleep_for(20ms);

    auto submit_req = [&](fast_task::task_priority prio, std::atomic<int>& counter, bool track_high, bool track_bg) {
        router_pool.post(fast_task::task::create([&, prio, track_high, track_bg] {
            concurrency_cap.lock();
            struct unlock_guard {
                fast_task::limiter& l;
                ~unlock_guard() { l.unlock(); }
            } guard{concurrency_cap};

            EXPECT_TRUE(rl.acquire_for(2000ms));
            const int my_seq = seq.fetch_add(1, std::memory_order_relaxed);
            {
                fast_task::lock_guard<fast_task::mutex> lk(order_mtx);
                if (track_high && first_high_seq == -1)
                    first_high_seq = my_seq;
                if (track_bg)
                    last_bg_seq = my_seq;
            }
            counter.fetch_add(1, std::memory_order_relaxed);
            all_done.count_down();
        }, nullptr, fast_task::no_deadline, prio));
    };

    for (int i = 0; i < kBackground; ++i)
        submit_req(fast_task::task_priority::background, background_done, false, true);
    for (int i = 0; i < kNormal; ++i)
        submit_req(fast_task::task_priority::normal, normal_done, false, false);
    for (int i = 0; i < kHigh; ++i)
        submit_req(fast_task::task_priority::high, high_done, true, false);

    // Request with deadline timeout
    router_pool.post(fast_task::task::create([&] {
        fast_task::deadline_timer dt(15ms);
        if (dt.wait() == fast_task::deadline_timer::status::timeouted)
            timed_out_count.fetch_add(1, std::memory_order_relaxed);
        all_done.count_down();
    }, nullptr, fast_task::no_deadline, fast_task::task_priority::high));

    // Request cancelled via deadline_timer::cancel()
    fast_task::deadline_timer cancel_dt(5000ms);
    router_pool.post(fast_task::task::create([&] {
        if (cancel_dt.wait() == fast_task::deadline_timer::status::canceled)
            canceled_count.fetch_add(1, std::memory_order_relaxed);
        all_done.count_down();
    }, nullptr, fast_task::no_deadline, fast_task::task_priority::high));

    router_pool.post(fast_task::task::create([&] {
        fast_task::this_task::sleep_for(20ms);
        cancel_dt.cancel();
        all_done.count_down();
    }, nullptr, fast_task::no_deadline, fast_task::task_priority::normal));

    router_pool.resume();
    all_done.wait();

    EXPECT_EQ(high_done.load(), kHigh);
    EXPECT_EQ(normal_done.load(), kNormal);
    EXPECT_EQ(background_done.load(), kBackground);
    EXPECT_EQ(timed_out_count.load(), 1);
    EXPECT_EQ(canceled_count.load(), 1);
    EXPECT_GE(first_high_seq, 0);
    EXPECT_LT(first_high_seq, last_bg_seq);
    EXPECT_TRUE(fast_task::e2e::wait_idle_for(router_pool));
}

// ============================================================================
// Scenario 3: Hybrid host worker_context + multi-pool switch_to + rw_mutex
// ============================================================================
TEST(E2EScenarios, Scenario3_HybridHostWorkerContextAndMultiPoolSwitchTo) {
    auto compute_pool = fast_task::scheduler::worker_pool::create(make_scenario_pool_opts(
        2, 2, 2, true, false,
        fast_task::scheduler::queue_policy::work_stealing_lifo,
        fast_task::scheduler::idle_policy::busy_spin,
        false
    ));
    auto timer_pool = fast_task::scheduler::worker_pool::create(make_scenario_pool_opts(
        2, 2, 2, true, true,
        fast_task::scheduler::queue_policy::work_stealing_lifo,
        fast_task::scheduler::idle_policy::wait,
        true
    ));
    auto host_ingest_pool = fast_task::scheduler::worker_pool::create(make_scenario_pool_opts(
        0, 0, 0, false, false,
        fast_task::scheduler::queue_policy::work_stealing_lifo,
        fast_task::scheduler::idle_policy::wait,
        false
    ));
    ASSERT_TRUE(fast_task::e2e::wait_workers(compute_pool, 2));
    ASSERT_TRUE(fast_task::e2e::wait_workers(timer_pool, 2));

    constexpr int kJobs = 24;
    fast_task::rw_mutex state_rw;
    std::vector<int> audit_log;
    audit_log.reserve(kJobs);

    std::atomic<int> ingested{0};
    fast_task::latch jobs_done(kJobs);

    std::thread host_thread([&] {
        fast_task::scheduler::worker_context_options ctx_opts;
        ctx_opts.allow_driver_polling = false;
        fast_task::scheduler::worker_context ctx(ctx_opts);
        host_ingest_pool.join_pool(ctx);

        for (int i = 0; i < kJobs; ++i) {
            host_ingest_pool.post(fast_task::task::create([&, i] {
                ingested.fetch_add(1, std::memory_order_relaxed);
                {
                    fast_task::read_lock rl(state_rw);
                    (void)audit_log.size();
                }

                // Hop to driver-disabled compute pool
                fast_task::this_task::switch_to(compute_pool);
                const int computed = (i + 1) * (i + 1);

                // Hop to driver-enabled timer/IO orchestration pool
                fast_task::this_task::switch_to(timer_pool);
                fast_task::this_task::sleep_for(5ms);

                // Hop back to compute pool to commit shared state
                fast_task::this_task::switch_to(compute_pool);
                {
                    fast_task::write_lock wl(state_rw);
                    audit_log.push_back(computed);
                }
                jobs_done.count_down();
            }));
        }

        const auto deadline = fast_task::clock::now() + 5s;
        while (ingested.load(std::memory_order_relaxed) < kJobs && fast_task::clock::now() < deadline) {
            if (ctx.poll_drained() == 0)
                std::this_thread::yield();
        }

        host_ingest_pool.leave_pool(ctx);
    });

    jobs_done.wait();
    host_thread.join();

    // Verify timer_pool counters track tasks completed directly on timer_pool.
    std::atomic<bool> timer_summary_done{false};
    timer_pool.post(fast_task::task::create([&] {
        fast_task::this_task::sleep_for(2ms);
        timer_summary_done.store(true, std::memory_order_release);
    }));
    EXPECT_TRUE(fast_task::e2e::eventually([&] {
        return timer_summary_done.load(std::memory_order_acquire);
    }));

    EXPECT_EQ(ingested.load(), kJobs);
    EXPECT_EQ(audit_log.size(), static_cast<size_t>(kJobs));
    EXPECT_TRUE(fast_task::e2e::wait_idle_for(compute_pool));
    EXPECT_TRUE(fast_task::e2e::wait_idle_for(timer_pool));
    EXPECT_TRUE(fast_task::e2e::wait_idle_for(host_ingest_pool));

    const auto timer_st = timer_pool.stats();
    EXPECT_TRUE(timer_st.counters_enabled);
    EXPECT_EQ(timer_st.executing_tasks, 0u);
    EXPECT_EQ(timer_st.in_run_tasks, 0u);
    EXPECT_GE(timer_st.completed_tasks, 1u);
}

// ============================================================================
// Scenario 4: Periodic ticker telemetry + deadline_timer watchdog +
//             pause/resume + get_runtime_stats + cancellation_source
// ============================================================================
TEST(E2EScenarios, Scenario4_PeriodicWatchdogTelemetryPauseResumeCancellation) {
    auto svc_pool = fast_task::scheduler::worker_pool::create(make_scenario_pool_opts(
        2, 2, 2, true, false,
        fast_task::scheduler::queue_policy::work_stealing_lifo,
        fast_task::scheduler::idle_policy::wait,
        true
    ));
    auto telemetry_pool = fast_task::scheduler::worker_pool::create(make_scenario_pool_opts(
        2, 2, 2, true, true,
        fast_task::scheduler::queue_policy::work_stealing_lifo,
        fast_task::scheduler::idle_policy::wait,
        true
    ));
    ASSERT_TRUE(fast_task::e2e::wait_workers(svc_pool, 2));
    ASSERT_TRUE(fast_task::e2e::wait_workers(telemetry_pool, 2));

    fast_task::cancellation_source cancel_src;
    auto token = cancel_src.token();
    fast_task::deadline_timer watchdog(5000ms);

    std::atomic<int> ticks_collected{0};
    std::atomic<size_t> max_pools_seen{0};
    fast_task::deadline_timer::status watchdog_status{};

    auto telemetry_task = fast_task::task::create([&] {
        fast_task::ticker tk(10ms, fast_task::missed_tick_policy::skip);
        while (!token.is_cancelled()) {
            const auto rts = fast_task::scheduler::get_runtime_stats();
            size_t cur = max_pools_seen.load(std::memory_order_relaxed);
            while (rts.active_pools > cur &&
                   !max_pools_seen.compare_exchange_weak(cur, rts.active_pools, std::memory_order_relaxed)) {
            }
            ticks_collected.fetch_add(1, std::memory_order_relaxed);
            tk.tick();
        }
    });
    auto watchdog_task = fast_task::task::create([&] {
        watchdog_status = watchdog.wait();
    });
    telemetry_pool.post(telemetry_task);
    telemetry_pool.post(watchdog_task);

    // Phase 1: active workload
    std::atomic<int> phase1_done{0};
    for (int i = 0; i < 8; ++i) {
        svc_pool.post(fast_task::task::create([&] {
            fast_task::this_task::sleep_for(5ms);
            phase1_done.fetch_add(1, std::memory_order_relaxed);
        }));
    }
    ASSERT_TRUE(fast_task::e2e::eventually([&] { return phase1_done.load() == 8; }));

    // Phase 2: pause/resume cycle while telemetry ticks
    svc_pool.pause();
    EXPECT_TRUE(svc_pool.is_paused());
    std::this_thread::sleep_for(20ms);

    std::atomic<int> phase2_done{0};
    for (int i = 0; i < 8; ++i) {
        svc_pool.post(fast_task::task::create([&] {
            phase2_done.fetch_add(1, std::memory_order_relaxed);
        }));
    }
    std::this_thread::sleep_for(40ms);
    EXPECT_EQ(phase2_done.load(), 0);

    svc_pool.resume();
    EXPECT_FALSE(svc_pool.is_paused());
    ASSERT_TRUE(fast_task::e2e::eventually([&] { return phase2_done.load() == 8; }));
    ASSERT_TRUE(fast_task::e2e::eventually([&] { return ticks_collected.load() >= 2; }));

    // Clean shutdown of telemetry and watchdog
    watchdog.cancel();
    cancel_src.cancel();

    watchdog_task.await_task();
    telemetry_task.await_task();

    EXPECT_EQ(watchdog_status, fast_task::deadline_timer::status::canceled);
    EXPECT_GE(max_pools_seen.load(), 2u);
    EXPECT_GE(ticks_collected.load(), 2);
    EXPECT_TRUE(fast_task::e2e::wait_idle_for(svc_pool));
    EXPECT_TRUE(fast_task::e2e::wait_idle_for(telemetry_pool));
    EXPECT_FALSE(svc_pool.stats().counters_enabled);
    EXPECT_EQ(svc_pool.stats().completed_tasks, 0u);
    const auto tele_st = telemetry_pool.stats();
    EXPECT_TRUE(tele_st.counters_enabled);
    EXPECT_EQ(tele_st.executing_tasks, 0u);
    EXPECT_EQ(tele_st.in_run_tasks, 0u);
    EXPECT_GE(tele_st.completed_tasks, 2u);
}

// ============================================================================
// Scenario 5: task_group + parallel_for + transfer_to chain + task_coro when_all
//             across counter-disabled and counter-enabled pools
// ============================================================================
TEST(E2EScenarios, Scenario5_ParallelDivideConquerTransferToAndCoroutines) {
    auto pool_a = fast_task::scheduler::worker_pool::create(make_scenario_pool_opts(
        2, 2, 2, true, false
    ));
    auto pool_b = fast_task::scheduler::worker_pool::create(make_scenario_pool_opts(
        2, 2, 2, true, true
    ));
    ASSERT_TRUE(fast_task::e2e::wait_workers(pool_a, 2));
    ASSERT_TRUE(fast_task::e2e::wait_workers(pool_b, 2));

    constexpr size_t kSize = 128;
    std::vector<int64_t> values(kSize, 0);

    // Divide-and-conquer parallel_for on counter-disabled pool_a
    fast_task::parallel_for(
        size_t(0),
        kSize,
        [&](size_t b, size_t e) {
            for (size_t i = b; i < e; ++i)
                values[i] = static_cast<int64_t>(i + 1);
        },
        16,
        &pool_a
    );

    // Structured concurrency task_group + cooperative transfer_to chain on pool_b
    std::atomic<int> tg_checks{0};
    std::vector<int> transfer_trace;
    bool transfer1_ok = false;
    bool transfer2_ok = false;

    {
        fast_task::task_group tg;
        tg.run(pool_a, [&] { tg_checks.fetch_add(1, std::memory_order_relaxed); });
        tg.run(pool_b, [&] { tg_checks.fetch_add(1, std::memory_order_relaxed); });

        fast_task::latch hop_done(1);
        auto hop3 = fast_task::task::create(
            [&] {
                transfer_trace.push_back(3);
                hop_done.count_down();
            },
            nullptr,
            fast_task::no_deadline,
            fast_task::task_priority::normal,
            true
        );
        auto hop2 = fast_task::task::create(
            [&, hop3] {
                transfer_trace.push_back(2);
                transfer2_ok = fast_task::this_task::transfer_to(hop3);
            },
            nullptr,
            fast_task::no_deadline,
            fast_task::task_priority::normal,
            true
        );
        auto hop1 = fast_task::task::create(
            [&, hop2] {
                transfer_trace.push_back(1);
                transfer1_ok = fast_task::this_task::transfer_to(hop2);
            },
            nullptr,
            fast_task::no_deadline,
            fast_task::task_priority::normal,
            true
        );

        pool_b.bind(hop3);
        pool_b.bind(hop2);
        pool_b.post(hop1);

        tg.wait();
        hop_done.wait();
        fast_task::task::await_task(hop3, false);
    }

    EXPECT_EQ(tg_checks.load(), 2);
    EXPECT_TRUE(transfer1_ok);
    EXPECT_TRUE(transfer2_ok);
    EXPECT_EQ(transfer_trace, (std::vector<int>{1, 2, 3}));

    // C++20 task_coro when_all coordinating across pool_a and pool_b
    auto c1 = sum_slice_on_pool(pool_a, values, 0, kSize / 2);
    auto c2 = sum_slice_on_pool(pool_b, values, kSize / 2, kSize);
    pool_a.bind(c1.get_task());
    pool_b.bind(c2.get_task());

    auto combined = fast_task::when_all(std::move(c1), std::move(c2));
    auto [left_sum, right_sum] = combined.sync_get();

    const int64_t expected = static_cast<int64_t>(kSize * (kSize + 1) / 2);
    EXPECT_EQ(left_sum + right_sum, expected);

    EXPECT_TRUE(fast_task::e2e::wait_idle_for(pool_a));
    EXPECT_TRUE(fast_task::e2e::wait_idle_for(pool_b));
    EXPECT_FALSE(pool_a.stats().counters_enabled);
    EXPECT_TRUE(pool_b.stats().counters_enabled);
    EXPECT_GE(pool_b.stats().completed_tasks, 1u);

    // Clean up any global helper coroutine activity from when_all before Scenario 6.
    fast_task::scheduler::shut_down();
}

// ============================================================================
// Scenario 6: Global lazy-fixed pool + multi-pool coexistence + repeated
//             clean scheduler::shut_down() cycles
// ============================================================================
TEST(E2EScenarios, Scenario6_GlobalLazyFixedCoexistenceAndRepeatedShutdownCycles) {
    fast_task::scheduler::shut_down();

    for (int cycle = 0; cycle < 3; ++cycle) {
        auto g_opts = make_scenario_pool_opts(
            1, 4, 2, true, false,
            fast_task::scheduler::queue_policy::work_stealing_lifo,
            fast_task::scheduler::idle_policy::wait,
            true
        );
        fast_task::scheduler::worker_pool::configure_global(g_opts);

        auto& gp = fast_task::scheduler::worker_pool::global();
        EXPECT_TRUE(gp.stats().fixed_workers);
        EXPECT_EQ(gp.stats().active_workers, 0u);

        auto single_fixed = fast_task::scheduler::worker_pool::create(make_scenario_pool_opts(
            1, 1, 1, true, false,
            fast_task::scheduler::queue_policy::work_stealing_lifo,
            fast_task::scheduler::idle_policy::busy_spin,
            false
        ));
        auto multi_fixed = fast_task::scheduler::worker_pool::create(make_scenario_pool_opts(
            3, 3, 3, true, false,
            fast_task::scheduler::queue_policy::priority_fifo,
            fast_task::scheduler::idle_policy::wait,
            true
        ));
        auto dynamic_pool = fast_task::scheduler::worker_pool::create(make_scenario_pool_opts(
            1, 4, 2, false, true,
            fast_task::scheduler::queue_policy::work_stealing_lifo,
            fast_task::scheduler::idle_policy::wait,
            true
        ));

        ASSERT_TRUE(fast_task::e2e::wait_workers(single_fixed, 1));
        ASSERT_TRUE(fast_task::e2e::wait_workers(multi_fixed, 3));
        ASSERT_TRUE(fast_task::e2e::wait_workers(dynamic_pool, 2));

        // Fixed pools reject worker-count mutations; dynamic pool accepts scaling.
        EXPECT_THROW(gp.add_workers(1), std::logic_error);
        EXPECT_THROW(single_fixed.set_max_workers(2), std::logic_error);
        EXPECT_THROW(multi_fixed.remove_workers(1), std::logic_error);
        dynamic_pool.add_workers(1);
        EXPECT_TRUE(fast_task::e2e::wait_workers(dynamic_pool, 3));

        constexpr int kPerPool = 10;
        fast_task::latch cycle_latch(kPerPool * 4);
        std::atomic<int> total_executed{0};

        for (int i = 0; i < kPerPool; ++i) {
            fast_task::scheduler::start(fast_task::task::create([&] {
                fast_task::this_task::sleep_for(2ms);
                total_executed.fetch_add(1, std::memory_order_relaxed);
                cycle_latch.count_down();
            }));
            single_fixed.post(fast_task::task::create([&] {
                total_executed.fetch_add(1, std::memory_order_relaxed);
                cycle_latch.count_down();
            }));
            multi_fixed.post(fast_task::task::create([&] {
                fast_task::this_task::yield();
                total_executed.fetch_add(1, std::memory_order_relaxed);
                cycle_latch.count_down();
            }, nullptr, fast_task::no_deadline, (i & 1) ? fast_task::task_priority::high : fast_task::task_priority::normal));
            dynamic_pool.post(fast_task::task::create([&] {
                fast_task::this_task::sleep_for(2ms);
                total_executed.fetch_add(1, std::memory_order_relaxed);
                cycle_latch.count_down();
            }));
        }

        cycle_latch.wait();
        fast_task::scheduler::await_no_tasks();

        EXPECT_EQ(total_executed.load(), kPerPool * 4);
        EXPECT_TRUE(fast_task::e2e::wait_workers(gp, 2));
        EXPECT_EQ(gp.stats().active_workers, 2u);
        EXPECT_TRUE(fast_task::e2e::wait_idle_for(single_fixed));
        EXPECT_TRUE(fast_task::e2e::wait_idle_for(multi_fixed));
        EXPECT_TRUE(fast_task::e2e::wait_idle_for(dynamic_pool));
        EXPECT_TRUE(dynamic_pool.stats().counters_enabled);
        EXPECT_GE(dynamic_pool.stats().completed_tasks, static_cast<uint64_t>(kPerPool));

        dynamic_pool.remove_workers(1);
        fast_task::scheduler::shut_down();
    }

    fast_task::e2e::shutdown_and_reset_global();
}
