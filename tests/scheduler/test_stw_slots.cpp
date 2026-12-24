// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <atomic>
#include <chrono>
#include <cstdint>
#include <thread>
#include <vector>

#include <helpers.hpp>
#include <tasks/core/execution/context_impl.hpp>
#include <tasks/core/execution/executors_local.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/core/runtime/stw.hpp>

namespace {
    using namespace std::chrono_literals;
    using fast_task::test_sync::eventually;
}

TEST(StwSlots, StwSlotLayoutAndAlignment) {
    static_assert(alignof(fast_task::stw_slot) == 64);
    static_assert(sizeof(fast_task::stw_slot) == 64);
    static_assert(sizeof(fast_task::executors_local) <= 1024);
    static_assert(sizeof(fast_task::scheduler::worker_context_impl) <= 1024);

    EXPECT_EQ(alignof(fast_task::stw_slot), 64u);
    EXPECT_EQ(sizeof(fast_task::stw_slot), 64u);
    EXPECT_LE(sizeof(fast_task::executors_local), 1024u);
    EXPECT_LE(sizeof(fast_task::scheduler::worker_context_impl), 1024u);

    const auto base = reinterpret_cast<uintptr_t>(&fast_task::glob.stw);
    const auto req_off = reinterpret_cast<uintptr_t>(&fast_task::glob.stw.request) - base;
    const auto req_mtx_off = reinterpret_cast<uintptr_t>(&fast_task::glob.stw.request_mutex) - base;
    const auto serv_off = reinterpret_cast<uintptr_t>(&fast_task::glob.stw.serving_contexts) - base;

    EXPECT_NE(req_off / 64, req_mtx_off / 64);
    EXPECT_NE(req_mtx_off / 64, serv_off / 64);
    EXPECT_NE(req_off / 64, serv_off / 64);
}

TEST(StwSlots, IdlePathZeroWaitAndReleaseSkipsNotify) {
    fast_task::scheduler::shut_down();

    // Direct stw_active_guard transitions on a registered stw_slot
    {
        fast_task::stw_manager mgr;
        fast_task::stw_slot slot;
        mgr.register_slot(slot);
        EXPECT_TRUE(slot.registered);
        EXPECT_EQ(slot.active.load(std::memory_order_acquire), 0u);

        {
            fast_task::stw_active_guard guard(mgr, slot);
            EXPECT_TRUE(guard.held);
            EXPECT_EQ(slot.active.load(std::memory_order_acquire), 1u);

            guard.release();
            EXPECT_FALSE(guard.held);
            EXPECT_EQ(slot.active.load(std::memory_order_acquire), 0u);

            guard.reacquire();
            EXPECT_TRUE(guard.held);
            EXPECT_EQ(slot.active.load(std::memory_order_acquire), 1u);
        }
        EXPECT_EQ(slot.active.load(std::memory_order_acquire), 0u);
        mgr.unregister_slot(slot);
        EXPECT_FALSE(slot.registered);
    }

    // Parked workers across both idle_policy::wait and idle_policy::busy_spin must not block request_stw
    for (auto idle : {fast_task::scheduler::idle_policy::wait, fast_task::scheduler::idle_policy::busy_spin}) {
        fast_task::scheduler::worker_pool_options opts;
        opts.start_with_worker_per_core = false;
        opts.fixed_workers = true;
        opts.min_workers = 2;
        opts.max_workers = 2;
        opts.initial_workers = 2;
        opts.idle = idle;
        opts.enable_counters = false;
        auto pool = fast_task::scheduler::worker_pool::create(opts);
        ASSERT_TRUE(eventually([&] { return pool.stats().active_workers == 2u; }));

        // Let workers park/spin idle
        std::this_thread::sleep_for(20ms);

        for (int i = 0; i < 10; ++i) {
            bool ran = false;
            const auto start = fast_task::clock::now();
            fast_task::scheduler::request_stw([&] { ran = true; });
            EXPECT_TRUE(ran);
            EXPECT_LT(fast_task::clock::now() - start, 200ms);
        }
    }

    fast_task::scheduler::shut_down();
}

TEST(StwSlots, ConcurrentJoinAndLeaveDuringActiveStw) {
    fast_task::scheduler::shut_down();

    fast_task::scheduler::worker_pool_options opts;
    opts.start_with_worker_per_core = false;
    opts.min_workers = 1;
    opts.max_workers = 4;
    opts.initial_workers = 2;
    auto pool = fast_task::scheduler::worker_pool::create(opts);
    ASSERT_TRUE(eventually([&] { return pool.stats().active_workers == 2u; }));

    std::atomic<bool> stop{false};
    std::atomic<int> in_stw{0};
    std::atomic<int> overlap_violations{0};
    std::atomic<int> tasks_posted{0};
    std::atomic<int> tasks_ran{0};

    // Producer feeding bounded tasks into the pool continuously
    std::thread producer([&] {
        while (!stop.load(std::memory_order_acquire)) {
            if (tasks_posted.load(std::memory_order_relaxed) - tasks_ran.load(std::memory_order_acquire) >= 64) {
                std::this_thread::yield();
                continue;
            }
            tasks_posted.fetch_add(1, std::memory_order_relaxed);
            pool.post(fast_task::task::create([&] {
                if (in_stw.load(std::memory_order_seq_cst) != 0)
                    overlap_violations.fetch_add(1, std::memory_order_relaxed);
                tasks_ran.fetch_add(1, std::memory_order_release);
            }));
            std::this_thread::yield();
        }
    });

    // Host threads repeatedly constructing, joining, polling, leaving, destroying worker_context
    std::vector<std::thread> joiners;
    for (int t = 0; t < 2; ++t) {
        joiners.emplace_back([&] {
            while (!stop.load(std::memory_order_acquire)) {
                fast_task::scheduler::worker_context ctx;
                pool.join_pool(ctx);
                ctx.poll(1);
                pool.leave_pool(ctx);
                std::this_thread::yield();
            }
        });
    }

    // Native thread firing continuous request_stw calls
    for (int i = 0; i < 25; ++i) {
        fast_task::scheduler::request_stw([&] {
            const int prev = in_stw.fetch_add(1, std::memory_order_seq_cst);
            if (prev != 0)
                overlap_violations.fetch_add(1, std::memory_order_relaxed);
            std::this_thread::sleep_for(200us);
            in_stw.fetch_sub(1, std::memory_order_seq_cst);
        });
        std::this_thread::sleep_for(1ms);
    }

    stop.store(true, std::memory_order_release);
    for (auto& j : joiners)
        j.join();
    producer.join();

    EXPECT_EQ(overlap_violations.load(std::memory_order_acquire), 0);
    EXPECT_GT(tasks_ran.load(std::memory_order_acquire), 0);
    fast_task::scheduler::shut_down();
}

TEST(StwSlots, BackToBackStwDuringTaskBurstsAndYields) {
    for (auto q : {fast_task::scheduler::queue_policy::work_stealing_lifo, fast_task::scheduler::queue_policy::priority_fifo}) {
        for (bool enable_counters : {true, false}) {
            fast_task::scheduler::shut_down();

            fast_task::scheduler::worker_pool_options opts;
            opts.start_with_worker_per_core = false;
            opts.fixed_workers = (q == fast_task::scheduler::queue_policy::priority_fifo);
            opts.min_workers = 3;
            opts.max_workers = 3;
            opts.initial_workers = 3;
            opts.queue = q;
            opts.idle = enable_counters ? fast_task::scheduler::idle_policy::wait : fast_task::scheduler::idle_policy::busy_spin;
            opts.enable_counters = enable_counters;
            auto pool = fast_task::scheduler::worker_pool::create(opts);
            ASSERT_TRUE(eventually([&] { return pool.stats().active_workers == 3u; }));

            std::atomic<int> in_stw{0};
            std::atomic<int> violations{0};
            std::atomic<int> executing_slice{0};
            std::atomic<int> done{0};

            constexpr int num_tasks = 150;
            for (int i = 0; i < num_tasks; ++i) {
                pool.post(fast_task::task::create([&] {
                    executing_slice.fetch_add(1, std::memory_order_seq_cst);
                    for (int y = 0; y < 3; ++y) {
                        if (in_stw.load(std::memory_order_seq_cst) != 0)
                            violations.fetch_add(1, std::memory_order_relaxed);
                        executing_slice.fetch_sub(1, std::memory_order_seq_cst);
                        fast_task::this_task::yield();
                        executing_slice.fetch_add(1, std::memory_order_seq_cst);
                    }
                    if (in_stw.load(std::memory_order_seq_cst) != 0)
                        violations.fetch_add(1, std::memory_order_relaxed);
                    executing_slice.fetch_sub(1, std::memory_order_seq_cst);
                    done.fetch_add(1, std::memory_order_release);
                }));
            }

            // Concurrent STW callers executing 100+ back-to-back STW windows
            std::atomic<int> stw_count{0};
            std::vector<std::thread> stw_threads;
            for (int c = 0; c < 2; ++c) {
                stw_threads.emplace_back([&] {
                    for (int i = 0; i < 60; ++i) {
                        fast_task::scheduler::request_stw([&] {
                            const int s = in_stw.fetch_add(1, std::memory_order_seq_cst);
                            if (s != 0)
                                violations.fetch_add(1, std::memory_order_relaxed);
                            if (executing_slice.load(std::memory_order_seq_cst) != 0)
                                violations.fetch_add(1, std::memory_order_relaxed);
                            in_stw.fetch_sub(1, std::memory_order_seq_cst);
                            stw_count.fetch_add(1, std::memory_order_relaxed);
                        });
                    }
                });
            }

            for (auto& st : stw_threads)
                st.join();
            ASSERT_TRUE(eventually([&] { return done.load(std::memory_order_acquire) == num_tasks; }, 10000ms));
            EXPECT_EQ(stw_count.load(std::memory_order_acquire), 120);
            EXPECT_EQ(violations.load(std::memory_order_acquire), 0);
        }
    }

    fast_task::scheduler::shut_down();
}

TEST(StwSlots, DormantLeaseAndPauseDuringStw) {
    fast_task::scheduler::shut_down();

    fast_task::scheduler::worker_pool_options lender_opts;
    lender_opts.start_with_worker_per_core = false;
    lender_opts.min_workers = 0;
    lender_opts.max_workers = 4;
    lender_opts.initial_workers = 2;
    lender_opts.allow_dormant_sharing = true;
    auto lender = fast_task::scheduler::worker_pool::create(lender_opts);
    ASSERT_TRUE(eventually([&] { return lender.stats().active_workers == 2u; }));

    // Park 1 worker into dormant state so it can be leased
    lender.remove_workers(1);
    ASSERT_TRUE(eventually([&] {
        const auto st = lender.stats();
        return st.dormant_workers >= 1u && st.active_workers == 1u;
    }));

    fast_task::scheduler::worker_pool_options borrower_opts;
    borrower_opts.start_with_worker_per_core = false;
    borrower_opts.min_workers = 1;
    borrower_opts.max_workers = 4;
    borrower_opts.initial_workers = 1;
    auto borrower = fast_task::scheduler::worker_pool::create(borrower_opts);
    ASSERT_TRUE(eventually([&] { return borrower.stats().active_workers == 1u; }));

    std::atomic<bool> stop{false};
    std::atomic<int> in_stw{0};
    std::atomic<int> violations{0};
    std::atomic<int> completed{0};

    constexpr int total_tasks = 200;
    for (int i = 0; i < total_tasks; ++i) {
        borrower.post(fast_task::task::create([&] {
            if (in_stw.load(std::memory_order_seq_cst) != 0)
                violations.fetch_add(1, std::memory_order_relaxed);
            completed.fetch_add(1, std::memory_order_release);
        }));
    }

    std::thread pause_churn([&] {
        for (int i = 0; i < 8 && !stop.load(std::memory_order_acquire); ++i) {
            lender.pause();
            std::this_thread::sleep_for(2ms);
            lender.resume();
            std::this_thread::sleep_for(2ms);
        }
    });

    for (int i = 0; i < 40; ++i) {
        fast_task::scheduler::request_stw([&] {
            const int s = in_stw.fetch_add(1, std::memory_order_seq_cst);
            if (s != 0)
                violations.fetch_add(1, std::memory_order_relaxed);
            std::this_thread::sleep_for(100us);
            in_stw.fetch_sub(1, std::memory_order_seq_cst);
        });
        std::this_thread::sleep_for(1ms);
    }

    ASSERT_TRUE(eventually([&] { return completed.load(std::memory_order_acquire) == total_tasks; }, 10000ms));
    stop.store(true, std::memory_order_release);
    pause_churn.join();

    EXPECT_EQ(violations.load(std::memory_order_acquire), 0);
    fast_task::scheduler::shut_down();
}

TEST(StwSlots, MultiPoolCrossBorrowingResizePauseAndStw) {
    fast_task::scheduler::shut_down();

    struct pool_holder {
        fast_task::scheduler::worker_pool pool;
        explicit pool_holder(const fast_task::scheduler::worker_pool_options& o)
            : pool(fast_task::scheduler::worker_pool::create(o)) {}
    };

    constexpr int kPools = 6;
    std::vector<std::unique_ptr<pool_holder>> pools;
    pools.reserve(kPools);

    for (int i = 0; i < kPools; ++i) {
        fast_task::scheduler::worker_pool_options o;
        o.start_with_worker_per_core = false;
        o.min_workers = 0;
        o.max_workers = 4;
        o.initial_workers = 2;
        o.allow_dormant_sharing = true;
        pools.push_back(std::make_unique<pool_holder>(o));
    }

    for (int i = 0; i < kPools; ++i) {
        ASSERT_TRUE(eventually([&pools, i] { return pools[i]->pool.stats().active_workers == 2u; }));
        if (i % 2 == 0)
            pools[i]->pool.remove_workers(1);
    }

    std::atomic<int> completed{0};
    std::atomic<int> in_stw{0};
    std::atomic<int> violations{0};
    std::atomic<bool> stop{false};

    constexpr int kTasksPerPool = 100;
    for (int p = 0; p < kPools; ++p) {
        for (int i = 0; i < kTasksPerPool; ++i) {
            pools[p]->pool.post(fast_task::task::create([&] {
                if (in_stw.load(std::memory_order_seq_cst) != 0)
                    violations.fetch_add(1, std::memory_order_relaxed);
                fast_task::this_task::yield();
                if (in_stw.load(std::memory_order_seq_cst) != 0)
                    violations.fetch_add(1, std::memory_order_relaxed);
                completed.fetch_add(1, std::memory_order_release);
            }));
        }
    }

    std::thread churn([&] {
        for (int iter = 0; iter < 10 && !stop.load(std::memory_order_acquire); ++iter) {
            const int lender_idx = iter % kPools;
            pools[lender_idx]->pool.pause();
            pools[lender_idx]->pool.set_min_workers(0);
            pools[lender_idx]->pool.set_max_workers(4);
            std::this_thread::sleep_for(2ms);
            pools[lender_idx]->pool.resume();
            pools[lender_idx]->pool.request_workers(2);
            std::this_thread::sleep_for(2ms);
        }
    });

    for (int s = 0; s < 30; ++s) {
        fast_task::scheduler::request_stw([&] {
            const int c = in_stw.fetch_add(1, std::memory_order_seq_cst);
            if (c != 0)
                violations.fetch_add(1, std::memory_order_relaxed);
            std::this_thread::sleep_for(100us);
            in_stw.fetch_sub(1, std::memory_order_seq_cst);
        });
        std::this_thread::sleep_for(1ms);
    }

    ASSERT_TRUE(eventually([&] { return completed.load(std::memory_order_acquire) == kPools * kTasksPerPool; }, 15000ms));
    stop.store(true, std::memory_order_release);
    churn.join();
    EXPECT_EQ(violations.load(std::memory_order_acquire), 0);

    // Staggered pool destruction while STW runs on surviving pools.
    for (int p = kPools - 1; p >= 1; --p) {
        pools.pop_back();
        fast_task::scheduler::request_stw([] {});
    }
    pools.clear();
    fast_task::scheduler::shut_down();
}
