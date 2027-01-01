// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <atomic>
#include <chrono>
#include <cstddef>
#include <thread>
#include <vector>

#include <fast_task.hpp>
#include <tasks/core/task_object.hpp>
#include <helpers.hpp>

namespace {
    using fast_task::scheduler::worker_pool;
    using fast_task::scheduler::worker_pool_options;

    worker_pool_options make_pool_opts(uint16_t workers) {
        worker_pool_options o;
        o.initial_workers = workers;
        o.min_workers = workers;
        o.max_workers = workers;
        o.start_with_worker_per_core = false;
        o.fixed_workers = true;
        return o;
    }

    fast_task::task_coro<int> await_target_coro(fast_task::task target) {
        co_await target;
        co_return 1;
    }
} // namespace

TEST(TaskObjectLockAndWake, WaiterHintZeroLostWakeupsStress) {
    auto pool = worker_pool::create(make_pool_opts(4));

    constexpr int kRounds = 250;
    for (int r = 0; r < kRounds; ++r) {
        // 1. Native wait + wait_until racing with completion.
        std::vector<fast_task::task> tasks;
        tasks.reserve(8);
        for (int i = 0; i < 8; ++i)
            tasks.push_back(fast_task::task::create([] {}));

        for (auto& t : tasks)
            pool.post(t);

        for (int i = 0; i < 8; ++i) {
            if ((i & 1) == 0)
                tasks[i].await_task();
            else
                EXPECT_TRUE(tasks[i].await_task_until(fast_task::clock::now() + std::chrono::seconds(5)));
            EXPECT_TRUE(tasks[i].is_ended());
        }

        // 2. Stackless coroutine enter_wait + task::callback racing with completion.
        auto parent = fast_task::task::create([] {});
        std::atomic<int> cb_ran{0};
        auto cb = fast_task::task::create([&cb_ran] { cb_ran.fetch_add(1, std::memory_order_release); });
        pool.bind(parent);
        pool.bind(cb);

        pool.post(parent);
        parent.callback(cb);
        auto waiter = await_target_coro(parent);
        pool.post(waiter.get_task());

        EXPECT_TRUE(parent.await_task_until(fast_task::clock::now() + std::chrono::seconds(5)));
        EXPECT_TRUE(cb.await_task_until(fast_task::clock::now() + std::chrono::seconds(5)));
        EXPECT_EQ(waiter.sync_get(), 1);
        EXPECT_EQ(cb_ran.load(std::memory_order_acquire), 1);

        // 3. Already-ended fast path.
        parent.await_task();
        EXPECT_TRUE(parent.await_task_until(fast_task::clock::now() + std::chrono::seconds(1)));
    }

    EXPECT_TRUE(pool.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
    fast_task::scheduler::shut_down();
}

TEST(TaskObjectLockAndWake, RouteTaskPreScheduledAndRetargetStress) {
    ensure_global_workers(2);
    auto a = worker_pool::create(make_pool_opts(2));
    auto b = worker_pool::create(make_pool_opts(2));

    constexpr int kTasks = 200;
    std::atomic<int> done{0};
    std::vector<fast_task::task> tasks;
    tasks.reserve(kTasks);
    for (int i = 0; i < kTasks; ++i) {
        tasks.push_back(fast_task::task::create([&] {
            done.fetch_add(1, std::memory_order_relaxed);
        }));
    }

    // Bind some tasks to b while starting concurrently, and bind others before start.
    std::thread binder([&] {
        for (int i = 0; i < kTasks; i += 2)
            b.bind(tasks[i]);
    });
    std::thread starter([&] {
        for (int i = 0; i < kTasks; ++i) {
            if ((i & 3) == 1)
                a.post(tasks[i]);
            else
                fast_task::scheduler::start(tasks[i]);
        }
    });
    binder.join();
    starter.join();

    for (auto& t : tasks)
        EXPECT_TRUE(t.await_task_until(fast_task::clock::now() + std::chrono::seconds(5)));

    EXPECT_EQ(done.load(std::memory_order_acquire), kTasks);
    EXPECT_TRUE(a.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
    EXPECT_TRUE(b.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
    fast_task::scheduler::await_no_tasks();
    fast_task::scheduler::shut_down();
}

TEST(TaskObjectLockAndWake, LocklessStateFlagsNotClobberedOnCompletion) {
    auto pool = worker_pool::create(make_pool_opts(3));

    constexpr int kCount = 200;
    for (int i = 0; i < kCount; ++i) {
        std::atomic<bool> ready{false};
        auto t = fast_task::task::create([&] {
            ready.store(true, std::memory_order_release);
        });
        pool.post(t);
        while (!ready.load(std::memory_order_acquire))
            std::this_thread::yield();
        t.notify_cancel();
        t.await_task();
        EXPECT_TRUE(t.is_cancellation_requested());
        EXPECT_TRUE(t.is_ended());
    }

    EXPECT_TRUE(pool.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
    fast_task::scheduler::shut_down();
}

TEST(TaskObjectLockAndWake, LayoutAOffsetsAndControlPacking) {
    using fast_task::task_object;

    static_assert(sizeof(task_object) == 128);
    static_assert(alignof(task_object) == 64);
    static_assert(offsetof(task_object, fiber_hdr) == 0);
    static_assert(offsetof(task_object, control) == 8);
    static_assert(offsetof(task_object, tls_slot) == 16);
    static_assert(offsetof(task_object, active_timer_node) == 24);
    static_assert(offsetof(task_object, vtable) == 32);
    static_assert(offsetof(task_object, on_start_override) == 40);
    static_assert(offsetof(task_object, link_counter) == 48);
    static_assert(offsetof(task_object, priority) == 52);
    static_assert(offsetof(task_object, exec_mode) == 53);
    static_assert(offsetof(task_object, arena_offset_pages) == 54);
    static_assert(offsetof(task_object, context_switch_count) == 56);
    static_assert(offsetof(task_object, interrupt_count) == 60);
    static_assert(offsetof(task_object, sbo_buffer) == 64);
    static_assert(sizeof(task_object::sbo_buffer) == 64);
    static_assert(task_object::pool_gen_mask == 0x000FFFFFu);

    uint64_t ctrl = task_object::with_status(0, task_object::status_e::created);
    ctrl |= static_cast<uint64_t>(task_object::state_f::exec_accounted);
    ctrl = task_object::with_awake_check(ctrl, 0xABCDu);
    const uint32_t slot = task_object::make_pool_slot(42, 0xABCDEu);
    ctrl = task_object::with_pool_slot(ctrl, slot);
    ctrl |= task_object::ctrl_has_active_timer_bit | task_object::ctrl_pool_migrating_bit | task_object::ctrl_waiter_hint_bit;

    EXPECT_EQ(task_object::extract_status(ctrl), task_object::status_e::created);
    EXPECT_EQ(task_object::extract_awake_check(ctrl), 0xABCDu);
    EXPECT_EQ(task_object::extract_pool_index(ctrl), 42u);
    EXPECT_EQ(task_object::extract_pool_slot(ctrl), slot);
    EXPECT_NE(ctrl & task_object::ctrl_has_active_timer_bit, 0u);
    EXPECT_NE(ctrl & task_object::ctrl_pool_migrating_bit, 0u);
    EXPECT_NE(ctrl & task_object::ctrl_waiter_hint_bit, 0u);
    EXPECT_NE(ctrl & static_cast<uint64_t>(task_object::state_f::exec_accounted), 0u);

    const uint64_t cleared = task_object::with_pool_slot(ctrl, task_object::unassigned_pool_slot);
    EXPECT_EQ(task_object::extract_pool_slot(cleared), task_object::unassigned_pool_slot);
    EXPECT_EQ(task_object::extract_pool_index(cleared), 255u);
    EXPECT_EQ(task_object::extract_awake_check(cleared), 0xABCDu);
}

namespace {
    fast_task::task_coro<bool> coro_timed_lock(fast_task::mutex& mut, fast_task::time_point dl) {
        bool ok = co_await mut.async_try_lock_until(dl);
        if (ok)
            mut.unlock();
        co_return ok;
    }
} // namespace

TEST(TaskObjectLockAndWake, WakeItemAndLockRollbackVsTimeoutAndCancel) {
    auto pool = worker_pool::create(make_pool_opts(4));

    // Exercise rollback-on-lost-awaked-CAS: contended barging mutex unlock vs short deadline & notify_cancel.
    constexpr int kRounds = 120;
    for (int r = 0; r < kRounds; ++r) {
        fast_task::mutex mut;
        std::atomic<bool> stop_barger{false};

        // Barger rapidly steals the mutex so wake_item_and_lock frequently rolls back.
        auto barger = fast_task::task::create([&] {
            while (!stop_barger.load(std::memory_order_acquire)) {
                if (mut.try_lock()) {
                    std::this_thread::sleep_for(std::chrono::microseconds(20));
                    mut.unlock();
                }
                fast_task::this_task::yield();
            }
        });
        pool.post(barger);

        const auto dl = fast_task::clock::now() + std::chrono::microseconds(150);
        auto waiter = coro_timed_lock(mut, dl);
        pool.post(waiter.get_task());
        if ((r % 3) == 0) {
            waiter.get_task().notify_cancel();
            ASSERT_TRUE(waiter.get_task().await_task_until(fast_task::clock::now() + std::chrono::seconds(5)));
        } else {
            (void)waiter.sync_get();
        }

        stop_barger.store(true, std::memory_order_release);
        ASSERT_TRUE(barger.await_task_until(fast_task::clock::now() + std::chrono::seconds(5)));
        EXPECT_FALSE(mut.is_locked());
    }

    EXPECT_TRUE(pool.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
    fast_task::scheduler::shut_down();
}

TEST(TaskObjectLockAndWake, RetargetTaskVsCompletionMigratingBitStress) {
    for (bool c_a : {true, false}) {
        for (bool c_b : {true, false}) {
            auto opts_a = make_pool_opts(2);
            opts_a.enable_counters = c_a;
            auto opts_b = make_pool_opts(2);
            opts_b.enable_counters = c_b;
            auto pool_a = worker_pool::create(opts_a);
            auto pool_b = worker_pool::create(opts_b);

            constexpr int kTasks = 200;
            std::atomic<int> ran{0};
            std::vector<fast_task::task> tasks;
            tasks.reserve(kTasks);
            for (int i = 0; i < kTasks; ++i) {
                tasks.push_back(fast_task::task::create([&ran] {
                    ran.fetch_add(1, std::memory_order_relaxed);
                }));
                pool_a.post(tasks.back());
            }

            std::thread migrator([&] {
                for (auto& t : tasks)
                    pool_b.bind(t);
            });
            migrator.join();

            for (auto& t : tasks)
                ASSERT_TRUE(t.await_task_until(fast_task::clock::now() + std::chrono::seconds(5)));

            EXPECT_EQ(ran.load(std::memory_order_acquire), kTasks);
            EXPECT_TRUE(pool_a.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
            EXPECT_TRUE(pool_b.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
            EXPECT_EQ(pool_a.stats().executing_tasks, 0u);
            EXPECT_EQ(pool_b.stats().executing_tasks, 0u);
            EXPECT_EQ(pool_a.stats().in_run_tasks, 0u);
            EXPECT_EQ(pool_b.stats().in_run_tasks, 0u);
        }
    }
    fast_task::scheduler::shut_down();
}

TEST(TaskObjectLockAndWake, TaskCallbackVsConcurrentEndOfLifeNotify) {
    auto pool = worker_pool::create(make_pool_opts(4));

    constexpr int kRounds = 400;
    for (int r = 0; r < kRounds; ++r) {
        std::atomic<int> cb_ran{0};
        auto parent = fast_task::task::create([] {});
        auto cb = fast_task::task::create([&cb_ran] {
            cb_ran.fetch_add(1, std::memory_order_release);
        });
        pool.bind(parent);
        pool.bind(cb);

        std::thread starter([&] {
            pool.post(parent);
        });
        parent.callback(cb);
        starter.join();

        ASSERT_TRUE(parent.await_task_until(fast_task::clock::now() + std::chrono::seconds(5)));
        ASSERT_TRUE(cb.await_task_until(fast_task::clock::now() + std::chrono::seconds(5)));
        EXPECT_EQ(cb_ran.load(std::memory_order_acquire), 1);
    }

    EXPECT_TRUE(pool.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
    fast_task::scheduler::shut_down();
}

TEST(TaskObjectLockAndWake, StackfullSuspendingEpilogueVsConcurrentWake) {
    auto pool = worker_pool::create(make_pool_opts(4));

    constexpr int kRounds = 400;
    for (int r = 0; r < kRounds; ++r) {
        fast_task::mutex mut;
        fast_task::condition_variable cv;
        bool ready = false;
        std::atomic<bool> done{false};

        auto t = fast_task::task::create([&] {
            std::unique_lock<fast_task::mutex> lk(mut);
            cv.wait(lk, [&] { return ready; });
            done.store(true, std::memory_order_release);
        });

        pool.post(t);
        std::thread waker([&] {
            {
                std::lock_guard<fast_task::mutex> lk(mut);
                ready = true;
            }
            cv.notify_one();
        });
        waker.join();

        ASSERT_TRUE(t.await_task_until(fast_task::clock::now() + std::chrono::seconds(5)))
            << "lost wakeup in stackfull suspending epilogue at round " << r;
        EXPECT_TRUE(done.load(std::memory_order_acquire));
    }

    EXPECT_TRUE(pool.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
    fast_task::scheduler::shut_down();
}

TEST(TaskObjectLockAndWake, NotifyCancelVsExecuteTaskRaceStress) {
    auto pool = worker_pool::create(make_pool_opts(4));

    constexpr int kRounds = 400;
    for (int r = 0; r < kRounds; ++r) {
        auto t = fast_task::task::create([] {
            fast_task::this_task::yield();
        });
        std::thread canceller([&] {
            t.notify_cancel();
        });
        pool.post(t);
        canceller.join();

        ASSERT_TRUE(t.await_task_until(fast_task::clock::now() + std::chrono::seconds(5)));
        EXPECT_TRUE(t.is_cancellation_requested());
        EXPECT_TRUE(t.is_ended());
    }

    EXPECT_TRUE(pool.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
    fast_task::scheduler::shut_down();
}

TEST(TaskObjectLockAndWake, UseRejectsZeroLinkCountWithoutResurrection) {
#ifdef FT_API_STATIC
    fast_task::task_object zero_obj{};
    zero_obj.link_counter.store(0, std::memory_order_relaxed);
    EXPECT_EQ(fast_task::task_object::use(&zero_obj), nullptr);
    EXPECT_EQ(zero_obj.link_counter.load(std::memory_order_relaxed), 0u);
    EXPECT_EQ(fast_task::task_object::use(nullptr), nullptr);
#endif

    auto pool = worker_pool::create(make_pool_opts(4));
    for (int r = 0; r < 200; ++r) {
        auto t = fast_task::task::create([] {});
        std::vector<std::thread> copiers;
        copiers.reserve(4);
        for (int i = 0; i < 4; ++i) {
            copiers.emplace_back([t]() mutable {
                auto c1 = t;
                auto c2 = c1;
                (void)c2;
            });
        }
        pool.post(t);
        for (auto& th : copiers)
            th.join();
        ASSERT_TRUE(t.await_task_until(fast_task::clock::now() + std::chrono::seconds(5)));
    }
    EXPECT_TRUE(pool.wait_idle(fast_task::clock::now() + std::chrono::seconds(5)));
    fast_task::scheduler::shut_down();
}
