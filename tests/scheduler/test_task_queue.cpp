// Copyright Danyil Melnytskyi 2025-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <array>
#include <atomic>
#include <helpers.hpp>
#include <thread>
#include <vector>

class TaskQueueTest : public SchedulerFixture {};

TEST_F(TaskQueueTest, AddAndWait) {
    fast_task::queue q;
    q.enable();
    std::atomic<int> done{0};

    auto make_task = [&] {
        return fast_task::task::create([&] {
            fast_task::this_task::sleep_for(std::chrono::milliseconds(10));
            ++done;
        });
    };

    auto t1 = make_task();
    auto t2 = make_task();
    q.add(t1);
    q.add(t2);
    q.wait();

    EXPECT_EQ(done.load(), 2);
}

TEST_F(TaskQueueTest, WaitFor) {
    fast_task::queue q;
    q.enable();
    auto t = fast_task::task::create([&] {
        fast_task::this_task::sleep_for(std::chrono::milliseconds(100));
    });
    q.add(t);

    bool completed = q.wait_for(std::chrono::milliseconds(50));
    EXPECT_FALSE(completed);
    q.wait();
}

TEST_F(TaskQueueTest, InQueue) {
    fast_task::queue q;
    auto t = fast_task::task::create([&] {
        fast_task::this_task::sleep_for(std::chrono::milliseconds(50));
    });
    q.add(t);
    EXPECT_TRUE(q.in_queue(t));
    q.enable();
    q.wait();
    EXPECT_FALSE(q.in_queue(t));
}

TEST_F(TaskQueueTest, MaxAtExecution) {
    fast_task::queue q;
    q.enable();
    q.set_max_at_execution(1);
    EXPECT_EQ(q.get_max_at_execution(), 1u);

    std::atomic<int> concurrent{0};
    std::atomic<int> max_concurrent{0};

    auto make_worker = [&] {
        return fast_task::task::create([&] {
            int val = ++concurrent;
            int exp = max_concurrent.load();
            while (exp < val && !max_concurrent.compare_exchange_weak(exp, val))
                ;
            fast_task::this_task::sleep_for(std::chrono::milliseconds(20));
            --concurrent;
        });
    };

    for (int i = 0; i < 4; ++i) {
        auto t = make_worker();
        q.add(t);
    }
    q.wait();
    EXPECT_LE(max_concurrent.load(), 1);
}

TEST_F(TaskQueueTest, EnableDisable) {
    fast_task::queue q;
    std::atomic<bool> ran{false};
    auto t = fast_task::task::create([&] { ran = true; });
    q.add(t);

    fast_task::native::this_thread::sleep_for(std::chrono::milliseconds(50));


    EXPECT_FALSE(ran.load());
    q.enable();
    q.wait();
    EXPECT_TRUE(ran.load());
}

TEST_F(TaskQueueTest, DestructionWithUnstartedTasksDoesNotDeadlock) {
    std::atomic<int> ran{0};
    {
        fast_task::queue q(1);
        q.disable();
        auto t1 = fast_task::task::create([&] { ran.fetch_add(1, std::memory_order_relaxed); });
        auto t2 = fast_task::task::create([&] { ran.fetch_add(1, std::memory_order_relaxed); });
        q.add(t1);
        q.add(t2);
    }
    EXPECT_EQ(ran.load(std::memory_order_relaxed), 0);
}

TEST_F(TaskQueueTest, RejectAlreadyScheduledStackfullTaskAcrossRegistrationApis) {
    fast_task::scheduler::worker_pool_options opts;
    opts.min_workers = 1;
    opts.max_workers = 1;
    opts.initial_workers = 1;
    opts.fixed_workers = true;
    fast_task::scheduler::worker_pool pool(opts);

    fast_task::manual_reset_event blocker_started;
    fast_task::manual_reset_event release_blocker;
    auto blocker = fast_task::task::create([&] {
        blocker_started.set();
        release_blocker.wait();
    });
    pool.bind(blocker);
    fast_task::scheduler::start(blocker);
    blocker_started.wait();

    // `scheduled_task` is stackfull (`is_on_scheduler == false`) and queued (`status == scheduled`).
    std::atomic<int> runs{0};
    auto scheduled_task = fast_task::task::create([&] {
        runs.fetch_add(1, std::memory_order_relaxed);
    });
    pool.bind(scheduled_task);
    fast_task::scheduler::start(scheduled_task);

    auto parent = fast_task::task::create([] {});
    EXPECT_THROW(parent.callback(scheduled_task), std::runtime_error);

    fast_task::mutex mtx;
    EXPECT_THROW(mtx.lifecycle_lock(fast_task::task(scheduled_task)), std::runtime_error);

    fast_task::rw_mutex rw;
    EXPECT_THROW(rw.lifecycle_read_lock(fast_task::task(scheduled_task)), std::runtime_error);
    EXPECT_THROW(rw.lifecycle_write_lock(fast_task::task(scheduled_task)), std::runtime_error);

    fast_task::condition_variable cv;
    {
        fast_task::unique_lock<fast_task::mutex> ul(mtx);
        EXPECT_THROW(cv.callback(ul, scheduled_task), std::runtime_error);
    }

    fast_task::queue q;
    EXPECT_THROW(q.add(scheduled_task), std::runtime_error);
    EXPECT_FALSE(q.in_queue(scheduled_task));

    EXPECT_NO_THROW(fast_task::scheduler::schedule_until(scheduled_task, fast_task::deadline_after(std::chrono::milliseconds(5))));

    release_blocker.set();
    blocker.await_task();
    scheduled_task.await_task();
    EXPECT_EQ(runs.load(std::memory_order_relaxed), 1);
}

TEST_F(TaskQueueTest, FutureOnDisabledQueueCancelAndDestroyDoNotHang) {
    // 1) Cancelling a future queued on a disabled queue unblocks get()/wait() immediately.
    {
        fast_task::queue q;
        auto f_int = fast_task::future<int>::start(q, []() { return 42; });
        auto f_void = fast_task::future<void>::start(q, []() {});

        f_int->cancel();
        f_void->cancel();

        EXPECT_THROW(f_int->get(), std::runtime_error);
        EXPECT_THROW(f_void->wait(), std::runtime_error);
    }

    // 2) Destroying a disabled queue unblocks blocked future waiters promptly.
    {
        std::atomic<int> unblocked{0};
        auto f_ptr = std::make_shared<fast_task::future_ptr<int>>();
        fast_task::manual_reset_event ready;
        std::thread waiter;
        {
            fast_task::queue q;
            *f_ptr = fast_task::future<int>::start(q, []() { return 7; });
            auto fut = *f_ptr;
            waiter = std::thread([fut, &unblocked, &ready] {
                ready.set();
                try {
                    (void)fut->get();
                } catch (...) {
                    unblocked.fetch_add(1, std::memory_order_release);
                }
            });
            ready.wait();
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            EXPECT_EQ(unblocked.load(std::memory_order_acquire), 0);
        }
        waiter.join();
        EXPECT_EQ(unblocked.load(std::memory_order_acquire), 1);
    }

    // 3) Cancelled task in a disabled queue is skipped cleanly on enable() and unblocks q.wait().
    {
        std::atomic<int> body_runs{0};
        fast_task::queue q;
        auto f = fast_task::future<int>::start(q, [&body_runs]() {
            body_runs.fetch_add(1, std::memory_order_relaxed);
            return 99;
        });
        f->cancel();
        q.enable();
        q.wait();
        EXPECT_EQ(body_runs.load(std::memory_order_relaxed), 0);
        EXPECT_THROW((void)f->get(), std::runtime_error);
    }

    // 4) Cancelling a task already dispatched from queue while pool is paused decrements now_at_execution and unblocks q.wait().
    {
        fast_task::scheduler::worker_pool_options popts;
        popts.start_with_worker_per_core = false;
        popts.fixed_workers = true;
        popts.min_workers = 1;
        popts.max_workers = 1;
        popts.initial_workers = 1;
        fast_task::scheduler::worker_pool pool(popts);
        pool.pause();

        fast_task::queue q(2);
        q.enable();
        std::atomic<int> runs{0};
        auto t = fast_task::task::create([&runs]() {
            runs.fetch_add(1, std::memory_order_relaxed);
        });
        pool.bind(t);
        q.add(t);
        t.await_notify_cancel();
        q.wait();
        EXPECT_EQ(runs.load(std::memory_order_relaxed), 0);
        EXPECT_TRUE(t.is_ended());
    }
}

namespace {
    fast_task::task_coro<int> make_non_sbo_queue_coro(std::atomic<int>& runs, std::array<uint64_t, 32> payload) {
        runs.fetch_add(1, std::memory_order_relaxed);
        co_return static_cast<int>(payload[0] + payload[31]);
    }
}

TEST_F(TaskQueueTest, DestructionWithUnstartedNonSboCoroutineDoesNotLeakOrUaf) {
    std::atomic<int> runs{0};
    {
        fast_task::queue q(1);
        q.disable();
        std::array<uint64_t, 32> large_capture{};
        large_capture.fill(7);
        auto c = make_non_sbo_queue_coro(runs, large_capture);
        q.add(c.get_task());
    }
    EXPECT_EQ(runs.load(std::memory_order_relaxed), 0);
}

TEST_F(TaskQueueTest, ConcurrentAddEnableAndNotifyCancelCompleteCleanly) {
    constexpr int kRounds = 24;
    constexpr int kTasksPerRound = 16;
    for (int r = 0; r < kRounds; ++r) {
        fast_task::queue q(4);
        std::atomic<int> executed{0};
        std::vector<fast_task::task> tasks;
        tasks.reserve(kTasksPerRound);
        for (int i = 0; i < kTasksPerRound; ++i) {
            tasks.push_back(fast_task::task::create([&executed] {
                executed.fetch_add(1, std::memory_order_relaxed);
            }));
        }

        fast_task::manual_reset_event go;
        std::thread adder([&] {
            go.wait();
            for (int i = 0; i < kTasksPerRound; ++i)
                q.add(tasks[static_cast<size_t>(i)]);
        });
        std::thread canceller([&] {
            go.wait();
            for (int i = 0; i < kTasksPerRound; i += 2)
                tasks[static_cast<size_t>(i)].notify_cancel();
        });
        std::thread enabler([&] {
            go.wait();
            q.enable();
        });

        go.set();
        adder.join();
        canceller.join();
        enabler.join();

        q.wait();
        for (int i = 0; i < kTasksPerRound; ++i) {
            if ((i & 1) != 0)
                EXPECT_TRUE(tasks[static_cast<size_t>(i)].await_task_until(fast_task::deadline_after(std::chrono::seconds(5))));
        }
        EXPECT_GE(executed.load(std::memory_order_relaxed), kTasksPerRound / 2);
    }
}

TEST_F(TaskQueueTest, RejectsAlreadyStartedTaskWithoutHang) {
    fast_task::queue q(1);
    fast_task::manual_reset_event started;
    fast_task::manual_reset_event release;

    auto running_task = fast_task::task::create([&]() {
        started.set();
        release.wait();
    });

    fast_task::scheduler::start(running_task);
    ASSERT_TRUE(started.wait_for(std::chrono::seconds(5)));
    EXPECT_THROW(q.add(running_task), std::runtime_error);
    release.set();
    ASSERT_TRUE(running_task.await_task_until(fast_task::deadline_after(std::chrono::seconds(5))));

    fast_task::scheduler::worker_pool_options opts;
    opts.start_with_worker_per_core = false;
    opts.fixed_workers = true;
    opts.min_workers = 1;
    opts.max_workers = 1;
    opts.initial_workers = 1;
    opts.enable_counters = true;
    opts.allow_driver_polling = false;
    auto pool = fast_task::scheduler::worker_pool::create(opts);

    fast_task::mutex mtx;
    mtx.lock();
    fast_task::manual_reset_event about_to_suspend;
    auto suspended_task = fast_task::task::create([&]() {
        about_to_suspend.set();
        mtx.lock();
        mtx.unlock();
    });
    pool.post(suspended_task);
    ASSERT_TRUE(about_to_suspend.wait_for(std::chrono::seconds(5)));
    ASSERT_TRUE(fast_task::test_sync::eventually([&]() {
        const auto st = pool.stats();
        return st.executing_tasks == 1u && st.in_run_tasks == 0u;
    }));
    EXPECT_THROW(q.add(suspended_task), std::runtime_error);
    mtx.unlock();
    ASSERT_TRUE(suspended_task.await_task_until(fast_task::deadline_after(std::chrono::seconds(5))));
}

TEST_F(TaskQueueTest, QueueWithConditionVariableEnterWaitUntilCancelsCleanly) {
    fast_task::queue q(2);
    q.enable();
    fast_task::mutex mtx;
    fast_task::condition_variable cv;
    std::atomic<int> frames_destroyed{0};
    std::atomic<int> resumed_after_cancel{0};

    for (int iter = 0; iter < 16; ++iter) {
        std::atomic<bool> about_to_wait{false};
        auto make_coro = [](fast_task::mutex& m,
                            fast_task::condition_variable& c,
                            std::atomic<bool>& entered_flag,
                            std::atomic<int>& destroyed_total,
                            std::atomic<int>& resumed_total) -> fast_task::task_coro<void> {
            struct frame_guard {
                std::atomic<int>* count;
                ~frame_guard() {
                    count->fetch_add(1, std::memory_order_acq_rel);
                }
            } guard{&destroyed_total};
            std::unique_lock lk(m);
            entered_flag.store(true, std::memory_order_release);
            (void)co_await c.async_wait_for(lk, std::chrono::seconds(5));
            resumed_total.fetch_add(1, std::memory_order_acq_rel);
        };
        auto coro = make_coro(mtx, cv, about_to_wait, frames_destroyed, resumed_after_cancel);
        q.add(coro.get_task());
        const auto wait_deadline = fast_task::clock::now() + std::chrono::seconds(5);
        bool locked_after_wait = false;
        while (fast_task::clock::now() < wait_deadline) {
            if (about_to_wait.load(std::memory_order_acquire) && mtx.try_lock()) {
                locked_after_wait = true;
                break;
            }
            std::this_thread::yield();
        }
        ASSERT_TRUE(locked_after_wait);
        mtx.unlock();
        coro.get_task().notify_cancel();
        ASSERT_TRUE(coro.get_task().await_task_until(fast_task::deadline_after(std::chrono::seconds(5))));
        EXPECT_TRUE(coro.get_task().is_ended());
        EXPECT_TRUE(coro.get_task().is_cancellation_requested());
    }
    q.wait();
    EXPECT_EQ(frames_destroyed.load(std::memory_order_acquire), 16);
    EXPECT_EQ(resumed_after_cancel.load(std::memory_order_acquire), 0);
}
