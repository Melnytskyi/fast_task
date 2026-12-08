// Copyright Danyil Melnytskyi 2025-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <helpers.hpp>
#include <atomic>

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
