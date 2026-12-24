// Copyright Danyil Melnytskyi 2025-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <helpers.hpp>
#include <atomic>

class TaskTimeoutTest : public SchedulerFixture {};

TEST_F(TaskTimeoutTest, SetAndGetTimeout) {
    auto deadline = fast_task::clock::now() + std::chrono::seconds(10);
    auto t = fast_task::task::create([] {});
    t.set_timeout(deadline);
    EXPECT_EQ(t.get_timeout(), deadline);
}

TEST_F(TaskTimeoutTest, TimeoutBeforeCompletion) {
    // Task sleeps longer than its timeout — should be cancelled via time_end_flag
    std::atomic<bool> completed{false};
    std::atomic<bool> was_cancelled{false};

    auto deadline = fast_task::clock::now() + std::chrono::milliseconds(50);

    auto t = fast_task::task::create(
        [&] {
            try {
                fast_task::this_task::sleep_for(std::chrono::milliseconds(150));
                completed = true;
            } catch (const fast_task::task_cancellation&) {
                was_cancelled = true;
                throw;
            }
        },
        nullptr,
        deadline
    );

    fast_task::scheduler::start(t);
    t.await_task();

    EXPECT_FALSE(completed.load());
    EXPECT_TRUE(was_cancelled.load());
}

TEST_F(TaskTimeoutTest, NoTimeoutWhenCompletesEarly) {
    std::atomic<bool> completed{false};
    auto deadline = fast_task::clock::now() + std::chrono::seconds(6);
    auto t = fast_task::task::create(
        [&] { completed = true; },
        nullptr,
        deadline
    );
    fast_task::scheduler::start(t);
    t.await_task();
    EXPECT_TRUE(completed.load());
}

TEST_F(TaskTimeoutTest, MaxDurationSaturatesCleanlyWithoutEarlyTimeout) {
    fast_task::mutex m;
    fast_task::condition_variable cv;
    bool ready = false;
    std::atomic<bool> task_ok{false};

    auto t = fast_task::task::create([&] {
        // Native/cooperative primitives must saturate max durations instead of wrapping negative.
        fast_task::native::mutex nm;
        EXPECT_TRUE(nm.try_lock());
        nm.unlock();

        fast_task::unique_lock<fast_task::mutex> lk(m);
        const auto dmax = fast_task::deadline_after(std::chrono::nanoseconds::max());
        EXPECT_EQ(dmax, fast_task::time_point::max());

        bool waited = cv.wait_for(lk, std::chrono::nanoseconds::max(), [&] { return ready; });
        EXPECT_TRUE(waited);
        task_ok.store(true, std::memory_order_release);
    });

    fast_task::scheduler::start(t);
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    {
        fast_task::unique_lock<fast_task::mutex> lk(m);
        ready = true;
        cv.notify_one();
    }
    t.await_task();
    EXPECT_TRUE(task_ok.load(std::memory_order_acquire));
}
