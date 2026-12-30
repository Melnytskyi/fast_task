// Copyright Danyil Melnytskyi 2025-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <helpers.hpp>
#include <atomic>

class TaskTimeoutTest : public SchedulerFixture {};

TEST_F(TaskTimeoutTest, CancellationSourceChildTreeAndTimeout) {
    fast_task::cancellation_source root;
    auto child = root.create_child();
    auto timed = fast_task::cancellation_source::with_timeout(std::chrono::milliseconds(40));

    std::atomic<bool> child_canceled{false};
    std::atomic<bool> timed_canceled{false};
    auto tok_child = child.token();
    auto tok_timed = timed.token();

    auto t1 = fast_task::task::run([&] {
        tok_child.wait();
        child_canceled.store(true, std::memory_order_release);
    });
    auto t2 = fast_task::task::run([&] {
        tok_timed.wait();
        timed_canceled.store(true, std::memory_order_release);
    });

    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    EXPECT_FALSE(tok_child.is_canceled());
    root.cancel();
    EXPECT_TRUE(tok_child.is_canceled());
    t1.await_task();
    t2.await_task();
    EXPECT_TRUE(child_canceled.load());
    EXPECT_TRUE(timed_canceled.load());
}

TEST_F(TaskTimeoutTest, TaskLocalKeyScopedAndPersistentAndNamed) {
    static fast_task::task_local_key<int> k_int;
    static fast_task::task_local_key<std::string> k_str("test_task_local::str");
    static fast_task::task_local_key<std::string> k_str_alias("test_task_local::str");
    EXPECT_EQ(k_str.id(), k_str_alias.id());

    std::atomic<bool> ok{false};
    auto t = fast_task::task::run([&] {
        EXPECT_EQ(k_int.get(), nullptr);
        k_int.set(42);
        k_str.set("hello");
        EXPECT_EQ(*k_int.get(), 42);
        EXPECT_EQ(*k_str_alias.get(), "hello");
        {
            int scoped_val = 99;
            fast_task::scoped_task_local<int> g(k_int, scoped_val);
            EXPECT_EQ(*k_int.get(), 99);
            fast_task::this_task::yield();
            EXPECT_EQ(*k_int.get(), 99);
        }
        EXPECT_EQ(*k_int.get(), 42);
        EXPECT_TRUE(k_int.erase());
        EXPECT_EQ(k_int.get(), nullptr);
        ok.store(true, std::memory_order_release);
    });
    t.await_task();
    EXPECT_TRUE(ok.load());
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
