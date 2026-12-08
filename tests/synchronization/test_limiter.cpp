// Copyright Danyil Melnytskyi 2025-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <helpers.hpp>
#include <atomic>

class TaskLimiterTest : public SchedulerFixture {};

TEST_F(TaskLimiterTest, BasicLockUnlock) {
    fast_task::limiter lim;
    lim.set_max_threshold(1);
    EXPECT_FALSE(lim.is_locked());
    run_task([&] {
        EXPECT_FALSE(lim.is_locked());
        lim.lock();
        EXPECT_TRUE(lim.is_locked());
        lim.unlock();
        EXPECT_FALSE(lim.is_locked());
    });
}

TEST_F(TaskLimiterTest, TryLockSucceeds) {
    fast_task::limiter lim;
    lim.set_max_threshold(1);
    EXPECT_FALSE(lim.is_locked());
    run_task([&] {
        EXPECT_TRUE(lim.try_lock());
        EXPECT_TRUE(lim.is_locked());
        lim.unlock();
        EXPECT_FALSE(lim.is_locked());
    });
}

TEST_F(TaskLimiterTest, TryLockFailsAtThreshold) {
    fast_task::limiter lim;
    lim.set_max_threshold(1);
    bool failed = false;
    run_task([&] {
        lim.lock();
        auto t2 = fast_task::task::create([&] {
            failed = !lim.try_lock();
        });
        fast_task::scheduler::start(t2);
        t2.await_task();
        lim.unlock();
    });
    EXPECT_TRUE(failed);
}

TEST_F(TaskLimiterTest, WaiterUnblockedOnUnlock) {
    fast_task::limiter lim;
    lim.set_max_threshold(1);
    std::atomic<bool> waiter_done{false};
    std::atomic<bool> holder_locked{false};

    auto holder = fast_task::task::create([&] {
        lim.lock();
        holder_locked = true;
        fast_task::this_task::sleep_for(std::chrono::milliseconds(20));
        lim.unlock();
    });
    fast_task::scheduler::start(holder);

    while (!holder_locked.load())
        fast_task::native::this_thread::yield();

    auto waiter = fast_task::task::create([&] {
        lim.lock();
        waiter_done = true;
        lim.unlock();
    });
    fast_task::scheduler::start(waiter);

    std::vector<fast_task::task> tasks{holder, waiter};
    fast_task::task::await_multiple(tasks, true);

    EXPECT_TRUE(waiter_done.load());
}

TEST_F(TaskLimiterTest, MultipleSlots) {
    fast_task::limiter lim;
    lim.set_max_threshold(3);
    std::atomic<int> locked_count{0};
    std::atomic<bool> release{false};


    auto make_holder = [&] {
        return fast_task::task::create([&] {
            lim.lock();
            locked_count.fetch_add(1);
            while (!release.load())
                fast_task::this_task::sleep_for(std::chrono::milliseconds(5));
            lim.unlock();
        });
    };

    auto t1 = make_holder();
    auto t2 = make_holder();
    auto t3 = make_holder();
    fast_task::scheduler::start(t1);
    fast_task::scheduler::start(t2);
    fast_task::scheduler::start(t3);


    while (locked_count.load() < 3)
        fast_task::native::this_thread::sleep_for(std::chrono::milliseconds(5));

    EXPECT_TRUE(lim.is_locked());


    bool fourth_failed = false;
    run_task([&] {
        fourth_failed = !lim.try_lock();
    });
    EXPECT_TRUE(fourth_failed);

    release = true;
    t1.await_task();
    t2.await_task();
    t3.await_task();
    EXPECT_FALSE(lim.is_locked());
}

TEST_F(TaskLimiterTest, ReentrantLockThrowsAtDefaultThreshold1) {
    fast_task::limiter lim;
    run_task([&] {
        lim.lock();
        EXPECT_THROW(lim.lock(), std::logic_error);
        EXPECT_TRUE(lim.is_locked());
        lim.unlock();
        EXPECT_FALSE(lim.is_locked());
    });
}

TEST_F(TaskLimiterTest, ReentrantLockThrowsAtThreshold2BothStates) {
    fast_task::limiter lim;
    lim.set_max_threshold(2);

    // Case 1: count == 1 (1 permit still free)
    run_task([&] {
        lim.lock();
        EXPECT_FALSE(lim.is_locked());
        EXPECT_THROW(lim.lock(), std::logic_error);
        lim.unlock();
        EXPECT_FALSE(lim.is_locked());
    });

    // Case 2: count == 0 (second permit held by another task)
    std::atomic<bool> holder_locked{false};
    std::atomic<bool> release{false};
    auto holder = fast_task::task::run([&] {
        lim.lock();
        holder_locked.store(true, std::memory_order_release);
        while (!release.load(std::memory_order_acquire))
            fast_task::this_task::sleep_for(std::chrono::milliseconds(2));
        lim.unlock();
    });

    while (!holder_locked.load(std::memory_order_acquire))
        fast_task::native::this_thread::yield();

    run_task([&] {
        lim.lock();
        EXPECT_TRUE(lim.is_locked());
        EXPECT_THROW(lim.lock(), std::logic_error);
        lim.unlock();
    });

    release.store(true, std::memory_order_release);
    holder.await_task();
    EXPECT_FALSE(lim.is_locked());
}

TEST_F(TaskLimiterTest, ReentrantTryLockAndTryLockForReturnFalse) {
    for (size_t thresh : {size_t(1), size_t(2)}) {
        fast_task::limiter lim;
        lim.set_max_threshold(thresh);
        run_task([&] {
            lim.lock();
            EXPECT_FALSE(lim.try_lock());
            EXPECT_FALSE(lim.try_lock_for(std::chrono::milliseconds(5)));
            lim.unlock();
            EXPECT_FALSE(lim.is_locked());
        });
    }
}

TEST_F(TaskLimiterTest, AsyncLockExceedingInlineCapacityDoesNotSpin) {
    constexpr int kHolders = 40;
    fast_task::limiter lim;
    lim.set_max_threshold(kHolders);
    fast_task::latch all_locked(kHolders);
    fast_task::manual_reset_event release;
    std::atomic<int> acquired{0};

    std::vector<fast_task::task_coro<void>> coros;
    coros.reserve(kHolders);
    for (int i = 0; i < kHolders; ++i) {
        coros.push_back([](fast_task::limiter& l, fast_task::latch& latch_ref, fast_task::manual_reset_event& rel, std::atomic<int>& acq) -> fast_task::task_coro<void> {
            co_await l.async_lock();
            acq.fetch_add(1, std::memory_order_relaxed);
            latch_ref.count_down();
            co_await rel.async_wait();
            l.unlock();
            co_return;
        }(lim, all_locked, release, acquired));
        fast_task::scheduler::start(coros.back().get_task());
    }

    all_locked.wait();
    EXPECT_EQ(acquired.load(), kHolders);
    EXPECT_TRUE(lim.is_locked());
    release.set();
    for (auto& c : coros)
        c->await_task();
    EXPECT_FALSE(lim.is_locked());
}
