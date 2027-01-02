// Copyright Danyil Melnytskyi 2025-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <helpers.hpp>
#include <atomic>

class TaskMutexTest : public SchedulerFixture {};

TEST_F(TaskMutexTest, BasicLockUnlock) {
    fast_task::mutex m;
    run_task([&] {
        m.lock();
        m.unlock();
    });
}

TEST_F(TaskMutexTest, IsLockedAndIsOwn) {
    fast_task::mutex m;
    run_task([&] {
        EXPECT_FALSE(m.is_locked());
        m.lock();
        EXPECT_TRUE(m.is_locked());
        EXPECT_TRUE(m.is_own());
        m.unlock();
        EXPECT_FALSE(m.is_locked());
    });
}

TEST_F(TaskMutexTest, TryLockSucceeds) {
    fast_task::mutex m;
    run_task([&] {
        EXPECT_TRUE(m.try_lock());
        EXPECT_TRUE(m.is_own());
        m.unlock();
    });
}

TEST_F(TaskMutexTest, TryLockFailsWhenHeld) {
    fast_task::mutex m;
    bool failed = false;
    run_task([&] {
        m.lock();
        auto t2 = fast_task::task::create([&] {
            failed = !m.try_lock();
        });
        fast_task::scheduler::start(t2);
        t2.await_task();
        m.unlock();
    });
    EXPECT_TRUE(failed);
}

TEST_F(TaskMutexTest, Contention) {
    fast_task::mutex m;
    int counter = 0;
    const int per_task = 500;

    auto worker = [&] {
        for (int i = 0; i < per_task; ++i) {
            m.lock();
            int v = counter;
            counter = v + 1;
            m.unlock();
        }
    };

    run_task([&] {
        auto t1 = fast_task::task::create([&] { worker(); });
        auto t2 = fast_task::task::create([&] { worker(); });
        fast_task::scheduler::start(t1);
        fast_task::scheduler::start(t2);
        std::vector<fast_task::task> tasks2{t1, t2};
        fast_task::task::await_multiple(tasks2, true);
    });

    EXPECT_EQ(counter, per_task * 2);
}

TEST_F(TaskMutexTest, TryLockForTimeout) {
    fast_task::mutex m;
    bool timed_out = false;

    run_task([&] {
        m.lock();

        auto t2 = fast_task::task::create([&] {
            timed_out = !m.try_lock_for(std::chrono::milliseconds(50)); // 50 ms
        });
        fast_task::scheduler::start(t2);
        fast_task::this_task::sleep_for(std::chrono::milliseconds(100));
        t2.await_task();
        m.unlock();
    });

    EXPECT_TRUE(timed_out);
}

TEST_F(TaskMutexTest, AsyncLock) {
    fast_task::mutex m;
    std::atomic<int> order{0};

    run_task([&] {
        m.lock();

        // stackful task blocks on m.lock() until outer releases it
        std::atomic<bool> t2_started{false};
        auto t2 = fast_task::task::create([&] {
            t2_started = true;
            m.lock();
            order = 2;
            m.unlock();
        });
        fast_task::scheduler::start(t2);

        // yield until t2 has started (it will then block on m.lock())
        while (!t2_started.load())
            fast_task::this_task::yield();

        order = 1;
        m.unlock(); // wakes t2

        t2.await_task();
    });

    EXPECT_EQ(order.load(), 2);
}

TEST_F(TaskMutexTest, TryLockUntilNoDeadlineWaitsUntilUnlocked) {
    fast_task::mutex mtx;
    mtx.lock();

    std::atomic<bool> locked{false};
    std::atomic<bool> started{false};
    auto t = fast_task::task::run([&] {
        started.store(true, std::memory_order_release);
        locked.store(mtx.try_lock_until(fast_task::no_deadline), std::memory_order_release);
        if (locked.load(std::memory_order_acquire))
            mtx.unlock();
    });

    while (!started.load(std::memory_order_acquire))
        std::this_thread::yield();
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
    EXPECT_FALSE(locked.load(std::memory_order_acquire));
    mtx.unlock();
    t.await_task();
    EXPECT_TRUE(locked.load(std::memory_order_acquire));
}

TEST_F(TaskMutexTest, FutexHeadWaiterTimeoutWhileSecondRemains) {
    fast_task::mutex mtx;
    std::atomic<bool> t1_started{false};
    std::atomic<bool> t1_done{false};
    std::atomic<bool> t1_acquired{true};
    std::atomic<bool> t2_started{false};
    std::atomic<bool> t2_acquired{false};

    auto holder = fast_task::task::run([&] {
        mtx.lock();
        auto t1 = fast_task::task::run([&] {
            t1_started.store(true, std::memory_order_release);
            bool ok = mtx.try_lock_for(std::chrono::milliseconds(20));
            t1_acquired.store(ok, std::memory_order_release);
            if (ok)
                mtx.unlock();
            t1_done.store(true, std::memory_order_release);
        });
        while (!t1_started.load(std::memory_order_acquire))
            fast_task::this_task::yield();

        auto t2 = fast_task::task::run([&] {
            t2_started.store(true, std::memory_order_release);
            mtx.lock();
            t2_acquired.store(true, std::memory_order_release);
            mtx.unlock();
        });
        while (!t2_started.load(std::memory_order_acquire))
            fast_task::this_task::yield();

        while (!t1_done.load(std::memory_order_acquire))
            fast_task::this_task::sleep_for(std::chrono::milliseconds(5));

        mtx.unlock();
        t1.await_task();
        t2.await_task();
    });
    holder.await_task();
    EXPECT_FALSE(t1_acquired.load(std::memory_order_acquire));
    EXPECT_TRUE(t2_acquired.load(std::memory_order_acquire));
}

TEST_F(TaskMutexTest, DoubleLockThrowsAndTryLockUntilReturnsFalse) {
    fast_task::mutex mtx;
    bool threw = false;
    bool try_res = true;

    run_task([&] {
        mtx.lock();
        try {
            mtx.lock();
        } catch (const std::logic_error&) {
            threw = true;
        }
        try_res = mtx.try_lock_for(std::chrono::milliseconds(5));
        mtx.unlock();
    });

    EXPECT_TRUE(threw);
    EXPECT_FALSE(try_res);
}

TEST_F(TaskMutexTest, AsyncScopedLockUnlocksOnScopeExit) {
    fast_task::mutex mtx;
    int value = 0;

    run_task([&] {
        auto coro_fn = [&]() -> fast_task::task_coro<void> {
            {
                auto guard = co_await mtx.async_scoped_lock();
                EXPECT_TRUE(guard.owns_lock());
                value = 42;
            }
            EXPECT_FALSE(mtx.is_locked());
            auto timed = co_await mtx.async_try_scoped_lock_for(std::chrono::milliseconds(10));
            EXPECT_TRUE(static_cast<bool>(timed));
            co_return;
        };
        auto c = coro_fn();
        c->await_task();
    });

    EXPECT_EQ(value, 42);
    EXPECT_FALSE(mtx.is_locked());
}

TEST_F(TaskMutexTest, SlimMutexContentionTimeoutAndAsyncScopedLock) {
    fast_task::slim_mutex mtx;
    std::atomic<int> counter{0};
    constexpr int tasks_count = 8;
    constexpr int iters = 200;

    run_task([&] {
        std::vector<fast_task::task> tasks;
        tasks.reserve(tasks_count);
        for (int i = 0; i < tasks_count; ++i) {
            tasks.push_back(fast_task::task::run([&] {
                for (int j = 0; j < iters; ++j) {
                    fast_task::lock_guard<fast_task::slim_mutex> lk(mtx);
                    counter.fetch_add(1, std::memory_order_relaxed);
                }
            }));
        }
        fast_task::task::await_multiple(tasks, false);
    });
    EXPECT_EQ(counter.load(), tasks_count * iters);
    EXPECT_FALSE(mtx.is_locked());

    bool timed_out = false;
    bool coro_ok = false;
    mtx.lock();
    auto waiter = fast_task::task::run([&] {
        timed_out = !mtx.try_lock_for(std::chrono::milliseconds(15));
    });
    waiter.await_task();
    EXPECT_TRUE(timed_out);
    mtx.unlock();

    run_task([&] {
        auto coro_fn = [&]() -> fast_task::task_coro<void> {
            {
                auto lk = co_await mtx.async_scoped_lock();
                EXPECT_TRUE(lk.owns_lock());
                coro_ok = true;
            }
            EXPECT_FALSE(mtx.is_locked());
            co_await mtx.async_lock();
            EXPECT_TRUE(mtx.is_locked());
            mtx.unlock();
            co_return;
        };
        auto c = coro_fn();
        c->await_task();
    });
    EXPECT_TRUE(coro_ok);
    EXPECT_FALSE(mtx.is_locked());
}
