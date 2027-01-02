// Copyright Danyil Melnytskyi 2025-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <atomic>
#include <fast_task/native/condition_variable.hpp>
#include <fast_task/native/mutex.hpp>
#include <helpers.hpp>

TEST(RecursiveMutex, BasicLockUnlock) {
    fast_task::native::recursive_mutex m;
    m.lock();
    m.unlock();
}

TEST(RecursiveMutex, ReentrantLock) {
    fast_task::native::recursive_mutex m;
    m.lock();
    m.lock();
    m.lock();
    m.unlock();
    m.unlock();
    m.unlock();
}

TEST(RecursiveMutex, TryLockSucceedsOnSameThread) {
    fast_task::native::recursive_mutex m;
    m.lock();
    EXPECT_TRUE(m.try_lock());
    m.unlock();
    m.unlock();
}

TEST(RecursiveMutex, TryLockFailsFromOtherThread) {
    fast_task::native::recursive_mutex m;
    m.lock();
    bool result = true;
    fast_task::native::thread t([&] {
        result = m.try_lock();
    });
    t.join();
    EXPECT_FALSE(result);
    m.unlock();
}

TEST(RecursiveMutex, RelockViaConditionVariable) {
    fast_task::native::recursive_mutex m;
    fast_task::native::condition_variable cv;
    bool ready = false;
    std::atomic<bool> go{false};
    std::atomic<bool> acquired_other{false};

    m.lock();
    m.lock();
    fast_task::native::thread t([&] {
        while (!go.load(std::memory_order_acquire))
            fast_task::native::this_thread::yield();
        m.lock();
        acquired_other.store(true, std::memory_order_release);
        ready = true;
        cv.notify_one();
        m.unlock();
    });
    go.store(true, std::memory_order_release);
    while (!ready)
        cv.wait(m);
    t.join();
    EXPECT_TRUE(acquired_other.load(std::memory_order_acquire));
    m.unlock();
    m.unlock();
}

TEST(RecursiveMutex, Contention) {
    fast_task::native::recursive_mutex m;
    std::atomic<int> counter{0};
    auto worker = [&] {
        for (int i = 0; i < 5000; ++i) {
            m.lock();
            m.lock();
            ++counter;
            m.unlock();
            m.unlock();
        }
    };
    fast_task::native::thread t1(worker);
    fast_task::native::thread t2(worker);
    t1.join();
    t2.join();
    EXPECT_EQ(counter.load(), 10000);
}
