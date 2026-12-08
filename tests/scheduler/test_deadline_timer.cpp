// Copyright Danyil Melnytskyi 2025-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <helpers.hpp>
#include <atomic>

class DeadlineTimerTest : public SchedulerFixture {};

TEST_F(DeadlineTimerTest, WaitTimesOut) {
    fast_task::deadline_timer timer(std::chrono::milliseconds(50));
    auto status = timer.wait();
    EXPECT_EQ(status, fast_task::deadline_timer::status::timeouted);
}

TEST_F(DeadlineTimerTest, CancelBeforeTimeout) {
    fast_task::deadline_timer timer(std::chrono::milliseconds(500));
    fast_task::deadline_timer::status received_status{};

    run_task([&] {
        auto waiter = fast_task::task::create([&] {
            received_status = timer.wait();
        });
        fast_task::scheduler::start(waiter);
        fast_task::this_task::sleep_for(std::chrono::milliseconds(20));
        size_t cancelled = timer.cancel();
        EXPECT_GT(cancelled, 0u);
        waiter.await_task();
    });

    EXPECT_EQ(received_status, fast_task::deadline_timer::status::canceled);
}

TEST_F(DeadlineTimerTest, TimedOut) {
    fast_task::deadline_timer timer(std::chrono::milliseconds(30));
    fast_task::native::this_thread::sleep_for(std::chrono::milliseconds(60));
    EXPECT_TRUE(timer.timed_out());
}

TEST_F(DeadlineTimerTest, ExpiresFromNow) {
    fast_task::deadline_timer timer(std::chrono::milliseconds(500));
    timer.expires_from_now(std::chrono::milliseconds(30));
    auto status = timer.wait();
    EXPECT_EQ(status, fast_task::deadline_timer::status::timeouted);
}

TEST_F(DeadlineTimerTest, ExpiresAt) {
    fast_task::deadline_timer timer;
    auto tp = fast_task::clock::now() + std::chrono::milliseconds(30);
    timer.expires_at(tp);
    auto status = timer.wait();
    EXPECT_EQ(status, fast_task::deadline_timer::status::timeouted);
}

TEST_F(DeadlineTimerTest, AsyncWaitCallback) {
    std::atomic<bool> called{false};
    fast_task::deadline_timer::status received_status{};

    {
        fast_task::deadline_timer timer(std::chrono::milliseconds(30));
        timer.async_wait([&](fast_task::deadline_timer::status s) {
            received_status = s;
            called = true;
        });
        fast_task::native::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    EXPECT_TRUE(called.load());
    EXPECT_EQ(received_status, fast_task::deadline_timer::status::timeouted);
}

TEST_F(DeadlineTimerTest, AsyncWaitTask) {
    fast_task::deadline_timer timer(std::chrono::milliseconds(30));
    std::atomic<bool> ran{false};

    run_task([&] {
        auto t = fast_task::task::create([&] { ran = true; });
        timer.async_wait(t);
        fast_task::scheduler::start(t);
        t.await_task();
    });

    EXPECT_TRUE(ran.load());
}

TEST_F(DeadlineTimerTest, WaitAndCancelNativeAndTask) {
    {
        fast_task::deadline_timer timer(std::chrono::seconds(5));
        auto canceler = fast_task::task::run([&] {
            fast_task::this_task::sleep_for(std::chrono::milliseconds(15));
            timer.cancel();
        });
        auto st = timer.wait();
        canceler.await_task();
        EXPECT_EQ(st, fast_task::deadline_timer::status::canceled);
    }

    {
        fast_task::deadline_timer timer(std::chrono::seconds(5));
        fast_task::deadline_timer::status st = fast_task::deadline_timer::status::timeouted;
        auto waiter = fast_task::task::run([&] {
            st = timer.wait();
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
        timer.cancel();
        waiter.await_task();
        EXPECT_EQ(st, fast_task::deadline_timer::status::canceled);
    }
}

namespace {
    fast_task::task_coro<fast_task::deadline_timer::status> coro_async_wait_timer(fast_task::deadline_timer& timer, std::atomic<bool>& entered) {
        entered.store(true, std::memory_order_release);
        co_return co_await timer.async_wait();
    }
} // namespace

TEST_F(DeadlineTimerTest, DeadlineTimerExpiresAtWakesCoroSleepers) {
    fast_task::deadline_timer timer(std::chrono::seconds(10));
    std::atomic<bool> entered{false};
    auto coro = coro_async_wait_timer(timer, entered);
    fast_task::scheduler::start(coro.get_task());

    const auto deadline = fast_task::clock::now() + std::chrono::seconds(5);
    while (!entered.load(std::memory_order_acquire) && fast_task::clock::now() < deadline)
        std::this_thread::yield();
    ASSERT_TRUE(entered.load(std::memory_order_acquire));

    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    const size_t woken = timer.expires_at(fast_task::deadline_after(std::chrono::seconds(10)));
    EXPECT_GE(woken, 1u);

    ASSERT_TRUE(coro.get_task().await_task_until(fast_task::deadline_after(std::chrono::seconds(2))));
    EXPECT_EQ(coro.sync_get(), fast_task::deadline_timer::status::canceled);
}

TEST_F(DeadlineTimerTest, CancelOneWakesExactlyOneWaiter) {
    fast_task::deadline_timer timer(std::chrono::milliseconds(120));
    std::atomic<int> canceled_count{0};
    std::atomic<int> timeout_count{0};
    std::atomic<int> entered{0};

    auto w1 = fast_task::task::run([&] {
        entered.fetch_add(1, std::memory_order_release);
        auto st = timer.wait();
        if (st == fast_task::deadline_timer::status::canceled)
            canceled_count.fetch_add(1, std::memory_order_relaxed);
        else if (st == fast_task::deadline_timer::status::timeouted)
            timeout_count.fetch_add(1, std::memory_order_relaxed);
    });
    auto w2 = fast_task::task::run([&] {
        entered.fetch_add(1, std::memory_order_release);
        auto st = timer.wait();
        if (st == fast_task::deadline_timer::status::canceled)
            canceled_count.fetch_add(1, std::memory_order_relaxed);
        else if (st == fast_task::deadline_timer::status::timeouted)
            timeout_count.fetch_add(1, std::memory_order_relaxed);
    });

    while (entered.load(std::memory_order_acquire) < 2)
        std::this_thread::yield();
    std::this_thread::sleep_for(std::chrono::milliseconds(15));

    EXPECT_TRUE(timer.cancel_one());

    ASSERT_TRUE(w1.await_task_until(fast_task::deadline_after(std::chrono::seconds(2))));
    ASSERT_TRUE(w2.await_task_until(fast_task::deadline_after(std::chrono::seconds(2))));
    EXPECT_EQ(canceled_count.load(std::memory_order_acquire), 1);
    EXPECT_EQ(timeout_count.load(std::memory_order_acquire), 1);
}
