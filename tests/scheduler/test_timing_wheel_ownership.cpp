// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <atomic>
#include <chrono>
#include <latch>
#include <stdexcept>
#include <thread>
#include <vector>

#include <fast_task.hpp>
#include <helpers.hpp>
#include <tasks/core/execution/task_access.hpp>
#include <tasks/core/notify/driver.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/util/hashed_timing_wheel.hpp>

class TimingWheelOwnershipTest : public SchedulerFixture {};

TEST_F(TimingWheelOwnershipTest, StackLocalTimerNodeUnlinksCleanlyOnCancelWake) {
    fast_task::manual_reset_event sleeping;
    std::atomic<bool> cancelled{false};

    auto t = fast_task::task::create([&]() {
        try {
            sleeping.set();
            fast_task::this_task::sleep_for(std::chrono::seconds(30));
            fast_task::this_task::check_cancellation();
        } catch (const fast_task::task_cancellation&) {
            cancelled.store(true, std::memory_order_release);
        }
    });
    fast_task::scheduler::start(t);
    ASSERT_TRUE(sleeping.wait_for(std::chrono::seconds(5)));

    const auto arm_deadline = fast_task::clock::now() + std::chrono::seconds(5);
    while (fast_task::glob.timing.wheel.empty() && fast_task::clock::now() < arm_deadline)
        std::this_thread::yield();
    ASSERT_FALSE(fast_task::glob.timing.wheel.empty());

    t.notify_cancel();
    ASSERT_TRUE(t.await_task_until(fast_task::deadline_after(std::chrono::seconds(5))));
    EXPECT_TRUE(cancelled.load(std::memory_order_acquire));
    EXPECT_TRUE(fast_task::glob.timing.wheel.empty());
}

TEST_F(TimingWheelOwnershipTest, PooledScheduledTaskTimerIsReclaimedOnNotifyCancel) {
    std::atomic<bool> executed{false};
    auto t = fast_task::task::create([&]() {
        executed.store(true, std::memory_order_release);
    });
    auto& td = fast_task::get_data(t);

    fast_task::scheduler::schedule_until(t, fast_task::clock::now() + std::chrono::seconds(30));
    EXPECT_NE(td.unused.load(std::memory_order_acquire), nullptr);
    EXPECT_FALSE(fast_task::glob.timing.wheel.empty());

    t.notify_cancel();
    ASSERT_TRUE(t.await_task_until(fast_task::deadline_after(std::chrono::seconds(5))));
    EXPECT_FALSE(executed.load(std::memory_order_acquire));
    EXPECT_EQ(td.unused.load(std::memory_order_acquire), nullptr);
    EXPECT_TRUE(fast_task::glob.timing.wheel.empty());
}

TEST_F(TimingWheelOwnershipTest, FlagCancelOnFireCancelsUnstartedTaskDirectly) {
    std::atomic<bool> executed{false};
    auto t = fast_task::task::create([&]() {
        executed.store(true, std::memory_order_release);
    });
    auto& td = fast_task::get_data(t);
    uint64_t cur = td.control.load(std::memory_order_acquire);
    ASSERT_EQ(fast_task::task_object::extract_status(cur), fast_task::task_object::status_e::created);
    while (!td.control.compare_exchange_weak(
        cur,
        fast_task::task_object::with_status(cur, fast_task::task_object::status_e::scheduled),
        std::memory_order_acq_rel,
        std::memory_order_acquire
    )) {
    }

    fast_task::timer_node node;
    const fast_task::timer_payload payload{
        &td,
        td.get_awake_check(),
        fast_task::timer_payload::flag_cancel_on_fire
    };
    fast_task::startTimeController();
    const uint64_t fire_tick = fast_task::glob.timing.wheel.to_ticks(fast_task::clock::now()) + 1ULL;
    ASSERT_TRUE(fast_task::glob.timing.wheel.arm(node, fire_tick, payload));

    fast_task::native::this_thread::sleep_until(fast_task::glob.timing.wheel.to_timepoint(fire_tick) + std::chrono::milliseconds(5));
    fast_task::glob.driver.driver_lock.lock();
    fast_task::driver_context::lock_guard dguard(fast_task::glob.driver, std::adopt_lock);
    fast_task::glob.driver.poll(nullptr);
    dguard.unlock();

    ASSERT_TRUE(t.await_task_until(fast_task::deadline_after(std::chrono::seconds(5))));
    EXPECT_FALSE(executed.load(std::memory_order_acquire));
    EXPECT_TRUE(t.is_ended());
    EXPECT_TRUE(t.is_cancellation_requested());
    EXPECT_TRUE(fast_task::glob.timing.wheel.empty());
}

TEST(TimingWheelOwnershipStandaloneTest, CollectExpiredRethrowsFirstExceptionAndContinuesBatch) {
    auto& wheel = fast_task::glob.timing.wheel;
    wheel.clear([](fast_task::timer_fire&&) {});

    auto t1 = fast_task::task::create([]() {});
    auto t2 = fast_task::task::create([]() {});
    auto& td1 = fast_task::get_data(t1);
    auto& td2 = fast_task::get_data(t2);

    const uint64_t tick = wheel.to_ticks(fast_task::clock::now()) + 2ULL;
    fast_task::timer_node n1;
    fast_task::timer_node n2;
    ASSERT_TRUE(wheel.arm(n1, tick, fast_task::timer_payload{&td1, td1.get_awake_check(), 0}));
    ASSERT_TRUE(wheel.arm(n2, tick, fast_task::timer_payload{&td2, td2.get_awake_check(), 0}));
    EXPECT_NE(n1.generation(), 0u);

    int calls = 0;
    bool caught = false;
    try {
        wheel.collect_expired(wheel.to_timepoint(tick + 1ULL), [&](fast_task::timer_fire&&) {
            ++calls;
            if (calls == 1)
                throw std::runtime_error("boom");
        });
    } catch (const std::runtime_error&) {
        caught = true;
    }
    EXPECT_TRUE(caught);
    EXPECT_EQ(calls, 2);
    EXPECT_TRUE(wheel.empty());

    // Generation increments cleanly on subsequent arm_replacing.
    const uint32_t g1 = n1.generation();
    EXPECT_EQ(wheel.arm_replacing(n1, tick + 100ULL, fast_task::timer_payload{&td1, td1.get_awake_check(), 0}),
              fast_task::remove_result::fired);
    EXPECT_NE(n1.generation(), g1);
    EXPECT_EQ(wheel.cancel(n1), fast_task::remove_result::removed);
    EXPECT_TRUE(wheel.empty());
}

TEST_F(TimingWheelOwnershipTest, FlagCancelOnFireWakesSuspendedTask) {
    fast_task::manual_reset_event entered;
    std::atomic<bool> observed_cancel{false};

    auto t = fast_task::task::create([&]() {
        entered.set();
        try {
            fast_task::this_task::sleep_until(fast_task::time_point::max());
            fast_task::this_task::check_cancellation();
        } catch (const fast_task::task_cancellation&) {
            observed_cancel.store(true, std::memory_order_release);
        }
    });
    fast_task::scheduler::start(t);
    ASSERT_TRUE(entered.wait_for(std::chrono::seconds(5)));

    auto& td = fast_task::get_data(t);
    const auto suspend_deadline = fast_task::clock::now() + std::chrono::seconds(5);
    while (fast_task::task_object::extract_status(td.control.load(std::memory_order_acquire)) !=
           fast_task::task_object::status_e::suspended &&
           fast_task::clock::now() < suspend_deadline) {
        std::this_thread::yield();
    }
    ASSERT_EQ(fast_task::task_object::extract_status(td.control.load(std::memory_order_acquire)),
              fast_task::task_object::status_e::suspended);

    fast_task::timer_node node;
    const fast_task::timer_payload payload{
        &td,
        td.get_awake_check(),
        fast_task::timer_payload::flag_cancel_on_fire
    };
    fast_task::startTimeController();
    const uint64_t fire_tick = fast_task::glob.timing.wheel.to_ticks(fast_task::clock::now()) + 1ULL;
    ASSERT_TRUE(fast_task::glob.timing.wheel.arm(node, fire_tick, payload));

    fast_task::native::this_thread::sleep_until(fast_task::glob.timing.wheel.to_timepoint(fire_tick) + std::chrono::milliseconds(5));
    fast_task::glob.driver.driver_lock.lock();
    fast_task::driver_context::lock_guard dguard(fast_task::glob.driver, std::adopt_lock);
    fast_task::glob.driver.poll(nullptr);
    dguard.unlock();

    ASSERT_TRUE(t.await_task_until(fast_task::deadline_after(std::chrono::seconds(5))));
    EXPECT_TRUE(t.is_ended());
    EXPECT_TRUE(t.is_cancellation_requested());
    EXPECT_TRUE(observed_cancel.load(std::memory_order_acquire));
    EXPECT_TRUE(fast_task::glob.timing.wheel.empty());
}

TEST_F(TimingWheelOwnershipTest, InfiniteTimePointMaxWaitDoesNotPopulateWheel) {
    fast_task::mutex m;
    fast_task::condition_variable cv;
    fast_task::manual_reset_event parked;
    bool ready = false;

    auto t = fast_task::task::create([&]() {
        fast_task::unique_lock<fast_task::mutex> lk(m);
        parked.set();
        const bool ok = cv.wait_until(lk, fast_task::time_point::max(), [&]() { return ready; });
        EXPECT_TRUE(ok);
    });
    fast_task::scheduler::start(t);
    ASSERT_TRUE(parked.wait_for(std::chrono::seconds(5)));
    std::this_thread::sleep_for(std::chrono::milliseconds(20));

    // Wait with time_point::max() must remain unbounded without queuing an immortal node into the wheel.
    EXPECT_TRUE(fast_task::glob.timing.wheel.empty());

    {
        fast_task::unique_lock<fast_task::mutex> lk(m);
        ready = true;
        cv.notify_one();
    }
    ASSERT_TRUE(t.await_task_until(fast_task::deadline_after(std::chrono::seconds(5))));
}

TEST(TimingWheelOwnershipStandaloneTest, LocalWheelTeardownDetachesRemainingNodesCleanly) {
    fast_task::timer_node orphan;
    auto t = fast_task::task::create([]() {});
    auto& td = fast_task::get_data(t);
    {
        fast_task::hashed_timing_wheel local_wheel;
        const uint64_t tick = local_wheel.to_ticks(fast_task::clock::now()) + 100ULL;
        ASSERT_TRUE(local_wheel.arm(orphan, tick, fast_task::timer_payload{&td, td.get_awake_check(), 0}));
        EXPECT_FALSE(local_wheel.empty());
    }
    // ~hashed_timing_wheel cleared orphan cleanly so its destructor sees !armed_bit.
    EXPECT_EQ(orphan.state_flags.load(std::memory_order_acquire) & fast_task::timer_node::armed_bit, 0u);
}
