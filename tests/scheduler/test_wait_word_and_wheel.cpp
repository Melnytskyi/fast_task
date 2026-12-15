// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <atomic>
#include <chrono>
#include <thread>
#include <vector>

#include <fast_task.hpp>
#include <helpers.hpp>
#include <tasks/core/execution/task_access.hpp>
#include <tasks/core/pool/pool_table.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/core/runtime/wait_word.hpp>
#include <tasks/util/hashed_timing_wheel.hpp>
#include <tasks/util/log.hpp>

TEST(WaitWordTest, WakesTaskAndNativeWaitersWithoutLostWake) {
    fast_task::wait_word ww;
    std::atomic<int> stage{0};
    fast_task::manual_reset_event task_done;

    auto t = fast_task::task::create([&]() {
        ww.wait([&]() { return stage.load(std::memory_order_acquire) >= 1; });
        task_done.set();
    });
    fast_task::scheduler::start(t);

    std::atomic<bool> native_done{false};
    std::thread native_waiter([&]() {
        ww.wait([&]() { return stage.load(std::memory_order_acquire) >= 2; });
        native_done.store(true, std::memory_order_release);
    });

    const auto early_deadline = fast_task::clock::now() + std::chrono::milliseconds(15);
    EXPECT_FALSE(ww.wait_until([&]() { return stage.load(std::memory_order_acquire) >= 1; }, early_deadline));

    stage.store(1, std::memory_order_release);
    ww.bump();
    task_done.wait();
    t.await_task();
    EXPECT_FALSE(native_done.load(std::memory_order_acquire));

    stage.store(2, std::memory_order_release);
    ww.bump();
    native_waiter.join();
    EXPECT_TRUE(native_done.load(std::memory_order_acquire));
}

TEST(WaitWordTest, LogCallbackReceivesInternalLogs) {
    struct log_state {
        std::atomic<int> calls{0};
        fast_task::log_level last_level{fast_task::log_level::warning};
        std::string last_component;
        std::string last_message;
    } st;

    auto cb = +[](fast_task::log_level lvl, const char* comp, const char* msg, void* udata) noexcept {
        auto* s = static_cast<log_state*>(udata);
        s->last_level = lvl;
        s->last_component = comp ? comp : "";
        s->last_message = msg ? msg : "";
        s->calls.fetch_add(1, std::memory_order_release);
    };

    fast_task::set_log_callback(cb, &st);
    fast_task::detail::log_printf(fast_task::log_level::warning, "test_comp", "val=%d", 42);
    EXPECT_EQ(st.calls.load(std::memory_order_acquire), 1);
    EXPECT_EQ(st.last_level, fast_task::log_level::warning);
    EXPECT_EQ(st.last_component, "test_comp");
    EXPECT_EQ(st.last_message, "val=42");

    fast_task::set_log_callback(nullptr);
    fast_task::detail::log_printf(fast_task::log_level::error, "test_comp", "ignored");
    EXPECT_EQ(st.calls.load(std::memory_order_acquire), 1);
    fast_task::reset_log_callback();
}

TEST(TimingWheelUnitTest, OverflowAndSlotPruningRemainAccurateUnderConcurrency) {
    fast_task::hashed_timing_wheel wheel;
    auto dummy = fast_task::task::create([]() {});
    const uint16_t live_check = fast_task::get_data(dummy).get_awake_check();
    const uint64_t overflow_ticks = fast_task::hashed_timing_wheel::MAX_TICK_RANGE + 100ULL;

    auto* ov = wheel.insert(overflow_ticks, dummy, live_check, false);
    ASSERT_NE(ov, nullptr);
    EXPECT_FALSE(wheel.empty());
    EXPECT_FALSE(wheel.empty_of_live_timers());

    ov->set_is_canceled(true);
    EXPECT_TRUE(wheel.prune_stale_and_empty());
    EXPECT_TRUE(wheel.empty());
    EXPECT_TRUE(wheel.empty_of_live_timers());

    // Race concurrent insert() against empty_of_live_timers(): occupancy bits must never be lost.
    std::atomic<bool> stop{false};
    std::vector<fast_task::timing*> nodes;
    nodes.reserve(200);
    std::thread reader([&]() {
        while (!stop.load(std::memory_order_acquire))
            (void)wheel.empty_of_live_timers();
    });

    for (int i = 0; i < 200; ++i) {
        auto* n = wheel.insert(50000ULL + static_cast<uint64_t>(i), dummy, live_check, false);
        nodes.push_back(n);
    }
    stop.store(true, std::memory_order_release);
    reader.join();

    EXPECT_FALSE(wheel.empty_of_live_timers());
    EXPECT_NE(wheel.next_deadline(), fast_task::time_point::max());
    wheel.clear([](fast_task::timing&) {});
    EXPECT_TRUE(wheel.empty());
}

TEST(TimingWheelLiveScanTest, ConcurrentInsertClearAndCollectIsRaceFreeAndMonotonic) {
    fast_task::hashed_timing_wheel wheel;
    auto dummy = fast_task::task::create([]() {});
    const uint16_t live_check = fast_task::get_data(dummy).get_awake_check();

    std::atomic<bool> stop{false};
    std::atomic<size_t> inserted{0};
    std::thread inserter([&]() {
        while (!stop.load(std::memory_order_acquire)) {
            auto* n = wheel.insert(10ULL, dummy, live_check, false);
            if (n) {
                inserted.fetch_add(1, std::memory_order_relaxed);
                wheel.remove(n);
            }
        }
    });

    for (int i = 0; i < 64; ++i) {
        wheel.collect_expired(fast_task::clock::now() + std::chrono::milliseconds(5), [](fast_task::timing&) {});
        wheel.clear([](fast_task::timing&) {});
    }

    stop.store(true, std::memory_order_release);
    inserter.join();
    EXPECT_GT(inserted.load(std::memory_order_relaxed), 0u);
    wheel.clear([](fast_task::timing&) {});
    EXPECT_TRUE(wheel.empty());
}

TEST(PoolTableDrainTest, AcquireSlotRacesReleaseCleanlyWithoutUaf) {
    for (int round = 0; round < 32; ++round) {
        fast_task::scheduler::worker_pool_options opts;
        opts.start_with_worker_per_core = false;
        opts.fixed_workers = true;
        opts.min_workers = 1;
        opts.max_workers = 1;
        opts.initial_workers = 1;
        opts.allow_driver_polling = false;

        auto pool = std::make_unique<fast_task::scheduler::worker_pool>(opts);
        std::atomic<bool> stop{false};
        std::thread reader([&]() {
            while (!stop.load(std::memory_order_acquire)) {
                for (uint8_t idx = 0; idx < 4; ++idx) {
                    if (auto ref = fast_task::acquire_pool_ref(idx))
                        (void)ref->slot_token();
                }
            }
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
        pool.reset();
        stop.store(true, std::memory_order_release);
        reader.join();
    }
}
