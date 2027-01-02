// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <atomic>
#include <chrono>
#include <deque>
#include <latch>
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
    struct test_sink final : fast_task::log_sink {
        std::atomic<int> calls{0};
        fast_task::log_level last_level{fast_task::log_level::warning};
        std::string last_component;
        std::string last_message;

        void operator()(fast_task::log_level lvl, const char* comp, const char* msg) noexcept override {
            last_level = lvl;
            last_component = comp ? comp : "";
            last_message = msg ? msg : "";
            calls.fetch_add(1, std::memory_order_release);
        }
    } sink;

    fast_task::set_log_sink(&sink);
    fast_task::detail::log_printf(fast_task::log_level::warning, "test_comp", "val=%d", 42);
    EXPECT_EQ(sink.calls.load(std::memory_order_acquire), 1);
    EXPECT_EQ(sink.last_level, fast_task::log_level::warning);
    EXPECT_EQ(sink.last_component, "test_comp");
    EXPECT_EQ(sink.last_message, "val=42");

    fast_task::set_log_sink(nullptr);
    fast_task::detail::log_printf(fast_task::log_level::error, "test_comp", "ignored");
    EXPECT_EQ(sink.calls.load(std::memory_order_acquire), 1);
    fast_task::reset_log_sink();
}

TEST(WaitWordTest, LogCallbackAtomicSwapIsLockFreeAndTornFree) {
    struct slot_sink final : fast_task::log_sink {
        uint64_t expected_magic = 0;
        uint64_t magic = 0;
        std::atomic<int> hits{0};

        slot_sink(uint64_t m) : expected_magic(m), magic(m) {}

        void operator()(fast_task::log_level lvl, const char* comp, const char* msg) noexcept override {
            if (magic != expected_magic)
                std::abort();
            (void)lvl;
            (void)comp;
            (void)msg;
            hits.fetch_add(1, std::memory_order_relaxed);
        }
    };
    slot_sink s1{0x1111222233334444ULL};
    slot_sink s2{0xAAAABBBBCCCCDDDDULL};

    std::atomic<bool> stop{false};
    std::latch started{3};
    fast_task::set_log_sink(&s1);

    std::thread loggers[2];
    for (int t = 0; t < 2; ++t) {
        loggers[t] = std::thread([&]() {
            started.arrive_and_wait();
            int i = 0;
            while (!stop.load(std::memory_order_acquire)) {
                if ((i++ & 1) == 0)
                    fast_task::detail::log_emit(fast_task::log_level::warning, "swap_test", "emit");
                else
                    fast_task::detail::log_printf(fast_task::log_level::error, "swap_test", "fmt=%d", i);
            }
        });
    }

    started.arrive_and_wait();
    const auto swap_deadline = fast_task::clock::now() + std::chrono::seconds(5);
    for (int iter = 0;
         (iter < 500 || (s1.hits.load(std::memory_order_acquire) + s2.hits.load(std::memory_order_acquire) < 64)) &&
         fast_task::clock::now() < swap_deadline;
         ++iter) {
        fast_task::set_log_sink(&s1);
        fast_task::set_log_sink(&s2);
        fast_task::set_log_sink(nullptr);
        if (s1.hits.load(std::memory_order_acquire) + s2.hits.load(std::memory_order_acquire) < 64)
            std::this_thread::yield();
    }

    stop.store(true, std::memory_order_release);
    for (auto& th : loggers)
        th.join();
    fast_task::reset_log_sink();
    EXPECT_GE(s1.hits.load(std::memory_order_acquire) + s2.hits.load(std::memory_order_acquire), 64);
}

TEST(TimingWheelUnitTest, LargeHorizonAndLevel1DeadlineScanRemainAccurate) {
    auto& wheel = fast_task::glob.timing.wheel;
    wheel.clear([](fast_task::timer_fire&&) {});
    auto dummy = fast_task::task::create([]() {});
    auto& td = fast_task::get_data(dummy);
    const uint16_t live_check = td.get_awake_check();
    const fast_task::timer_payload payload{&td, live_check, 0};

    // Far-horizon tick > 2^32 ticks (~49.7 days at 1ms/tick) must remain armed without overflow queue.
    const uint64_t far_tick = (1ULL << 40) + 12345ULL;
    fast_task::timer_node far_node;
    EXPECT_TRUE(wheel.arm(far_node, far_tick, payload));
    EXPECT_FALSE(wheel.empty());
    EXPECT_EQ(wheel.size(), 1u);
    EXPECT_EQ(wheel.next_deadline(), wheel.to_timepoint(far_tick));

    EXPECT_EQ(wheel.cancel(far_node), fast_task::remove_result::removed);
    EXPECT_TRUE(wheel.empty());
    EXPECT_EQ(wheel.size(), 0u);
    EXPECT_EQ(wheel.cancel(far_node), fast_task::remove_result::not_armed);

    // Concurrent arm() + empty()/size()/next_deadline() must keep occupancy and counts consistent.
    std::atomic<bool> stop{false};
    std::deque<fast_task::timer_node> nodes(200);
    std::thread reader([&]() {
        while (!stop.load(std::memory_order_acquire)) {
            (void)wheel.empty();
            (void)wheel.next_deadline();
        }
    });

    const uint64_t base_now = wheel.to_ticks(fast_task::clock::now());
    for (size_t i = 0; i < nodes.size(); ++i)
        EXPECT_TRUE(wheel.arm(nodes[i], base_now + 50000ULL + static_cast<uint64_t>(i), payload));

    stop.store(true, std::memory_order_release);
    reader.join();

    EXPECT_FALSE(wheel.empty());
    EXPECT_EQ(wheel.size(), 200u);
    EXPECT_EQ(wheel.next_deadline(), wheel.to_timepoint(base_now + 50000ULL));

    for (auto& n : nodes)
        EXPECT_EQ(wheel.cancel(n), fast_task::remove_result::removed);
    EXPECT_TRUE(wheel.empty());

    // Also test a Level-1 deadline earlier than a Level-0 deadline across a 256-tick boundary.
    const uint64_t boundary = (wheel.to_ticks(fast_task::clock::now()) + 255ULL) & ~255ULL;
    fast_task::timer_node l1_earlier;
    fast_task::timer_node l0_later;
    // Arm l1 at boundary + 204 while cur <= boundary - 56? Use cur at boundary + 200, then +255:
    // boundary + 256 + 204 = next boundary + 204: when cur = boundary + 200, delta = 260 (Level 1).
    // When cur = boundary + 255, deadline boundary + 480 has delta = 225 (Level 0), so Level-1 l1 is earlier.
    wheel.collect_expired(wheel.to_timepoint(boundary + 200ULL), [](fast_task::timer_fire&&) {});
    EXPECT_TRUE(wheel.arm(l1_earlier, boundary + 460ULL, payload));
    wheel.collect_expired(wheel.to_timepoint(boundary + 255ULL), [](fast_task::timer_fire&&) {});
    EXPECT_TRUE(wheel.arm(l0_later, boundary + 480ULL, payload));
    EXPECT_EQ(wheel.next_deadline(), wheel.to_timepoint(boundary + 460ULL));

    EXPECT_EQ(wheel.cancel(l1_earlier), fast_task::remove_result::removed);
    EXPECT_EQ(wheel.cancel(l0_later), fast_task::remove_result::removed);
    EXPECT_TRUE(wheel.empty());
}

TEST(TimingWheelLiveScanTest, ConcurrentArmCancelClearAndCollectIsRaceFree) {
    auto& wheel = fast_task::glob.timing.wheel;
    wheel.clear([](fast_task::timer_fire&&) {});
    auto dummy = fast_task::task::create([]() {});
    auto& td = fast_task::get_data(dummy);
    const fast_task::timer_payload payload{&td, td.get_awake_check(), 0};

    std::latch start_latch(2);
    std::atomic<bool> stop{false};
    std::atomic<size_t> armed{0};
    std::thread inserter([&]() {
        start_latch.arrive_and_wait();
        while (!stop.load(std::memory_order_acquire)) {
            fast_task::timer_node n;
            if (wheel.arm(n, wheel.to_ticks(fast_task::clock::now()) + 10ULL, payload))
                armed.fetch_add(1, std::memory_order_relaxed);
            (void)wheel.cancel(n);
        }
    });

    start_latch.arrive_and_wait();
    const auto scan_deadline = fast_task::clock::now() + std::chrono::seconds(5);
    for (int i = 0; (i < 64 || armed.load(std::memory_order_acquire) < 64) && fast_task::clock::now() < scan_deadline; ++i) {
        wheel.collect_expired(fast_task::clock::now() + std::chrono::milliseconds(5), [](fast_task::timer_fire&&) {});
        wheel.clear([](fast_task::timer_fire&&) {});
        if (armed.load(std::memory_order_acquire) < 64)
            std::this_thread::yield();
    }

    stop.store(true, std::memory_order_release);
    inserter.join();
    EXPECT_GE(armed.load(std::memory_order_relaxed), 64u);
    wheel.clear([](fast_task::timer_fire&&) {});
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
