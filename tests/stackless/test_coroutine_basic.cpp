// Copyright Danyil Melnytskyi 2025-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <fast_task/coroutine.hpp>
#include <helpers.hpp>
#include <stdexcept>

class CoroutineBasicTest : public SchedulerFixture {};

// ---- task_coro<void> ----

fast_task::task_coro<void> coro_void_fn(std::atomic<bool>& ran) {
    ran = true;
    co_return;
}

TEST_F(CoroutineBasicTest, VoidCoroutineRuns) {
    std::atomic<bool> ran{false};
    auto coro = coro_void_fn(ran);
    fast_task::scheduler::start(coro.get_task());
    coro->await_task();
    EXPECT_TRUE(ran.load());
}

// ---- task_coro<int> ----

fast_task::task_coro<int> coro_int_fn() {
    co_return 42;
}

TEST_F(CoroutineBasicTest, IntCoroutineResult) {
    auto coro = coro_int_fn();
    fast_task::scheduler::start(coro.get_task());
    coro->await_task();

    int result = 0;
    coro->access_dummy([&](void* addr) {
        auto h = std::coroutine_handle<fast_task::task_promise<int>>::from_address(addr);
        result = h.promise().result();
    });
    EXPECT_EQ(result, 42);
}

// ---- exception propagation ----

fast_task::task_coro<void> coro_throws_fn() {
    throw std::runtime_error("coro_error");
    co_return;
}

TEST_F(CoroutineBasicTest, ExceptionInCoroutineStoredInPromise) {
    auto coro = coro_throws_fn();
    fast_task::scheduler::start(coro.get_task());
    coro->await_task();

    bool threw = false;
    coro->access_dummy([&](void* addr) {
        auto h = std::coroutine_handle<fast_task::task_promise<void>>::from_address(addr);
        try {
            h.promise().result();
        } catch (const std::runtime_error& e) {
            threw = (std::string(e.what()) == "coro_error");
        }
    });
    EXPECT_TRUE(threw);
}

// ---- task_auto_start_coro ----

fast_task::task_auto_start_coro<void> auto_start_fn(std::atomic<bool>& ran) {
    ran = true;
    co_return;
}

TEST_F(CoroutineBasicTest, AutoStartCoro) {
    std::atomic<bool> ran{false};
    auto coro = auto_start_fn(ran);
    coro->await_task();
    EXPECT_TRUE(ran.load());
}

TEST_F(CoroutineBasicTest, MoveOnlyReturnValue) {
    auto producer = []() -> fast_task::task_coro<std::unique_ptr<int>> {
        co_await fast_task::this_task::async_yield();
        co_return std::make_unique<int>(77);
    }();
    fast_task::scheduler::start(producer.get_task());
    auto res = std::move(producer).sync_get();
    ASSERT_NE(res, nullptr);
    EXPECT_EQ(*res, 77);
}

TEST_F(CoroutineBasicTest, VoidSyncGetRethrowsException) {
    auto failing = []() -> fast_task::task_coro<void> {
        throw std::runtime_error("coro_void_boom");
        co_return;
    }();
    fast_task::scheduler::start(failing.get_task());
    EXPECT_THROW(failing.sync_get(), std::runtime_error);
}

TEST_F(CoroutineBasicTest, UnstartedDestructionDoesNotLeak) {
    auto sentinel = std::make_shared<int>(123);
    std::weak_ptr<int> weak = sentinel;
    {
        auto make_coro = [](std::shared_ptr<int> p) -> fast_task::task_coro<int> {
            co_return *p;
        };
        auto coro = make_coro(std::move(sentinel));
        (void)coro;
    }
    EXPECT_TRUE(weak.expired());
}

TEST_F(CoroutineBasicTest, AwaitTaskClearsCountersImmediately) {
    fast_task::scheduler::worker_pool_options opts;
    opts.min_workers = 4;
    opts.max_workers = 4;
    opts.initial_workers = 4;
    opts.fixed_workers = true;
    opts.enable_counters = true;
    auto pool = fast_task::scheduler::worker_pool::create(opts);

    for (int iter = 0; iter < 1500; ++iter) {
        auto make_c = []() -> fast_task::task_coro<int> {
            co_await fast_task::this_task::async_yield();
            co_return 1;
        };
        auto c = make_c();
        pool.post(c.get_task());
        c.get_task().await_task();
        const auto st = pool.stats();
        ASSERT_EQ(st.executing_tasks, 0u) << "iter=" << iter;
        ASSERT_EQ(st.in_run_tasks, 0u) << "iter=" << iter;
    }

    for (int iter = 0; iter < 500; ++iter) {
        auto make_immediate = []() -> fast_task::task_coro<int> {
            co_return 7;
        };
        auto c = make_immediate();
        pool.post(c.get_task());
        c.get_task().await_task();
        const auto st = pool.stats();
        ASSERT_EQ(st.executing_tasks, 0u) << "immediate iter=" << iter;
        ASSERT_EQ(st.in_run_tasks, 0u) << "immediate iter=" << iter;
    }
}