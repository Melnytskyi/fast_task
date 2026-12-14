// Copyright Danyil Melnytskyi 2025-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <fast_task/task/future.hpp>
#include <helpers.hpp>
#include <optional>
#include <stdexcept>
#include <thread>

class FutureVoidTest : public SchedulerFixture {};

TEST_F(FutureVoidTest, StartAndGet) {
    std::atomic<bool> ran{false};
    auto f = fast_task::future<void>::start([&] { ran = true; });
    f->get();
    EXPECT_TRUE(ran.load());
}

TEST_F(FutureVoidTest, MakeReady) {
    auto f = fast_task::future<void>::make_ready();
    EXPECT_TRUE(f->is_ready());
    f->get(); // should not throw
}

TEST_F(FutureVoidTest, IsReady) {
    auto f = fast_task::future<void>::start([] {});
    f->wait();
    EXPECT_TRUE(f->is_ready());
}

TEST_F(FutureVoidTest, WaitForSuccess) {
    auto f = fast_task::future<void>::start([] {});
    EXPECT_TRUE(f->wait_for(std::chrono::seconds(1)));
}

TEST_F(FutureVoidTest, WaitForTimeout) {
    auto f = fast_task::future<void>::start([] {
        fast_task::this_task::sleep_for(std::chrono::seconds(1));
    });
    EXPECT_FALSE(f->wait_for(std::chrono::milliseconds(30)));
}

TEST_F(FutureVoidTest, HasExceptionOnThrow) {
    auto f = fast_task::future<void>::start([] {
        throw std::runtime_error("void_error");
    });
    f->wait_no_except();
    EXPECT_TRUE(f->has_exception());
}

TEST_F(FutureVoidTest, GetRethrowsException) {
    auto f = fast_task::future<void>::start([] {
        throw std::logic_error("void_logic");
    });
    EXPECT_THROW(f->get(), std::logic_error);
}

TEST_F(FutureVoidTest, TakeEqualsGet) {
    std::atomic<bool> ran{false};
    auto f = fast_task::future<void>::start([&] { ran = true; });
    f->take(); // should not throw
    EXPECT_TRUE(ran.load());
}

TEST_F(FutureVoidTest, QueuedFutureThrowsPromptlyWhenQueueDestroyed) {
    std::optional<fast_task::queue> q(std::in_place, 1);
    auto f_int = fast_task::future<int>::start(*q, [] { return 7; });
    auto f_void = fast_task::future<void>::start(*q, [] {});

    std::atomic<bool> int_threw{false};
    std::atomic<bool> void_threw{false};
    std::atomic<bool> int_done{false};
    std::atomic<bool> void_done{false};

    std::thread w1([&] {
        try {
            (void)f_int->get();
        } catch (const std::exception&) {
            int_threw.store(true, std::memory_order_release);
        }
        int_done.store(true, std::memory_order_release);
    });
    std::thread w2([&] {
        try {
            f_void->get();
        } catch (const std::exception&) {
            void_threw.store(true, std::memory_order_release);
        }
        void_done.store(true, std::memory_order_release);
    });

    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    q.reset();

    w1.join();
    w2.join();

    EXPECT_TRUE(int_done.load());
    EXPECT_TRUE(void_done.load());
    EXPECT_TRUE(int_threw.load());
    EXPECT_TRUE(void_threw.load());
    EXPECT_TRUE(f_int->is_canceled());
    EXPECT_TRUE(f_void->is_canceled());
}
