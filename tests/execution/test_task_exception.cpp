// Copyright Danyil Melnytskyi 2025-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <helpers.hpp>
#include <atomic>
#include <stdexcept>

class TaskExceptionTest : public SchedulerFixture {};

TEST_F(TaskExceptionTest, UnhandledExceptionHandlerReceivesException) {
    struct Capture {
        std::atomic<bool> called{false};
        std::string message;
    };
    Capture cap;

    fast_task::set_unhandled_exception_handler(
        [](std::exception_ptr ep, void* ud) noexcept {
            auto* c = static_cast<Capture*>(ud);
            c->called.store(true);
            try {
                std::rethrow_exception(ep);
            } catch (const std::exception& e) {
                c->message = e.what();
            }
        },
        &cap
    );

    auto t = fast_task::task::create([] { throw std::runtime_error("oops"); });
    fast_task::scheduler::start(t);
    t.await_task();

    fast_task::reset_unhandled_exception_handler();

    EXPECT_TRUE(cap.called.load());
    EXPECT_EQ(cap.message, "oops");
}

TEST_F(TaskExceptionTest, CaughtInTaskCompletesCleanly) {
    std::atomic<bool> caught{false};
    auto t = fast_task::task::create([&] {
        try {
            throw std::runtime_error("handled");
        } catch (const std::runtime_error&) {
            caught.store(true);
        }
    });
    fast_task::scheduler::start(t);
    t.await_task();
    EXPECT_TRUE(caught.load());
}

TEST_F(TaskExceptionTest, ContextSwitchCounterIncreases) {
    run_task([&] {
        fast_task::this_task::yield();
        fast_task::this_task::yield();
    });

    fast_task::task t_ref;
    auto t = fast_task::task::create([&] {
        fast_task::this_task::yield();
    });
    t_ref = t;
    fast_task::scheduler::start(t);
    t.await_task();
    EXPECT_GE(t_ref.get_counter_context_switch(), 1u);
}

TEST_F(TaskExceptionTest, RunTaskHelperRethrows) {
    EXPECT_THROW(
        run_task([] { throw std::logic_error("test"); }),
        std::logic_error
    );
}
