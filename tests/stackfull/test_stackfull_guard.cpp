// Copyright Danyil Melnytskyi 2025-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <helpers.hpp>
#include <atomic>
#include <stdexcept>

class StackfullGuardTest : public SchedulerFixture {};

// ---------------------------------------------------------------------------
// Unhandled exception handler tests (platform independent)
// ---------------------------------------------------------------------------

TEST_F(StackfullGuardTest, UnhandledExceptionHandler_ReceivesCorrectException) {
    struct Capture {
        std::atomic<bool> called{false};
        std::string message;
    };
    static Capture* g_cap = nullptr;
    Capture cap;
    g_cap = &cap;

    fast_task::set_unhandled_exception_handler(
        [](std::exception_ptr ep, void*) noexcept {
            g_cap->called.store(true);
            try {
                std::rethrow_exception(ep);
            } catch (const std::runtime_error& e) {
                g_cap->message = e.what();
            }
        }
    );

    auto t = fast_task::task::create([] { throw std::runtime_error("guard_test"); });
    fast_task::scheduler::start(t);
    t.await_task();

    fast_task::reset_unhandled_exception_handler();
    g_cap = nullptr;

    EXPECT_TRUE(cap.called.load());
    EXPECT_EQ(cap.message, "guard_test");
}

TEST_F(StackfullGuardTest, UnhandledExceptionHandler_RaiiDestructorCalledOnException) {
    struct DtorGuard {
        std::atomic<bool>& flag;
        ~DtorGuard() { flag.store(true, std::memory_order_release); }
    };

    static std::atomic<bool>* g_handler = nullptr;
    std::atomic<bool> dtor_called{false};
    std::atomic<bool> handler_called{false};
    g_handler = &handler_called;

    fast_task::set_unhandled_exception_handler(
        [](std::exception_ptr, void*) noexcept {
            g_handler->store(true);
        }
    );

    auto t = fast_task::task::create([&] {
        DtorGuard guard{dtor_called};
        throw std::runtime_error("raii_test");
    });
    fast_task::scheduler::start(t);
    t.await_task();

    fast_task::reset_unhandled_exception_handler();
    g_handler = nullptr;

    EXPECT_TRUE(handler_called.load()) << "Unhandled exception handler must be called";
    EXPECT_TRUE(dtor_called.load()) << "RAII destructor must run before handler";
}
