// Copyright Danyil Melnytskyi 2025-Present

#ifndef BDDA50FC_229D_4850_966C_6FAA9A66D3D5
#define BDDA50FC_229D_4850_966C_6FAA9A66D3D5
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <atomic>
#include <fast_task/coroutine.hpp>
#include <fast_task/task.hpp>
#include <gtest/gtest.h>
#include <memory>
#include <stdexcept>
#include <sync_helpers.hpp>
#include <thread>

#if !defined(PLATFORM_WINDOWS) && !defined(PLATFORM_POSIX)
    #if defined(_WIN32) || defined(_WIN64)
        #define PLATFORM_WINDOWS 1
    #elif defined(__ANDROID__) || defined(__ANDROID_API__) || defined(ANDROID)
        #define PLATFORM_ANDROID 1
        #define PLATFORM_POSIX 1
    #elif defined(__linux__) || defined(__LINUX__) || defined(__linux) || defined(__gnu_linux__)
        #define PLATFORM_LINUX 1
        #define PLATFORM_POSIX 1
    #elif defined(__FreeBSD__) || defined(__FreeBSD_kernel__)
        #define PLATFORM_FREEBSD 1
        #define PLATFORM_BSD 1
        #define PLATFORM_POSIX 1
    #elif defined(__OpenBSD__)
        #define PLATFORM_OPENBSD 1
        #define PLATFORM_BSD 1
        #define PLATFORM_POSIX 1
    #elif defined(__NetBSD__)
        #define PLATFORM_NETBSD 1
        #define PLATFORM_BSD 1
        #define PLATFORM_POSIX 1
    #elif defined(__DragonFly__)
        #define PLATFORM_DRAGONFLY 1
        #define PLATFORM_BSD 1
        #define PLATFORM_POSIX 1
    #elif defined(__APPLE__)
        #define PLATFORM_APPLE 1
        #define PLATFORM_POSIX 1
    #endif
#endif

// ---------------------------------------------------------------------------
// ensure_global_workers(n)
// Starts `n` workers on the global pool and waits until they serve. S2c
// removed scheduler::create_executor()/total_executors(); the pool itself is
// now the only way to grow the worker set.
// ---------------------------------------------------------------------------
inline void ensure_global_workers(size_t n) {
    auto& pool = fast_task::scheduler::worker_pool::global();
    const auto st = pool.stats();
    if (st.target_workers < n)
        pool.add_workers(static_cast<uint16_t>(n - st.target_workers));
    ASSERT_TRUE(fast_task::test_sync::wait_until_with_diagnostics(
        [&pool, n] { return pool.stats().active_workers >= n; },
        std::chrono::seconds(10),
        "global pool active workers"
    ));
}

// ---------------------------------------------------------------------------
// SchedulerFixture
// Base class for tests that require the task scheduler.
// SetUpTestSuite / TearDownTestSuite run once per test executable.
// ---------------------------------------------------------------------------
class SchedulerFixture : public ::testing::Test {
public:
    static void SetUpTestSuite() {
        ensure_global_workers(std::max(2u, std::thread::hardware_concurrency()));
    }

    static void TearDownTestSuite() {
        fast_task::scheduler::shut_down();
    }
};

// ---------------------------------------------------------------------------
// run_task(fn)
// Runs a callable as a stackful task and blocks the native thread until done.
// Any exception thrown inside the task is rethrown in the caller.
// ---------------------------------------------------------------------------
template <class F>
void run_task(F&& fn) {
    std::exception_ptr ex;
    auto t = fast_task::task::run([&]() {
        try {
            std::forward<F>(fn)();
        } catch (...) {
            fast_task::rethrow_if_unwind();
            ex = std::current_exception();
        }
    });
    t.await_task();
    if (ex)
        std::rethrow_exception(ex);
}

// ---------------------------------------------------------------------------
// run_coro(coro)
// Starts a task_coro and blocks the native thread until it completes.
// ---------------------------------------------------------------------------
template <class T>
void run_coro(fast_task::task_coro<T>& coro) {
    fast_task::scheduler::start(coro.get_task());
    coro->await_task();
}

// ---------------------------------------------------------------------------
// get_coro_result(coro)
// After a task_coro<T> has completed, retrieves the stored result.
// The coroutine frame must still be alive (it suspends at final_suspend).
// ---------------------------------------------------------------------------
template <class T>
T get_coro_result(fast_task::task_coro<T>& coro) {
    T result{};
    coro->access_dummy([&result](void* addr) {
        auto h = std::coroutine_handle<fast_task::task_promise<T>>::from_address(addr);
        result = h.promise().result();
    });
    return result;
}


#endif /* BDDA50FC_229D_4850_966C_6FAA9A66D3D5 */
