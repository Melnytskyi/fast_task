// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_TASKS_IO_WIN_IO_CANCEL
#define SRC_TASKS_IO_WIN_IO_CANCEL

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
    #define NOMINMAX
#endif
#include <Windows.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>

#include <fast_task/interrupt.hpp>
#include <fast_task/shared.hpp>
#include <tasks/core/notify/driver.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/io/io_reactor.hpp>

namespace fast_task::io::detail {
    struct FT_API_LOCAL win_native_waiter {
        std::mutex mtx;
        std::condition_variable cv;
        bool done = false;

        void notify() noexcept {
            std::lock_guard<std::mutex> lk(mtx);
            done = true;
            cv.notify_one();
        }

        bool is_done() noexcept {
            std::lock_guard<std::mutex> lk(mtx);
            return done;
        }

        template <class Rep, class Period>
        void wait_for(std::chrono::duration<Rep, Period> dur) {
            std::unique_lock<std::mutex> lk(mtx);
            cv.wait_for(lk, dur, [&] { return done; });
        }
    };

    inline void wait_native_io_win(win_native_waiter& w) {
        while (!w.is_done()) {
            if (!io::io_reactor::drive_step(/*for_cancel=*/false))
                w.wait_for(std::chrono::milliseconds(1));
        }
    }

    template <class DoneFn, class FallbackWaitFn>
    inline void pump_cancel_drain_win(DoneFn&& is_done, const void* drain_handle, FallbackWaitFn&& fallback_wait) noexcept {
        // Never return while !is_done() because the kernel may still write into OVERLAPPED/buffers (D-03).
        while (!is_done()) {
            if (io::io_reactor::is_stopped()) {
                if (!io::io_reactor::is_shutdown_drained())
                    (void)io::io_reactor::wait_for_shutdown_drain(drain_handle);
                if (is_done())
                    break;
                if (!io::io_reactor::drive_step(/*for_cancel=*/true))
                    fallback_wait();
                continue;
            }
            if (!io::io_reactor::drive_step(/*for_cancel=*/false))
                fallback_wait();
        }
    }

    inline void cancel_and_drain_win(void* handle, OVERLAPPED* ov, std::atomic<bool>& in_flight) noexcept {
        if (!in_flight.load(std::memory_order_acquire))
            return;
        if (handle)
            (void)::CancelIoEx(handle, ov);
        pump_cancel_drain_win(
            [&] { return !in_flight.load(std::memory_order_acquire); },
            nullptr,
            [] { std::this_thread::yield(); }
        );
    }
}

#endif /* _WIN32 */

#endif /* SRC_TASKS_IO_WIN_IO_CANCEL */
