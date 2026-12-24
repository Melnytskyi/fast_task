// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_TASKS_IO_LINUX_IO_CANCEL
#define SRC_TASKS_IO_LINUX_IO_CANCEL

#ifndef _WIN32

#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>

#include <fast_task/clock.hpp>
#include <fast_task/interrupt.hpp>
#include <fast_task/shared.hpp>
#include <tasks/core/execution/executors_local.hpp>
#include <tasks/core/notify/driver.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/io/io_reactor.hpp>
#include <tasks/io/linux_io.hpp>

namespace fast_task::io::detail {
    struct FT_API_LOCAL native_waiter {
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

    inline void wait_native_io(native_waiter& w) {
        while (!w.is_done()) {
            if (glob.driver.owns_driver_lock()) {
                interrupt_unsafe_region ir;
                if (!w.is_done())
                    io::io_reactor::poll_all(1);
            } else if (glob.driver.try_claim()) {
                {
                    driver_context::lock_guard dguard(glob.driver, std::adopt_lock);
                    interrupt_unsafe_region ir;
                    if (!w.is_done())
                        io::io_reactor::poll_all(1);
                }
                if (glob.driver.driver_needed())
                    glob.driver.wake_existing_driver_no_spawn();
            } else {
                w.wait_for(std::chrono::milliseconds(1));
            }
        }
    }

    inline void cancel_and_drain_linux(io::io_request* target) noexcept {
        if (!target || !target->is_in_flight())
            return;
        target->request_cancel();
        io::io_request cancel_req(nullptr);
        auto submit_cancel = [&]() {
            auto* loc = get_loc();
            if (loc && loc->is_task_thread)
                io::post_cancel_handle(&cancel_req, target);
            else
                io::post_cancel_handle_no_spawn(&cancel_req, target);
        };
        auto wait_or_drain_stopped = [&]() -> bool {
            if (io::io_reactor::wait_for_shutdown_drain(target)) {
                if (cancel_req.is_in_flight())
                    io::io_reactor::wait_for_shutdown_drain(&cancel_req);
                return true;
            }
            if (io::io_reactor::is_shutdown_drained())
                return true;
            if (glob.driver.owns_driver_lock()) {
                interrupt_unsafe_region ir;
                (void)io::io_reactor::poll_for_cancel();
            } else if (glob.driver.try_claim()) {
                driver_context::lock_guard dguard(glob.driver, std::adopt_lock);
                interrupt_unsafe_region ir;
                (void)io::io_reactor::poll_for_cancel();
            } else {
                std::this_thread::yield();
            }
            return io::io_reactor::is_shutdown_drained();
        };
        unsigned submit_retry_backoff = 0;
        bool need_cancel_submit = true;
        try {
            submit_cancel();
            need_cancel_submit = false;
        } catch (...) {
            submit_retry_backoff = 1;
        }
        while (target->is_in_flight() || cancel_req.is_in_flight()) {
            if ((need_cancel_submit || !cancel_req.is_in_flight()) &&
                target->is_in_flight() &&
                !io::io_reactor::is_stopped() &&
                !io::io_reactor::is_shutdown_drained()) {
                if (submit_retry_backoff > 0)
                    std::this_thread::yield();
                try {
                    submit_cancel();
                    need_cancel_submit = false;
                    submit_retry_backoff = 0;
                } catch (...) {
                    need_cancel_submit = true;
                    if (submit_retry_backoff < 64)
                        ++submit_retry_backoff;
                }
            }
            if (io::io_reactor::is_stopped()) {
                if (wait_or_drain_stopped())
                    break;
                continue;
            }
            if (glob.driver.owns_driver_lock()) {
                interrupt_unsafe_region ir;
                if (target->is_in_flight() || cancel_req.is_in_flight())
                    io::io_reactor::poll_all(1);
            } else if (glob.driver.try_claim()) {
                {
                    driver_context::lock_guard dguard(glob.driver, std::adopt_lock);
                    interrupt_unsafe_region ir;
                    if (target->is_in_flight() || cancel_req.is_in_flight())
                        io::io_reactor::poll_all(1);
                }
                if (glob.driver.driver_needed())
                    glob.driver.wake_existing_driver_no_spawn();
            } else {
                const auto wait_deadline = fast_task::clock::now() + std::chrono::milliseconds(1);
                if (cancel_req.is_in_flight())
                    cancel_req.wait_completed_until(wait_deadline);
                else if (target->is_in_flight())
                    target->wait_completed_until(wait_deadline);
            }
        }
    }
}

#endif /* !_WIN32 */

#endif /* SRC_TASKS_IO_LINUX_IO_CANCEL */
