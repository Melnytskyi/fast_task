// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_TASKS_IO_LINUX_IO_CANCEL
#define SRC_TASKS_IO_LINUX_IO_CANCEL

#ifndef _WIN32

#include <atomic>
#include <chrono>
#include <cstdint>
#include <thread>

#include <fast_task/clock.hpp>
#include <fast_task/interrupt.hpp>
#include <fast_task/io_error.hpp>
#include <fast_task/shared.hpp>
#include <tasks/core/execution/executors_local.hpp>
#include <tasks/core/notify/driver.hpp>
#include <tasks/core/runtime/futex_global.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/io/io_reactor.hpp>
#include <tasks/io/linux/linux_state.hpp>
#include <tasks/io/linux_io.hpp>
#include <tasks/io/worker_io.hpp>
#if FT_HAS_IO_URING
    #include <tasks/io/linux/worker_uring.hpp>
#endif

namespace fast_task::io::detail {
    struct FT_API_LOCAL native_waiter {
        static constexpr uint32_t done_bit = 1u;
        static constexpr uint32_t waker_count_mask = 0x7FFFFFFFu;
        static constexpr uint32_t waker_drain_bit = 0x80000000u;

        std::atomic<uint32_t> done{0};
        std::atomic<uint32_t> active_wakers{0};

        ~native_waiter() noexcept {
            if ((active_wakers.load(std::memory_order_acquire) & waker_count_mask) == 0)
                return;
            uint32_t cur = active_wakers.fetch_or(waker_drain_bit, std::memory_order_seq_cst) | waker_drain_bit;
            while ((cur & waker_count_mask) != 0) {
                fast_task::native_futex_wait(&active_wakers, cur);
                cur = active_wakers.load(std::memory_order_acquire);
            }
        }

        void notify() noexcept {
            active_wakers.fetch_add(1, std::memory_order_acq_rel);
            done.store(done_bit, std::memory_order_release);
            std::atomic_thread_fence(std::memory_order_seq_cst);
            fast_task::native_futex_wake(&done, 1);
            const uint32_t prev = active_wakers.fetch_sub(1, std::memory_order_acq_rel);
            if ((prev & waker_drain_bit) != 0 && (prev & waker_count_mask) == 1u)
                fast_task::native_futex_wake(&active_wakers, UINT32_MAX);
        }

        bool is_done() const noexcept {
            return done.load(std::memory_order_acquire) != 0;
        }

        void wait() noexcept {
            while (!is_done())
                fast_task::native_futex_wait(&done, 0);
        }

        template <class Rep, class Period>
        void wait_for(std::chrono::duration<Rep, Period> dur) {
            if (is_done())
                return;
            const auto deadline = fast_task::clock::now() + std::chrono::duration_cast<fast_task::duration>(dur);
            while (!is_done()) {
                if (!fast_task::native_futex_wait_until(&done, 0, deadline))
                    break;
            }
        }
    };

    inline void wait_native_io(native_waiter& w) {
        while (!w.is_done()) {
            if (io::io_reactor::is_dedicated_polling()) {
                w.wait();
                continue;
            }
            if (glob.driver.owns_driver_lock()) {
                interrupt_unsafe_region ir;
                if (!w.is_done())
                    io::io_reactor::poll_all(1);
            } else if (glob.driver.try_claim()) {
                bool parked_here = false;
                {
                    driver_context::lock_guard dguard(glob.driver, std::adopt_lock);
                    interrupt_unsafe_region ir;
                    if (!w.is_done())
                        io::io_reactor::poll_all(0);
                    if (!w.is_done() && !glob.driver.wake_existing_driver_no_spawn()) {
                        // No worker thread can serve the driver; park here so wake() immediately
                        // interrupts poll_all via wakeup_eventfd instead of stalling 1ms.
                        const uint32_t tok = glob.driver.wake_token.load(std::memory_order_seq_cst);
                        glob.driver.park_until(nullptr, fast_task::clock::now() + std::chrono::milliseconds(5), tok, 0);
                        parked_here = true;
                    }
                }
                if (!parked_here && !w.is_done()) {
                    if (glob.driver.driver_needed())
                        glob.driver.wake_existing_driver_no_spawn();
                    w.wait_for(std::chrono::milliseconds(1));
                }
            } else {
                if (glob.driver.driver_needed())
                    glob.driver.wake_existing_driver_no_spawn();
                w.wait_for(std::chrono::milliseconds(1));
            }
        }
    }

    inline void cancel_and_drain_linux(io::io_request* target) noexcept {
        if (has_tl_io_batch())
            flush_tl_io_batch();
        if (!target || !target->is_in_flight())
            return;
        target->request_cancel();
        io::io_request cancel_req(nullptr);
        bool target_is_local_ring = false;
        bool cancel_sent_to_worker_ring = false;
        auto submit_cancel = [&]() {
            target_is_local_ring = false;
            cancel_sent_to_worker_ring = false;
#if FT_HAS_IO_URING
            if (linux_io_engine* owner = target->owner_engine(); linux_io_access::is_worker_engine_ptr(owner)) {
                bool submitted_local = false;
                if (worker_uring_try_submit_cancel(owner, target, &cancel_req, submitted_local)) {
                    target_is_local_ring = submitted_local;
                    cancel_sent_to_worker_ring = true;
                    return;
                }
                if (submitted_local) {
                    target_is_local_ring = true;
                    cancel_sent_to_worker_ring = true;
                    throw io_exception(io_error::would_block, "worker_uring SQ full");
                }
                // Owner worker_uring already exited / migrated target to Tier 2; re-read owner below.
                if (!target->is_in_flight())
                    return;
                if (linux_io_access::is_worker_engine_ptr(target->owner_engine()))
                    throw io_exception(io_error::would_block, "worker_uring SQ full");
            }
#endif
            auto* loc = get_loc();
            io::post_cancel_handle(&cancel_req, target, loc && loc->is_task_thread);
        };
        auto wait_or_drain_stopped = [&]() -> bool {
            if (target_is_local_ring) {
                (void)io::worker_io::reap_local_io(get_loc());
                return !target->is_in_flight() && !cancel_req.is_in_flight();
            }
            if (io::io_reactor::wait_for_shutdown_drain(target)) {
                if (cancel_req.is_in_flight())
                    io::io_reactor::wait_for_shutdown_drain(&cancel_req);
                return true;
            }
            if (io::io_reactor::is_shutdown_drained())
                return true;
            (void)io::io_reactor::drive_step(/*for_cancel=*/true);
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
            if ((need_cancel_submit || (!cancel_sent_to_worker_ring && !cancel_req.is_in_flight())) &&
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
            if (target_is_local_ring) {
                (void)io::worker_io::reap_local_io(get_loc());
                continue;
            }
            if (io::io_reactor::is_stopped()) {
                if (wait_or_drain_stopped())
                    break;
                continue;
            }
#if FT_HAS_IO_URING
            if (linux_io_access::is_worker_engine_ptr(target->owner_engine()) ||
                linux_io_access::is_worker_engine_ptr(cancel_req.owner_engine())) {
                const auto wait_deadline = fast_task::clock::now() + std::chrono::milliseconds(1);
                if (cancel_req.is_in_flight())
                    cancel_req.wait_completed_until(wait_deadline);
                else if (target->is_in_flight())
                    target->wait_completed_until(wait_deadline);
                continue;
            }
            if (cancel_sent_to_worker_ring && target->is_in_flight() && !cancel_req.is_in_flight()) {
                cancel_sent_to_worker_ring = false;
                need_cancel_submit = true;
                continue;
            }
#endif
            if (!io::io_reactor::drive_step(/*for_cancel=*/false)) {
                const auto wait_deadline = fast_task::clock::now() + std::chrono::milliseconds(1);
                if (cancel_req.is_in_flight())
                    cancel_req.wait_completed_until(wait_deadline);
                else if (target->is_in_flight())
                    target->wait_completed_until(wait_deadline);
            }
        }
    }

    struct FT_API_LOCAL async_timeout_cancel_req : public io::io_request {
        async_timeout_cancel_req() noexcept : io::io_request(&on_done) {}

        static void on_done(io::io_request* req, int32_t, uint32_t) noexcept {
            req->mark_completed();
            pool_delete_small(static_cast<async_timeout_cancel_req*>(req));
        }
    };

    inline void cancel_linux_io_request(void* raw, bool allow_spawn = false) noexcept {
        auto* ns = static_cast<io::io_request*>(raw);
        if (!ns || !ns->is_in_flight())
            return;
        ns->request_cancel();
        async_timeout_cancel_req* creq = nullptr;
        try {
            creq = pool_new_small<async_timeout_cancel_req>();
        } catch (...) {
            return;
        }
#if FT_HAS_IO_URING
        if (auto* owner = ns->owner_engine(); linux_io_access::is_worker_engine_ptr(owner)) {
            bool submitted_local = false;
            if (worker_uring_try_submit_cancel(owner, ns, creq, submitted_local))
                return;
            if (!ns->is_in_flight()) {
                pool_delete_small(creq);
                return;
            }
        }
#endif
        try {
            io::post_cancel_handle(creq, ns, allow_spawn);
        } catch (...) {
            pool_delete_small(creq);
        }
    }
}

#endif /* !_WIN32 */

#endif /* SRC_TASKS_IO_LINUX_IO_CANCEL */
