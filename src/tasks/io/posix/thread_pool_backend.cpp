// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include <cerrno>
#include <poll.h>
#include <unistd.h>

#include <tasks/io/linux/linux_state.hpp>

namespace fast_task::io::detail {
    namespace {
        bool is_fast_lane_op(operations op) noexcept {
            return op == operations::read ||
                   op == operations::write ||
                   op == operations::fsync ||
                   op == operations::close ||
                   op == operations::nop;
        }

        short wait_events_for_status(op_status st, uint32_t poll_mask) noexcept {
            switch (st) {
            case op_status::wait_read:
                return POLLIN;
            case op_status::wait_write:
                return POLLOUT;
            case op_status::wait_poll:
                return static_cast<short>(poll_mask);
            default:
                return 0;
            }
        }

        int32_t exec_slow_lane_op(linux_io_backend&, io_request* h) noexcept {
            auto& req = linux_io_access::data(h);
            constexpr int cancel_check_ms = 25;
            for (;;) {
                if (linux_io_access::cancel_requested(h).load(std::memory_order_acquire) ||
                    reactor_context().stopped.load(std::memory_order_acquire)) {
                    return -ECANCELED;
                }
                if (req.opcode == operations::poll_add) {
                    struct pollfd pfd{req.fd, req.mask, 0};
                    const int n = ::poll(&pfd, 1, cancel_check_ms);
                    if (n > 0)
                        return static_cast<int32_t>(pfd.revents);
                    if (n < 0 && errno != EINTR)
                        return -errno;
                    continue;
                }

                int32_t res = 0;
                uint32_t poll_mask = 0;
                const op_status st = try_execute_socket_op(h, res, poll_mask);
                if (st == op_status::done)
                    return res;

                struct pollfd pfd{req.fd, wait_events_for_status(st, poll_mask), 0};
                const int n = ::poll(&pfd, 1, cancel_check_ms);
                if (n < 0 && errno != EINTR)
                    return -errno;
            }
        }

        // Thread-pool backend wired directly onto glob.io.blocking_pool:
        // - fast lane: read, write, fsync, close, nop
        // - slow lane: socket / poll ops (blocking ::poll with cancel check)
        struct thread_pool_reactor_state final : linux_io_backend {
            file_pool_state& bpool;

            explicit thread_pool_reactor_state(int wakeup_fd, const thread_pool_options& opts)
                : bpool(get_global_blocking_pool()) {
                wakeup_eventfd = wakeup_fd;
                bpool.configure(opts.fast_lane, opts.slow_lane);
                bpool.exec_slow_op = &exec_slow_lane_op;
                bpool.bound_backend.store(this, std::memory_order_release);
            }

            ~thread_pool_reactor_state() override {
                shutdown_drain();
            }

            int pollable_fd() const noexcept override {
                return wakeup_eventfd;
            }

            static void complete_handle(linux_io_backend&, io_request* h, int32_t res, uint32_t flags) noexcept {
                complete_io_handle</*FinishGlobalOp=*/true>(h, res, flags);
            }

            bool has_ready_work() noexcept override {
                return bpool.ready_completions.load(std::memory_order_acquire) != 0;
            }

            bool poll_impl(int timeout_ms, bool allow_when_stopped) {
                if (!allow_when_stopped && reactor_context().stopped.load(std::memory_order_acquire))
                    return false;
                bool progressed = false;
                while (file_pool_drain_completions(*this, bpool, &complete_handle))
                    progressed = true;
                if (progressed || timeout_ms == 0 || wakeup_eventfd < 0)
                    return progressed;

                struct pollfd pfd{wakeup_eventfd, POLLIN, 0};
                const int n = ::poll(&pfd, 1, timeout_ms);
                if (n > 0 && (pfd.revents & POLLIN) != 0)
                    drain_eventfd(wakeup_eventfd);
                while (file_pool_drain_completions(*this, bpool, &complete_handle))
                    progressed = true;
                return progressed;
            }

            bool poll(int timeout_ms) override {
                return poll_impl(timeout_ms, false);
            }

            bool poll_one_for_cancel() noexcept override {
                try {
                    return poll_impl(1, true);
                } catch (...) {
                    return false;
                }
            }

            void shutdown_drain() noexcept override {
                file_pool_shutdown(*this, bpool, &complete_handle);
            }

            void submit_one(io_request* handle, bool allow_spawn, bool is_resubmit, bool pre_marked) {
                auto& req = linux_io_access::data(handle);
                if (!pre_marked) {
                    if (!is_resubmit && req.opcode != operations::async_cancel)
                        linux_io_access::cancel_requested(handle).store(false, std::memory_order_relaxed);
                    linux_io_access::mark_in_flight(handle);
                }
                linux_io_access::owner_engine(handle).store(this, std::memory_order_release);
                on_io_op_started();

                if (req.opcode == operations::async_cancel) {
                    auto* target = static_cast<io_request*>(req.cancel_target);
                    int32_t rc = -ENOENT;
                    if (target && file_pool_try_cancel(bpool, target)) {
                        complete_handle(*this, target, -ECANCELED, 0);
                        rc = 0;
                    }
                    complete_handle(*this, handle, rc, 0);
                    return;
                }
                if (req.opcode == operations::nop) {
                    complete_handle(*this, handle, 0, 0);
                    return;
                }

                const blocking_lane lane = is_fast_lane_op(req.opcode) ? blocking_lane::fast : blocking_lane::slow;
                try {
                    file_pool_submit(*this, bpool, handle, lane);
                } catch (...) {
                    on_io_op_finished();
                    linux_io_access::owner_engine(handle).store(nullptr, std::memory_order_release);
                    if (!pre_marked)
                        linux_io_access::clear_in_flight(handle);
                    throw;
                }
                if (allow_spawn)
                    fast_task::util::driver_notify_io_submission();
                else
                    fast_task::util::driver_notify_io_submission_no_spawn();
            }

            void submit(io_request* handle, bool allow_spawn, bool is_resubmit) override {
                submit_one(handle, allow_spawn, is_resubmit, false);
            }

            void submit_bulk(io_request** handles, size_t count, bool allow_spawn, bool pre_marked) override {
                for (size_t i = 0; i < count; ++i)
                    submit_one(handles[i], allow_spawn, false, pre_marked);
            }

            void cleanup_fd(int fd) noexcept override {
                io_request* file_dangling = file_pool_cancel_fd(bpool, fd);
                while (file_dangling) {
                    auto& fc = linux_io_access::data(file_dangling).file_comp;
                    io_request* next = fc.next;
                    fc.next = nullptr;
                    complete_handle(*this, file_dangling, -ECANCELED, 0);
                    file_dangling = next;
                }
            }
        };
    }

    linux_io_backend* create_thread_pool_reactor(int wakeup_fd, int& out_err, const thread_pool_options& opts) {
        out_err = 0;
        return new thread_pool_reactor_state(wakeup_fd, opts);
    }
}

#endif /* !_WIN32 */
