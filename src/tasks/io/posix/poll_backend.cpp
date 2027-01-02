// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include <algorithm>
#include <cerrno>
#include <mutex>
#include <poll.h>
#include <unistd.h>
#include <vector>

#include <tasks/io/linux/linux_state.hpp>

namespace fast_task::io::detail {
    namespace {
        bool is_blocking_file_op(operations op) noexcept {
            return op == operations::read || op == operations::write || op == operations::fsync;
        }

        short wait_events_for_status(op_status st, short poll_mask) noexcept {
            switch (st) {
            case op_status::wait_read:
                return POLLIN;
            case op_status::wait_write:
                return POLLOUT;
            case op_status::wait_poll:
                return poll_mask;
            default:
                return 0;
            }
        }

        struct poll_entry {
            int fd = -1;
            short events = 0;
            io_request* req = nullptr;
            bool is_poll_add = false;
        };

        struct posix_poll_reactor_state final : linux_io_backend {
            file_pool_state& bpool;
            std::mutex waiters_mtx;
            std::vector<poll_entry> waiters;
            std::vector<pollfd> scratch_pfds;
            std::vector<poll_entry> scratch_snapshot;
            std::vector<poll_entry> scratch_fired;
            std::atomic<uint32_t> waiter_count{0};

            explicit posix_poll_reactor_state(const posix_poll_options& opts)
                : bpool(get_global_blocking_pool()) {
                bpool.configure(opts.fast_lane, opts.slow_lane);
            }

            ~posix_poll_reactor_state() override {
                shutdown_drain();
            }

            int pollable_fd() const noexcept override {
                return wakeup_eventfd;
            }

            bool has_ready_work() noexcept override {
                return pending_submissions.load(std::memory_order_acquire) != 0 ||
                       bpool.ready_completions.load(std::memory_order_acquire) != 0;
            }

            static void complete_handle(linux_io_backend&, io_request* h, int32_t res, uint32_t flags) noexcept {
                complete_io_handle</*FinishGlobalOp=*/true>(h, res, flags);
            }

            void process_cancel(io_request* cancel_req) noexcept {
                auto& req = linux_io_access::data(cancel_req);
                auto* target = static_cast<io_request*>(req.cancel_target);
                int32_t res = -ENOENT;
                // Never dereference target before locating it in an active queue/waiter list,
                // so fire-and-forget cancels (e.g. timeouts) cannot UAF completed ops.
                if (target) {
                    if (file_pool_try_cancel(bpool, target)) {
                        complete_handle(*this, target, -ECANCELED, 0);
                        res = 0;
                    } else {
                        io_request* matched = nullptr;
                        {
                            std::lock_guard<std::mutex> lk(waiters_mtx);
                            for (size_t i = 0; i < waiters.size(); ++i) {
                                if (waiters[i].req == target &&
                                    linux_io_access::cancel_requested(waiters[i].req).load(std::memory_order_acquire)) {
                                    matched = waiters[i].req;
                                    waiters[i] = waiters.back();
                                    waiters.pop_back();
                                    waiter_count.store(static_cast<uint32_t>(waiters.size()), std::memory_order_release);
                                    break;
                                }
                            }
                        }
                        if (matched) {
                            complete_handle(*this, matched, -ECANCELED, 0);
                            res = 0;
                        }
                    }
                }
                complete_handle(*this, cancel_req, res, 0);
            }

            void drain_submissions() noexcept {
                io_request* handles[128];
                size_t count = 0;
                while ((count = queue.try_dequeue_bulk(handles, 128)) > 0) {
                    pending_submissions.fetch_sub(static_cast<uint32_t>(count), std::memory_order_acq_rel);
                    for (size_t i = 0; i < count; ++i) {
                        io_request* h = handles[i];
                        auto& req = linux_io_access::data(h);
                        if (req.opcode == operations::async_cancel) {
                            process_cancel(h);
                            continue;
                        }
                        if (req.opcode == operations::nop) {
                            complete_handle(*this, h, 0, 0);
                            continue;
                        }
                        if (req.opcode == operations::close) {
                            cleanup_fd(req.fd);
                            const int rc = (req.fd >= 0) ? ::close(req.fd) : -EBADF;
                            complete_handle(*this, h, (rc == 0) ? 0 : (rc < 0 && req.fd < 0 ? rc : -errno), 0);
                            continue;
                        }
                        if (linux_io_access::cancel_requested(h).load(std::memory_order_acquire)) {
                            complete_handle(*this, h, -ECANCELED, 0);
                            continue;
                        }
                        if (req.opcode == operations::poll_add) {
                            std::lock_guard<std::mutex> lk(waiters_mtx);
                            waiters.push_back(poll_entry{req.fd, req.mask, h, true});
                            waiter_count.store(static_cast<uint32_t>(waiters.size()), std::memory_order_release);
                            continue;
                        }
                        int32_t res = 0;
                        uint32_t poll_mask = 0;
                        const op_status st = try_execute_socket_op(h, res, poll_mask);
                        if (st == op_status::done) {
                            complete_handle(*this, h, res, 0);
                        } else {
                            const short ev = wait_events_for_status(st, static_cast<short>(poll_mask));
                            std::lock_guard<std::mutex> lk(waiters_mtx);
                            waiters.push_back(poll_entry{req.fd, ev, h, false});
                            waiter_count.store(static_cast<uint32_t>(waiters.size()), std::memory_order_release);
                        }
                    }
                }
            }

            bool poll_impl(int timeout_ms, bool allow_when_stopped) {
                if (!allow_when_stopped && reactor_context().stopped.load(std::memory_order_acquire))
                    return false;
                bool progressed = false;
                clear_wake_sent();
                drain_submissions();
                while (file_pool_drain_completions(*this, bpool, &complete_handle))
                    progressed = true;

                scratch_pfds.clear();
                scratch_snapshot.clear();
                {
                    std::lock_guard<std::mutex> lk(waiters_mtx);
                    scratch_snapshot = waiters;
                }
                auto& pfds = scratch_pfds;
                auto& snapshot = scratch_snapshot;
                pfds.reserve(snapshot.size() + (wakeup_eventfd >= 0 ? 1 : 0));
                if (wakeup_eventfd >= 0)
                    pfds.push_back(pollfd{wakeup_eventfd, POLLIN, 0});
                for (const auto& w : snapshot)
                    pfds.push_back(pollfd{w.fd, w.events, 0});

                const int wait_ms = (progressed || pending_submissions.load(std::memory_order_acquire) != 0) ? 0 : timeout_ms;
                if (pfds.empty())
                    return progressed;

                const int n = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), wait_ms);
                if (n <= 0)
                    return progressed;

                const size_t base_idx = (wakeup_eventfd >= 0) ? 1 : 0;
                if (base_idx == 1 && (pfds[0].revents & POLLIN) != 0)
                    drain_eventfd(wakeup_eventfd);

                scratch_fired.clear();
                auto& fired = scratch_fired;
                {
                    std::lock_guard<std::mutex> lk(waiters_mtx);
                    for (size_t i = 0; i < snapshot.size(); ++i) {
                        const short rev = pfds[base_idx + i].revents;
                        if (rev == 0)
                            continue;
                        io_request* target = snapshot[i].req;
                        for (size_t j = 0; j < waiters.size(); ++j) {
                            if (waiters[j].req == target) {
                                poll_entry e = waiters[j];
                                e.events = rev;
                                waiters[j] = waiters.back();
                                waiters.pop_back();
                                fired.push_back(e);
                                break;
                            }
                        }
                    }
                    waiter_count.store(static_cast<uint32_t>(waiters.size()), std::memory_order_release);
                }

                for (const auto& e : fired) {
                    progressed = true;
                    io_request* h = e.req;
                    if (linux_io_access::cancel_requested(h).load(std::memory_order_acquire)) {
                        complete_handle(*this, h, -ECANCELED, 0);
                        continue;
                    }
                    if (e.is_poll_add) {
                        complete_handle(*this, h, static_cast<int32_t>(e.events), 0);
                        continue;
                    }
                    int32_t res = 0;
                    uint32_t poll_mask = 0;
                    const op_status st = try_execute_socket_op(h, res, poll_mask);
                    if (st == op_status::done) {
                        complete_handle(*this, h, res, 0);
                    } else {
                        const short ev = wait_events_for_status(st, static_cast<short>(poll_mask));
                        std::lock_guard<std::mutex> lk(waiters_mtx);
                        waiters.push_back(poll_entry{linux_io_access::data(h).fd, ev, h, false});
                        waiter_count.store(static_cast<uint32_t>(waiters.size()), std::memory_order_release);
                    }
                }

                clear_wake_sent();
                drain_submissions();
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
                io_request* handles[128];
                size_t count = 0;
                while ((count = queue.try_dequeue_bulk(handles, 128)) > 0) {
                    pending_submissions.fetch_sub(static_cast<uint32_t>(count), std::memory_order_acq_rel);
                    for (size_t i = 0; i < count; ++i) {
                        if (linux_io_access::data(handles[i]).opcode == operations::close) {
                            const int fd = linux_io_access::data(handles[i]).fd;
                            const int rc = (fd >= 0) ? ::close(fd) : -EBADF;
                            complete_handle(*this, handles[i], (rc == 0) ? 0 : -errno, 0);
                        } else {
                            complete_handle(*this, handles[i], -ECANCELED, 0);
                        }
                    }
                }
                std::vector<poll_entry> leftover;
                {
                    std::lock_guard<std::mutex> lk(waiters_mtx);
                    leftover.swap(waiters);
                    waiter_count.store(0, std::memory_order_release);
                }
                for (const auto& e : leftover)
                    complete_handle(*this, e.req, -ECANCELED, 0);
            }

            void submit(io_request* handle, bool allow_spawn, bool is_resubmit) override {
                auto& req = linux_io_access::data(handle);
                if (!is_resubmit && req.opcode != operations::async_cancel)
                    linux_io_access::cancel_requested(handle).store(false, std::memory_order_relaxed);
                linux_io_access::mark_in_flight(handle);
                linux_io_access::owner_engine(handle).store(this, std::memory_order_release);
                on_io_op_started();

                if (is_blocking_file_op(req.opcode)) {
                    try {
                        file_pool_submit(*this, bpool, handle, blocking_lane::fast);
                    } catch (...) {
                        on_io_op_finished();
                        linux_io_access::clear_in_flight(handle);
                        throw;
                    }
                    notify_submission_coalesced(allow_spawn);
                    return;
                }

                pending_submissions.fetch_add(1, std::memory_order_release);
                try {
                    if (!queue.enqueue(handle))
                        throw std::bad_alloc();
                } catch (...) {
                    pending_submissions.fetch_sub(1, std::memory_order_acq_rel);
                    on_io_op_finished();
                    linux_io_access::clear_in_flight(handle);
                    throw;
                }
                notify_submission_coalesced(allow_spawn);
            }

            void cleanup_fd(int fd) noexcept override {
                if (fd < 0)
                    return;
                std::vector<io_request*> cancelled;
                {
                    std::lock_guard<std::mutex> lk(waiters_mtx);
                    for (size_t i = 0; i < waiters.size();) {
                        if (waiters[i].fd == fd) {
                            cancelled.push_back(waiters[i].req);
                            waiters[i] = waiters.back();
                            waiters.pop_back();
                        } else {
                            ++i;
                        }
                    }
                    waiter_count.store(static_cast<uint32_t>(waiters.size()), std::memory_order_release);
                }
                for (io_request* r : cancelled)
                    complete_handle(*this, r, -ECANCELED, 0);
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

    linux_io_backend* create_posix_poll_reactor(int wakeup_fd, int& out_err, const posix_poll_options& opts) {
        auto* st = new posix_poll_reactor_state(opts);
        st->wakeup_eventfd = wakeup_fd;
        out_err = 0;
        return st;
    }
}

#endif /* !_WIN32 */
