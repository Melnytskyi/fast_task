// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <tasks/io/io_platform.hpp>

#if FT_HAS_KQUEUE

#include <algorithm>
#include <cerrno>
#include <mutex>
#include <poll.h>
#include <sys/event.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

#include <tasks/io/linux/linux_state.hpp>
#include <tasks/util/log.hpp>

namespace fast_task::io::detail {
    namespace {
        constexpr uintptr_t KQ_WAKEUP_IDENT = 1;

        bool is_blocking_file_op(operations op) noexcept {
            return op == operations::read || op == operations::write || op == operations::fsync;
        }

        struct kq_waiter {
            int fd = -1;
            int16_t filter = 0;
            io_request* req = nullptr;
            bool is_poll_add = false;
        };

        struct kqueue_reactor_state final : linux_io_backend {
            int kq = -1;
            file_pool_state& bpool;
            std::mutex waiters_mtx;
            std::unordered_map<uintptr_t, kq_waiter> by_req;
            uint16_t max_events_per_wait = 64;
            bool use_evfilt_user = false;
            std::atomic<uint32_t> pending_count{0};

            explicit kqueue_reactor_state(const kqueue_options& opts)
                : bpool(get_global_blocking_pool()),
                  max_events_per_wait(std::clamp<uint16_t>(opts.max_events_per_wait, 8, 512)) {
                bpool.configure(opts.fast_lane, opts.slow_lane);
            }

            ~kqueue_reactor_state() override {
                shutdown_drain();
                if (kq >= 0) {
                    ::close(kq);
                    kq = -1;
                }
            }

            int pollable_fd() const noexcept override {
                return kq;
            }

            bool has_ready_work() noexcept override {
                return pending_submissions.load(std::memory_order_acquire) != 0 ||
                       bpool.ready_completions.load(std::memory_order_acquire) != 0;
            }

            void wake() noexcept override {
    #ifdef EVFILT_USER
                if (use_evfilt_user && kq >= 0) {
                    struct kevent ev{};
                    EV_SET(&ev, KQ_WAKEUP_IDENT, EVFILT_USER, 0, NOTE_TRIGGER, 0, nullptr);
                    (void)::kevent(kq, &ev, 1, nullptr, 0, nullptr);
                    return;
                }
    #endif
                wake_eventfd(wakeup_write_fd >= 0 ? wakeup_write_fd : wakeup_eventfd);
            }

            static void complete_handle(linux_io_backend&, io_request* h, int32_t res, uint32_t flags) noexcept {
                complete_io_handle</*FinishGlobalOp=*/true>(h, res, flags);
            }

            bool arm_waiter(int fd, int16_t filter, io_request* req, bool is_poll_add) noexcept {
                if (kq < 0 || fd < 0)
                    return false;
                struct kevent ev{};
                EV_SET(&ev, static_cast<uintptr_t>(fd), filter, EV_ADD | EV_ONESHOT, 0, 0, req);
                {
                    std::lock_guard<std::mutex> lk(waiters_mtx);
                    by_req[reinterpret_cast<uintptr_t>(req)] = kq_waiter{fd, filter, req, is_poll_add};
                    pending_count.store(static_cast<uint32_t>(by_req.size()), std::memory_order_release);
                }
                if (::kevent(kq, &ev, 1, nullptr, 0, nullptr) < 0) {
                    const int saved_err = errno;
                    std::lock_guard<std::mutex> lk(waiters_mtx);
                    by_req.erase(reinterpret_cast<uintptr_t>(req));
                    pending_count.store(static_cast<uint32_t>(by_req.size()), std::memory_order_release);
                    errno = saved_err;
                    return false;
                }
                return true;
            }

            bool disarm_and_complete(io_request* target) noexcept {
                kq_waiter w{};
                bool found = false;
                {
                    std::lock_guard<std::mutex> lk(waiters_mtx);
                    auto it = by_req.find(reinterpret_cast<uintptr_t>(target));
                    if (it != by_req.end() &&
                        linux_io_access::cancel_requested(it->second.req).load(std::memory_order_acquire)) {
                        w = it->second;
                        by_req.erase(it);
                        pending_count.store(static_cast<uint32_t>(by_req.size()), std::memory_order_release);
                        found = true;
                    }
                }
                if (found) {
                    if (kq >= 0 && w.fd >= 0) {
                        struct kevent ev{};
                        EV_SET(&ev, static_cast<uintptr_t>(w.fd), w.filter, EV_DELETE, 0, 0, nullptr);
                        (void)::kevent(kq, &ev, 1, nullptr, 0, nullptr);
                    }
                    complete_handle(*this, target, -ECANCELED, 0);
                }
                return found;
            }

            void process_cancel(io_request* cancel_req) noexcept {
                auto& req = linux_io_access::data(cancel_req);
                auto* target = static_cast<io_request*>(req.cancel_target);
                int32_t res = -ENOENT;
                // Never dereference target before locating it in an active queue/slot,
                // so fire-and-forget cancels (e.g. timeouts) cannot UAF completed ops.
                if (target) {
                    if (file_pool_try_cancel(bpool, target)) {
                        complete_handle(*this, target, -ECANCELED, 0);
                        res = 0;
                    } else if (disarm_and_complete(target)) {
                        res = 0;
                    }
                }
                complete_handle(*this, cancel_req, res, 0);
            }

            void dispatch_op(io_request* h) noexcept {
                auto& req = linux_io_access::data(h);
                if (req.opcode == operations::async_cancel) {
                    process_cancel(h);
                    return;
                }
                if (req.opcode == operations::nop) {
                    complete_handle(*this, h, 0, 0);
                    return;
                }
                if (req.opcode == operations::close) {
                    cleanup_fd(req.fd);
                    const int rc = (req.fd >= 0) ? ::close(req.fd) : -EBADF;
                    complete_handle(*this, h, (rc == 0) ? 0 : (req.fd < 0 ? rc : -errno), 0);
                    return;
                }
                if (linux_io_access::cancel_requested(h).load(std::memory_order_acquire)) {
                    complete_handle(*this, h, -ECANCELED, 0);
                    return;
                }
                if (req.opcode == operations::poll_add) {
                    const int16_t filt = (req.mask & POLLOUT) ? EVFILT_WRITE : EVFILT_READ;
                    if (!arm_waiter(req.fd, filt, h, true))
                        complete_handle(*this, h, -errno, 0);
                    return;
                }
                int32_t res = 0;
                uint32_t poll_mask = 0;
                const op_status st = try_execute_socket_op(h, res, poll_mask);
                if (st == op_status::done) {
                    complete_handle(*this, h, res, 0);
                    return;
                }
                const int16_t filt = (st == op_status::wait_write) ? EVFILT_WRITE : EVFILT_READ;
                if (!arm_waiter(req.fd, filt, h, false))
                    complete_handle(*this, h, -errno, 0);
            }

            void drain_submissions() noexcept {
                io_request* handles[128];
                size_t count = 0;
                while ((count = queue.try_dequeue_bulk(handles, 128)) > 0) {
                    pending_submissions.fetch_sub(static_cast<uint32_t>(count), std::memory_order_acq_rel);
                    for (size_t i = 0; i < count; ++i)
                        dispatch_op(handles[i]);
                }
            }

            bool poll_impl(int timeout_ms, bool allow_when_stopped) {
                if (kq < 0 || (!allow_when_stopped && reactor_context().stopped.load(std::memory_order_acquire)))
                    return false;
                bool progressed = false;
                clear_wake_sent();
                drain_submissions();
                while (file_pool_drain_completions(*this, bpool, &complete_handle))
                    progressed = true;

                struct kevent stack_ev[64];
                std::vector<struct kevent> heap_ev;
                struct kevent* events = stack_ev;
                int cap = static_cast<int>(std::min<uint16_t>(max_events_per_wait, 64));
                if (max_events_per_wait > 64) {
                    heap_ev.resize(max_events_per_wait);
                    events = heap_ev.data();
                    cap = static_cast<int>(heap_ev.size());
                }

                struct timespec ts{};
                struct timespec* ts_ptr = nullptr;
                const int wait_ms = (progressed || pending_submissions.load(std::memory_order_acquire) != 0) ? 0 : timeout_ms;
                if (wait_ms >= 0) {
                    ts.tv_sec = wait_ms / 1000;
                    ts.tv_nsec = static_cast<long>(wait_ms % 1000) * 1000000L;
                    ts_ptr = &ts;
                }

                const int n = ::kevent(kq, nullptr, 0, events, cap, ts_ptr);
                if (n > 0) {
                    for (int i = 0; i < n; ++i) {
                        const auto& ev = events[i];
    #ifdef EVFILT_USER
                        if (ev.filter == EVFILT_USER && ev.ident == KQ_WAKEUP_IDENT)
                            continue;
    #endif
                        if (!use_evfilt_user && wakeup_eventfd >= 0 && static_cast<int>(ev.ident) == wakeup_eventfd) {
                            drain_eventfd(wakeup_eventfd);
                            continue;
                        }
                        auto* h = static_cast<io_request*>(ev.udata);
                        if (!h)
                            continue;
                        kq_waiter w{};
                        bool found = false;
                        {
                            std::lock_guard<std::mutex> lk(waiters_mtx);
                            auto it = by_req.find(reinterpret_cast<uintptr_t>(h));
                            if (it != by_req.end()) {
                                w = it->second;
                                by_req.erase(it);
                                pending_count.store(static_cast<uint32_t>(by_req.size()), std::memory_order_release);
                                found = true;
                            }
                        }
                        if (!found)
                            continue;
                        progressed = true;
                        if (linux_io_access::cancel_requested(h).load(std::memory_order_acquire)) {
                            complete_handle(*this, h, -ECANCELED, 0);
                            continue;
                        }
                        if (w.is_poll_add) {
                            int32_t mask = (ev.filter == EVFILT_WRITE) ? POLLOUT : POLLIN;
                            if (ev.flags & EV_EOF)
                                mask |= POLLHUP;
                            if (ev.flags & EV_ERROR)
                                mask |= POLLERR;
                            complete_handle(*this, h, mask, 0);
                            continue;
                        }
                        int32_t res = 0;
                        uint32_t poll_mask = 0;
                        const op_status st = try_execute_socket_op(h, res, poll_mask);
                        if (st == op_status::done) {
                            complete_handle(*this, h, res, 0);
                        } else {
                            const int16_t filt = (st == op_status::wait_write) ? EVFILT_WRITE : EVFILT_READ;
                            if (!arm_waiter(linux_io_access::data(h).fd, filt, h, false))
                                complete_handle(*this, h, -errno, 0);
                        }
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
                std::vector<io_request*> leftover;
                {
                    std::lock_guard<std::mutex> lk(waiters_mtx);
                    leftover.reserve(by_req.size());
                    for (auto& [k, w] : by_req)
                        leftover.push_back(w.req);
                    by_req.clear();
                    pending_count.store(0, std::memory_order_release);
                }
                for (io_request* h : leftover)
                    complete_handle(*this, h, -ECANCELED, 0);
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
                    for (auto it = by_req.begin(); it != by_req.end();) {
                        if (it->second.fd == fd) {
                            cancelled.push_back(it->second.req);
                            it = by_req.erase(it);
                        } else {
                            ++it;
                        }
                    }
                    pending_count.store(static_cast<uint32_t>(by_req.size()), std::memory_order_release);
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

    linux_io_backend* create_kqueue_reactor(int wakeup_fd, int& out_err, const kqueue_options& opts) {
        const int kq = ::kqueue();
        if (kq < 0) {
            out_err = errno;
            return nullptr;
        }
        auto* st = new kqueue_reactor_state(opts);
        st->kq = kq;
    #ifdef EVFILT_USER
        struct kevent ev{};
        EV_SET(&ev, KQ_WAKEUP_IDENT, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, nullptr);
        if (::kevent(kq, &ev, 1, nullptr, 0, nullptr) == 0) {
            st->use_evfilt_user = true;
            if (wakeup_fd >= 0)
                ::close(wakeup_fd);
            out_err = 0;
            return st;
        }
    #endif
        int wfd_write = -1;
        int wfd_read = wakeup_fd;
        if (wfd_read < 0)
            wfd_read = create_wakeup_fd(wfd_write);
        if (wfd_read < 0) {
            out_err = errno ? errno : EMFILE;
            delete st;
            return nullptr;
        }
        st->wakeup_eventfd = wfd_read;
        st->wakeup_write_fd = (wfd_write != wfd_read) ? wfd_write : -1;
        struct kevent pev{};
        EV_SET(&pev, static_cast<uintptr_t>(wfd_read), EVFILT_READ, EV_ADD, 0, 0, nullptr);
        if (::kevent(kq, &pev, 1, nullptr, 0, nullptr) < 0) {
            out_err = errno;
            delete st;
            return nullptr;
        }
        out_err = 0;
        return st;
    }
}

#endif /* FT_HAS_KQUEUE */
