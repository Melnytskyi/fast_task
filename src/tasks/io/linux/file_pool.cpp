// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include <algorithm>
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

#include <fast_task/io_error.hpp>

#include <tasks/io/io_reactor_ops.hpp>
#include <tasks/io/linux/linux_state.hpp>

namespace fast_task::io::detail {
    namespace {
        void destroy_global_blocking_pool(void* raw) noexcept {
            auto* fp = static_cast<file_pool_state*>(raw);
            if (!fp)
                return;
            if (auto* b = fp->bound_backend.exchange(nullptr, std::memory_order_acq_rel))
                file_pool_shutdown(*b, *fp, nullptr);
            delete fp;
        }

        unsigned default_threads_for_lane(blocking_lane lane, uint16_t configured) noexcept {
            if (configured > 0)
                return static_cast<unsigned>(configured);
            const unsigned hw = static_cast<unsigned>(fast_task::native::thread::hardware_concurrency());
            return (lane == blocking_lane::fast)
                       ? std::clamp(hw, 2u, 4u)
                       : std::clamp(hw, 2u, 8u);
        }

        void lane_worker_loop(linux_io_backend& base, file_pool_state& fp, blocking_lane lane_id) noexcept {
            auto& lane = fp.lanes[static_cast<size_t>(lane_id)];
            for (;;) {
                io_request* h = nullptr;
                {
                    std::unique_lock<std::mutex> lk(lane.mtx);
                    lane.cv.wait(lk, [&] {
                        return lane.stop || lane.submit_head != nullptr;
                    });
                    if (lane.stop && !lane.submit_head)
                        return;
                    h = lane.submit_head;
                    auto& fc = linux_io_access::data(h).file_comp;
                    lane.submit_head = fc.next;
                    if (!lane.submit_head)
                        lane.submit_tail = nullptr;
                    if (lane.queued_count > 0)
                        --lane.queued_count;
                    fc.next = nullptr;
                }

                const int32_t res = (lane_id == blocking_lane::slow && fp.exec_slow_op)
                                        ? fp.exec_slow_op(base, h)
                                        : file_pool_execute_inline(base, h);
                auto& req = linux_io_access::data(h);
                req.file_comp.next = nullptr;
                req.file_comp.res = res;

                bool need_wake = false;
                {
                    std::lock_guard<std::mutex> clk(fp.comp_mtx);
                    if (fp.comp_tail)
                        linux_io_access::data(fp.comp_tail).file_comp.next = h;
                    else
                        fp.comp_head = h;
                    fp.comp_tail = h;
                    need_wake = (fp.ready_completions.fetch_add(1, std::memory_order_acq_rel) == 0);
                }
                if (need_wake) {
                    wake_eventfd(base.wakeup_write_fd >= 0 ? base.wakeup_write_fd : base.wakeup_eventfd);
                    if (!reactor_context().stopped.load(std::memory_order_acquire))
                        fast_task::util::driver_notify_io_submission();
                }
            }
        }

        bool try_cancel_in_lane(blocking_pool_lane& lane, io_request* target) noexcept {
            std::lock_guard<std::mutex> lk(lane.mtx);
            io_request* prev = nullptr;
            io_request* cur = lane.submit_head;
            while (cur) {
                io_request* next = linux_io_access::data(cur).file_comp.next;
                if (cur == target &&
                    linux_io_access::cancel_requested(cur).load(std::memory_order_acquire)) {
                    if (prev)
                        linux_io_access::data(prev).file_comp.next = next;
                    else
                        lane.submit_head = next;
                    if (cur == lane.submit_tail)
                        lane.submit_tail = prev;
                    if (lane.queued_count > 0)
                        --lane.queued_count;
                    linux_io_access::data(cur).file_comp.next = nullptr;
                    return true;
                }
                prev = cur;
                cur = next;
            }
            return false;
        }

        void cancel_fd_in_lane(blocking_pool_lane& lane, int fd, io_request*& out_head, io_request*& out_tail) noexcept {
            std::lock_guard<std::mutex> lk(lane.mtx);
            io_request* prev = nullptr;
            io_request* cur = lane.submit_head;
            while (cur) {
                auto& d = linux_io_access::data(cur);
                io_request* next = d.file_comp.next;
                if (d.fd == fd) {
                    if (prev)
                        linux_io_access::data(prev).file_comp.next = next;
                    else
                        lane.submit_head = next;
                    if (cur == lane.submit_tail)
                        lane.submit_tail = prev;
                    if (lane.queued_count > 0)
                        --lane.queued_count;
                    d.file_comp.next = nullptr;
                    if (out_tail)
                        linux_io_access::data(out_tail).file_comp.next = cur;
                    else
                        out_head = cur;
                    out_tail = cur;
                } else {
                    prev = cur;
                }
                cur = next;
            }
        }
    }

    file_pool_state& get_global_blocking_pool() {
        auto& ctx = reactor_context();
        if (void* existing = ctx.blocking_pool.load(std::memory_order_acquire))
            return *static_cast<file_pool_state*>(existing);
        auto* created = new file_pool_state();
        void* expected = nullptr;
        if (!ctx.blocking_pool.compare_exchange_strong(expected, created, std::memory_order_acq_rel)) {
            delete created;
            return *static_cast<file_pool_state*>(expected);
        }
        ctx.destroy_blocking_pool = &destroy_global_blocking_pool;
        return *created;
    }

    int32_t file_pool_execute_inline(linux_io_backend& base, io_request* handle) noexcept {
        auto& req = linux_io_access::data(handle);
        if (linux_io_access::cancel_requested(handle).load(std::memory_order_acquire) ||
            !base.is_fd_epoch_current(req.fd, linux_io_access::fd_epoch(handle))) {
            return -ECANCELED;
        }
        const int fd = req.fd;
        const uint64_t off = req.offset;
        const uint32_t len = req.b.len;
        switch (req.opcode) {
        case operations::fsync: {
            int rc;
            do {
#if defined(__APPLE__)
                rc = req.flags ? ::fcntl(fd, F_FULLFSYNC) : ::fsync(fd);
#else
                rc = req.flags ? ::fdatasync(fd) : ::fsync(fd);
#endif
            } while (rc < 0 && errno == EINTR);
            return (rc == 0) ? 0 : -errno;
        }
        case operations::read: {
            void* buf = const_cast<void*>(req.b.buf);
            ssize_t n;
            do {
                n = (off == UINT64_MAX)
                        ? ::read(fd, buf, len)
                        : ::pread(fd, buf, len, static_cast<off_t>(off));
            } while (n < 0 && errno == EINTR);
            return (n >= 0) ? static_cast<int32_t>(n) : -errno;
        }
        case operations::write: {
            const void* buf = req.b.buf;
            if (off == UINT64_MAX) {
                ssize_t n = raw_pwrite_append(fd, buf, len);
                if (n < 0 && (-n == ENOTSUP || -n == EOPNOTSUPP || -n == ENOSYS || -n == EINVAL))
                    return fallback_append_write(fd, buf, len);
                return static_cast<int32_t>(n);
            }
            ssize_t n;
            do {
                n = ::pwrite(fd, buf, len, static_cast<off_t>(off));
            } while (n < 0 && errno == EINTR);
            return (n >= 0) ? static_cast<int32_t>(n) : -errno;
        }
        case operations::close: {
            if (fd < 0)
                return -EBADF;
            return (::close(fd) == 0) ? 0 : -errno;
        }
        case operations::nop:
            return 0;
        default:
            return -ENOTSUP;
        }
    }

    void file_pool_submit(linux_io_backend& base, file_pool_state& fp, io_request* handle, blocking_lane lane_id) {
        auto& lane = fp.lanes[static_cast<size_t>(lane_id)];
        fp.bound_backend.store(&base, std::memory_order_release);
        {
            std::unique_lock<std::mutex> lk(lane.mtx);
            while (lane.starting)
                lane.cv.wait(lk);
            if (lane.stop)
                throw io_exception(io_error::canceled, "blocking IO pool stopped");
            if (lane.max_queue > 0 && lane.queued_count >= lane.max_queue)
                throw io_exception(io_error::would_block, "blocking IO pool queue full");
            if (!lane.started) {
                const unsigned nthreads = default_threads_for_lane(lane_id, lane.max_threads);
                lane.starting = true;
                try {
                    lane.threads.reserve(nthreads);
                    for (unsigned i = 0; i < nthreads; ++i) {
                        lane.threads.emplace_back([&base, &fp, lane_id]() {
                            lane_worker_loop(base, fp, lane_id);
                        });
                    }
                    lane.started = true;
                    lane.starting = false;
                    lane.cv.notify_all();
                } catch (...) {
                    lane.stop = true;
                    std::vector<fast_task::native::thread> started_threads;
                    started_threads.swap(lane.threads);
                    lane.started = false;
                    lk.unlock();
                    lane.cv.notify_all();
                    for (auto& t : started_threads) {
                        if (t.joinable())
                            t.join();
                    }
                    lk.lock();
                    lane.stop = false;
                    lane.starting = false;
                    lane.cv.notify_all();
                    throw;
                }
            }
            linux_io_access::data(handle).file_comp.next = nullptr;
            if (lane.submit_tail)
                linux_io_access::data(lane.submit_tail).file_comp.next = handle;
            else
                lane.submit_head = handle;
            lane.submit_tail = handle;
            ++lane.queued_count;
        }
        lane.cv.notify_one();
    }

    bool file_pool_try_cancel(file_pool_state& fp, io_request* target) noexcept {
        return try_cancel_in_lane(fp.lanes[0], target) ||
               try_cancel_in_lane(fp.lanes[1], target);
    }

    io_request* file_pool_cancel_fd(file_pool_state& fp, int fd) noexcept {
        if (fd < 0)
            return nullptr;
        io_request* out_head = nullptr;
        io_request* out_tail = nullptr;
        cancel_fd_in_lane(fp.lanes[0], fd, out_head, out_tail);
        cancel_fd_in_lane(fp.lanes[1], fd, out_head, out_tail);
        return out_head;
    }

    bool file_pool_drain_completions(linux_io_backend& base, file_pool_state& fp, void (*complete_fn)(linux_io_backend&, io_request*, int32_t, uint32_t) noexcept) noexcept {
        io_request* head = nullptr;
        {
            std::lock_guard<std::mutex> lk(fp.comp_mtx);
            if (!fp.comp_head)
                return false;
            head = fp.comp_head;
            fp.comp_head = nullptr;
            fp.comp_tail = nullptr;
            fp.ready_completions.store(0, std::memory_order_release);
        }
        while (head) {
            auto& fc = linux_io_access::data(head).file_comp;
            io_request* next = fc.next;
            const int32_t res = fc.res;
            fc.next = nullptr;
            complete_fn(base, head, res, 0);
            head = next;
        }
        return true;
    }

    void file_pool_shutdown(linux_io_backend& base, file_pool_state& fp, void (*complete_fn)(linux_io_backend&, io_request*, int32_t, uint32_t) noexcept) noexcept {
        for (auto& lane : fp.lanes) {
            {
                std::lock_guard<std::mutex> lk(lane.mtx);
                lane.stop = true;
            }
            lane.cv.notify_all();
        }
        for (auto& lane : fp.lanes) {
            for (auto& t : lane.threads) {
                if (t.joinable())
                    t.join();
            }
            lane.threads.clear();
        }

        if (complete_fn) {
            for (auto& lane : fp.lanes) {
                io_request* pending = nullptr;
                {
                    std::lock_guard<std::mutex> lk(lane.mtx);
                    pending = lane.submit_head;
                    lane.submit_head = nullptr;
                    lane.submit_tail = nullptr;
                    lane.queued_count = 0;
                }
                while (pending) {
                    auto& fc = linux_io_access::data(pending).file_comp;
                    io_request* next = fc.next;
                    fc.next = nullptr;
                    complete_fn(base, pending, -ECANCELED, 0);
                    pending = next;
                }
            }

            io_request* leftover = nullptr;
            {
                std::lock_guard<std::mutex> lk(fp.comp_mtx);
                leftover = fp.comp_head;
                fp.comp_head = nullptr;
                fp.comp_tail = nullptr;
                fp.ready_completions.store(0, std::memory_order_release);
            }
            while (leftover) {
                auto& fc = linux_io_access::data(leftover).file_comp;
                io_request* next = fc.next;
                const int32_t res = fc.res;
                fc.next = nullptr;
                complete_fn(base, leftover, res, 0);
                leftover = next;
            }
        } else {
            for (auto& lane : fp.lanes) {
                lane.submit_head = nullptr;
                lane.submit_tail = nullptr;
                lane.queued_count = 0;
            }
            fp.comp_head = nullptr;
            fp.comp_tail = nullptr;
            fp.ready_completions.store(0, std::memory_order_release);
        }

        // Allow a fresh backend created later in tests to reuse the pool cleanly.
        for (auto& lane : fp.lanes) {
            std::lock_guard<std::mutex> lk(lane.mtx);
            lane.stop = false;
            lane.started = false;
            lane.starting = false;
        }
        linux_io_backend* expected = &base;
        if (fp.bound_backend.compare_exchange_strong(expected, nullptr, std::memory_order_acq_rel))
            fp.exec_slow_op = nullptr;
    }
}

#endif /* !_WIN32 */
