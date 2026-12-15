// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include <algorithm>
#include <cerrno>
#include <sys/stat.h>
#include <sys/uio.h>
#include <system_error>
#include <unistd.h>

#include <tasks/io/linux/linux_state.hpp>

namespace fast_task::io::detail {
    namespace {
        void file_pool_worker_loop(linux_io_backend& base, file_pool_state& fp) {
            for (;;) {
                io_request* h = nullptr;
                {
                    std::unique_lock<std::mutex> lk(fp.mtx);
                    fp.cv.wait(lk, [&] {
                        return fp.stop || !fp.queue.empty();
                    });
                    if (fp.stop && fp.queue.empty())
                        return;
                    h = fp.queue.front();
                    fp.queue.pop_front();
                }

                int32_t res = 0;
                const auto& req = linux_io_access::data(h);
                if (linux_io_access::cancel_requested(h).load(std::memory_order_acquire) ||
                    !base.is_fd_epoch_current(req.fd, linux_io_access::fd_epoch(h))) {
                    res = -ECANCELED;
                } else {
                    const int fd = req.fd;
                    const uint64_t off = req.offset;
                    const uint32_t len = req.b.len;
                    if (req.opcode == operations::read) {
                        void* buf = const_cast<void*>(req.b.buf);
                        ssize_t n;
                        do {
                            n = (off == UINT64_MAX)
                                    ? ::read(fd, buf, len)
                                    : ::pread(fd, buf, len, static_cast<off_t>(off));
                        } while (n < 0 && errno == EINTR);
                        res = (n >= 0) ? static_cast<int32_t>(n) : -errno;
                    } else {
                        const void* buf = req.b.buf;
                        ssize_t n;
                        if (off == UINT64_MAX) {
                            struct iovec iov{const_cast<void*>(buf), len};
                            do {
                                n = ::pwritev2(fd, &iov, 1, -1, RWF_APPEND);
                            } while (n < 0 && errno == EINTR);
                            if (n < 0 && (errno == ENOTSUP || errno == EOPNOTSUPP || errno == ENOSYS || errno == EINVAL)) {
                                res = fallback_append_write(base, fd, buf, len);
                            } else {
                                res = (n >= 0) ? static_cast<int32_t>(n) : -errno;
                            }
                        } else {
                            do {
                                n = ::pwrite(fd, buf, len, static_cast<off_t>(off));
                            } while (n < 0 && errno == EINTR);
                            res = (n >= 0) ? static_cast<int32_t>(n) : -errno;
                        }
                    }
                }

                {
                    std::lock_guard<std::mutex> clk(fp.comp_mtx);
                    fp.completions.push_back({h, res});
                    fp.ready_completions.fetch_add(1, std::memory_order_release);
                }
                wake_eventfd(base.wakeup_eventfd);
                if (!reactor_context().stopped.load(std::memory_order_acquire))
                    fast_task::util::driver_notify_io_submission();
            }
        }
    }

    void file_pool_submit(linux_io_backend& base, file_pool_state& fp, io_request* handle) {
        {
            std::unique_lock<std::mutex> lk(fp.mtx);
            while (fp.starting)
                fp.cv.wait(lk);
            if (fp.stop)
                throw std::system_error(ECANCELED, std::generic_category(), "file IO pool stopped");
            if (!fp.started) {
                const unsigned nthreads = std::clamp(
                    static_cast<unsigned>(fast_task::native::thread::hardware_concurrency()),
                    2u,
                    4u
                );
                fp.starting = true;
                try {
                    fp.threads.reserve(nthreads);
                    for (unsigned i = 0; i < nthreads; ++i) {
                        fp.threads.emplace_back([&base, &fp]() {
                            file_pool_worker_loop(base, fp);
                        });
                    }
                    fp.started = true;
                    fp.starting = false;
                    fp.cv.notify_all();
                } catch (...) {
                    fp.stop = true;
                    std::vector<fast_task::native::thread> started_threads;
                    started_threads.swap(fp.threads);
                    fp.started = false;
                    lk.unlock();
                    fp.cv.notify_all();
                    for (auto& t : started_threads) {
                        if (t.joinable())
                            t.join();
                    }
                    lk.lock();
                    fp.stop = false;
                    fp.starting = false;
                    fp.cv.notify_all();
                    throw;
                }
            }
            fp.queue.push_back(handle);
        }
        fp.cv.notify_one();
    }

    bool file_pool_try_cancel(file_pool_state& fp, io_request* target) noexcept {
        std::lock_guard<std::mutex> lk(fp.mtx);
        for (auto it = fp.queue.begin(); it != fp.queue.end(); ++it) {
            if (*it == target) {
                fp.queue.erase(it);
                return true;
            }
        }
        return false;
    }

    void file_pool_cancel_fd(file_pool_state& fp, int fd, std::vector<io_request*>& out) noexcept {
        if (fd < 0)
            return;
        std::lock_guard<std::mutex> lk(fp.mtx);
        for (auto it = fp.queue.begin(); it != fp.queue.end();) {
            io_request* req = *it;
            if (req && linux_io_access::data(req).fd == fd) {
                try {
                    out.push_back(req);
                    it = fp.queue.erase(it);
                } catch (...) {
                    linux_io_access::cancel_requested(req).store(true, std::memory_order_release);
                    ++it;
                }
            } else {
                ++it;
            }
        }
    }

    bool file_pool_drain_completions(file_pool_state& fp, void (*complete_fn)(io_request*, int32_t, uint32_t) noexcept) noexcept {
        std::vector<completed_file_op> batch;
        {
            std::lock_guard<std::mutex> lk(fp.comp_mtx);
            if (fp.completions.empty())
                return false;
            batch.swap(fp.completions);
            fp.ready_completions.store(0, std::memory_order_release);
        }
        for (const auto& item : batch)
            complete_fn(item.handle, item.res, 0);
        return true;
    }

    void file_pool_shutdown(file_pool_state& fp, void (*complete_fn)(io_request*, int32_t, uint32_t) noexcept) noexcept {
        {
            std::lock_guard<std::mutex> lk(fp.mtx);
            fp.stop = true;
        }
        fp.cv.notify_all();
        for (auto& t : fp.threads) {
            if (t.joinable())
                t.join();
        }
        fp.threads.clear();

        if (complete_fn) {
            std::deque<io_request*> pending;
            {
                std::lock_guard<std::mutex> lk(fp.mtx);
                pending.swap(fp.queue);
            }
            for (io_request* h : pending)
                complete_fn(h, -ECANCELED, 0);

            std::vector<completed_file_op> leftover;
            {
                std::lock_guard<std::mutex> lk(fp.comp_mtx);
                leftover.swap(fp.completions);
                fp.ready_completions.store(0, std::memory_order_release);
            }
            for (const auto& item : leftover)
                complete_fn(item.handle, item.res, 0);
        } else {
            fp.completions.clear();
            fp.queue.clear();
            fp.ready_completions.store(0, std::memory_order_release);
        }
    }
}

#endif /* !_WIN32 */
