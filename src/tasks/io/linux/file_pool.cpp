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
        void file_pool_worker_loop(linux_io_backend& base, file_pool_state& fp) noexcept {
            for (;;) {
                io_request* h = nullptr;
                {
                    std::unique_lock<std::mutex> lk(fp.mtx);
                    fp.cv.wait(lk, [&] {
                        return fp.stop || fp.submit_head != nullptr;
                    });
                    if (fp.stop && !fp.submit_head)
                        return;
                    h = fp.submit_head;
                    auto& fc = linux_io_access::data(h).file_comp;
                    fp.submit_head = fc.next;
                    if (!fp.submit_head)
                        fp.submit_tail = nullptr;
                    fc.next = nullptr;
                }

                int32_t res = 0;
                auto& req = linux_io_access::data(h);
                if (linux_io_access::cancel_requested(h).load(std::memory_order_acquire) ||
                    !base.is_fd_epoch_current(req.fd, linux_io_access::fd_epoch(h))) {
                    res = -ECANCELED;
                } else {
                    const int fd = req.fd;
                    const uint64_t off = req.offset;
                    const uint32_t len = req.b.len;
                    if (req.opcode == operations::fsync) {
                        int rc;
                        do {
                            rc = req.flags ? ::fdatasync(fd) : ::fsync(fd);
                        } while (rc < 0 && errno == EINTR);
                        res = (rc == 0) ? 0 : -errno;
                    } else if (req.opcode == operations::read) {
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

                req.file_comp.next = nullptr;
                req.file_comp.res = res;
                {
                    std::lock_guard<std::mutex> clk(fp.comp_mtx);
                    if (fp.comp_tail)
                        linux_io_access::data(fp.comp_tail).file_comp.next = h;
                    else
                        fp.comp_head = h;
                    fp.comp_tail = h;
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
            linux_io_access::data(handle).file_comp.next = nullptr;
            if (fp.submit_tail)
                linux_io_access::data(fp.submit_tail).file_comp.next = handle;
            else
                fp.submit_head = handle;
            fp.submit_tail = handle;
        }
        fp.cv.notify_one();
    }

    bool file_pool_try_cancel(file_pool_state& fp, io_request* target) noexcept {
        std::lock_guard<std::mutex> lk(fp.mtx);
        io_request* prev = nullptr;
        io_request* cur = fp.submit_head;
        while (cur) {
            io_request* next = linux_io_access::data(cur).file_comp.next;
            if (cur == target) {
                if (prev)
                    linux_io_access::data(prev).file_comp.next = next;
                else
                    fp.submit_head = next;
                if (cur == fp.submit_tail)
                    fp.submit_tail = prev;
                linux_io_access::data(cur).file_comp.next = nullptr;
                return true;
            }
            prev = cur;
            cur = next;
        }
        return false;
    }

    io_request* file_pool_cancel_fd(file_pool_state& fp, int fd) noexcept {
        if (fd < 0)
            return nullptr;
        io_request* out_head = nullptr;
        io_request* out_tail = nullptr;
        std::lock_guard<std::mutex> lk(fp.mtx);
        io_request* prev = nullptr;
        io_request* cur = fp.submit_head;
        while (cur) {
            auto& d = linux_io_access::data(cur);
            io_request* next = d.file_comp.next;
            if (d.fd == fd) {
                if (prev)
                    linux_io_access::data(prev).file_comp.next = next;
                else
                    fp.submit_head = next;
                if (cur == fp.submit_tail)
                    fp.submit_tail = prev;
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
            io_request* pending = nullptr;
            {
                std::lock_guard<std::mutex> lk(fp.mtx);
                pending = fp.submit_head;
                fp.submit_head = nullptr;
                fp.submit_tail = nullptr;
            }
            while (pending) {
                auto& fc = linux_io_access::data(pending).file_comp;
                io_request* next = fc.next;
                fc.next = nullptr;
                complete_fn(base, pending, -ECANCELED, 0);
                pending = next;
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
            fp.comp_head = nullptr;
            fp.comp_tail = nullptr;
            fp.submit_head = nullptr;
            fp.submit_tail = nullptr;
            fp.ready_completions.store(0, std::memory_order_release);
        }
    }
}

#endif /* !_WIN32 */
