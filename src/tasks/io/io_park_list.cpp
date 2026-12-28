// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <cstddef>
#include <thread>

#include <fast_task/shared/primitives.hpp>
#include <tasks/io/io_park_list.hpp>
#include <tasks/io/io_reactor.hpp>

namespace fast_task {
    void io_park_list::push(io_park_waiter* w) noexcept {
        if (!w)
            return;
        fast_task::lock_guard lk(lock);
        if (w->linked)
            return;
        w->prev = nullptr;
        w->next = head;
        if (head)
            head->prev = w;
        head = w;
        w->linked = true;
        w->wake_sent.store(false, std::memory_order_release);
        count.fetch_add(1, std::memory_order_release);
    }

    void io_park_list::remove(io_park_waiter* w) noexcept {
        if (!w)
            return;
        {
            fast_task::lock_guard lk(lock);
            if (!w->linked)
                return;
            if (w->prev)
                w->prev->next = w->next;
            else
                head = w->next;
            if (w->next)
                w->next->prev = w->prev;
            w->prev = nullptr;
            w->next = nullptr;
            w->linked = false;
            count.fetch_sub(1, std::memory_order_release);
        }
        // Wait for any waker that snapshotted w->wakeup_fd outside lock to finish wake_fd() (B-08).
        while (w->active_wakers.load(std::memory_order_acquire) != 0)
            std::this_thread::yield();
    }

    bool io_park_list::wake_one() noexcept {
        if (!has_waiters())
            return false;
        io_park_waiter* target = nullptr;
        int fd = -1;
        {
            fast_task::lock_guard lk(lock);
            for (io_park_waiter* w = head; w; w = w->next) {
                if (!w->wake_sent.exchange(true, std::memory_order_acq_rel) && w->wakeup_fd >= 0) {
                    w->active_wakers.fetch_add(1, std::memory_order_acq_rel);
                    target = w;
                    fd = w->wakeup_fd;
                    break;
                }
            }
        }
        if (!target)
            return false;
        io::io_reactor::wake_fd(fd);
        target->active_wakers.fetch_sub(1, std::memory_order_release);
        return true;
    }

    void io_park_list::wake_all() noexcept {
        if (!has_waiters())
            return;
        struct wake_entry {
            io_park_waiter* waiter;
            int fd;
        };
        for (;;) {
            wake_entry batch[64];
            size_t n = 0;
            {
                fast_task::lock_guard lk(lock);
                for (io_park_waiter* w = head; w && n < 64; w = w->next) {
                    if (!w->wake_sent.exchange(true, std::memory_order_acq_rel) && w->wakeup_fd >= 0) {
                        w->active_wakers.fetch_add(1, std::memory_order_acq_rel);
                        batch[n++] = {w, w->wakeup_fd};
                    }
                }
            }
            for (size_t i = 0; i < n; ++i) {
                io::io_reactor::wake_fd(batch[i].fd);
                batch[i].waiter->active_wakers.fetch_sub(1, std::memory_order_release);
            }
            if (n < 64)
                break;
        }
    }
}
