// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_TASKS_IO_IO_PARK_LIST
#define SRC_TASKS_IO_IO_PARK_LIST

#include <atomic>
#include <cstdint>

#include <fast_task/native/spin_lock.hpp>
#include <fast_task/shared.hpp>

namespace fast_task {
    struct FT_API_LOCAL io_park_waiter {
        io_park_waiter* prev = nullptr;
        io_park_waiter* next = nullptr;
        std::atomic<bool> wake_sent{false};
        std::atomic<uint32_t> active_wakers{0};
        bool linked = false;
        int wakeup_fd = -1;
    };

    struct FT_API_LOCAL io_park_list {
        fast_task::native::spin_lock lock;
        io_park_waiter* head = nullptr;
        std::atomic<uint32_t> count{0};

        bool has_waiters() const noexcept {
            return count.load(std::memory_order_acquire) != 0;
        }

        void push(io_park_waiter* w) noexcept;
        void remove(io_park_waiter* w) noexcept;
        bool wake_one() noexcept;
        void wake_all() noexcept;
    };
}

#endif /* SRC_TASKS_IO_IO_PARK_LIST */
