// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <fast_task/native/spin_lock.hpp>
#include <tasks/util/cpu_relax.hpp>
#include <tasks/util/interrupt.hpp>
#include <thread>

namespace fast_task::native {
    void spin_lock::lock() noexcept {
        fast_task::detail::ir_lock();
        if (!flag.test(std::memory_order_relaxed) &&
            !flag.test_and_set(std::memory_order_acquire))
            return;
        unsigned spins = 1;
        do {
            if (spins <= 64) {
                for (unsigned i = 0; i < spins; ++i)
                    fast_task::cpu_relax();
                spins <<= 1;
            } else {
                std::this_thread::yield();
            }
        } while (flag.test(std::memory_order_relaxed) || flag.test_and_set(std::memory_order_acquire));
    }

    bool spin_lock::try_lock() noexcept {
        if (flag.test(std::memory_order_relaxed))
            return false;
        fast_task::detail::ir_lock();
        if (flag.test_and_set(std::memory_order_acquire)) {
            fast_task::detail::ir_unlock();
            return false;
        }
        return true;
    }

    void spin_lock::unlock() noexcept {
        flag.clear(std::memory_order_release);
        fast_task::detail::ir_unlock();
    }

    bool spin_lock::is_locked() const noexcept {
        return flag.test(std::memory_order_relaxed);
    }
}
