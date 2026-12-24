// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INTERRUPT
#define FAST_TASK_INTERRUPT
#include <fast_task/interrupt.hpp>
#include <fast_task/shared.hpp>
//Virtualized signals for windows and proxy for posix signals
//  implements only timer signals
namespace fast_task::interrupt {
    struct FT_API_LOCAL timeval {
        long tv_sec;
        long tv_usec;
    };

    struct FT_API_LOCAL itimerval {
        struct timeval it_interval;
        struct timeval it_value;
    };

    bool FT_API_LOCAL timer_callback(void (*interrupter)());
    bool FT_API_LOCAL setitimer(const struct itimerval* new_value, struct itimerval* old_value);
    void FT_API_LOCAL stop_timer();
    void FT_API_LOCAL uninstall_timer_handle_local();
}

namespace fast_task::detail {
#ifdef FT_ENABLE_PREEMPTIVE_SCHEDULER
    inline void ir_lock() {
        interrupt_unsafe_region::lock();
    }

    inline void ir_unlock() {
        interrupt_unsafe_region::unlock();
    }

    using internal_interrupt_unsafe_region = interrupt_unsafe_region;
#else
    inline void ir_lock() noexcept {}

    inline void ir_unlock() noexcept {}

    struct FT_API_LOCAL internal_interrupt_unsafe_region {
        internal_interrupt_unsafe_region() noexcept {}
        ~internal_interrupt_unsafe_region() noexcept {}
        internal_interrupt_unsafe_region(const internal_interrupt_unsafe_region&) = delete;
        internal_interrupt_unsafe_region& operator=(const internal_interrupt_unsafe_region&) = delete;
        internal_interrupt_unsafe_region(internal_interrupt_unsafe_region&&) = delete;
        internal_interrupt_unsafe_region& operator=(internal_interrupt_unsafe_region&&) = delete;
    };
#endif
}

#endif
