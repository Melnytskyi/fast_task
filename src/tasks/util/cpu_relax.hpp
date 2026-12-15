// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_UTIL_CPU_RELAX
#define FAST_TASK_UTIL_CPU_RELAX

#include <atomic>
#include <thread>
#if defined(_MSC_VER)
    #include <intrin.h>
#endif

namespace fast_task {
    inline void cpu_relax() noexcept {
#if defined(__x86_64__) || defined(__i386__)
        __builtin_ia32_pause();
#elif defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
        _mm_pause();
#elif defined(__aarch64__) || defined(__arm__)
        asm volatile("yield" ::: "memory");
#elif defined(_MSC_VER) && defined(_M_ARM64)
        __yield();
#else
        std::atomic_signal_fence(std::memory_order_seq_cst);
#endif
    }

    inline void spin_backoff(unsigned& spins) noexcept {
        if (++spins < 64)
            cpu_relax();
        else
            std::this_thread::yield();
    }
}

#endif /* FAST_TASK_UTIL_CPU_RELAX */
