// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_UTIL_OS_FUTEX
#define FAST_TASK_UTIL_OS_FUTEX

#include <atomic>
#include <cstdint>

#include <fast_task/clock.hpp>
#include <fast_task/shared.hpp>

namespace fast_task {
    void FT_API_LOCAL native_futex_wait(std::atomic_uint32_t* address, uint32_t expected_value) noexcept;
    bool FT_API_LOCAL native_futex_wait_until(std::atomic<uint32_t>* address, uint32_t expected_value, fast_task::time_point time_point) noexcept;
    void FT_API_LOCAL native_futex_wake(std::atomic_uint32_t* address, uint32_t count) noexcept;
}

#endif /* FAST_TASK_UTIL_OS_FUTEX */
