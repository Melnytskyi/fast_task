// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_UTIL_LOG
#define FAST_TASK_UTIL_LOG

#include <atomic>
#include <fast_task/logging.hpp>
#include <tasks/util/macro.hpp>

namespace fast_task::detail {
    extern FT_API_LOCAL std::atomic<log_sink*> active_log_sink;

    inline bool should_log() noexcept {
        return active_log_sink.load(std::memory_order_acquire) != nullptr;
    }

    void FT_API_LOCAL log_emit(log_level level, const char* component, const char* message) noexcept;

#if defined(__GNUC__) || defined(__clang__)
    __attribute__((format(printf, 3, 4)))
#endif
    void FT_API_LOCAL log_printf(log_level level, const char* component, const char* fmt, ...) noexcept;
}

#endif /* FAST_TASK_UTIL_LOG */
