// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_LOGGING
#define FAST_TASK_INCLUDE_LOGGING

#include "shared.hpp"
#include <cstdint>

namespace fast_task {
    enum class log_level : uint8_t {
        warning = 0,
        error = 1,
    };

    using log_callback_t = void (*)(log_level level, const char* component, const char* message, void* user_data) noexcept;

    /**
     * @brief Installs a callback for framework diagnostic warnings and errors.
     *
     * By default, Debug builds (!NDEBUG) route messages to stderr, while Release
     * builds ignore them. Passing nullptr disables logging on all build types.
     *
     * @note The callback and user_data pointer are updated atomically for subsequent
     * log calls without blocking on in-flight invocations on other threads. Callers
     * must ensure any previous user_data remains valid until logging threads quiesce
     * (e.g. before process exit or after joining worker/reactor activity).
     */
    FT_API void set_log_callback(log_callback_t cb, void* user_data = nullptr) noexcept;

    /**
     * @brief Restores the build-type default logging behavior.
     *
     * Non-blocking; shares the same caller-lifetime contract as set_log_callback().
     */
    FT_API void reset_log_callback() noexcept;
}

#endif /* FAST_TASK_INCLUDE_LOGGING */
