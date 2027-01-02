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

    /**
     * @brief Interface for receiving framework diagnostic warnings and errors.
     *
     * Passed as a non-owning pointer to set_log_sink(). The object must remain
     * valid until logging threads quiesce (e.g. before process exit or after
     * joining worker/reactor activity), and operator() must be thread-safe and noexcept.
     */
    struct FT_API log_sink {
        virtual void operator()(log_level level, const char* component, const char* message) noexcept = 0;

    protected:
        ~log_sink() = default;
    };

    /**
     * @brief Installs a non-owning log sink for framework diagnostic warnings and errors.
     *
     * By default, Debug builds (!NDEBUG) route messages to stderr, while Release
     * builds ignore them. Passing nullptr disables logging on all build types.
     *
     * @note The sink pointer is updated with a single atomic store (lock-free,
     * shared-read parallel for loggers). Callers must ensure any previous sink
     * remains valid until in-flight log invocations finish.
     */
    FT_API void set_log_sink(log_sink* sink) noexcept;

    /**
     * @brief Restores the build-type default logging behavior.
     *
     * Non-blocking; shares the same caller-lifetime contract as set_log_sink().
     */
    FT_API void reset_log_sink() noexcept;
}

#endif /* FAST_TASK_INCLUDE_LOGGING */
