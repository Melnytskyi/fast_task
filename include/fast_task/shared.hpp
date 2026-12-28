#ifndef FAST_TASK_INCLUDE_SHARED
#define FAST_TASK_INCLUDE_SHARED
// Every public header includes this one, so build configuration, version, and
// clock aliases are always in scope before any signature is parsed.
#include <fast_task/config.hpp>
#include <fast_task/version.hpp>
#include "clock.hpp"
#ifdef FT_API_STATIC
    #define FT_API
    #define FT_API_LOCAL
#else
    #include "fast_task_export.h"
#endif

namespace fast_task {
    struct as_expected_t {
        explicit as_expected_t() = default;
    };

    inline constexpr as_expected_t as_expected{};

    FT_API uint32_t abi_version() noexcept;
}
#endif
