// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <fast_task/shared.hpp>

namespace fast_task {
    uint32_t abi_version() noexcept {
        return FAST_TASK_ABI_VERSION;
    }
}
