// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_TASKS_IO_LINUX_SPLICE_COMMON
#define SRC_TASKS_IO_LINUX_SPLICE_COMMON

#include <climits>
#include <cstdint>

namespace fast_task::io::detail {
    inline constexpr uint32_t MAX_SPLICE_CHUNK = 65536u;

    inline int32_t saturate_splice_total(uint64_t total) noexcept {
        return total > static_cast<uint64_t>(INT32_MAX) ? INT32_MAX : static_cast<int32_t>(total);
    }
} // namespace fast_task::io::detail

#endif /* SRC_TASKS_IO_LINUX_SPLICE_COMMON */
