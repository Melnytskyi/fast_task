// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_IO_ERROR_INTERNAL
#define SRC_IO_ERROR_INTERNAL

#include <fast_task/io_error.hpp>
#include <cstdint>

namespace fast_task::detail {
    io_error io_error_from_errno(int err) noexcept;
#ifdef _WIN32
    io_error io_error_from_win32(uint32_t err) noexcept;
    io_error io_error_from_ntstatus(long st) noexcept;
#else
    io_error io_error_from_ares(int status) noexcept;
#endif
}

#endif /* SRC_IO_ERROR_INTERNAL */
