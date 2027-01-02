// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_IO_ERROR
#define FAST_TASK_INCLUDE_IO_ERROR

#include "shared.hpp"
#include <cstdint>
#include <stdexcept>

namespace fast_task {
    // Portable I/O error codes shared across fast_task::file, fast_task::net, and the C API.
    enum class io_error : uint8_t {
        none = 0,
        eof,
        not_found,
        permission_denied,
        already_exists,
        is_directory,
        not_a_directory,
        invalid_argument,
        invalid_handle,
        invalid_buffer,
        no_memory,
        no_space,
        quota_exceeded,
        would_block,
        interrupted,
        timed_out,
        canceled,
        connection_refused,
        connection_reset,
        connection_aborted,
        broken_pipe,
        not_connected,
        already_connected,
        address_in_use,
        address_not_available,
        network_unreachable,
        host_unreachable,
        host_not_found,
        dns_failure,
        message_too_large,
        address_family_not_supported,
        not_supported,
        too_many_open_files,
        unknown,
    };

    FT_API const char* to_string(io_error err) noexcept;

    class FT_API io_exception : public std::runtime_error {
        io_error err_;

    public:
        explicit io_exception(io_error err)
            : std::runtime_error(to_string(err)), err_(err) {}

        io_exception(io_error err, const char* msg)
            : std::runtime_error(msg ? msg : to_string(err)), err_(err) {}

        io_error error() const noexcept {
            return err_;
        }
    };
} // namespace fast_task

#endif /* FAST_TASK_INCLUDE_IO_ERROR */
