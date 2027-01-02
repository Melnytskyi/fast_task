// Copyright Danyil Melnytskyi 2025-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_EXCEPTIONS
#define FAST_TASK_INCLUDE_EXCEPTIONS
#include "shared.hpp"
#include <exception>

namespace fast_task {
    struct FT_API exception : public std::exception {
        ~exception() noexcept override;
        virtual const char* what() const noexcept override = 0;
    };

    //this exception should never be thrown by user code
    struct FT_API invalid_switch final : public exception {
        const char* what() const noexcept override;
    };

    struct FT_API invalid_context : public exception {
        const char* what() const noexcept override;
    };

    struct FT_API invalid_coroutine_context_arguments final : public invalid_context {
        const char* what() const noexcept override;
    };

    struct FT_API invalid_coroutine_context final : public invalid_context {
        const char* what() const noexcept override;
    };

    struct FT_API invalid_native_context : public invalid_context {
        const char* what() const noexcept override;
    };

    struct FT_API no_assignable_workers final : public exception {
        const char* what() const noexcept override;
    };

    struct FT_API file_closed final : public exception {
        const char* what() const noexcept override;
    };

    struct FT_API no_return_value final : public exception {
        const char* what() const noexcept override;
    };

    // Handler invoked when a user exception escapes task::on_start.
    // Must not throw. If no handler is installed (or after reset), fast_task
    // logs the exception and calls std::terminate().
    using unhandled_exception_handler_t = void (*)(std::exception_ptr ex, void* user_data) noexcept;

    FT_API void set_unhandled_exception_handler(unhandled_exception_handler_t handler, void* user_data = nullptr) noexcept;
    FT_API void reset_unhandled_exception_handler() noexcept;

    // Rethrows Boost.Context's internal forced_unwind exception if it is the
    // currently active exception; no-op for all user exceptions.
    // Call at the top of `catch (...)` blocks inside stackful tasks so
    // suspended-fiber teardown is never swallowed.
    FT_API void rethrow_if_unwind();
}

#endif /* FAST_TASK_INCLUDE_EXCEPTIONS */
