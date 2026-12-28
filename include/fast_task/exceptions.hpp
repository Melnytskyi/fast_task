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

    //this exception should never be caught by the user code
    class FT_API task_cancellation {
        bool in_landing = false;
        friend void forceCancelCancellation(const task_cancellation& cancel_token);

    public:
        task_cancellation();
        task_cancellation(const task_cancellation& other);
        task_cancellation& operator=(const task_cancellation& other) noexcept;
        ~task_cancellation();
        bool _in_landing();
    };
}

#endif /* FAST_TASK_INCLUDE_EXCEPTIONS */
