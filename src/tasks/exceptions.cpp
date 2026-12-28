// Copyright Danyil Melnytskyi 2025-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <fast_task/exceptions.hpp>

namespace fast_task {
    exception::~exception() noexcept = default;

    const char* invalid_switch::what() const noexcept {
        return "Caught task which switched context but haven't scheduled or marked itself complete. This could happen if the scheduler functions has been called directly or the primitives are broken.";
    }

    const char* invalid_context::what() const noexcept {
        return "Used function in invalid context.";
    }

    const char* invalid_coroutine_context_arguments::what() const noexcept {
        return "Used the function with arguments for stackfull context.";
    }

    const char* invalid_coroutine_context::what() const noexcept {
        return "Used the function designed for stackfull context.";
    }

    const char* invalid_native_context::what() const noexcept {
        return "Task called native thread only function.";
    }

    const char* no_assignable_workers::what() const noexcept {
        return "Tried to assign task to binded workers, but there's no worker that allows implicit start.";
    }

    const char* file_closed::what() const noexcept {
        return "Tried to use functions on closed file.";
    }

    const char* no_return_value::what() const noexcept {
        return "The coroutine is not started and doesn't has any result.";
    }
}
