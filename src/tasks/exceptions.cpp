// Copyright Danyil Melnytskyi 2025-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <fast_task/exceptions.hpp>
#include <tasks/util/log.hpp>
#include <atomic>
#include <exception>

#include <boost/context/detail/config.hpp>
#include <boost/context/continuation.hpp>

namespace fast_task {
    namespace {
        struct unhandled_handler_state {
            std::atomic<unhandled_exception_handler_t> fn{nullptr};
            std::atomic<void*> user_data{nullptr};
        };

        unhandled_handler_state& unhandled_state() noexcept {
            static unhandled_handler_state state{};
            return state;
        }
    }

    void set_unhandled_exception_handler(unhandled_exception_handler_t handler, void* user_data) noexcept {
        auto& st = unhandled_state();
        st.user_data.store(handler ? user_data : nullptr, std::memory_order_release);
        st.fn.store(handler, std::memory_order_release);
    }

    void reset_unhandled_exception_handler() noexcept {
        auto& st = unhandled_state();
        st.fn.store(nullptr, std::memory_order_release);
        st.user_data.store(nullptr, std::memory_order_release);
    }

    void rethrow_if_unwind() {
        auto ep = std::current_exception();
        if (!ep)
            return;
        try {
            std::rethrow_exception(ep);
        } catch (const boost::context::detail::forced_unwind&) {
            throw;
        } catch (...) {
        }
    }

    namespace detail {
        void invoke_unhandled_exception_handler(std::exception_ptr ex) noexcept {
            auto& st = unhandled_state();
            if (auto fn = st.fn.load(std::memory_order_acquire)) {
                fn(std::move(ex), st.user_data.load(std::memory_order_acquire));
                return;
            }
            if (ex) {
                try {
                    std::rethrow_exception(ex);
                } catch (const std::exception& e) {
                    log_printf(log_level::error, "fast_task", "unhandled exception escaped task: %s", e.what());
                } catch (...) {
                    log_printf(log_level::error, "fast_task", "unhandled non-std exception escaped task");
                }
            } else {
                log_printf(log_level::error, "fast_task", "unhandled exception escaped task");
            }
            std::terminate();
        }
    }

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
