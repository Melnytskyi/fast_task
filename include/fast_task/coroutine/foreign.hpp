// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_COROUTINE_FOREIGN
#define FAST_TASK_INCLUDE_COROUTINE_FOREIGN

#include "../shared.hpp"
#include "../task/task.hpp"
#include "promise.hpp"

#if FT_HAS_CXX20
    #include <concepts>
    #include <coroutine>
    #include <type_traits>

namespace fast_task {
    // Customization point for awaiting fast_task primitives from non-fast_task C++20 coroutines.
    //
    // Disabled by default (`enabled = false`) so external runtimes (Asio, Qt, custom event loops)
    // fail to compile if a translation unit omits their bridge specialization, preventing silent
    // thread-stealing onto a fast_task worker thread.
    //
    // Opt-in Option 1 — dispatch resumption back to your own executor:
    //   template <> struct fast_task::foreign_coro_traits<MyPromise> {
    //       static constexpr bool enabled = true;
    //       static fast_task::task make_bridge_task(std::coroutine_handle<MyPromise> h) {
    //           static fast_task::task_vtable vt{
    //               nullptr, nullptr,
    //               [](void* addr) {
    //                   auto handle = std::coroutine_handle<MyPromise>::from_address(addr);
    //                   handle.promise().executor()->post([handle] { handle.resume(); });
    //               },
    //               nullptr, nullptr, false
    //           };
    //           return fast_task::task(h.address(), &vt, false, true);
    //       }
    //   };
    //
    // Opt-in Option 2 — explicitly opt in to resuming directly on a fast_task worker:
    //   template <> struct fast_task::foreign_coro_traits<MyPromise>
    //       : fast_task::resume_on_scheduler_foreign_coro_traits<MyPromise> {};
    //
    // Note: when resuming onto a non-fast_task thread, prefer owner-ID-free primitives such as
    // `slim_mutex` / `slim_rw_mutex` instead of `mutex` / `rw_mutex`.
    template <class Promise, class Enable = void>
    struct foreign_coro_traits {
        static constexpr bool enabled = false;
    };

    template <class Promise>
    struct resume_on_scheduler_foreign_coro_traits {
        static constexpr bool enabled = true;

        static task make_bridge_task(std::coroutine_handle<Promise> h) {
            static task_vtable vt{
                nullptr,
                nullptr,
                [](void* addr) {
                    std::coroutine_handle<>::from_address(addr).resume();
                },
                nullptr,
                nullptr,
                false
            };
            return task(h.address(), &vt, /*is_restartable=*/false, /*is_on_scheduler=*/true);
        }
    };

    namespace detail {
        template <class Promise>
        inline constexpr bool is_fast_task_promise_v = std::derived_from<Promise, task_promise_base>;

        template <class Promise>
        inline constexpr bool is_foreign_coro_enabled_v =
            !is_fast_task_promise_v<Promise> && foreign_coro_traits<std::remove_cv_t<Promise>>::enabled;

        template <class Promise>
        concept fast_task_or_foreign_promise =
            is_fast_task_promise_v<Promise> || is_foreign_coro_enabled_v<Promise>;

        template <class Promise>
        inline decltype(auto) await_task_for(std::coroutine_handle<Promise> h) {
            if constexpr (is_fast_task_promise_v<Promise>) {
                return (h.promise().task_object);
            } else {
                static_assert(
                    is_foreign_coro_enabled_v<Promise>,
                    "Awaiting fast_task primitives from a foreign coroutine requires specializing "
                    "fast_task::foreign_coro_traits<Promise> with enabled = true and make_bridge_task(h) "
                    "(or inheriting fast_task::resume_on_scheduler_foreign_coro_traits<Promise>)."
                );
                return foreign_coro_traits<std::remove_cv_t<Promise>>::make_bridge_task(h);
            }
        }
    } // namespace detail
} // namespace fast_task

#endif /* FT_HAS_CXX20 */
#endif /* FAST_TASK_INCLUDE_COROUTINE_FOREIGN */
