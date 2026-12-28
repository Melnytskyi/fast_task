// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_TASK_CHANNEL
#define FAST_TASK_INCLUDE_TASK_CHANNEL

#include "../clock.hpp"
#include "../internal/futex.hpp"
#include "../native/spin_lock.hpp"
#include "condition_variable.hpp"
#include "enter_state.hpp"
#include "mutex.hpp"
#include "task.hpp"
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <new>
#include <optional>
#include <stdexcept>
#include <type_traits>
#include <utility>
#include <vector>

#if __cplusplus >= 202002 || (defined(_MSVC_LANG) && _MSVC_LANG >= 202002)
    #include "../coroutine/core.hpp"
    #include <concepts>
    #include <coroutine>
#endif

namespace fast_task {
    template <class T>
    inline constexpr bool channel_lock_free_eligible_v =
        std::is_nothrow_move_constructible_v<T> && std::is_nothrow_destructible_v<T>;

}

#include "detail/channel_detail.hpp"

namespace fast_task {
    // Automatically selects lock-free Vyukov MPMC ring buffer for nothrow-movable &
    // nothrow-destructible T, or exception-safe blocking ring buffer otherwise.
    template <class T>
    using bounded_channel = std::conditional_t<
        channel_lock_free_eligible_v<T>,
        detail::bounded_channel_lockfree<T>,
        detail::bounded_channel_blocking<T>>;

    // Automatically selects chunked spin-lock + futex fast path for nothrow-movable &
    // nothrow-destructible T, or fast_task::mutex blocking fallback otherwise.
    template <class T>
    using unbounded_channel = detail::unbounded_channel_impl<T, channel_lock_free_eligible_v<T>>;
}

#endif /* FAST_TASK_INCLUDE_TASK_CHANNEL */
