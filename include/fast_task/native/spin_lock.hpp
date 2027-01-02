// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_NATIVE_SPIN_LOCK
#define FAST_TASK_INCLUDE_NATIVE_SPIN_LOCK

#include "../shared.hpp"
#include "../shared/primitives.hpp"
#include <atomic>

namespace fast_task::native {
    class FT_API alignas(8) spin_lock {
#ifdef _MSC_VER
    #pragma warning(push)
    #pragma warning(disable : 4251)
#endif
        std::atomic_flag flag{};

#ifdef _MSC_VER
    #pragma warning(pop)
#endif

    public:
        spin_lock() noexcept = default;
        spin_lock(const spin_lock& other) = delete;
        spin_lock(spin_lock&& other) = delete;
        spin_lock& operator=(const spin_lock& other) = delete;
        spin_lock& operator=(spin_lock&& other) = delete;
        ~spin_lock() noexcept = default;

        void lock() noexcept;
        bool try_lock() noexcept;
        void unlock() noexcept;

        // Advisory observation of the owner state, used by idle workers that
        // want to know whether they should claim the floating driver. It is
        // inherently racy as a synchronisation primitive and must never be used
        // as one: callers re-validate with try_lock().
        [[nodiscard]] bool is_locked() const noexcept;
    };
}

#endif /* FAST_TASK_INCLUDE_NATIVE_SPIN_LOCK */
