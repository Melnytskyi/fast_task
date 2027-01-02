// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_NATIVE_MUTEX
#define FAST_TASK_INCLUDE_NATIVE_MUTEX
#include "../clock.hpp"
#include "../shared.hpp"
#include "../shared/primitives.hpp"
#include "thread.hpp"
#include <atomic>
#include <chrono>
#include <cstdint>

namespace fast_task::native {
    class condition_variable;
    class timed_mutex;
    namespace detail {
        template <class>
        struct full_state_relock_guard;
    }

    class FT_API mutex {
        friend class condition_variable;
        friend class timed_mutex;
#ifdef _WIN32
        void* _mutex = nullptr; // inline SRWLOCK
#else
        std::atomic<uint32_t> _state{0};
        [[maybe_unused]] uint32_t _pad = 0;
#endif
    public:
        mutex() noexcept;
        mutex(const mutex& other) = delete;
        mutex(mutex&& other) = delete;
        mutex& operator=(const mutex& other) = delete;
        mutex& operator=(mutex&& other) = delete;
        ~mutex() noexcept;
        void lock();
        void unlock();
        [[nodiscard]] bool try_lock() noexcept;
    };

    class FT_API rw_mutex {
        friend class condition_variable;
#ifdef _WIN32
        void* _mutex = nullptr; // inline SRWLOCK
#else
        std::atomic<uint32_t> _state{0};
        std::atomic<uint32_t> _writer_wake{0};
#endif
    public:
        rw_mutex() noexcept;
        rw_mutex(const rw_mutex& other) = delete;
        rw_mutex(rw_mutex&& other) = delete;
        rw_mutex& operator=(const rw_mutex& other) = delete;
        rw_mutex& operator=(rw_mutex&& other) = delete;
        ~rw_mutex() noexcept;
        void lock();
        void unlock();
        [[nodiscard]] bool try_lock() noexcept;

        void lock_shared();
        void unlock_shared();
        [[nodiscard]] bool try_lock_shared() noexcept;
    };

    class FT_API recursive_mutex {
        friend class condition_variable;
        template <class>
        friend struct detail::full_state_relock_guard;
        mutex actual_mutex;
        size_t count = 0;
        std::atomic<unsigned long> owner{0};

        struct relock_state {
            size_t _state;
        };

        relock_state relock_begin() noexcept;
        void relock_end(relock_state state) noexcept;

    public:
        recursive_mutex() noexcept;
        recursive_mutex(const recursive_mutex& other) = delete;
        recursive_mutex(recursive_mutex&& other) = delete;
        recursive_mutex& operator=(const recursive_mutex& other) = delete;
        recursive_mutex& operator=(recursive_mutex&& other) = delete;
        ~recursive_mutex() noexcept;
        void lock();
        void unlock();
        [[nodiscard]] bool try_lock() noexcept;
    };

    class FT_API timed_mutex {
        friend class condition_variable;
        std::atomic<uint32_t> _state{0};
        [[maybe_unused]] uint32_t _pad = 0;
    public:
        timed_mutex() noexcept;
        timed_mutex(const timed_mutex& other) = delete;
        timed_mutex(timed_mutex&& other) = delete;
        timed_mutex& operator=(const timed_mutex& other) = delete;
        timed_mutex& operator=(timed_mutex&& other) = delete;
        ~timed_mutex() noexcept;
        void lock();
        void unlock();
        [[nodiscard]] bool try_lock() noexcept;

        template <class Rep, class Period>
        [[nodiscard]] bool try_lock_for(const std::chrono::duration<Rep, Period>& dur) {
            return try_lock_until(fast_task::deadline_after(dur));
        }

        [[nodiscard]] bool try_lock_until(fast_task::time_point time);
    };
}

#endif /* FAST_TASK_INCLUDE_NATIVE_MUTEX */
