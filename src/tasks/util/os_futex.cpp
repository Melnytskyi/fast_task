// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <tasks/util/macro.hpp>
#include <tasks/util/os_futex.hpp>

#ifdef PLATFORM_LINUX
    #include <cerrno>
    #include <climits>
    #include <linux/futex.h>
    #include <sys/syscall.h>
    #include <unistd.h>

namespace fast_task {
    void native_futex_wait(std::atomic_uint32_t* address, uint32_t expected_value) noexcept {
        (void)syscall(SYS_futex, address, FUTEX_WAIT_PRIVATE, expected_value, nullptr, nullptr, 0);
    }

    bool native_futex_wait_until(std::atomic<uint32_t>* address, uint32_t expected_value, fast_task::time_point time_point) noexcept {
        struct timespec ts{};
        const struct timespec* timeout = nullptr;
        if (!fast_task::is_no_deadline(time_point)) {
            if (fast_task::clock::now() >= time_point)
                return false;

            auto sec = std::chrono::time_point_cast<std::chrono::seconds>(time_point);
            auto nsec = std::chrono::duration_cast<std::chrono::nanoseconds>(time_point - sec);
            ts.tv_sec = static_cast<time_t>(sec.time_since_epoch().count());
            ts.tv_nsec = static_cast<long>(nsec.count());
            if (ts.tv_nsec < 0) {
                ts.tv_sec -= 1;
                ts.tv_nsec += 1000000000L;
            }
            timeout = &ts;
        }

        const long ret = syscall(
            SYS_futex,
            address,
            FUTEX_WAIT_BITSET_PRIVATE,
            expected_value,
            timeout,
            nullptr,
            FUTEX_BITSET_MATCH_ANY
        );
        return !(ret == -1 && errno == ETIMEDOUT);
    }

    void native_futex_wake(std::atomic_uint32_t* address, uint32_t count) noexcept {
        const long wake_count = count > static_cast<uint32_t>(INT32_MAX)
                                    ? static_cast<long>(INT32_MAX)
                                    : static_cast<long>(count);
        (void)syscall(SYS_futex, address, FUTEX_WAKE_PRIVATE, wake_count, nullptr, nullptr, 0);
    }
}
#elif defined(PLATFORM_WINDOWS)
    #ifndef NOMINMAX
        #define NOMINMAX
    #endif
    #define WIN32_LEAN_AND_MEAN
    #include <windows.h>
    #pragma comment(lib, "Synchronization.lib")

namespace fast_task {
    void native_futex_wait(std::atomic_uint32_t* address, uint32_t expected_value) noexcept {
        WaitOnAddress(address, &expected_value, sizeof(uint32_t), INFINITE);
    }

    bool native_futex_wait_until(std::atomic<uint32_t>* address, uint32_t expected_value, fast_task::time_point time_point) noexcept {
        if (fast_task::is_no_deadline(time_point)) {
            native_futex_wait(address, expected_value);
            return true;
        }
        for (;;) {
            const auto now = fast_task::clock::now();
            if (now >= time_point)
                return false;

            DWORD wait_ms = INFINITE;
            bool clamped = false;
            const auto ms = std::chrono::ceil<std::chrono::milliseconds>(time_point - now);
            if (ms.count() > 0x7FFFFFFF) {
                wait_ms = 0x7FFFFFFF;
                clamped = true;
            } else if (ms.count() > 0) {
                wait_ms = static_cast<DWORD>(ms.count());
            } else {
                wait_ms = 0;
            }

            const BOOL res = WaitOnAddress(address, &expected_value, sizeof(uint32_t), wait_ms);
            if (!res && GetLastError() == ERROR_TIMEOUT) {
                if (clamped && fast_task::clock::now() < time_point)
                    continue;
                return false;
            }
            return true;
        }
    }

    void native_futex_wake(std::atomic_uint32_t* address, uint32_t count) noexcept {
        if (count == 1)
            WakeByAddressSingle(address);
        else
            WakeByAddressAll(address);
    }
}
#elif defined(PLATFORM_APPLE)
    #include <AvailabilityMacros.h>
    #include <cerrno>
    #include <climits>

extern "C" {
    int __ulock_wait(uint32_t operation, void* addr, uint64_t value, uint32_t timeout);
    int __ulock_wait2(uint32_t operation, void* addr, uint64_t value, uint64_t timeout, uint64_t value2);
    int __ulock_wake(uint32_t operation, void* addr, uint64_t wake_value);
}

namespace fast_task {
    namespace {
        constexpr uint32_t FT_UL_COMPARE_AND_WAIT = 1u;
        constexpr uint32_t FT_ULF_WAKE_ALL = 0x00000100u;
    }

    void native_futex_wait(std::atomic_uint32_t* address, uint32_t expected_value) noexcept {
        (void)__ulock_wait(FT_UL_COMPARE_AND_WAIT, address, expected_value, 0);
    }

    bool native_futex_wait_until(std::atomic<uint32_t>* address, uint32_t expected_value, fast_task::time_point time_point) noexcept {
        for (;;) {
            if (fast_task::is_no_deadline(time_point)) {
                native_futex_wait(address, expected_value);
                return true;
            }
            const auto now = fast_task::clock::now();
            if (now >= time_point)
                return false;
            const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(time_point - now).count();
            const uint64_t timeout_ns = (ns > 0) ? static_cast<uint64_t>(ns) : 1u;
    #if defined(__MAC_11_0) || (defined(__IPHONE_14_0) && defined(TARGET_OS_IPHONE) && TARGET_OS_IPHONE)
            const int ret = __ulock_wait2(FT_UL_COMPARE_AND_WAIT, address, expected_value, timeout_ns, 0);
    #else
            const uint64_t us = (timeout_ns + 999u) / 1000u;
            const uint32_t wait_us = (us > UINT32_MAX) ? UINT32_MAX : static_cast<uint32_t>(us);
            const int ret = __ulock_wait(FT_UL_COMPARE_AND_WAIT, address, expected_value, wait_us);
    #endif
            if (ret < 0 && errno == ETIMEDOUT) {
                if (fast_task::clock::now() < time_point)
                    continue;
                return false;
            }
            return true;
        }
    }

    void native_futex_wake(std::atomic_uint32_t* address, uint32_t count) noexcept {
        const uint32_t op = (count == 1) ? FT_UL_COMPARE_AND_WAIT : (FT_UL_COMPARE_AND_WAIT | FT_ULF_WAKE_ALL);
        (void)__ulock_wake(op, address, 0);
    }
}
#elif defined(PLATFORM_FREEBSD)
    #include <cerrno>
    #include <climits>
    #include <sys/types.h>
    #include <sys/umtx.h>

namespace fast_task {
    void native_futex_wait(std::atomic_uint32_t* address, uint32_t expected_value) noexcept {
        (void)_umtx_op(address, UMTX_OP_WAIT_UINT_PRIVATE, expected_value, nullptr, nullptr);
    }

    bool native_futex_wait_until(std::atomic<uint32_t>* address, uint32_t expected_value, fast_task::time_point time_point) noexcept {
        if (fast_task::is_no_deadline(time_point)) {
            native_futex_wait(address, expected_value);
            return true;
        }
        const auto now = fast_task::clock::now();
        if (now >= time_point)
            return false;
        const auto dur = time_point - now;
        const auto sec = std::chrono::duration_cast<std::chrono::seconds>(dur);
        const auto nsec = std::chrono::duration_cast<std::chrono::nanoseconds>(dur - sec);
        struct _umtx_time ut{};
        ut._timeout.tv_sec = static_cast<time_t>(sec.count());
        ut._timeout.tv_nsec = static_cast<long>(nsec.count());
        ut._flags = 0;
        ut._clockid = CLOCK_MONOTONIC;
        const int ret = _umtx_op(
            address,
            UMTX_OP_WAIT_UINT_PRIVATE,
            expected_value,
            reinterpret_cast<void*>(static_cast<uintptr_t>(sizeof(ut))),
            &ut
        );
        return !(ret == -1 && errno == ETIMEDOUT);
    }

    void native_futex_wake(std::atomic_uint32_t* address, uint32_t count) noexcept {
        const u_long wake_count = count > static_cast<uint32_t>(INT32_MAX)
                                      ? static_cast<u_long>(INT32_MAX)
                                      : static_cast<u_long>(count);
        (void)_umtx_op(address, UMTX_OP_WAKE_PRIVATE, wake_count, nullptr, nullptr);
    }
}
#elif defined(PLATFORM_OPENBSD)
    #include <cerrno>
    #include <climits>
    #include <sys/futex.h>

namespace fast_task {
    void native_futex_wait(std::atomic_uint32_t* address, uint32_t expected_value) noexcept {
        (void)futex(reinterpret_cast<volatile uint32_t*>(address), FUTEX_WAIT_PRIVATE, static_cast<int>(expected_value), nullptr, nullptr);
    }

    bool native_futex_wait_until(std::atomic<uint32_t>* address, uint32_t expected_value, fast_task::time_point time_point) noexcept {
        if (fast_task::is_no_deadline(time_point)) {
            native_futex_wait(address, expected_value);
            return true;
        }
        const auto now = fast_task::clock::now();
        if (now >= time_point)
            return false;
        const auto dur = time_point - now;
        const auto sec = std::chrono::duration_cast<std::chrono::seconds>(dur);
        const auto nsec = std::chrono::duration_cast<std::chrono::nanoseconds>(dur - sec);
        struct timespec ts{static_cast<time_t>(sec.count()), static_cast<long>(nsec.count())};
        const int ret = futex(reinterpret_cast<volatile uint32_t*>(address), FUTEX_WAIT_PRIVATE, static_cast<int>(expected_value), &ts, nullptr);
        return !(ret == -1 && errno == ETIMEDOUT);
    }

    void native_futex_wake(std::atomic_uint32_t* address, uint32_t count) noexcept {
        const int wake_count = count > static_cast<uint32_t>(INT32_MAX)
                                   ? INT32_MAX
                                   : static_cast<int>(count);
        (void)futex(reinterpret_cast<volatile uint32_t*>(address), FUTEX_WAKE_PRIVATE, wake_count, nullptr, nullptr);
    }
}
#else
    #include <condition_variable>
    #include <mutex>

namespace fast_task {
    namespace {
        struct fallback_bucket {
            std::mutex mtx;
            std::condition_variable cv;
        };

        constexpr size_t fallback_bucket_count = 64;

        fallback_bucket& get_fallback_bucket(const void* addr) noexcept {
            static fallback_bucket buckets[fallback_bucket_count];
            const size_t h = (reinterpret_cast<uintptr_t>(addr) >> 2) ^ (reinterpret_cast<uintptr_t>(addr) >> 13);
            return buckets[h & (fallback_bucket_count - 1)];
        }
    }

    void native_futex_wait(std::atomic_uint32_t* address, uint32_t expected_value) noexcept {
        auto& b = get_fallback_bucket(address);
        std::unique_lock<std::mutex> lk(b.mtx);
        if (address->load(std::memory_order_acquire) == expected_value)
            b.cv.wait(lk);
    }

    bool native_futex_wait_until(std::atomic<uint32_t>* address, uint32_t expected_value, fast_task::time_point time_point) noexcept {
        auto& b = get_fallback_bucket(address);
        std::unique_lock<std::mutex> lk(b.mtx);
        if (address->load(std::memory_order_acquire) != expected_value)
            return true;
        if (fast_task::is_no_deadline(time_point)) {
            b.cv.wait(lk);
            return true;
        }
        return b.cv.wait_until(lk, time_point) != std::cv_status::timeout;
    }

    void native_futex_wake(std::atomic_uint32_t* address, uint32_t count) noexcept {
        auto& b = get_fallback_bucket(address);
        std::lock_guard<std::mutex> lk(b.mtx);
        if (count == 1)
            b.cv.notify_one();
        else
            b.cv.notify_all();
    }
}
#endif
