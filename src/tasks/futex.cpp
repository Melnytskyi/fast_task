// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <atomic>
#include <fast_task/futex.hpp>
#include <tasks/core/task_object.hpp>
#include <tasks/core/execution/context_switch.hpp>
#include <tasks/core/execution/executors_local.hpp>
#include <tasks/core/execution/task_access.hpp>
#include <tasks/core/pool/router.hpp>
#include <tasks/core/runtime/futex_global.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/util/cpu_relax.hpp>
#include <tasks/util/hashed_timing_wheel.hpp>
#include <tasks/util/macro.hpp>
#include <thread>

#ifdef PLATFORM_LINUX
    #include <linux/futex.h>
    #include <sys/syscall.h>
    #include <unistd.h>

namespace fast_task {
    void native_futex_wait(std::atomic_uint32_t* address, uint32_t expected_value) {
        syscall(SYS_futex, address, FUTEX_WAIT_PRIVATE, expected_value, nullptr, nullptr, 0);
    }

    bool native_futex_wait_until(std::atomic<uint32_t>* address, uint32_t expected_value, fast_task::time_point time_point) {
        struct timespec ts;
        const struct timespec* timeout = nullptr;
        if (time_point != fast_task::time_point::max()) {
            auto now = fast_task::clock::now();
            if (now >= time_point)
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

        long ret = syscall(
            SYS_futex,
            address,
            FUTEX_WAIT_BITSET_PRIVATE,
            expected_value,
            timeout,
            nullptr,
            FUTEX_BITSET_MATCH_ANY
        );
        if (ret == -1 && errno == ETIMEDOUT)
            return false;
        return true;
    }

    void native_futex_wake(std::atomic_uint32_t* address, uint32_t count) {
        const long wake_count = count > static_cast<uint32_t>(INT32_MAX)
                                    ? static_cast<long>(INT32_MAX)
                                    : static_cast<long>(count);
        syscall(SYS_futex, address, FUTEX_WAKE_PRIVATE, wake_count, nullptr, nullptr, 0);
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
    void native_futex_wait(std::atomic_uint32_t* address, uint32_t expected_value) {
        WaitOnAddress(address, &expected_value, sizeof(uint32_t), INFINITE);
    }

    bool native_futex_wait_until(std::atomic<uint32_t>* address, uint32_t expected_value, fast_task::time_point time_point) {
        for (;;) {
            auto now = fast_task::clock::now();
            if (now >= time_point)
                return false;

            DWORD wait_ms = INFINITE;
            bool clamped = false;
            if (time_point != fast_task::time_point::max()) {
                auto ms = std::chrono::ceil<std::chrono::milliseconds>(time_point - now);
                if (ms.count() > 0x7FFFFFFF) {
                    wait_ms = 0x7FFFFFFF;
                    clamped = true;
                } else if (ms.count() > 0) {
                    wait_ms = static_cast<DWORD>(ms.count());
                } else {
                    wait_ms = 0;
                }
            }

            BOOL res = WaitOnAddress(address, &expected_value, sizeof(uint32_t), wait_ms);

            if (!res && GetLastError() == ERROR_TIMEOUT) {
                if (clamped && fast_task::clock::now() < time_point)
                    continue;
                return false;
            }
            return true;
        }
    }

    void native_futex_wake(std::atomic_uint32_t* address, uint32_t count) {
        if (count == 1) {
            WakeByAddressSingle(address);
        } else
            WakeByAddressAll(address);
    }
}
#elif defined(PLATFORM_APPLE)
    #include <cerrno>
    #include <cstdint>
    #include <limits>
    #include <AvailabilityMacros.h>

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

    void native_futex_wait(std::atomic_uint32_t* address, uint32_t expected_value) {
        (void)__ulock_wait(FT_UL_COMPARE_AND_WAIT, address, expected_value, 0);
    }

    bool native_futex_wait_until(std::atomic<uint32_t>* address, uint32_t expected_value, fast_task::time_point time_point) {
        for (;;) {
            if (time_point == fast_task::time_point::max()) {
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

    void native_futex_wake(std::atomic_uint32_t* address, uint32_t count) {
        const uint32_t op = (count == 1) ? FT_UL_COMPARE_AND_WAIT : (FT_UL_COMPARE_AND_WAIT | FT_ULF_WAKE_ALL);
        (void)__ulock_wake(op, address, 0);
    }
}
#elif defined(PLATFORM_FREEBSD)
    #include <cerrno>
    #include <sys/types.h>
    #include <sys/umtx.h>

namespace fast_task {
    void native_futex_wait(std::atomic_uint32_t* address, uint32_t expected_value) {
        (void)_umtx_op(address, UMTX_OP_WAIT_UINT_PRIVATE, expected_value, nullptr, nullptr);
    }

    bool native_futex_wait_until(std::atomic<uint32_t>* address, uint32_t expected_value, fast_task::time_point time_point) {
        if (time_point == fast_task::time_point::max()) {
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
        ut._flags = 0; // relative timeout
        ut._clockid = CLOCK_MONOTONIC;
        const int ret = _umtx_op(
            address,
            UMTX_OP_WAIT_UINT_PRIVATE,
            expected_value,
            reinterpret_cast<void*>(static_cast<uintptr_t>(sizeof(ut))),
            &ut
        );
        if (ret == -1 && errno == ETIMEDOUT)
            return false;
        return true;
    }

    void native_futex_wake(std::atomic_uint32_t* address, uint32_t count) {
        const u_long wake_count = count > static_cast<uint32_t>(INT32_MAX)
                                      ? static_cast<u_long>(INT32_MAX)
                                      : static_cast<u_long>(count);
        (void)_umtx_op(address, UMTX_OP_WAKE_PRIVATE, wake_count, nullptr, nullptr);
    }
}
#elif defined(PLATFORM_OPENBSD)
    #include <cerrno>
    #include <sys/futex.h>

namespace fast_task {
    void native_futex_wait(std::atomic_uint32_t* address, uint32_t expected_value) {
        (void)futex(reinterpret_cast<volatile uint32_t*>(address), FUTEX_WAIT_PRIVATE, static_cast<int>(expected_value), nullptr, nullptr);
    }

    bool native_futex_wait_until(std::atomic<uint32_t>* address, uint32_t expected_value, fast_task::time_point time_point) {
        if (time_point == fast_task::time_point::max()) {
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
        if (ret == -1 && errno == ETIMEDOUT)
            return false;
        return true;
    }

    void native_futex_wake(std::atomic_uint32_t* address, uint32_t count) {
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
        struct posix_futex_bucket {
            std::mutex mtx;
            std::condition_variable cv;
        };

        posix_futex_bucket& futex_bucket_for(const void* addr) noexcept {
            static constexpr size_t kBuckets = 64;
            static posix_futex_bucket buckets[kBuckets];
            const size_t h = (reinterpret_cast<uintptr_t>(addr) >> 2) ^ (reinterpret_cast<uintptr_t>(addr) >> 13);
            return buckets[h & (kBuckets - 1)];
        }
    }

    void native_futex_wait(std::atomic_uint32_t* address, uint32_t expected_value) {
        auto& b = futex_bucket_for(address);
        std::unique_lock<std::mutex> lk(b.mtx);
        if (address->load(std::memory_order_acquire) == expected_value)
            b.cv.wait(lk);
    }

    bool native_futex_wait_until(std::atomic<uint32_t>* address, uint32_t expected_value, fast_task::time_point time_point) {
        auto& b = futex_bucket_for(address);
        std::unique_lock<std::mutex> lk(b.mtx);
        if (address->load(std::memory_order_acquire) != expected_value)
            return true;
        if (time_point == fast_task::time_point::max()) {
            b.cv.wait(lk);
            return true;
        }
        return b.cv.wait_until(lk, time_point) != std::cv_status::timeout;
    }

    void native_futex_wake(std::atomic_uint32_t* address, uint32_t count) {
        auto& b = futex_bucket_for(address);
        std::lock_guard<std::mutex> lk(b.mtx);
        if (count == 1)
            b.cv.notify_one();
        else
            b.cv.notify_all();
    }
}
#endif

namespace fast_task::futex {
    using bucket_t = futex_global_t::bucket;
    using wait_node_t = futex_global_t::wait_node;
    using node_type = futex_global_t::node_type;

    struct FT_API_LOCAL two_bucket_guard {
        bucket_t& first;
        bucket_t& second;
        bool is_the_same;
        bool order;
        bool is_first_locked = false;
        bool is_second_locked = false;

        two_bucket_guard(bucket_t& b0, bucket_t& b1)
            : first(&b0 < &b1 ? b1 : b0), second(&b1 < &b0 ? b1 : b0), is_the_same(&b0 == &b1), order(&b0 >= &b1) {
            first.lock.lock();
            is_first_locked = true;
            if (!is_the_same) {
                second.lock.lock();
                is_second_locked = true;
            }
        }

        ~two_bucket_guard() {
            if (is_first_locked)
                first.lock.unlock();
            if (!is_the_same && is_second_locked)
                second.lock.unlock();
        }

        void unlock_0() {
            if (is_first_locked) {
                is_first_locked = false;
                first.lock.unlock();
            }
        }

        void unlock_1() {
            if (is_second_locked) {
                is_second_locked = false;
                second.lock.unlock();
            }
        }

        auto release_0() {
            is_first_locked = false;
            return &first.lock;
        }

        auto release_1() {
            is_second_locked = false;
            return &second.lock;
        }

        void unlock_b0() {
            if (is_the_same || order)
                unlock_0();
            else
                unlock_1();
        }

        void unlock_b1() {
            if (is_the_same)
                return;
            if (order)
                unlock_1();
            else
                unlock_0();
        }

        auto release_b0() {
            if (is_the_same || order)
                return release_0();
            else
                return release_1();
        }
    };

    wait_node_t* find_addr_head(bucket_t& bucket, void* address) noexcept {
        wait_node_t* curr = bucket.head_for(address);
        while (curr && curr->wait_address != address)
            curr = curr->next_addr;
        return curr;
    }

    // Unlink `w` from its address bucket list (and circular waiter chain) without modifying `in_bucket` or `native_wake`.
    void unlink_wait_node(bucket_t& bucket, wait_node_t* w) noexcept {
        wait_node_t* next_w = w->next_waiter;
        wait_node_t* prev_w = w->prev_waiter;
        wait_node_t*& sub_head = bucket.head_for(w->wait_address);
        const bool is_addr_head = (sub_head == w) || (w->prev_addr != nullptr) || (w->next_addr != nullptr);
        const bool is_only = (next_w == w);
        if (is_addr_head) {
            if (!is_only) {
                prev_w->next_waiter = next_w;
                next_w->prev_waiter = prev_w;
                next_w->next_addr = w->next_addr;
                next_w->prev_addr = w->prev_addr;
                if (w->next_addr)
                    w->next_addr->prev_addr = next_w;
                if (w->prev_addr)
                    w->prev_addr->next_addr = next_w;
                else
                    sub_head = next_w;
            } else {
                if (w->next_addr)
                    w->next_addr->prev_addr = w->prev_addr;
                if (w->prev_addr)
                    w->prev_addr->next_addr = w->next_addr;
                else
                    sub_head = w->next_addr;
            }
        } else {
            prev_w->next_waiter = next_w;
            next_w->prev_waiter = prev_w;
        }
        w->next_addr = nullptr;
        w->prev_addr = nullptr;
        w->next_waiter = nullptr;
        w->prev_waiter = nullptr;
    }

    template <class Fn>
    void for_each_waiter(wait_node_t* head, Fn&& fn) noexcept {
        if (!head)
            return;
        wait_node_t* curr = head;
        do {
            if (!fn(curr))
                return;
            curr = curr->next_waiter;
        } while (curr != head);
    }

    void append_extracted_waiter(wait_node_t* w, wait_node_t*& out_head, wait_node_t*& out_tail) noexcept {
        if (!out_head)
            out_head = w;
        else {
            out_tail->next_waiter = w;
            w->prev_waiter = out_tail;
        }
        out_tail = w;
    }

    size_t extract_waiters(bucket_t& bucket, wait_node_t*& curr, size_t count, wait_node_t*& out_head, wait_node_t*& out_tail) {
        size_t extracted = 0;
        out_head = nullptr;
        out_tail = nullptr;
        wait_node_t* head = curr;
        while (head && extracted < count) {
            wait_node_t* w = head;
            head = (w->next_waiter != w) ? w->next_waiter : nullptr;
            w->in_bucket = false;
            w->native_wake.store(0, std::memory_order_release);
            unlink_wait_node(bucket, w);
            append_extracted_waiter(w, out_head, out_tail);
            extracted++;
        }
        curr = head;
        return extracted;
    }

    size_t extract_waiters_selected(bucket_t& bucket, wait_node_t*& curr, size_t max_count, select_callback select_cb, void* user_data, wait_node_t*& out_head, wait_node_t*& out_tail) {
        out_head = nullptr;
        out_tail = nullptr;
        if (!curr || max_count == 0)
            return 0;
        size_t extracted = 0;
        bool first = true;
        wait_node_t* head = curr;
        wait_node_t* w = head;
        while (head && extracted < max_count) {
            wait_node_t* next_w = w->next_waiter;
            const bool was_head = (w == head);
            const bool is_last = (next_w == w);
            const bool at_end = (next_w == head);
            if (select_cb(w->wait_address, {w->node_data}, first, user_data)) {
                first = false;
                w->in_bucket = false;
                w->native_wake.store(0, std::memory_order_release);
                unlink_wait_node(bucket, w);
                append_extracted_waiter(w, out_head, out_tail);
                extracted++;
                if (is_last) {
                    head = nullptr;
                    break;
                }
                if (was_head)
                    head = next_w;
                else if (at_end)
                    break;
            } else if (at_end) {
                break;
            }
            w = next_w;
        }
        curr = head;
        return extracted;
    }

    void make_wait(bucket_t& bucket, wait_node_t* item) {
        item->in_bucket.store(true, std::memory_order_release);
        item->next_addr = nullptr;
        item->prev_addr = nullptr;

        wait_node_t*& head = bucket.head_for(item->wait_address);
        wait_node_t* curr = head;
        while (curr && curr->wait_address != item->wait_address)
            curr = curr->next_addr;

        if (curr) {
            wait_node_t* tail = curr->prev_waiter;
            item->prev_waiter = tail;
            item->next_waiter = curr;
            tail->next_waiter = item;
            curr->prev_waiter = item;
        } else {
            item->next_waiter = item;
            item->prev_waiter = item;
            item->next_addr = head;
            if (head)
                head->prev_addr = item;
            head = item;
        }
    }

    enum class wake_result : uint8_t {
        woken,
        requeued,
        skipped
    };

    struct FT_API_LOCAL wake_batch_result {
        size_t woken = 0;
        size_t skipped = 0;
    };

    inline bool is_stale_awake_node(const wait_node_t& item, uint64_t cur) noexcept {
        return task_object::extract_awake_check(cur) != item.awake_check ||
               (cur & static_cast<uint64_t>(task_object::state_f::awaked)) != 0 ||
               (item.is_timed_wait && (cur & static_cast<uint64_t>(task_object::state_f::time_end)) != 0);
    }

    inline bool is_wait_node_cancelled(const task_object&, uint64_t cur) noexcept {
        return (cur & static_cast<uint64_t>(task_object::state_f::cancellation_requested)) != 0 ||
               task_object::extract_status(cur) == task_object::status_e::ended;
    }

    inline void notify_wait_node_native(wait_node_t* item, uint32_t wake_val) noexcept {
        if ((item->native_wake.exchange(wake_val, std::memory_order_acq_rel) & 0x100u) != 0)
            native_futex_wake(&item->native_wake, 1);
    }

    wake_result wake_item_and_lock(wait_node_t* item) {
        if (item->waiter) {
            while (true) {
                task waiter = std::move(item->waiter);
                auto& wd = get_data(waiter);
                bool should_transfer = false;
                bool skipped = false;
                if (item->needs_awake_check) {
                    uint64_t cur = wd.control.load(std::memory_order_acquire);
                    if (is_stale_awake_node(*item, cur)) {
                        skipped = true;
                    } else if (is_wait_node_cancelled(wd, cur)) {
                        for (;;) {
                            if (is_stale_awake_node(*item, cur) ||
                                task_object::extract_status(cur) == task_object::status_e::ended) {
                                skipped = true;
                                should_transfer = false;
                                break;
                            }
                            const uint64_t next = cur | static_cast<uint64_t>(task_object::state_f::awaked);
                            if (wd.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                                skipped = true;
                                should_transfer = true;
                                break;
                            }
                        }
                    } else if (item->lock_callback(item->wait_address, waiter, {item->node_data}, item->check_data)) {
                        bool need_rollback = false;
                        cur = wd.control.load(std::memory_order_acquire);
                        for (;;) {
                            if (is_stale_awake_node(*item, cur)) {
                                if (item->rollback_callback) {
                                    need_rollback = true;
                                    skipped = true;
                                    should_transfer = false;
                                } else {
                                    item->lock_acquired = true;
                                    should_transfer = true;
                                }
                                break;
                            }
                            if (is_wait_node_cancelled(wd, cur)) {
                                if (task_object::extract_status(cur) == task_object::status_e::ended) {
                                    need_rollback = (item->rollback_callback != nullptr);
                                    skipped = true;
                                    should_transfer = false;
                                    break;
                                }
                                const uint64_t next = cur | static_cast<uint64_t>(task_object::state_f::awaked);
                                if (wd.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                                    need_rollback = (item->rollback_callback != nullptr);
                                    skipped = true;
                                    should_transfer = true;
                                    break;
                                }
                                continue;
                            }
                            const uint64_t next = cur | static_cast<uint64_t>(task_object::state_f::awaked);
                            if (wd.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                                item->lock_acquired = true;
                                should_transfer = true;
                                break;
                            }
                        }
                        if (need_rollback)
                            item->rollback_callback(item->wait_address, waiter.get_id(), {item->node_data}, item->check_data);
                    }
                } else {
                    const uint64_t cur = wd.control.load(std::memory_order_acquire);
                    if (is_wait_node_cancelled(wd, cur)) {
                        if (task_object::extract_status(cur) != task_object::status_e::ended)
                            should_transfer = true;
                        skipped = true;
                    } else if (item->lock_callback(item->wait_address, waiter, {item->node_data}, item->check_data)) {
                        item->lock_acquired = true;
                        should_transfer = true;
                    }
                }
                if (should_transfer || skipped) {
                    notify_wait_node_native(item, 1);
                    if (should_transfer)
                        transfer_task(std::move(waiter));
                    return skipped ? wake_result::skipped : wake_result::woken;
                }
                item->waiter = std::move(waiter);
                bucket_t& bucket = glob.futex_global.get_bucket(item->wait_address);
                std::unique_lock guard(bucket.lock);
                if (!item->check_callback || item->check_callback(item->wait_address, item->check_data) == check_result::park) {
                    make_wait(bucket, item);
                    notify_wait_node_native(item, 2);
                    return wake_result::requeued;
                }
            }
        } else {
            while (!item->lock_callback(item->wait_address, item->waiter, {item->node_data}, item->check_data)) {
                bucket_t& bucket = glob.futex_global.get_bucket(item->wait_address);
                std::unique_lock guard(bucket.lock);
                if (!item->check_callback || item->check_callback(item->wait_address, item->check_data) == check_result::park) {
                    make_wait(bucket, item);
                    notify_wait_node_native(item, 2);
                    return wake_result::requeued;
                }
            }
            auto* wake_addr = &item->native_wake;
            wake_addr->store(1, std::memory_order_release);
            native_futex_wake(wake_addr, 1);
            return wake_result::woken;
        }
    }

    wake_result wake_item(wait_node_t* item) {
        if (item->type == node_type::enter_wait_and_lock && item->lock_callback)
            return wake_item_and_lock(item);
        if (item->waiter) {
            task waiter = std::move(item->waiter);
            auto& wd = get_data(waiter);
            bool should_transfer = false;
            bool skipped = false;
            if (item->needs_awake_check) {
                uint64_t cur = wd.control.load(std::memory_order_acquire);
                for (;;) {
                    if (is_stale_awake_node(*item, cur)) {
                        skipped = true;
                        break;
                    }
                    const uint64_t next = cur | static_cast<uint64_t>(task_object::state_f::awaked);
                    if (wd.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                        should_transfer = true;
                        break;
                    }
                }
            } else {
                should_transfer = true;
            }
            notify_wait_node_native(item, 1);
            if (should_transfer)
                transfer_task(std::move(waiter));
            return skipped ? wake_result::skipped : wake_result::woken;
        } else {
            auto* wake_addr = &item->native_wake;
            wake_addr->store(1, std::memory_order_release);
            native_futex_wake(wake_addr, 1);
            return wake_result::woken;
        }
    }

    wake_result process_unlock_and_wait(wait_node_t* head, size_t& wake_ups) {
        if (head->waiter && head->needs_awake_check) {
            auto& wd = get_data(head->waiter);
            bool already_done = false;
            bool cancel_wake = false;
            {
                uint64_t cur = wd.control.load(std::memory_order_acquire);
                for (;;) {
                    if (task_object::extract_awake_check(cur) != head->awake_check ||
                        (cur & static_cast<uint64_t>(task_object::state_f::awaked)) != 0 ||
                        (head->is_timed_wait && (cur & static_cast<uint64_t>(task_object::state_f::time_end)) != 0)) {
                        already_done = true;
                        break;
                    }
                    if ((cur & static_cast<uint64_t>(task_object::state_f::is_on_scheduler)) != 0 &&
                        ((cur & static_cast<uint64_t>(task_object::state_f::cancellation_requested)) != 0 ||
                         task_object::extract_status(cur) == task_object::status_e::ended)) {
                        if (task_object::extract_status(cur) == task_object::status_e::ended) {
                            already_done = true;
                            cancel_wake = false;
                            break;
                        }
                        const uint64_t next = cur | static_cast<uint64_t>(task_object::state_f::awaked);
                        if (wd.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                            already_done = true;
                            cancel_wake = true;
                            break;
                        }
                        continue;
                    }
                    already_done = false;
                    break;
                }
            }
            if (already_done) {
                task drop = std::move(head->waiter);
                if ((head->native_wake.exchange(1, std::memory_order_acq_rel) & 0x100u) != 0)
                    native_futex_wake(&head->native_wake, 1);
                if (cancel_wake)
                    transfer_task(std::move(drop));
                return wake_result::skipped;
            }
        }
        if (wake_ups) {
            --wake_ups;
            if (head->next_wait_addr_check_callback(head->next_wait_addr, false, head->check_data))
                return wake_item(head);
        }
        void* next_addr = head->next_wait_addr;
        bucket_t& bucket = glob.futex_global.get_bucket(next_addr);
        std::unique_lock guard(bucket.lock);
        std::atomic_ref<void*>(head->wait_address).store(next_addr, std::memory_order_release);
        head->type.store(node_type::wait, std::memory_order_release);
        if (head->next_wait_addr_check_callback(next_addr, true, head->check_data)) {
            guard.unlock();
            return wake_item(head);
        } else {
            make_wait(bucket, head);
            if ((head->native_wake.exchange(2, std::memory_order_acq_rel) & 0x100u) != 0)
                native_futex_wake(&head->native_wake, 1);
            return wake_result::requeued;
        }
    }

    wake_batch_result process_wakeups(wait_node_t* head, size_t wake_ups) {
        wake_batch_result res;
        while (head) {
            wait_node_t* next = head->next_waiter;
            wake_result r = (head->type == node_type::unlock_and_wait)
                                ? process_unlock_and_wait(head, wake_ups)
                                : wake_item(head);
            if (r == wake_result::skipped)
                ++res.skipped;
            else
                ++res.woken;
            head = next;
        }
        return res;
    }

    void remove_waiter(bucket_t& bucket, wait_node_t* w) {
        if (!w->in_bucket)
            return;
        w->in_bucket = false;
        unlink_wait_node(bucket, w);
    }

    bool ___more_wait_items_on(bucket_t& bucket, void* address, size_t check_count) {
        wait_node_t* curr = find_addr_head(bucket, address);
        if (!curr)
            return false;
        size_t count = 0;
        bool more = false;
        for_each_waiter(curr, [&](wait_node_t*) noexcept {
            if (++count > check_count) {
                more = true;
                return false;
            }
            return true;
        });
        return more;
    }

    //returns one node and true if there's more
    wait_node_t* extract_one(bucket_t& bucket, void* address) {
        wait_node_t* curr = bucket.head_for(address);
        while (curr && curr->wait_address != address)
            curr = curr->next_addr;

        wait_node_t *to_wake_head = nullptr, *to_wake_tail = nullptr;
        if (!curr)
            return nullptr;

        extract_waiters(bucket, curr, 1, to_wake_head, to_wake_tail);

        return to_wake_head;
    }

    bool cancel_or_wait_node(wait_node_t& me) {
        if ((me.native_wake.load(std::memory_order_acquire) & 0xFFu) == 1u)
            return true;

        unsigned requeue_spins = 0;
        for (;;) {
            void* addr = std::atomic_ref<void*>(me.wait_address).load(std::memory_order_acquire);
            bucket_t& my_bucket = glob.futex_global.get_bucket(addr);
            std::unique_lock my_guard(my_bucket.lock);
            void* cur_addr = std::atomic_ref<void*>(me.wait_address).load(std::memory_order_acquire);
            if (cur_addr != addr)
                continue;

            if (me.in_bucket.load(std::memory_order_acquire)) {
                remove_waiter(my_bucket, &me);
                return false;
            }
            my_guard.unlock();

            uint32_t state = me.native_wake.load(std::memory_order_acquire);
            if ((state & 0xFFu) == 1u)
                return true;
            if ((state & 0xFFu) == 2u) {
                spin_backoff(requeue_spins);
                continue;
            }
            unsigned wait_spins = 0;
            while ((state = me.native_wake.load(std::memory_order_acquire)) == 0) {
                if (wait_spins < 16) {
                    spin_backoff(wait_spins);
                    continue;
                }
                uint32_t expected = 0;
                if (me.native_wake.compare_exchange_weak(
                        expected, 0x100u, std::memory_order_acq_rel, std::memory_order_acquire)) {
                    native_futex_wait(&me.native_wake, 0x100u);
                    state = me.native_wake.load(std::memory_order_acquire);
                    break;
                }
                state = expected;
                break;
            }
            if ((state & 0xFFu) == 1u)
                return true;
        }
    }

    struct FT_API_LOCAL wait_node_cleanup_guard {
        wait_node_t& node;
        bool active = true;

        void dismiss() noexcept { active = false; }

        ~wait_node_cleanup_guard() {
            if (active) {
                cancel_or_wait_node(node);
                if (auto* cur_loc = get_loc(); cur_loc && cur_loc->curr_task)
                    get_data(cur_loc->curr_task).reset_wait_flags();
            }
        }
    };

    struct FT_API_LOCAL self_remove : wait_node_t {
        ~self_remove() {
            cancel_or_wait_node(*this);
            if (lock_acquired && rollback_callback && waiter_obj && waiter_obj->get_is_aborted()) {
                lock_acquired = false;
                rollback_callback(wait_address, waiter_obj->get_id(), {node_data}, check_data);
            }
        }
    };

    static_assert(sizeof(self_remove) <= sizeof(enter_state::data), "self_remove must fit inside enter_state::data");

    namespace {
        template <bool Timed>
        bool wait_on_address_impl(void* address, check_callback check_cb, fast_task::time_point time_point, void* user_data, node_data data) {
            bucket_t& bucket = glob.futex_global.get_bucket(address);
            std::unique_lock guard(bucket.lock);

            if (check_cb(address, user_data) == check_result::ready)
                return true;

            if constexpr (Timed) {
                if (fast_task::is_no_deadline(time_point) || fast_task::clock::now() >= time_point)
                    return false;
            }

            wait_node_t me;
            me.wait_address = address;
            me.type = node_type::wait;
            me.native_wake.store(0, std::memory_order_relaxed);
            me.node_data = data.data;

            auto loc = get_loc();
            if (loc && loc->is_task_thread && loc->curr_task) {
                const bool unbounded = !Timed || (time_point == fast_task::time_point::max());
                get_data(loc->curr_task).reset_wait_flags();
                me.waiter = loc->curr_task;
                me.needs_awake_check = true;
                me.is_timed_wait = !unbounded;
                me.awake_check = get_data(loc->curr_task).get_awake_check();
                make_wait(bucket, &me);

                timer_node timer{};
                if constexpr (Timed) {
                    if (!unbounded) {
                        loc->pending_timer = time_point;
                        loc->pending_timer_node = &timer;
                    }
                }
                wait_node_cleanup_guard cleanup{me};
                swapCtxUnlock(*guard.release());
                cleanup.dismiss();

                if constexpr (Timed) {
                    const bool timed_out = get_loc()->curr_task.has_wait_timed_out();
                    if (timed_out || me.native_wake.load(std::memory_order_acquire) != 1)
                        return cancel_or_wait_node(me);
                    return true;
                } else {
                    if (me.native_wake.load(std::memory_order_acquire) != 1)
                        cancel_or_wait_node(me);
                    if (auto* resumed_loc = get_loc(); resumed_loc && resumed_loc->curr_task)
                        get_data(resumed_loc->curr_task).reset_wait_flags();
                    return true;
                }
            } else {
                make_wait(bucket, &me);
                guard.unlock();

                for (uint32_t cur = me.native_wake.load(std::memory_order_acquire); cur != 1; cur = me.native_wake.load(std::memory_order_acquire)) {
                    if constexpr (Timed) {
                        if (!native_futex_wait_until(&me.native_wake, cur, time_point))
                            return cancel_or_wait_node(me);
                    } else {
                        native_futex_wait(&me.native_wake, cur);
                    }
                }
                return true;
            }
        }
    }

    void FT_API wait_on_address(void* address, check_callback check_cb, void* user_data, node_data data) {
        (void)wait_on_address_impl<false>(address, check_cb, fast_task::time_point::max(), user_data, data);
    }

    bool FT_API wait_on_address_until(void* address, check_callback check_cb, fast_task::time_point time_point, void* user_data, node_data data) {
        return wait_on_address_impl<true>(address, check_cb, time_point, user_data, data);
    }

    static void process_pending_wakeup(void* raw_node) {
        if (raw_node)
            process_wakeups(static_cast<wait_node_t*>(raw_node), 1);
    }

    namespace {
        template <bool Timed>
        bool unlock_and_wait_impl(
            void* address,
            mark_up_callback mark_up_cb,
            check_callback check_cb,
            void* lock_address,
            make_unlock_callback make_unlock_cb,
            is_unlocked_callback is_unlocked_cb,
            fast_task::time_point time_point,
            void* user_data,
            node_data data
        ) {
            bucket_t& bucket = glob.futex_global.get_bucket(address);
            bucket_t& lock_bucket = glob.futex_global.get_bucket(lock_address);
            two_bucket_guard guard(bucket, lock_bucket);
            mark_up_cb(address, user_data);
            wait_node_t* waiting_node = nullptr;
            if (make_unlock_cb(lock_address, ___more_wait_items_on(lock_bucket, lock_address, 1), user_data))
                waiting_node = extract_one(lock_bucket, lock_address);
            guard.unlock_b1();

            if (check_cb(address, user_data) == check_result::ready) {
                guard.unlock_b0();
                if (waiting_node)
                    process_wakeups(waiting_node, 1);
                return true;
            }

            if constexpr (Timed) {
                if (fast_task::is_no_deadline(time_point) || fast_task::clock::now() >= time_point) {
                    guard.unlock_b0();
                    if (waiting_node)
                        process_wakeups(waiting_node, 1);
                    return false;
                }
            }

            wait_node_t me;
            me.wait_address = address;
            me.next_wait_addr = lock_address;
            me.next_wait_addr_check_callback = is_unlocked_cb;
            me.check_data = user_data;
            me.type = node_type::unlock_and_wait;
            me.native_wake.store(0, std::memory_order_relaxed);
            me.node_data = data.data;

            auto loc = get_loc();
            if (loc && loc->is_task_thread && loc->curr_task) {
                const bool unbounded = !Timed || (time_point == fast_task::time_point::max());
                get_data(loc->curr_task).reset_wait_flags();
                me.waiter = loc->curr_task;
                me.needs_awake_check = true;
                me.is_timed_wait = !unbounded;
                me.awake_check = get_data(loc->curr_task).get_awake_check();
                make_wait(bucket, &me);

                timer_node timer{};
                if constexpr (Timed) {
                    if (!unbounded) {
                        loc->pending_timer = time_point;
                        loc->pending_timer_node = &timer;
                    }
                }
                wait_node_cleanup_guard cleanup{me};
                if (waiting_node) {
                    loc->pending_post_unlock_fn = &process_pending_wakeup;
                    loc->pending_post_unlock_arg = waiting_node;
                }
                swapCtxUnlock(*guard.release_b0());
                cleanup.dismiss();

                if constexpr (Timed) {
                    const bool timed_out = get_loc()->curr_task.has_wait_timed_out();
                    if (timed_out || me.native_wake.load(std::memory_order_acquire) != 1)
                        return cancel_or_wait_node(me);
                    return true;
                } else {
                    if (me.native_wake.load(std::memory_order_acquire) != 1)
                        cancel_or_wait_node(me);
                    if (auto* resumed_loc = get_loc(); resumed_loc && resumed_loc->curr_task)
                        get_data(resumed_loc->curr_task).reset_wait_flags();
                    return true;
                }
            } else {
                make_wait(bucket, &me);
                guard.unlock_b0();
                if (waiting_node)
                    process_wakeups(waiting_node, 1);

                for (uint32_t cur = me.native_wake.load(std::memory_order_acquire); cur != 1; cur = me.native_wake.load(std::memory_order_acquire)) {
                    if constexpr (Timed) {
                        if (!native_futex_wait_until(&me.native_wake, cur, time_point))
                            return cancel_or_wait_node(me);
                    } else {
                        native_futex_wait(&me.native_wake, cur);
                    }
                }
                return true;
            }
        }

        template <bool Timed>
        inline void init_enter_node_and_timer(
            wait_node_t* me,
            const task& task_obj,
            void* address,
            void* user_data,
            node_data data,
            node_type type,
            enter_state* timer_state,
            fast_task::time_point time_point,
            bucket_t& bucket,
            bool& should_notify,
            uint64_t& notify_tick
        ) {
            const bool unbounded = !Timed || (time_point == fast_task::time_point::max());
            if constexpr (Timed)
                get_data(task_obj).reset_wait_flags();
            else
                get_data(task_obj).set_awaked(false);
            me->wait_address = address;
            me->check_data = user_data;
            me->waiter = task_obj;
            me->needs_awake_check = true;
            me->is_timed_wait = !unbounded;
            me->awake_check = get_data(task_obj).get_awake_check();
            me->type = type;
            me->native_wake.store(0, std::memory_order_relaxed);
            me->node_data = data.data;
            make_wait(bucket, me);
            if constexpr (Timed) {
                if (!unbounded)
                    should_notify = fast_task::arm_inline_task_timer(task_obj, *timer_state, time_point, notify_tick);
            }
        }

        template <bool Timed>
        enter_result enter_wait_on_address_impl(
            const task& task_obj,
            void* address,
            check_callback check_cb,
            enter_state& state,
            enter_state* timer_state,
            fast_task::time_point time_point,
            void* user_data,
            node_data data
        ) {
            if constexpr (Timed) {
                if (&state == timer_state)
                    throw std::invalid_argument("enter_state and timer_state must be distinct objects");
            }
            bucket_t& bucket = glob.futex_global.get_bucket(address);
            bool should_notify = false;
            uint64_t notify_tick = 0;
            {
                std::lock_guard guard(bucket.lock);

                if (check_cb(address, user_data) == check_result::ready)
                    return enter_result::ready;

                if constexpr (Timed) {
                    if (fast_task::is_no_deadline(time_point) || fast_task::clock::now() >= time_point) {
                        get_data(task_obj).set_time_end(true);
                        return enter_result::timed_out;
                    }
                }

                wait_node_t* me = state.template use<self_remove>();
                init_enter_node_and_timer<Timed>(me, task_obj, address, user_data, data, node_type::wait, timer_state, time_point, bucket, should_notify, notify_tick);
            }
            if (should_notify)
                notify_driver_of_timer(notify_tick);
            return enter_result::parked;
        }

        template <bool Timed>
        enter_result enter_unlock_and_wait_impl(
            const task& task_obj,
            void* address,
            mark_up_callback mark_up_cb,
            check_callback check_cb,
            void* lock_address,
            make_unlock_callback make_unlock_cb,
            is_unlocked_callback is_unlocked_cb,
            enter_state& state,
            enter_state* timer_state,
            fast_task::time_point time_point,
            void* user_data,
            node_data data
        ) {
            if constexpr (Timed) {
                if (&state == timer_state)
                    throw std::invalid_argument("enter_state and timer_state must be distinct objects");
            }
            bucket_t& bucket = glob.futex_global.get_bucket(address);
            bucket_t& lock_bucket = glob.futex_global.get_bucket(lock_address);
            wait_node_t* waiting_node = nullptr;
            enter_result result = enter_result::parked;
            bool should_notify = false;
            uint64_t notify_tick = 0;
            {
                two_bucket_guard guard(bucket, lock_bucket);
                mark_up_cb(address, user_data);
                if (make_unlock_cb(lock_address, ___more_wait_items_on(lock_bucket, lock_address, 1), user_data))
                    waiting_node = extract_one(lock_bucket, lock_address);
                guard.unlock_b1();
                if (check_cb(address, user_data) == check_result::ready) {
                    result = enter_result::ready;
                } else if (Timed && (fast_task::is_no_deadline(time_point) || fast_task::clock::now() >= time_point)) {
                    get_data(task_obj).set_time_end(true);
                    result = enter_result::timed_out;
                } else {
                    wait_node_t* me = state.template use<self_remove>();
                    me->next_wait_addr = lock_address;
                    me->next_wait_addr_check_callback = is_unlocked_cb;
                    init_enter_node_and_timer<Timed>(me, task_obj, address, user_data, data, node_type::unlock_and_wait, timer_state, time_point, bucket, should_notify, notify_tick);
                }
            }
            if (should_notify)
                notify_driver_of_timer(notify_tick);
            if (waiting_node)
                process_wakeups(waiting_node, 1);
            return result;
        }

        template <bool Timed>
        enter_result enter_wait_on_address_lock_impl(
            const task& task_obj,
            void* address,
            check_callback check_cb,
            lock_callback lock_cb,
            enter_state& state,
            enter_state* timer_state,
            fast_task::time_point time_point,
            void* user_data,
            node_data data,
            rollback_callback rollback_cb
        ) {
            if constexpr (Timed) {
                if (&state == timer_state)
                    throw std::invalid_argument("enter_state and timer_state must be distinct objects");
            }
            bucket_t& bucket = glob.futex_global.get_bucket(address);
            bool should_notify = false;
            uint64_t notify_tick = 0;
            {
                std::unique_lock guard(bucket.lock);

                while (check_cb(address, user_data) == check_result::ready) {
                    if (lock_cb(address, task_obj, data, user_data))
                        return enter_result::ready;
                }

                if constexpr (Timed) {
                    if (fast_task::is_no_deadline(time_point) || fast_task::clock::now() >= time_point) {
                        get_data(task_obj).set_time_end(true);
                        return enter_result::timed_out;
                    }
                }

                wait_node_t* me = state.template use<self_remove>();
                me->check_callback = check_cb;
                me->lock_callback = lock_cb;
                me->rollback_callback = rollback_cb;
                me->waiter_obj = &get_data(task_obj);
                me->lock_acquired = false;
                init_enter_node_and_timer<Timed>(me, task_obj, address, user_data, data, node_type::enter_wait_and_lock, timer_state, time_point, bucket, should_notify, notify_tick);
            }
            if (should_notify)
                notify_driver_of_timer(notify_tick);
            return enter_result::parked;
        }
    }

    void FT_API unlock_and_wait(
        void* address,
        mark_up_callback mark_up_cb,
        check_callback check_cb,
        void* lock_address,
        make_unlock_callback make_unlock_cb,
        is_unlocked_callback is_unlocked_cb,
        void* user_data,
        node_data data
    ) {
        (void)unlock_and_wait_impl<false>(address, mark_up_cb, check_cb, lock_address, make_unlock_cb, is_unlocked_cb, fast_task::time_point::max(), user_data, data);
    }

    bool FT_API unlock_and_wait_until(
        void* address,
        mark_up_callback mark_up_cb,
        check_callback check_cb,
        void* lock_address,
        make_unlock_callback make_unlock_cb,
        is_unlocked_callback is_unlocked_cb,
        fast_task::time_point time_point,
        void* user_data,
        node_data data
    ) {
        return unlock_and_wait_impl<true>(address, mark_up_cb, check_cb, lock_address, make_unlock_cb, is_unlocked_cb, time_point, user_data, data);
    }

    enter_result FT_API enter_wait_on_address(
        const task& task_obj,
        void* address,
        check_callback check_cb,
        enter_state& state,
        void* user_data,
        node_data data
    ) {
        return enter_wait_on_address_impl<false>(task_obj, address, check_cb, state, nullptr, fast_task::time_point::max(), user_data, data);
    }

    enter_result FT_API enter_wait_on_address_until(
        const task& task_obj,
        void* address,
        check_callback check_cb,
        enter_state& state,
        enter_state& timer_state,
        fast_task::time_point time_point,
        void* user_data,
        node_data data
    ) {
        return enter_wait_on_address_impl<true>(task_obj, address, check_cb, state, &timer_state, time_point, user_data, data);
    }

    enter_result FT_API enter_unlock_and_wait(
        const task& task_obj,
        void* address,
        mark_up_callback mark_up_cb,
        check_callback check_cb,
        void* lock_address,
        make_unlock_callback make_unlock_cb,
        is_unlocked_callback is_unlocked_cb,
        enter_state& state,
        void* user_data,
        node_data data
    ) {
        return enter_unlock_and_wait_impl<false>(task_obj, address, mark_up_cb, check_cb, lock_address, make_unlock_cb, is_unlocked_cb, state, nullptr, fast_task::time_point::max(), user_data, data);
    }

    enter_result FT_API enter_unlock_and_wait_until(
        const task& task_obj,
        void* address,
        mark_up_callback mark_up_cb,
        check_callback check_cb,
        void* lock_address,
        make_unlock_callback make_unlock_cb,
        is_unlocked_callback is_unlocked_cb,
        enter_state& state,
        enter_state& timer_state,
        fast_task::time_point time_point,
        void* user_data,
        node_data data
    ) {
        return enter_unlock_and_wait_impl<true>(task_obj, address, mark_up_cb, check_cb, lock_address, make_unlock_cb, is_unlocked_cb, state, &timer_state, time_point, user_data, data);
    }

    enter_result FT_API enter_wait_on_address_lock(
        const task& task_obj,
        void* address,
        check_callback check_cb,
        lock_callback lock_cb,
        enter_state& state,
        void* user_data,
        node_data data,
        rollback_callback rollback_cb
    ) {
        return enter_wait_on_address_lock_impl<false>(task_obj, address, check_cb, lock_cb, state, nullptr, fast_task::time_point::max(), user_data, data, rollback_cb);
    }

    enter_result FT_API enter_wait_on_address_lock_until(
        const task& task_obj,
        void* address,
        check_callback check_cb,
        lock_callback lock_cb,
        enter_state& state,
        enter_state& timer_state,
        fast_task::time_point time_point,
        void* user_data,
        node_data data,
        rollback_callback rollback_cb
    ) {
        return enter_wait_on_address_lock_impl<true>(task_obj, address, check_cb, lock_cb, state, &timer_state, time_point, user_data, data, rollback_cb);
    }

    size_t FT_API wake_and_requeue_on_address(void* address, size_t process_count, size_t wake_count) {
        if (process_count == 0)
            return 0;

        bucket_t& bucket = glob.futex_global.get_bucket(address);
        size_t total_woken = 0;
        size_t remaining_to_wake = process_count;
        bool first_pass = true;

        for (;;) {
            fast_task::unique_lock guard(bucket.lock);

            wait_node_t* curr = bucket.head_for(address);
            while (curr && curr->wait_address != address)
                curr = curr->next_addr;

            if (!curr)
                return total_woken;

            if (!first_pass && curr->type == node_type::enter_wait_and_lock && curr->check_callback && curr->check_callback(address, curr->check_data) == check_result::park)
                return total_woken;

            wait_node_t *to_wake_head, *to_wake_tail;
            extract_waiters(bucket, curr, remaining_to_wake, to_wake_head, to_wake_tail);

            guard.unlock();

            auto batch = process_wakeups(to_wake_head, wake_count);
            total_woken += batch.woken;
            if (process_count == SIZE_MAX || batch.skipped == 0)
                return total_woken;
            first_pass = false;
            remaining_to_wake = batch.skipped;
        }
    }

    size_t FT_API wake_and_requeue_on_address_with(
        void* address,
        pre_release_callback pre_release,
        clear_waiter_callback clear_waiter,
        size_t process_count,
        size_t wake_count,
        void* user_data
    ) {
        if (!pre_release && !clear_waiter)
            return wake_and_requeue_on_address(address, process_count, wake_count);

        if (process_count == 0) {
            bucket_t& bucket = glob.futex_global.get_bucket(address);
            fast_task::unique_lock guard(bucket.lock);
            wait_node_t* curr = find_addr_head(bucket, address);
            if (pre_release)
                pre_release(address, 0, curr != nullptr, user_data);
            return 0;
        }

        bucket_t& bucket = glob.futex_global.get_bucket(address);
        size_t total_woken = 0;
        size_t remaining_to_wake = process_count;
        bool pre_released = false;

        for (;;) {
            fast_task::unique_lock guard(bucket.lock);

            wait_node_t* curr = find_addr_head(bucket, address);

            if (!curr) {
                if (!pre_released) {
                    if (pre_release)
                        pre_release(address, 0, false, user_data);
                } else if (clear_waiter) {
                    clear_waiter(address, user_data);
                } else if (pre_release) {
                    pre_release(address, 0, false, user_data);
                }
                return total_woken;
            }

            if (pre_released && curr->type == node_type::enter_wait_and_lock && curr->check_callback && curr->check_callback(address, curr->check_data) == check_result::park)
                return total_woken;

            wait_node_t *to_wake_head, *to_wake_tail;
            size_t extracted = extract_waiters(bucket, curr, remaining_to_wake, to_wake_head, to_wake_tail);
            bool has_remaining = (curr != nullptr);

            if (!pre_released) {
                if (pre_release)
                    pre_release(address, extracted, has_remaining, user_data);
                pre_released = true;
            } else if (!has_remaining) {
                if (clear_waiter)
                    clear_waiter(address, user_data);
                else if (pre_release)
                    pre_release(address, extracted, false, user_data);
            }

            guard.unlock();

            auto batch = process_wakeups(to_wake_head, wake_count);
            total_woken += batch.woken;
            if (process_count == SIZE_MAX || batch.skipped == 0)
                return total_woken;
            remaining_to_wake = batch.skipped;
        }
    }

    size_t FT_API wake_and_requeue_on_address_select(
        void* address,
        pre_release_callback pre_release,
        select_callback select_cb,
        size_t process_count,
        size_t wake_count,
        void* user_data
    ) {
        if (process_count == 0) {
            if (pre_release) {
                bucket_t& bucket = glob.futex_global.get_bucket(address);
                fast_task::unique_lock guard(bucket.lock);
                bool has_match = false;
                for_each_waiter(find_addr_head(bucket, address), [&](wait_node_t* w) noexcept {
                    if (select_cb(w->wait_address, {w->node_data}, true, user_data)) {
                        has_match = true;
                        return false;
                    }
                    return true;
                });
                pre_release(address, 0, has_match, user_data);
            }
            return 0;
        }

        bucket_t& bucket = glob.futex_global.get_bucket(address);
        size_t total_woken = 0;
        size_t remaining_to_wake = process_count;
        bool pre_released = false;

        for (;;) {
            fast_task::unique_lock guard(bucket.lock);

            wait_node_t* curr = find_addr_head(bucket, address);

            if (!curr) {
                if (pre_release)
                    pre_release(address, 0, false, user_data);
                return total_woken;
            }

            wait_node_t* first_match = nullptr;
            for_each_waiter(curr, [&](wait_node_t* w) noexcept {
                if (select_cb(w->wait_address, {w->node_data}, true, user_data)) {
                    first_match = w;
                    return false;
                }
                return true;
            });
            if (pre_released && first_match && first_match->type == node_type::enter_wait_and_lock && first_match->check_callback && first_match->check_callback(address, first_match->check_data) == check_result::park)
                return total_woken;

            wait_node_t *to_wake_head, *to_wake_tail;
            size_t extracted = extract_waiters_selected(bucket, curr, remaining_to_wake, select_cb, user_data, to_wake_head, to_wake_tail);

            bool has_remaining = false;
            for_each_waiter(find_addr_head(bucket, address), [&](wait_node_t* it) noexcept {
                if (select_cb(it->wait_address, {it->node_data}, false, user_data)) {
                    has_remaining = true;
                    return false;
                }
                return true;
            });

            if (!pre_released || !has_remaining) {
                if (pre_release)
                    pre_release(address, extracted, has_remaining, user_data);
                pre_released = true;
            }

            guard.unlock();

            auto batch = process_wakeups(to_wake_head, wake_count);
            total_woken += batch.woken;
            if (process_count == SIZE_MAX || batch.skipped == 0)
                return total_woken;
            remaining_to_wake = batch.skipped;
        }
    }

    namespace {
        template <bool FilterKey>
        size_t count_waiters_locked(void* address, node_data key, count_callback callback = nullptr, void* data = nullptr) {
            bucket_t& bucket = glob.futex_global.get_bucket(address);
            fast_task::lock_guard guard(bucket.lock);
            size_t count = 0;
            for_each_waiter(find_addr_head(bucket, address), [&]([[maybe_unused]] wait_node_t* curr) noexcept {
                if constexpr (!FilterKey)
                    ++count;
                else if (curr->node_data == key.data)
                    ++count;
                return true;
            });
            if (callback)
                callback(address, data, count);
            return count;
        }

        template <bool FilterKey>
        bool more_waiters_locked(void* address, size_t check_count, node_data key, bool_callback callback = nullptr, void* data = nullptr) {
            bucket_t& bucket = glob.futex_global.get_bucket(address);
            fast_task::lock_guard guard(bucket.lock);
            size_t count = 0;
            bool result = false;
            for_each_waiter(find_addr_head(bucket, address), [&]([[maybe_unused]] wait_node_t* curr) noexcept {
                if constexpr (FilterKey) {
                    if (curr->node_data != key.data)
                        return true;
                }
                if (++count > check_count) {
                    result = true;
                    return false;
                }
                return true;
            });
            if (callback)
                callback(address, data, result);
            return result;
        }

        template <bool FilterKey>
        size_t iterate_waiters_impl(void* address, iterate_callback callback, void* data, node_data key) {
            bucket_t& bucket = glob.futex_global.get_bucket(address);
            fast_task::lock_guard guard(bucket.lock);
            size_t count = 0;
            for_each_waiter(find_addr_head(bucket, address), [&]([[maybe_unused]] wait_node_t* curr) noexcept {
                if constexpr (FilterKey) {
                    if (curr->node_data != key.data)
                        return true;
                }
                waiter_info info{
                    .task_id = curr->waiter ? curr->waiter.get_id() : 0,
                    .key = node_data{curr->node_data},
                    .is_native = !curr->waiter
                };
                callback(address, data, info);
                ++count;
                return true;
            });
            return count;
        }
    }

    size_t FT_API wait_items_on(void* address, node_data key) {
        return count_waiters_locked<true>(address, key);
    }

    bool FT_API more_wait_items_on(void* address, size_t check_count, node_data key) {
        return more_waiters_locked<true>(address, check_count, key);
    }

    size_t FT_API wait_items_on(void* address, count_callback callback, void* data, node_data key) {
        return count_waiters_locked<true>(address, key, callback, data);
    }

    bool FT_API more_wait_items_on(void* address, size_t check_count, bool_callback callback, void* data, node_data key) {
        return more_waiters_locked<true>(address, check_count, key, callback, data);
    }

    bool FT_API has_waiters(void* address) {
        return more_waiters_locked<false>(address, 0, {0});
    }

    bool FT_API has_waiters(void* address, node_data key) {
        return more_waiters_locked<true>(address, 0, key);
    }

    bool FT_API has_waiters(void* address, bool_callback callback, void* data, node_data key) {
        return more_waiters_locked<true>(address, 0, key, callback, data);
    }

    size_t FT_API wait_items_on(void* address) {
        return count_waiters_locked<false>(address, {0});
    }

    bool FT_API more_wait_items_on(void* address, size_t check_count) {
        return more_waiters_locked<false>(address, check_count, {0});
    }

    size_t FT_API wait_items_on(void* address, count_callback callback, void* data) {
        return count_waiters_locked<false>(address, {0}, callback, data);
    }

    bool FT_API more_wait_items_on(void* address, size_t check_count, bool_callback callback, void* data) {
        return more_waiters_locked<false>(address, check_count, {0}, callback, data);
    }

    bool FT_API has_waiters(void* address, bool_callback callback, void* data) {
        return more_waiters_locked<false>(address, 0, {0}, callback, data);
    }

    size_t FT_API iterate_waiters(void* address, iterate_callback callback, void* data) {
        return iterate_waiters_impl<false>(address, callback, data, {0});
    }

    size_t FT_API iterate_waiters(void* address, iterate_callback callback, void* data, node_data key) {
        return iterate_waiters_impl<true>(address, callback, data, key);
    }
}
