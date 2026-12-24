// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <atomic>
#include <fast_task/internal/futex.hpp>
#include <fast_task/internal/task_object.hpp>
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

        void lock_0() {
            first.lock.lock();
            is_first_locked = true;
        }

        void lock_1() {
            second.lock.lock();
            is_second_locked = true;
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

        void lock_b0() {
            if (is_the_same || order)
                lock_0();
            else
                lock_1();
        }

        void lock_b1() {
            if (is_the_same)
                return;
            if (order)
                lock_1();
            else
                lock_0();
        }

        auto release_b0() {
            if (is_the_same || order)
                return release_0();
            else
                return release_1();
        }

        auto release_b1() {
            if (is_the_same)
                return release_0();
            if (order)
                return release_1();
            else
                return release_0();
        }
    };

    size_t extract_waiters(bucket_t& bucket, wait_node_t*& curr, size_t count, wait_node_t*& out_head, wait_node_t*& out_tail) {
        size_t extracted = 0;
        out_head = nullptr;
        out_tail = nullptr;

        while (curr && extracted < count) {
            wait_node_t* w = curr;
            wait_node_t* next_w = w->next_waiter;
            w->in_bucket = false;
            w->native_wake.store(0, std::memory_order_release);

            if (next_w) {
                next_w->next_addr = w->next_addr;
                next_w->prev_addr = w->prev_addr;

                if (w->next_addr)
                    w->next_addr->prev_addr = next_w;
                if (w->prev_addr)
                    w->prev_addr->next_addr = next_w;
                else
                    bucket.head_for(w->wait_address) = next_w;

                next_w->tail_waiter = (w->tail_waiter == w) ? next_w : w->tail_waiter;
                next_w->prev_waiter = nullptr;
                curr = next_w;
            } else {
                if (w->next_addr)
                    w->next_addr->prev_addr = w->prev_addr;
                if (w->prev_addr)
                    w->prev_addr->next_addr = w->next_addr;
                else
                    bucket.head_for(w->wait_address) = w->next_addr;
                curr = nullptr;
            }

            w->next_addr = nullptr;
            w->prev_addr = nullptr;
            w->next_waiter = nullptr;
            w->prev_waiter = nullptr;

            if (!out_head)
                out_head = w;
            else {
                out_tail->next_waiter = w;
                w->prev_waiter = out_tail;
            }
            out_tail = w;
            extracted++;
        }
        return extracted;
    }

    size_t extract_waiters_selected(bucket_t& bucket, wait_node_t*& curr, size_t max_count, bool (*select_callback)(void* address, node_data data, bool first), wait_node_t*& out_head, wait_node_t*& out_tail) {
        size_t extracted = 0;
        out_head = nullptr;
        out_tail = nullptr;
        bool first = true;

        while (curr && extracted < max_count) {
            wait_node_t* w = curr;
            wait_node_t* next_w = w->next_waiter;

            if (!select_callback(w->wait_address, {w->node_data}, first)) {
                curr = next_w;
                continue;
            }

            first = false;
            w->in_bucket = false;
            w->native_wake.store(0, std::memory_order_release);

            if (!w->prev_waiter) {
                if (next_w) {
                    next_w->next_addr = w->next_addr;
                    next_w->prev_addr = w->prev_addr;

                    if (w->next_addr)
                        w->next_addr->prev_addr = next_w;
                    if (w->prev_addr)
                        w->prev_addr->next_addr = next_w;
                    else
                        bucket.head_for(w->wait_address) = next_w;

                    next_w->tail_waiter = (w->tail_waiter == w) ? next_w : w->tail_waiter;
                    next_w->prev_waiter = nullptr;
                } else {
                    if (w->next_addr)
                        w->next_addr->prev_addr = w->prev_addr;
                    if (w->prev_addr)
                        w->prev_addr->next_addr = w->next_addr;
                    else
                        bucket.head_for(w->wait_address) = w->next_addr;
                }
            } else {
                wait_node_t* p = w->prev_waiter;
                p->next_waiter = next_w;
                if (next_w) {
                    next_w->prev_waiter = p;
                } else {
                    wait_node_t* head = p;
                    while (head->prev_waiter)
                        head = head->prev_waiter;
                    head->tail_waiter = p;
                }
            }

            curr = next_w;

            w->next_addr = nullptr;
            w->prev_addr = nullptr;
            w->next_waiter = nullptr;
            w->prev_waiter = nullptr;

            if (!out_head)
                out_head = w;
            else {
                out_tail->next_waiter = w;
                w->prev_waiter = out_tail;
            }
            out_tail = w;
            extracted++;
        }
        return extracted;
    }

    bool more_than_selector(wait_node_t* curr, size_t check_count, node_data key) {
        size_t found = 0;

        while (curr) {
            if (curr->node_data == key.data) {
                found++;
                if (found > check_count)
                    return true;
            }
            curr = curr->next_waiter;
        }
        return false;
    }

    void make_wait(bucket_t& bucket, wait_node_t* item) {
        item->in_bucket.store(true, std::memory_order_release);
        item->next_addr = nullptr;
        item->prev_addr = nullptr;
        item->next_waiter = nullptr;
        item->prev_waiter = nullptr;
        item->tail_waiter = item;

        wait_node_t*& head = bucket.head_for(item->wait_address);
        wait_node_t* curr = head;
        while (curr && curr->wait_address != item->wait_address)
            curr = curr->next_addr;

        if (curr) {
            item->prev_waiter = curr->tail_waiter;
            curr->tail_waiter->next_waiter = item;
            curr->tail_waiter = item;
        } else {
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

    inline bool is_task_timeout_expired(const task_object& wd) noexcept {
        constexpr auto timeout_disabled = fast_task::time_point::min().time_since_epoch().count();
        if (auto* ex = wd.exdata.load(std::memory_order_acquire)) {
            if (ex->timeout != timeout_disabled)
                return ex->timeout <= fast_task::clock::now().time_since_epoch().count();
        }
        return false;
    }

    wake_result wake_item_and_lock(wait_node_t* item) {
        if (item->waiter) {
            while (true) {
                task waiter = std::move(item->waiter);
                auto& wd = get_data(waiter);
                bool should_transfer = false;
                bool skipped = false;
                if (item->needs_awake_check) {
                    bool pre_claimed = false;
                    uint64_t cur = wd.control.load(std::memory_order_acquire);
                    for (;;) {
                        if (task_object::extract_awake_check(cur) != item->awake_check ||
                            (cur & static_cast<uint64_t>(task_object::state_f::awaked)) != 0 ||
                            (item->is_timed_wait && (cur & static_cast<uint64_t>(task_object::state_f::time_end)) != 0)) {
                            skipped = true;
                            break;
                        }
                        const bool cancelled = (cur & static_cast<uint64_t>(task_object::state_f::cancellation_requested)) != 0 ||
                                               task_object::extract_status(cur) == task_object::status_e::ended ||
                                               is_task_timeout_expired(wd);
                        if (cancelled) {
                            if (task_object::extract_status(cur) == task_object::status_e::ended) {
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
                        } else {
                            const uint64_t next = cur |
                                                  static_cast<uint64_t>(task_object::state_f::awaked) |
                                                  task_object::ctrl_lock_probing_bit;
                            if (wd.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                                pre_claimed = true;
                                break;
                            }
                        }
                    }
                    if (pre_claimed) {
                        if (item->lock_callback(item->wait_address, waiter, {item->node_data})) {
                            item->lock_acquired = true;
                            should_transfer = true;
                            uint64_t cur2 = wd.control.load(std::memory_order_acquire);
                            for (;;) {
                                uint64_t next2 = cur2 & ~task_object::ctrl_lock_probing_bit;
                                if (item->is_timed_wait)
                                    next2 &= ~static_cast<uint64_t>(task_object::state_f::time_end);
                                if (next2 == cur2 || wd.control.compare_exchange_weak(cur2, next2, std::memory_order_acq_rel, std::memory_order_acquire))
                                    break;
                            }
                        } else {
                            uint64_t cur2 = wd.control.load(std::memory_order_acquire);
                            for (;;) {
                                if (task_object::extract_status(cur2) == task_object::status_e::ended) {
                                    const uint64_t next2 = cur2 & ~task_object::ctrl_lock_probing_bit;
                                    if (next2 == cur2 || wd.control.compare_exchange_weak(cur2, next2, std::memory_order_acq_rel, std::memory_order_acquire)) {
                                        skipped = true;
                                        should_transfer = false;
                                        break;
                                    }
                                } else if ((item->is_timed_wait && (cur2 & static_cast<uint64_t>(task_object::state_f::time_end)) != 0) ||
                                           (cur2 & static_cast<uint64_t>(task_object::state_f::cancellation_requested)) != 0 ||
                                           is_task_timeout_expired(wd)) {
                                    const uint64_t next2 = cur2 & ~task_object::ctrl_lock_probing_bit;
                                    if (next2 == cur2 || wd.control.compare_exchange_weak(cur2, next2, std::memory_order_acq_rel, std::memory_order_acquire)) {
                                        skipped = true;
                                        should_transfer = true;
                                        break;
                                    }
                                } else {
                                    const uint64_t next2 = cur2 & ~(static_cast<uint64_t>(task_object::state_f::awaked) | task_object::ctrl_lock_probing_bit);
                                    if (wd.control.compare_exchange_weak(cur2, next2, std::memory_order_acq_rel, std::memory_order_acquire))
                                        break;
                                }
                            }
                        }
                    }
                } else {
                    const uint64_t cur = wd.control.load(std::memory_order_acquire);
                    const bool cancelled = (cur & static_cast<uint64_t>(task_object::state_f::cancellation_requested)) != 0 ||
                                           task_object::extract_status(cur) == task_object::status_e::ended ||
                                           is_task_timeout_expired(wd);
                    if (cancelled) {
                        if (task_object::extract_status(cur) != task_object::status_e::ended)
                            should_transfer = true;
                        skipped = true;
                    } else if (item->lock_callback(item->wait_address, waiter, {item->node_data})) {
                        item->lock_acquired = true;
                        should_transfer = true;
                    }
                }
                if (should_transfer || skipped) {
                    if ((item->native_wake.exchange(1, std::memory_order_acq_rel) & 0x100u) != 0)
                        native_futex_wake(&item->native_wake, 1);
                    if (should_transfer)
                        transfer_task(std::move(waiter));
                    return skipped ? wake_result::skipped : wake_result::woken;
                }
                item->waiter = std::move(waiter);
                bucket_t& bucket = glob.futex_global.get_bucket(item->wait_address);
                std::unique_lock guard(bucket.lock);
                if (!item->check_callback || !item->check_callback(item->wait_address, item->check_data)) {
                    make_wait(bucket, item);
                    if ((item->native_wake.exchange(2, std::memory_order_acq_rel) & 0x100u) != 0)
                        native_futex_wake(&item->native_wake, 1);
                    return wake_result::requeued;
                }
            }
        } else {
            while (!item->lock_callback(item->wait_address, item->waiter, {item->node_data})) {
                bucket_t& bucket = glob.futex_global.get_bucket(item->wait_address);
                std::unique_lock guard(bucket.lock);
                if (!item->check_callback || !item->check_callback(item->wait_address, item->check_data)) {
                    make_wait(bucket, item);
                    if ((item->native_wake.exchange(2, std::memory_order_acq_rel) & 0x100u) != 0)
                        native_futex_wake(&item->native_wake, 1);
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
                    if (task_object::extract_awake_check(cur) != item->awake_check ||
                        (cur & static_cast<uint64_t>(task_object::state_f::awaked)) != 0 ||
                        (item->is_timed_wait && (cur & static_cast<uint64_t>(task_object::state_f::time_end)) != 0)) {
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
            if ((item->native_wake.exchange(1, std::memory_order_acq_rel) & 0x100u) != 0)
                native_futex_wake(&item->native_wake, 1);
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
                         task_object::extract_status(cur) == task_object::status_e::ended ||
                         is_task_timeout_expired(wd))) {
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
            if (head->next_wait_addr_check_callback(head->next_wait_addr, false))
                return wake_item(head);
        }
        void* next_addr = head->next_wait_addr;
        bucket_t& bucket = glob.futex_global.get_bucket(next_addr);
        std::unique_lock guard(bucket.lock);
        std::atomic_ref<void*>(head->wait_address).store(next_addr, std::memory_order_release);
        head->type.store(node_type::wait, std::memory_order_release);
        if (head->next_wait_addr_check_callback(next_addr, true)) {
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
        if (!w->prev_waiter) {
            wait_node_t* next_w = w->next_waiter;
            if (next_w) {
                next_w->next_addr = w->next_addr;
                next_w->prev_addr = w->prev_addr;
                if (w->next_addr)
                    w->next_addr->prev_addr = next_w;
                if (w->prev_addr)
                    w->prev_addr->next_addr = next_w;
                else
                    bucket.head_for(w->wait_address) = next_w;
                next_w->tail_waiter = (w->tail_waiter == w) ? next_w : w->tail_waiter;
                next_w->prev_waiter = nullptr;
            } else {
                if (w->next_addr)
                    w->next_addr->prev_addr = w->prev_addr;
                if (w->prev_addr)
                    w->prev_addr->next_addr = w->next_addr;
                else
                    bucket.head_for(w->wait_address) = w->next_addr;
            }
        } else {
            wait_node_t* p = w->prev_waiter;
            wait_node_t* n = w->next_waiter;
            p->next_waiter = n;

            if (n) {
                n->prev_waiter = p;
            } else {
                wait_node_t* head = p;
                while (head->prev_waiter)
                    head = head->prev_waiter;
                head->tail_waiter = p;
            }
        }

        w->next_addr = nullptr;
        w->prev_addr = nullptr;
        w->next_waiter = nullptr;
        w->prev_waiter = nullptr;
    }

    bool ___more_wait_items_on(bucket_t& bucket, void* address, size_t check_count) {
        wait_node_t* curr = bucket.head_for(address);
        while (curr && curr->wait_address != address)
            curr = curr->next_addr;

        if (!curr)
            return false;

        size_t count = 0;

        while (curr) {
            curr = curr->next_waiter;
            count++;
            if (count > check_count)
                return true;
        }
        return false;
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
                if (std::atomic_ref<void*>(me.wait_address).load(std::memory_order_acquire) != addr)
                    continue;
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
                rollback_callback(wait_address, owner_task_id, {node_data});
            }
        }
    };

    static_assert(sizeof(self_remove) <= sizeof(enter_state::data), "self_remove must fit inside enter_state::data");

    void FT_API wait_on_address(void* address, bool (*check_callback)(void*, void*), void* user_data, node_data data) {
        bucket_t& bucket = glob.futex_global.get_bucket(address);
        std::unique_lock guard(bucket.lock);

        if (check_callback(address, user_data))
            return;

        wait_node_t me;
        me.wait_address = address;
        me.type = node_type::wait;
        me.native_wake.store(0, std::memory_order_relaxed);
        me.node_data = data.data;
        auto loc = get_loc();
        if (loc && loc->is_task_thread && loc->curr_task) {
            get_data(loc->curr_task).reset_wait_flags();
            me.waiter = loc->curr_task;
            me.needs_awake_check = true;
            me.is_timed_wait = false;
            me.awake_check = get_data(loc->curr_task).get_awake_check();
            make_wait(bucket, &me);
            wait_node_cleanup_guard cleanup{me};
            swapCtxUnlock(*guard.release());
            cleanup.dismiss();
            if (me.native_wake.load(std::memory_order_acquire) != 1)
                cancel_or_wait_node(me);
            if (auto* resumed_loc = get_loc(); resumed_loc && resumed_loc->curr_task)
                get_data(resumed_loc->curr_task).reset_wait_flags();
        } else {
            make_wait(bucket, &me);
            guard.unlock();

            for (uint32_t cur = me.native_wake.load(std::memory_order_acquire); cur != 1; cur = me.native_wake.load(std::memory_order_acquire))
                native_futex_wait(&me.native_wake, cur);
        }
    }

    bool FT_API wait_on_address_until(void* address, bool (*check_callback)(void*, void*), fast_task::time_point time_point, void* user_data, node_data data) {
        bucket_t& bucket = glob.futex_global.get_bucket(address);
        std::unique_lock guard(bucket.lock);

        if (check_callback(address, user_data))
            return true;

        if (fast_task::is_no_deadline(time_point) || fast_task::clock::now() >= time_point)
            return false;

        wait_node_t me;
        me.wait_address = address;
        me.type = node_type::wait;
        me.native_wake.store(0, std::memory_order_relaxed);
        me.node_data = data.data;

        auto loc = get_loc();
        if (loc && loc->is_task_thread && loc->curr_task) {
            const bool unbounded = (time_point == fast_task::time_point::max());
            get_data(loc->curr_task).reset_wait_flags();
            me.waiter = loc->curr_task;
            me.needs_awake_check = true;
            me.is_timed_wait = !unbounded;
            me.awake_check = get_data(loc->curr_task).get_awake_check();
            make_wait(bucket, &me);

            timer_node timer{};
            if (!unbounded) {
                loc->pending_timer = time_point;
                loc->pending_timer_node = &timer;
            }
            wait_node_cleanup_guard cleanup{me};
            swapCtxUnlock(*guard.release());
            cleanup.dismiss();

            const bool timed_out = get_loc()->curr_task.has_wait_timed_out();
            if (timed_out || me.native_wake.load(std::memory_order_acquire) != 1)
                return cancel_or_wait_node(me);
            return true;
        } else {
            make_wait(bucket, &me);
            guard.unlock();

            for (uint32_t cur = me.native_wake.load(std::memory_order_acquire); cur != 1; cur = me.native_wake.load(std::memory_order_acquire)) {
                if (!native_futex_wait_until(&me.native_wake, cur, time_point))
                    return cancel_or_wait_node(me);
            }
            return true;
        }
    }

    static void process_pending_wakeup(void* raw_node) {
        if (raw_node)
            process_wakeups(static_cast<wait_node_t*>(raw_node), 1);
    }

    void FT_API unlock_and_wait(
        void* address,
        void (*mark_up_callback)(void* address),
        bool (*check_callback)(void*, void*),
        void* lock_address,
        bool (*make_unlock_callback)(void*, bool more_waiters_present),
        bool (*is_unlocked_callback)(void*, bool),
        void* user_data,
        node_data data
    ) {
        bucket_t& bucket = glob.futex_global.get_bucket(address);
        bucket_t& lock_bucket = glob.futex_global.get_bucket(lock_address);
        two_bucket_guard guard(bucket, lock_bucket);
        mark_up_callback(address);
        wait_node_t* waiting_node = nullptr;
        if (make_unlock_callback(lock_address, ___more_wait_items_on(lock_bucket, lock_address, 1)))
            waiting_node = extract_one(lock_bucket, lock_address);
        guard.unlock_b1();

        if (check_callback(address, user_data)) {
            guard.unlock_b0();
            if (waiting_node)
                process_wakeups(waiting_node, 1);
            return;
        }

        wait_node_t me;
        me.wait_address = address;
        me.next_wait_addr = lock_address;
        me.next_wait_addr_check_callback = is_unlocked_callback;
        me.type = node_type::unlock_and_wait;
        me.native_wake.store(0, std::memory_order_relaxed);
        me.node_data = data.data;

        auto loc = get_loc();
        if (loc && loc->is_task_thread && loc->curr_task) {
            get_data(loc->curr_task).reset_wait_flags();
            me.waiter = loc->curr_task;
            me.needs_awake_check = true;
            me.is_timed_wait = false;
            me.awake_check = get_data(loc->curr_task).get_awake_check();
            make_wait(bucket, &me);
            wait_node_cleanup_guard cleanup{me};
            if (waiting_node) {
                loc->pending_post_unlock_fn = &process_pending_wakeup;
                loc->pending_post_unlock_arg = waiting_node;
            }
            swapCtxUnlock(*guard.release_b0());
            cleanup.dismiss();
            if (me.native_wake.load(std::memory_order_acquire) != 1)
                cancel_or_wait_node(me);
            if (auto* resumed_loc = get_loc(); resumed_loc && resumed_loc->curr_task)
                get_data(resumed_loc->curr_task).reset_wait_flags();
        } else {
            make_wait(bucket, &me);
            guard.unlock_b0();
            if (waiting_node)
                process_wakeups(waiting_node, 1);

            for (uint32_t cur = me.native_wake.load(std::memory_order_acquire); cur != 1; cur = me.native_wake.load(std::memory_order_acquire))
                native_futex_wait(&me.native_wake, cur);
        }
    }

    bool FT_API unlock_and_wait_until(
        void* address,
        void (*mark_up_callback)(void* address),
        bool (*check_callback)(void*, void*),
        void* lock_address,
        bool (*make_unlock_callback)(void*, bool more_waiters_present),
        bool (*is_unlocked_callback)(void*, bool),
        fast_task::time_point time_point,
        void* user_data,
        node_data data
    ) {
        bucket_t& bucket = glob.futex_global.get_bucket(address);
        bucket_t& lock_bucket = glob.futex_global.get_bucket(lock_address);
        two_bucket_guard guard(bucket, lock_bucket);
        mark_up_callback(address);
        wait_node_t* waiting_node = nullptr;
        if (make_unlock_callback(lock_address, ___more_wait_items_on(lock_bucket, lock_address, 1)))
            waiting_node = extract_one(lock_bucket, lock_address);
        guard.unlock_b1();

        if (check_callback(address, user_data)) {
            guard.unlock_b0();
            if (waiting_node)
                process_wakeups(waiting_node, 1);
            return true;
        }

        if (fast_task::is_no_deadline(time_point) || fast_task::clock::now() >= time_point) {
            guard.unlock_b0();
            if (waiting_node)
                process_wakeups(waiting_node, 1);
            return false;
        }

        wait_node_t me;
        me.wait_address = address;
        me.next_wait_addr = lock_address;
        me.next_wait_addr_check_callback = is_unlocked_callback;
        me.type = node_type::unlock_and_wait;
        me.native_wake.store(0, std::memory_order_relaxed);
        me.node_data = data.data;

        auto loc = get_loc();
        if (loc && loc->is_task_thread && loc->curr_task) {
            const bool unbounded = (time_point == fast_task::time_point::max());
            get_data(loc->curr_task).reset_wait_flags();
            me.waiter = loc->curr_task;
            me.needs_awake_check = true;
            me.is_timed_wait = !unbounded;
            me.awake_check = get_data(loc->curr_task).get_awake_check();
            make_wait(bucket, &me);

            timer_node timer{};
            if (!unbounded) {
                loc->pending_timer = time_point;
                loc->pending_timer_node = &timer;
            }
            wait_node_cleanup_guard cleanup{me};
            if (waiting_node) {
                loc->pending_post_unlock_fn = &process_pending_wakeup;
                loc->pending_post_unlock_arg = waiting_node;
            }
            swapCtxUnlock(*guard.release_b0());
            cleanup.dismiss();

            const bool timed_out = get_loc()->curr_task.has_wait_timed_out();
            if (timed_out || me.native_wake.load(std::memory_order_acquire) != 1)
                return cancel_or_wait_node(me);
            return true;
        } else {
            make_wait(bucket, &me);
            guard.unlock_b0();
            if (waiting_node)
                process_wakeups(waiting_node, 1);

            for (uint32_t cur = me.native_wake.load(std::memory_order_acquire); cur != 1; cur = me.native_wake.load(std::memory_order_acquire)) {
                if (!native_futex_wait_until(&me.native_wake, cur, time_point))
                    return cancel_or_wait_node(me);
            }
            return true;
        }
    }

    bool FT_API enter_wait_on_address(
        const task& task_obj,
        void* address,
        bool (*check_callback)(void*, void*),
        enter_state& state,
        void* user_data,
        node_data data
    ) {
        bucket_t& bucket = glob.futex_global.get_bucket(address);
        std::lock_guard guard(bucket.lock);

        if (check_callback(address, user_data))
            return true;

        wait_node_t* me = state.template use<self_remove>();
        get_data(task_obj).set_awaked(false);
        me->wait_address = address;
        me->waiter = task_obj;
        me->needs_awake_check = true;
        me->is_timed_wait = false;
        me->awake_check = get_data(task_obj).get_awake_check();
        me->type = node_type::wait;
        me->native_wake.store(0, std::memory_order_relaxed);
        me->node_data = data.data;
        make_wait(bucket, me);
        return false;
    }

    bool FT_API enter_wait_on_address_until(
        const task& task_obj,
        void* address,
        bool (*check_callback)(void*, void*),
        enter_state& state,
        fast_task::time_point time_point,
        void* user_data,
        node_data data
    ) {
        bucket_t& bucket = glob.futex_global.get_bucket(address);
        std::lock_guard guard(bucket.lock);

        if (check_callback(address, user_data))
            return true;

        if (fast_task::is_no_deadline(time_point) || fast_task::clock::now() >= time_point) {
            get_data(task_obj).set_time_end(true);
            return true;
        }

        const bool unbounded = (time_point == fast_task::time_point::max());
        wait_node_t* me = state.template use<self_remove>();
        get_data(task_obj).set_awaked(false);
        me->wait_address = address;
        me->waiter = task_obj;
        me->needs_awake_check = true;
        me->is_timed_wait = !unbounded;
        me->awake_check = get_data(task_obj).get_awake_check();
        me->type = node_type::wait;
        me->native_wake.store(0, std::memory_order_relaxed);
        me->node_data = data.data;
        make_wait(bucket, me);

        if (!unbounded)
            fast_task::makeTimeWait_extern(task_obj, time_point);

        return false;
    }

    bool FT_API enter_unlock_and_wait(
        const task& task_obj,
        void* address,
        void (*mark_up_callback)(void* address),
        bool (*check_callback)(void*, void*),
        void* lock_address,
        bool (*make_unlock_callback)(void*, bool more_waiters_present),
        bool (*is_unlocked_callback)(void*, bool),
        enter_state& state,
        void* user_data,
        node_data data
    ) {
        bucket_t& bucket = glob.futex_global.get_bucket(address);
        bucket_t& lock_bucket = glob.futex_global.get_bucket(lock_address);
        wait_node_t* waiting_node = nullptr;
        bool already_ready = false;
        {
            two_bucket_guard guard(bucket, lock_bucket);
            mark_up_callback(address);
            if (make_unlock_callback(lock_address, ___more_wait_items_on(lock_bucket, lock_address, 1)))
                waiting_node = extract_one(lock_bucket, lock_address);
            guard.unlock_b1();
            if (check_callback(address, user_data)) {
                already_ready = true;
            } else {
                wait_node_t* me = state.template use<self_remove>();
                get_data(task_obj).set_awaked(false);
                me->wait_address = address;
                me->next_wait_addr = lock_address;
                me->next_wait_addr_check_callback = is_unlocked_callback;
                me->waiter = task_obj;
                me->needs_awake_check = true;
                me->is_timed_wait = false;
                me->awake_check = get_data(task_obj).get_awake_check();
                me->type = node_type::unlock_and_wait;
                me->native_wake.store(0, std::memory_order_relaxed);
                me->node_data = data.data;
                make_wait(bucket, me);
            }
        }
        if (waiting_node)
            process_wakeups(waiting_node, 1);
        return already_ready;
    }

    bool FT_API enter_unlock_and_wait_until(
        const task& task_obj,
        void* address,
        void (*mark_up_callback)(void* address),
        bool (*check_callback)(void*, void*),
        void* lock_address,
        bool (*make_unlock_callback)(void*, bool more_waiters_present),
        bool (*is_unlocked_callback)(void*, bool mark_request),
        enter_state& state,
        fast_task::time_point time_point,
        void* user_data,
        node_data data
    ) {
        bucket_t& bucket = glob.futex_global.get_bucket(address);
        bucket_t& lock_bucket = glob.futex_global.get_bucket(lock_address);
        wait_node_t* waiting_node = nullptr;
        bool already_ready = false;
        {
            two_bucket_guard guard(bucket, lock_bucket);
            mark_up_callback(address);
            if (make_unlock_callback(lock_address, ___more_wait_items_on(lock_bucket, lock_address, 1)))
                waiting_node = extract_one(lock_bucket, lock_address);
            guard.unlock_b1();
            if (check_callback(address, user_data)) {
                already_ready = true;
            } else if (fast_task::is_no_deadline(time_point) || fast_task::clock::now() >= time_point) {
                get_data(task_obj).set_time_end(true);
                already_ready = true;
            } else {
                const bool unbounded = (time_point == fast_task::time_point::max());
                wait_node_t* me = state.template use<self_remove>();
                get_data(task_obj).set_awaked(false);
                me->wait_address = address;
                me->next_wait_addr = lock_address;
                me->next_wait_addr_check_callback = is_unlocked_callback;
                me->waiter = task_obj;
                me->needs_awake_check = true;
                me->is_timed_wait = !unbounded;
                me->awake_check = get_data(task_obj).get_awake_check();
                me->type = node_type::unlock_and_wait;
                me->native_wake.store(0, std::memory_order_relaxed);
                me->node_data = data.data;
                make_wait(bucket, me);

                if (!unbounded)
                    fast_task::makeTimeWait_extern(task_obj, time_point);
            }
        }
        if (waiting_node)
            process_wakeups(waiting_node, 1);
        return already_ready;
    }

    bool FT_API enter_wait_on_address_lock(
        const task& task_obj,
        void* address,
        bool (*check_callback)(void*, void*),
        bool (*lock_callback)(void*, const task& task_obj, node_data),
        enter_state& state,
        void* user_data,
        node_data data,
        void (*rollback_callback)(void* address, size_t task_id, node_data) noexcept
    ) {
        bucket_t& bucket = glob.futex_global.get_bucket(address);
        std::unique_lock guard(bucket.lock);

        while (check_callback(address, user_data)) {
            if (lock_callback(address, task_obj, data))
                return true;
        }

        wait_node_t* me = state.template use<self_remove>();
        get_data(task_obj).set_awaked(false);
        me->wait_address = address;
        me->check_callback = check_callback;
        me->check_data = user_data;
        me->lock_callback = lock_callback;
        me->rollback_callback = rollback_callback;
        me->waiter = task_obj;
        me->waiter_obj = &get_data(task_obj);
        me->owner_task_id = task_obj.get_id();
        me->needs_awake_check = true;
        me->is_timed_wait = false;
        me->lock_acquired = false;
        me->awake_check = get_data(task_obj).get_awake_check();
        me->type = node_type::enter_wait_and_lock;
        me->native_wake.store(0, std::memory_order_relaxed);
        me->node_data = data.data;
        make_wait(bucket, me);
        return false;
    }

    bool FT_API enter_wait_on_address_lock_until(
        const task& task_obj,
        void* address,
        bool (*check_callback)(void*, void*),
        bool (*lock_callback)(void*, const task& task_obj, node_data),
        enter_state& state,
        fast_task::time_point time_point,
        void* user_data,
        node_data data,
        void (*rollback_callback)(void* address, size_t task_id, node_data) noexcept
    ) {
        bucket_t& bucket = glob.futex_global.get_bucket(address);
        std::unique_lock guard(bucket.lock);

        while (check_callback(address, user_data)) {
            if (lock_callback(address, task_obj, data))
                return true;
        }

        if (fast_task::is_no_deadline(time_point) || fast_task::clock::now() >= time_point) {
            get_data(task_obj).set_time_end(true);
            return true;
        }

        const bool unbounded = (time_point == fast_task::time_point::max());
        wait_node_t* me = state.template use<self_remove>();
        get_data(task_obj).set_awaked(false);
        me->wait_address = address;
        me->check_callback = check_callback;
        me->check_data = user_data;
        me->lock_callback = lock_callback;
        me->rollback_callback = rollback_callback;
        me->waiter = task_obj;
        me->waiter_obj = &get_data(task_obj);
        me->owner_task_id = task_obj.get_id();
        me->needs_awake_check = true;
        me->is_timed_wait = !unbounded;
        me->lock_acquired = false;
        me->awake_check = get_data(task_obj).get_awake_check();
        me->type = node_type::enter_wait_and_lock;
        me->native_wake.store(0, std::memory_order_relaxed);
        me->node_data = data.data;
        make_wait(bucket, me);

        if (!unbounded)
            fast_task::makeTimeWait_extern(task_obj, time_point);

        return false;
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

            if (!first_pass && curr->type == node_type::enter_wait_and_lock && curr->check_callback && !curr->check_callback(address, curr->check_data))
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

    namespace {
        size_t wake_and_requeue_on_address_impl(
            void* address,
            void (*pre_release)(void*, size_t, bool has_remaining),
            void (*clear_waiter)(void*),
            size_t process_count,
            size_t wake_count
        ) {
            if (process_count == 0) {
                bucket_t& bucket = glob.futex_global.get_bucket(address);
                fast_task::unique_lock guard(bucket.lock);
                wait_node_t* curr = bucket.head_for(address);
                while (curr && curr->wait_address != address)
                    curr = curr->next_addr;
                pre_release(address, 0, curr != nullptr);
                return 0;
            }

            bucket_t& bucket = glob.futex_global.get_bucket(address);
            size_t total_woken = 0;
            size_t remaining_to_wake = process_count;
            bool pre_released = false;

            for (;;) {
                fast_task::unique_lock guard(bucket.lock);

                wait_node_t* curr = bucket.head_for(address);
                while (curr && curr->wait_address != address)
                    curr = curr->next_addr;

                if (!curr) {
                    if (!pre_released)
                        pre_release(address, 0, false);
                    else if (clear_waiter)
                        clear_waiter(address);
                    else
                        pre_release(address, 0, false);
                    return total_woken;
                }

                if (pre_released && curr->type == node_type::enter_wait_and_lock && curr->check_callback && !curr->check_callback(address, curr->check_data))
                    return total_woken;

                wait_node_t *to_wake_head, *to_wake_tail;
                size_t extracted = extract_waiters(bucket, curr, remaining_to_wake, to_wake_head, to_wake_tail);
                bool has_remaining = (curr != nullptr);

                if (!pre_released) {
                    pre_release(address, extracted, has_remaining);
                    pre_released = true;
                } else if (!has_remaining) {
                    if (clear_waiter)
                        clear_waiter(address);
                    else
                        pre_release(address, extracted, false);
                }

                guard.unlock();

                auto batch = process_wakeups(to_wake_head, wake_count);
                total_woken += batch.woken;
                if (process_count == SIZE_MAX || batch.skipped == 0)
                    return total_woken;
                remaining_to_wake = batch.skipped;
            }
        }
    }

    size_t FT_API wake_and_requeue_on_address(void* address, void (*pre_release)(void*, size_t, bool has_remaining), size_t process_count, size_t wake_count) {
        return wake_and_requeue_on_address_impl(address, pre_release, nullptr, process_count, wake_count);
    }

    size_t FT_API wake_and_requeue_on_address(void* address, void (*pre_release)(void*, size_t, bool has_remaining), void (*clear_waiter)(void*), size_t process_count, size_t wake_count) {
        return wake_and_requeue_on_address_impl(address, pre_release, clear_waiter, process_count, wake_count);
    }

    size_t FT_API wake_and_requeue_on_address_select(void* address, void (*pre_release)(void*, size_t, bool has_remaining), bool (*select_callback)(void* address, node_data data, bool first), size_t process_count, size_t wake_count) {
        if (process_count == 0)
            return 0;

        bucket_t& bucket = glob.futex_global.get_bucket(address);
        size_t total_woken = 0;
        size_t remaining_to_wake = process_count;
        bool pre_released = false;

        for (;;) {
            fast_task::unique_lock guard(bucket.lock);

            wait_node_t* curr = bucket.head_for(address);
            while (curr && curr->wait_address != address)
                curr = curr->next_addr;

            if (!curr) {
                pre_release(address, 0, false);
                return total_woken;
            }

            wait_node_t* first_match = nullptr;
            for (wait_node_t* w = curr; w; w = w->next_waiter) {
                if (select_callback(w->wait_address, {w->node_data}, true)) {
                    first_match = w;
                    break;
                }
            }
            if (pre_released && first_match && first_match->type == node_type::enter_wait_and_lock && first_match->check_callback && !first_match->check_callback(address, first_match->check_data))
                return total_woken;

            wait_node_t *to_wake_head, *to_wake_tail;
            size_t extracted = extract_waiters_selected(bucket, curr, remaining_to_wake, select_callback, to_wake_head, to_wake_tail);

            bool has_remaining = false;
            for (wait_node_t* it = bucket.head_for(address); it; it = it->next_addr) {
                if (it->wait_address != address)
                    continue;
                for (wait_node_t* w = it; w; w = w->next_waiter) {
                    if (select_callback(w->wait_address, {w->node_data}, false)) {
                        has_remaining = true;
                        break;
                    }
                }
                break;
            }

            if (!pre_released || !has_remaining) {
                pre_release(address, extracted, has_remaining);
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

    size_t FT_API wait_items_on(void* address, node_data key) {
        bucket_t& bucket = glob.futex_global.get_bucket(address);
        fast_task::lock_guard guard(bucket.lock);

        wait_node_t* curr = bucket.head_for(address);
        while (curr && curr->wait_address != address)
            curr = curr->next_addr;

        if (!curr)
            return 0;

        size_t count = 0;

        while (curr) {
            if (curr->node_data == key.data)
                count++;
            curr = curr->next_waiter;
        }
        return count;
    }

    bool FT_API more_wait_items_on(void* address, size_t check_count, node_data key) {
        bucket_t& bucket = glob.futex_global.get_bucket(address);
        fast_task::lock_guard guard(bucket.lock);
        wait_node_t* curr = bucket.head_for(address);
        while (curr && curr->wait_address != address)
            curr = curr->next_addr;
        return more_than_selector(curr, check_count, key);
    }

    size_t FT_API wait_items_on(void* address, void (*callback)(void* address, void* data, size_t result), void* data, node_data key) {
        bucket_t& bucket = glob.futex_global.get_bucket(address);
        fast_task::lock_guard guard(bucket.lock);

        wait_node_t* curr = bucket.head_for(address);
        while (curr && curr->wait_address != address)
            curr = curr->next_addr;

        if (!curr) {
            callback(address, data, 0);
            return false;
        }

        size_t count = 0;

        while (curr) {
            if (curr->node_data == key.data)
                count++;
            curr = curr->next_waiter;
        }
        callback(address, data, count);
        return count;
    }

    bool FT_API more_wait_items_on(void* address, size_t check_count, void (*callback)(void* address, void* data, bool result), void* data, node_data key) {
        bucket_t& bucket = glob.futex_global.get_bucket(address);
        fast_task::lock_guard guard(bucket.lock);

        wait_node_t* curr = bucket.head_for(address);
        while (curr && curr->wait_address != address)
            curr = curr->next_addr;

        if (!curr) {
            callback(address, data, false);
            return false;
        }

        size_t count = 0;

        while (curr) {
            if (curr->node_data == key.data) {
                count++;
                if (count > check_count) {
                    callback(address, data, true);
                    return true;
                }
            }
            curr = curr->next_waiter;
        }
        callback(address, data, false);
        return false;
    }

    bool FT_API has_waiters(void* address) {
        bucket_t& bucket = glob.futex_global.get_bucket(address);
        fast_task::lock_guard guard(bucket.lock);

        wait_node_t* curr = bucket.head_for(address);
        while (curr && curr->wait_address != address)
            curr = curr->next_addr;

        return curr != nullptr;
    }

    bool FT_API has_waiters(void* address, node_data key) {
        bucket_t& bucket = glob.futex_global.get_bucket(address);
        fast_task::lock_guard guard(bucket.lock);

        wait_node_t* curr = bucket.head_for(address);
        while (curr && curr->wait_address != address)
            curr = curr->next_addr;

        return more_than_selector(curr, 0, key);
    }

    bool FT_API has_waiters(void* address, void (*callback)(void* address, void* data, bool result), void* data, node_data key) {
        bucket_t& bucket = glob.futex_global.get_bucket(address);
        fast_task::lock_guard guard(bucket.lock);

        wait_node_t* curr = bucket.head_for(address);
        while (curr && curr->wait_address != address)
            curr = curr->next_addr;
        auto res = more_than_selector(curr, 0, key);
        callback(address, data, res);
        return res;
    }

    size_t FT_API wait_items_on(void* address) {
        bucket_t& bucket = glob.futex_global.get_bucket(address);
        fast_task::lock_guard guard(bucket.lock);

        wait_node_t* curr = bucket.head_for(address);
        while (curr && curr->wait_address != address)
            curr = curr->next_addr;

        if (!curr)
            return 0;

        size_t count = 0;

        while (curr) {
            curr = curr->next_waiter;
            count++;
        }
        return count;
    }

    bool FT_API more_wait_items_on(void* address, size_t check_count) {
        bucket_t& bucket = glob.futex_global.get_bucket(address);
        fast_task::lock_guard guard(bucket.lock);
        wait_node_t* curr = bucket.head_for(address);
        while (curr && curr->wait_address != address)
            curr = curr->next_addr;
        return ___more_wait_items_on(bucket, address, check_count);
    }

    size_t FT_API wait_items_on(void* address, void (*callback)(void* address, void* data, size_t result), void* data) {
        bucket_t& bucket = glob.futex_global.get_bucket(address);
        fast_task::lock_guard guard(bucket.lock);

        wait_node_t* curr = bucket.head_for(address);
        while (curr && curr->wait_address != address)
            curr = curr->next_addr;

        if (!curr) {
            callback(address, data, 0);
            return false;
        }

        size_t count = 0;

        while (curr) {
            curr = curr->next_waiter;
            count++;
        }
        callback(address, data, count);
        return count;
    }

    bool FT_API more_wait_items_on(void* address, size_t check_count, void (*callback)(void* address, void* data, bool result), void* data) {
        bucket_t& bucket = glob.futex_global.get_bucket(address);
        fast_task::lock_guard guard(bucket.lock);

        wait_node_t* curr = bucket.head_for(address);
        while (curr && curr->wait_address != address)
            curr = curr->next_addr;

        if (!curr) {
            callback(address, data, false);
            return false;
        }

        size_t count = 0;

        while (curr) {
            count++;
            if (count > check_count) {
                callback(address, data, true);
                return true;
            }
            curr = curr->next_waiter;
        }
        callback(address, data, false);
        return false;
    }

    bool FT_API has_waiters(void* address, void (*callback)(void* address, void* data, bool result), void* data) {
        bucket_t& bucket = glob.futex_global.get_bucket(address);
        fast_task::lock_guard guard(bucket.lock);

        wait_node_t* curr = bucket.head_for(address);
        while (curr && curr->wait_address != address)
            curr = curr->next_addr;
        auto res = curr != nullptr;
        callback(address, data, res);
        return res;
    }

    size_t FT_API iterate_waiters(void* address, void (*callback)(void* address, void* data, const waiter_info& info), void* data) {
        bucket_t& bucket = glob.futex_global.get_bucket(address);
        fast_task::lock_guard guard(bucket.lock);

        wait_node_t* curr = bucket.head_for(address);
        while (curr && curr->wait_address != address)
            curr = curr->next_addr;

        if (!curr)
            return 0;

        size_t count = 0;
        while (curr) {
            size_t id = curr->waiter ? curr->waiter.get_id() : 0;
            waiter_info info{
                .task_id = id,
                .key = node_data{curr->node_data},
                .is_native = !curr->waiter
            };
            callback(address, data, info);
            ++count;
            curr = curr->next_waiter;
        }
        return count;
    }

    size_t FT_API iterate_waiters(void* address, void (*callback)(void* address, void* data, const waiter_info& info), void* data, node_data key) {
        bucket_t& bucket = glob.futex_global.get_bucket(address);
        fast_task::lock_guard guard(bucket.lock);

        wait_node_t* curr = bucket.head_for(address);
        while (curr && curr->wait_address != address)
            curr = curr->next_addr;

        if (!curr)
            return 0;

        size_t count = 0;
        while (curr) {
            if (curr->node_data == key.data) {
                size_t id = curr->waiter ? curr->waiter.get_id() : 0;
                waiter_info info{
                    .task_id = id,
                    .key = node_data{curr->node_data},
                    .is_native = !curr->waiter
                };
                callback(address, data, info);
                ++count;
            }
            curr = curr->next_waiter;
        }
        return count;
    }
}
