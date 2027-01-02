// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_CORE_FUTEX_GLOBAL
#define FAST_TASK_CORE_FUTEX_GLOBAL

#include <atomic>
#include <cstdint>

#include <fast_task/futex.hpp>
#include <fast_task/native/spin_lock.hpp>
#include <fast_task/shared.hpp>
#include <fast_task/task.hpp>
#include <tasks/core/runtime/hdi.hpp>
#include <tasks/util/macro.hpp>

#if !defined(PLATFORM_WINDOWS) && !defined(PLATFORM_LINUX)
    #include <fast_task/native/condition_variable.hpp>
    #include <fast_task/native/mutex.hpp>
#endif

namespace fast_task {
    void FT_API_LOCAL native_futex_wait(std::atomic_uint32_t* address, uint32_t expected_value);
    bool FT_API_LOCAL native_futex_wait_until(std::atomic<uint32_t>* address, uint32_t expected_value, fast_task::time_point time_point);
    void FT_API_LOCAL native_futex_wake(std::atomic_uint32_t* address, uint32_t count);

    struct FT_API_LOCAL futex_global_t {
        enum class node_type : uint8_t {
            wait,
            unlock_and_wait,
            enter_wait_and_lock
        };

        struct wait_node {
            wait_node* next_addr = nullptr;
            wait_node* prev_addr = nullptr;

            wait_node* next_waiter = nullptr;
            wait_node* prev_waiter = nullptr;

            void* wait_address;
            std::atomic<node_type> type{node_type::wait};
            std::atomic<bool> in_bucket{false};
            bool needs_awake_check : 1 = false;
            bool is_timed_wait : 1 = false;
            bool lock_acquired : 1 = false;
            uint8_t node_data : 6 = 0;
            uint16_t awake_check = 0;
            std::atomic_uint32_t native_wake;
            task waiter;
            task_object* waiter_obj = nullptr;

            union {
                void* next_wait_addr;
                futex::check_callback check_callback;
            };

            union {
                futex::is_unlocked_callback next_wait_addr_check_callback;
                futex::lock_callback lock_callback;
            };

            futex::rollback_callback rollback_callback = nullptr;
            void* check_data = nullptr;
        };

        static constexpr size_t bucket_count = 4096;
        static constexpr size_t sub_heads = 4;

        struct alignas(hardware_destructive_interference_size) bucket {
            fast_task::native::spin_lock lock;
            wait_node* addresses[sub_heads]{};

            static size_t sub_index(void* addr) noexcept {
                size_t h = reinterpret_cast<size_t>(addr);
                h ^= (h >> 17) ^ (h >> 11) ^ (h >> 5);
                return (h >> 3) & (sub_heads - 1);
            }

            wait_node*& head_for(void* addr) noexcept {
                return addresses[sub_index(addr)];
            }
        };
        static_assert(sizeof(bucket) == hardware_destructive_interference_size,
                      "futex_global_t::bucket must fit in one cache line");

        bucket buckets[bucket_count];

#if !defined(PLATFORM_WINDOWS) && !defined(PLATFORM_LINUX)
        struct posix_futex_bucket {
            fast_task::native::mutex mtx;
            fast_task::native::condition_variable cv;
        };
        static constexpr size_t posix_bucket_count = 64;
        posix_futex_bucket posix_buckets[posix_bucket_count];

        posix_futex_bucket& get_posix_bucket(const void* addr) noexcept {
            const size_t h = (reinterpret_cast<uintptr_t>(addr) >> 2) ^ (reinterpret_cast<uintptr_t>(addr) >> 13);
            return posix_buckets[h & (posix_bucket_count - 1)];
        }
#endif

        inline bucket& get_bucket(void* addr) {
            size_t h = reinterpret_cast<size_t>(addr);
            h ^= (h >> 20) ^ (h >> 12);
            return buckets[(h ^ (h >> 7) ^ (h >> 4)) & 0xFFF];
        }
    };
}

#endif /* FAST_TASK_CORE_FUTEX_GLOBAL */
