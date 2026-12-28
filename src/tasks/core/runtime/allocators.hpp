// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_CORE_ALLOCATORS
#define FAST_TASK_CORE_ALLOCATORS

#include <atomic>
#include <fast_task/shared.hpp>
#include <tasks/util/fixed_pool_allocator.hpp>
#include <tasks/util/fixed_task_allocator.hpp>
#include <tasks/util/hashed_timing_wheel.hpp>
#include <tasks/util/macro.hpp>

namespace fast_task {
    using small_64_allocator = fixed_pool_allocator<64, 64, 128, 256, 512, 65536>;
    using exec_128_allocator = fixed_pool_allocator<128, 64, 64, 128, 256, 32768>;
    using medium_256_allocator = fixed_pool_allocator<256, 64, 64, 128, 256, 16384>;

    struct FT_API_LOCAL allocators_local_t {
        tl_task_alloc_cache task_cache;
        tl_timing_alloc_cache timing_cache;
        tl_pool_alloc_cache<small_64_allocator> small_64_cache;
        tl_pool_alloc_cache<exec_128_allocator> exec_128_cache;
        tl_pool_alloc_cache<medium_256_allocator> medium_256_cache;

        size_t shard_hint = 0;

        allocators_local_t();
        void reset();
        ~allocators_local_t();
        static void drain_all();
    };

    extern FT_API_LOCAL std::atomic<bool> alloc_globals_alive;

    NOINLINE allocators_local_t& get_alloc_loc() noexcept;

    struct FT_API_LOCAL runtime_allocators {
        timing_allocator timing_alloc;
        global_task_allocator gba;
        small_64_allocator small_64;
        exec_128_allocator exec_128;
        medium_256_allocator medium_256;
    };

    FT_API_LOCAL void* alloc_pool_64();
    FT_API_LOCAL void free_pool_64(void* p) noexcept;
    FT_API_LOCAL void* alloc_pool_128();
    FT_API_LOCAL void free_pool_128(void* p) noexcept;
    FT_API_LOCAL void* alloc_pool_256();
    FT_API_LOCAL void free_pool_256(void* p) noexcept;

    template <typename T, typename... Args>
    inline T* pool_new_small(Args&&... args) {
        static_assert(alignof(T) <= 64, "T alignment exceeds pool block alignment");
        if constexpr (sizeof(T) <= small_64_allocator::block_size - sizeof(uint16_t)) {
            void* raw = alloc_pool_64();
            try {
                return ::new (raw) T(std::forward<Args>(args)...);
            } catch (...) {
                free_pool_64(raw);
                throw;
            }
        } else {
            static_assert(sizeof(T) <= exec_128_allocator::block_size - sizeof(uint16_t), "T exceeds 128-byte pool payload");
            void* raw = alloc_pool_128();
            try {
                return ::new (raw) T(std::forward<Args>(args)...);
            } catch (...) {
                free_pool_128(raw);
                throw;
            }
        }
    }

    template <typename T>
    inline void pool_delete_small(T* p) noexcept {
        if (!p)
            return;
        p->~T();
        if constexpr (sizeof(T) <= small_64_allocator::block_size - sizeof(uint16_t))
            free_pool_64(p);
        else
            free_pool_128(p);
    }

    template <typename T, typename... Args>
    inline T* pool_new_medium(Args&&... args) {
        static_assert(sizeof(T) <= medium_256_allocator::block_size - sizeof(uint16_t),
                      "T exceeds 256-byte medium pool payload");
        static_assert(alignof(T) <= 64, "T alignment exceeds pool block alignment");
        void* raw = alloc_pool_256();
        try {
            return ::new (raw) T(std::forward<Args>(args)...);
        } catch (...) {
            free_pool_256(raw);
            throw;
        }
    }

    template <typename T>
    inline void pool_delete_medium(T* p) noexcept {
        if (!p)
            return;
        p->~T();
        free_pool_256(p);
    }
}

#endif /* FAST_TASK_CORE_ALLOCATORS */
