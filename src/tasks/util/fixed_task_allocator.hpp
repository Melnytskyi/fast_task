// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#pragma once
#ifndef FAST_TASK_FIXED_TASK_ALLOCATOR
    #define FAST_TASK_FIXED_TASK_ALLOCATOR

    #include <fast_task/internal/task_object.hpp>
    #include <fast_task/shared.hpp>
    #include <tasks/util/fixed_pool_allocator.hpp>

namespace fast_task {
    struct FT_API_LOCAL task_block_traits {
        template <size_t BlockSize>
        static uint16_t get_arena_offset(const void* node) noexcept {
            return static_cast<const task_object*>(node)->arena_offset_pages;
        }

        template <size_t BlockSize>
        static void set_arena_offset(void* node, uint16_t offset) noexcept {
            static_cast<task_object*>(node)->arena_offset_pages = offset;
        }

        static void init_block(void* node) noexcept {
            static_cast<task_object*>(node)->control.store(0, std::memory_order_relaxed);
        }
    };

    class FT_API_LOCAL global_task_allocator
        : public fixed_pool_allocator<128, 64, 128, 256, 512, 65536, task_block_traits> {
    public:
        using base_t = fixed_pool_allocator<128, 64, 128, 256, 512, 65536, task_block_traits>;
        using base_t::base_t;

        static_assert(offsetof(task_object, control) == 8,
                      "free_node::reserved_control_ must preserve task_object::control at offset 8");
        static_assert(offsetof(task_object, arena_offset_pages) >= sizeof(base_t::free_node),
                      "free_node must not overlap task_object::arena_offset_pages");

        free_node* pop_batch(size_t count, size_t& out_count, size_t shard_hint = 0) {
            return base_t::pop_batch(count, out_count, shard_hint);
        }

        free_node* pop_batch(size_t count) {
            size_t unused = 0;
            return base_t::pop_batch(count, unused, 0);
        }

        void iterate_all(void (*callback)(task_object* item, void* data), void* data);
    };

    struct FT_API_LOCAL tl_task_alloc_cache {
        global_task_allocator* parent = nullptr;
        tl_pool_alloc_cache<global_task_allocator> cache;

        void allocate_batch();
        task_object* allocate();
        void deallocate(task_object* p);
        void release();
    };

    struct FT_API_LOCAL task_alloc {
        static task_object* allocate();
        static void deallocate(task_object* p);
        static void release();
    };
}
#endif
