// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include "fixed_task_allocator.hpp"

#include <tasks/core/runtime/runtime.hpp>

namespace fast_task {
    void global_task_allocator::iterate_all(void (*callback)(task_object* item, void* data), void* data) {
        iterate_all_blocks([&](void* block) {
            callback(static_cast<task_object*>(block), data);
        });
    }

    void tl_task_alloc_cache::allocate_batch() {
        if (cache.free_list)
            return;
        if (cache.spare_list) {
            cache.free_list = cache.spare_list;
            cache.free_count = cache.spare_count;
            cache.spare_list = nullptr;
            cache.spare_count = 0;
            return;
        }
        size_t actual = 0;
        auto* batch = glob.allocators.gba.pop_batch(global_task_allocator::init_batch, actual, cache.shard_hint);
        if (!batch)
            throw std::bad_alloc();

        cache.free_list = batch;
        cache.free_count = actual;
    }

    task_object* tl_task_alloc_cache::allocate() {
        return static_cast<task_object*>(cache.allocate(glob.allocators.gba));
    }

    void tl_task_alloc_cache::deallocate(task_object* p) {
        cache.deallocate(glob.allocators.gba, p);
    }

    void tl_task_alloc_cache::release() {
        cache.release(glob.allocators.gba);
    }

    task_object* task_alloc::allocate() {
        return get_alloc_loc().task_cache.allocate();
    }

    void task_alloc::deallocate(task_object* p) {
        get_alloc_loc().task_cache.deallocate(p);
    }

    void task_alloc::release() {
        get_alloc_loc().task_cache.release();
    }
}
