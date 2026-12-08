// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_CORE_POOL_STORAGE
#define FAST_TASK_CORE_POOL_STORAGE

#include <fast_task/shared.hpp>
#include <fast_task/task/scheduler.hpp>
#include <tasks/core/pool/pool.hpp>

namespace fast_task {
    void FT_API_LOCAL validate_pool_options(const scheduler::worker_pool_options& options);
    FT_API_LOCAL worker_pool_storage* construct_pool_storage(void* buffer, const scheduler::worker_pool_options& options);
    FT_API_LOCAL worker_pool_storage* construct_global_pool_storage(void* buffer, const scheduler::worker_pool_options& options);
}

#endif /* FAST_TASK_CORE_POOL_STORAGE */
