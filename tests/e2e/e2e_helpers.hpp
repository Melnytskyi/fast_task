// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#pragma once

#include <chrono>
#include <cstdint>
#include <stdexcept>
#include <thread>

#include <fast_task.hpp>
#include <helpers.hpp>
#include <sync_helpers.hpp>

namespace fast_task::e2e {
    inline fast_task::scheduler::worker_pool_options make_base_opts(
        uint16_t min_w = 1,
        uint16_t max_w = UINT16_MAX
    ) {
        fast_task::scheduler::worker_pool_options o;
        o.start_with_worker_per_core = false;
        o.min_workers = min_w;
        o.max_workers = max_w;
        return o;
    }

    using fast_task::test_sync::eventually;

    inline ::testing::AssertionResult wait_workers(
        fast_task::scheduler::worker_pool& pool,
        uint16_t expected,
        std::chrono::milliseconds timeout = std::chrono::milliseconds(5000)
    ) {
        return fast_task::test_sync::wait_until_with_diagnostics(
            [&pool, expected] { return pool.stats().active_workers == expected; },
            timeout,
            "pool active_workers"
        );
    }

    inline bool wait_idle_for(
        fast_task::scheduler::worker_pool& pool,
        std::chrono::milliseconds timeout = std::chrono::milliseconds(5000)
    ) {
        return pool.wait_idle(fast_task::deadline_after(timeout));
    }

    inline void shutdown_and_reset_global() {
        fast_task::scheduler::shut_down();
        fast_task::scheduler::worker_pool::configure_global(
            fast_task::scheduler::worker_pool_options{}
        );
    }
} // namespace fast_task::e2e
