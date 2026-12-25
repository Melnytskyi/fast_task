// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_CORE_POOL_LIFECYCLE
#define FAST_TASK_CORE_POOL_LIFECYCLE

#include <cstdint>

#include <fast_task/shared.hpp>
#include <tasks/core/pool/pool.hpp>

namespace fast_task {
    // Snapshot of a pool's driver-polling eligibility flags (C-02).
    // Callers intentionally pick the subset they require without re-deriving flags.
    struct FT_API_LOCAL pool_driver_eligibility {
        bool pollable = false;   // !closing && !stop_requested && allow_driver_polling
        bool accepting = false;  // pollable && !paused
        bool has_active = false; // threads.active() != 0
        bool has_dormant = false;
    };

    inline pool_driver_eligibility query_driver_eligibility(const worker_pool_storage& p) noexcept {
        pool_driver_eligibility e{};
        const bool alive = !p.closing.load(std::memory_order_acquire) &&
                           !p.runtime.stop_requested.load(std::memory_order_acquire);
        e.pollable = alive && p.config.allow_driver_polling;
        e.accepting = e.pollable && !p.runtime.paused.load(std::memory_order_acquire);
        e.has_active = p.threads.active() != 0;
        e.has_dormant = p.threads.dormant() != 0;
        return e;
    }

    void FT_API_LOCAL launch_pool_workers(worker_pool_storage& storage, uint16_t spawn_count);
    void FT_API_LOCAL spawn_pool_worker(worker_pool_storage& storage, uint16_t count);
    void FT_API_LOCAL ensure_pool_worker(worker_pool_storage& storage) noexcept;
    void FT_API_LOCAL shrink_pool_workers(worker_pool_storage& pool, uint16_t count) noexcept;
    void FT_API_LOCAL shutdown_pool(worker_pool_storage& storage, bool abort_tasks);
    bool FT_API_LOCAL has_active_driver_worker() noexcept;
    bool FT_API_LOCAL global_can_serve_driver() noexcept;
    void FT_API_LOCAL wake_or_spawn_driver_worker() noexcept;
    void FT_API_LOCAL ensure_driver_worker_if_needed() noexcept;
    void FT_API_LOCAL ensure_driver_worker_on_scale_down(worker_pool_storage& pool, bool from_park = true) noexcept;
}

#endif /* FAST_TASK_CORE_POOL_LIFECYCLE */
