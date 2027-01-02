// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <stdexcept>
#include <thread>

#include <tasks/core/execution/context_impl.hpp>
#include <tasks/core/notify/pool_wake.hpp>
#include <tasks/core/pool/pool.hpp>
#include <tasks/core/pool/pool_dormant.hpp>
#include <tasks/core/pool/pool_impl.hpp>
#include <tasks/core/pool/pool_lifecycle.hpp>
#include <tasks/core/pool/pool_storage.hpp>
#include <tasks/core/pool/pool_table.hpp>
#include <tasks/core/pool/router.hpp>
#include <tasks/core/runtime/runtime.hpp>

namespace fast_task::scheduler {
    static_assert(worker_pool_storage_size == 12288, "worker_pool::storage_size must match worker_pool_storage_size");

    namespace {
        uint16_t resolve_fixed_count(const worker_pool_options& options) noexcept {
            if (options.initial_workers > 0)
                return options.initial_workers;
            if (options.start_with_worker_per_core) {
                unsigned cores = std::thread::hardware_concurrency();
                if (cores == 0)
                    cores = 1;
                if (cores > options.max_workers)
                    cores = options.max_workers;
                if (cores < options.min_workers)
                    cores = options.min_workers;
                return static_cast<uint16_t>(cores);
            }
            return options.min_workers;
        }

        void prepare_pool_options(worker_pool_options& options) {
            validate_pool_options(options);
            if (options.fixed_workers) {
                const uint16_t fixed_count = resolve_fixed_count(options);
                options.min_workers = fixed_count;
                options.max_workers = fixed_count;
                options.initial_workers = fixed_count;
            }
        }
    }

    worker_pool::worker_pool(global_pool_tag) {
        ::new (static_cast<void*>(storage)) worker_pool_impl();
        global_storage().public_handle = this;
    }

    worker_pool::worker_pool(worker_pool_options options) {
        prepare_pool_options(options);

        auto& impl = *::new (static_cast<void*>(storage)) worker_pool_impl();
        auto* pool = construct_pool_storage(storage + worker_pool_impl::layer_offset, options);
        impl.base = pool;
        pool->config = std::move(options);
        pool->started = true;

        pool->threads.set_limits(pool->config.min_workers, pool->config.max_workers);
        pool->ops.balancer.arm(*pool);

        pool->public_handle = this;
        try {
            (void)allocate_pool_slot(pool);
        } catch (...) {
            pool->ops.queue.destroy(*pool);
            throw;
        }
        if (pool->config.allow_implicit_start)
            refresh_implicit_pool();
        refresh_dormant_sharing();

        uint16_t initial = pool->config.initial_workers;
        if (initial == 0 && pool->config.start_with_worker_per_core) {
            unsigned cores = std::thread::hardware_concurrency();
            if (cores == 0)
                cores = 1;
            if (cores > pool->config.max_workers)
                cores = pool->config.max_workers;
            if (cores < pool->config.min_workers)
                cores = pool->config.min_workers;
            initial = static_cast<uint16_t>(cores);
        }
        if (initial != 0)
            spawn_pool_worker(*pool, initial);
    }

    worker_pool::~worker_pool() {
        auto& impl = worker_pool_impl::of(*this);
        if (impl.is_global())
            return;
        auto* pool = impl.base;
        auto* loc = get_loc();
        if (loc && loc->owner_pool == pool) {
            if (loc->is_task_thread)
                std::abort();
            if (loc->host_context)
                worker_context_impl::of(*loc->host_context).leave(true, true);
        }

        shutdown_pool(*pool, pool->config.abort_tasks_on_shutdown);
        pool->public_handle = nullptr;
        pool->ops.queue.destroy(*pool);
    }

    worker_pool& worker_pool::global() {
        auto* handle = glob.pools.global_handle.load(std::memory_order_acquire);
        if (handle)
            return *handle;
        fast_task::unique_lock guard(glob.pools.safety);
        handle = glob.pools.global_handle.load(std::memory_order_relaxed);
        if (!handle) {
            handle = new worker_pool(global_pool_tag{});
            glob.pools.global_handle.store(handle, std::memory_order_release);
        }
        return *handle;
    }

    void worker_pool::configure_global(worker_pool_options options) {
        prepare_pool_options(options);
        options.allow_driver_polling = true;

        {
            fast_task::unique_lock guard(glob.pools.safety);
            auto* current = &global_storage();
            if (!pool_pristine(*current))
                throw std::logic_error("worker_pool: the global pool is already in use");

            const uint8_t index = current->pool_index;
            scheduler::worker_pool* handle = current->public_handle;
            current->ops.queue.destroy(*current);

            auto* storage = construct_global_pool_storage(glob.pools.global_storage_buffer, options);
            if (options.name.empty())
                options.name = "global";
            storage->pool_index = index;
            storage->is_global = true;
            storage->started = true;
            storage->explicitly_configured = true;
            storage->public_handle = handle;
            storage->config = std::move(options);
            glob.pools.slots[index].store(storage, std::memory_order_release);

            storage->threads.set_limits(storage->config.min_workers, storage->config.max_workers);
            storage->ops.balancer.arm(*storage);
        }
        refresh_dormant_sharing();
    }

    bool worker_pool::is_global() const noexcept {
        return worker_pool_impl::of(const_cast<worker_pool&>(*this)).is_global();
    }

    void worker_pool::join_pool(worker_context& ctx) {
        worker_context_impl::of(ctx).join(storage_of(*this), false, true);
    }

    void worker_pool::leave_pool(worker_context& ctx) noexcept {
        worker_context_impl::of(ctx).leave(true, true);
    }

    void worker_pool::bind(const task& t) noexcept {
        if (!t)
            return;
        retarget_task(get_data(t), storage_of(*this));
    }

    void worker_pool::post(task&& t) {
        if (!t)
            return;
        auto* pool = &storage_of(*this);
        route_to_pool(*pool, std::move(t));
        pool->ops.post_hook(*pool);
    }

    void worker_pool::post(const task& t) {
        task copy = t;
        post(std::move(copy));
    }

    void worker_pool::post(std::span<const task> tasks) {
        if (tasks.empty())
            return;
        auto* pool = &storage_of(*this);
        const bool wake = !pool->runtime.paused.load(std::memory_order_acquire);
        for (const auto& t : tasks) {
            if (!t)
                continue;
            route_to_pool(*pool, task(t));
        }
        if (wake)
            wake_work_all(*pool);
        pool->ops.post_hook(*pool);
    }

    void worker_pool::schedule_until(task&& t, fast_task::time_point time_point) {
        auto* pool = &storage_of(*this);
        bind(t);
        {
            fast_task::shared_lock guard(pool->no_race);
            if (!pool->closing.load(std::memory_order_acquire) &&
                !pool->runtime.stop_requested.load(std::memory_order_acquire) &&
                !pool->runtime.paused.load(std::memory_order_acquire)) {
                if (pool->config.fixed_workers) {
                    const uint16_t max_workers = pool->threads.max_limit();
                    if (max_workers != 0 && pool->threads.target() == 0)
                        spawn_pool_worker(*pool, max_workers);
                } else if (pool->threads.dormant() != 0) {
                    pool->dormant_event.notify_one();
                } else if (pool->threads.active() == 0 && pool->threads.target() == 0) {
                    bool skip_spawn = false;
                    if (pool->threads.live() != 0) {
                        if (!pool->is_global) {
                            skip_spawn = true;
                        } else if (!pool->explicitly_configured || (pool->config.initial_workers == 0 && pool->threads.min_limit() == 0)) {
                            if (worker_pool_storage::has_total_host_waiters(pool->load_host_waiters(std::memory_order_acquire)))
                                skip_spawn = true;
                            else if (auto* loc = get_loc(); loc && loc->owner_pool == pool && !loc->is_task_thread)
                                skip_spawn = true;
                        }
                    }
                    if (!skip_spawn)
                        spawn_pool_worker(*pool, 1);
                }
            }
        }
        scheduler::schedule_until(std::move(t), time_point);
    }

    void worker_pool::schedule_until(const task& t, fast_task::time_point time_point) {
        task copy = t;
        schedule_until(std::move(copy), time_point);
    }

    void worker_pool::add_workers(uint16_t count) {
        auto* pool = &storage_of(*this);
        if (pool->config.fixed_workers)
            throw std::logic_error("worker_pool: worker count is fixed");
        fast_task::shared_lock guard(pool->no_race);
        if (pool->closing.load(std::memory_order_acquire))
            throw std::logic_error("worker_pool: cannot add workers to a stopping pool");
        spawn_pool_worker(*pool, count);
    }

    void worker_pool::remove_workers(uint16_t count) {
        auto* pool = &storage_of(*this);
        if (pool->config.fixed_workers)
            throw std::logic_error("worker_pool: worker count is fixed");
        fast_task::shared_lock guard(pool->no_race);
        shrink_pool_workers(*pool, count);
    }

    void worker_pool::request_workers(uint16_t target) {
        auto* pool = &storage_of(*this);
        if (pool->config.fixed_workers)
            throw std::logic_error("worker_pool: worker count is fixed");
        uint16_t sleepers = 0;
        uint16_t spawn_count = 0;
        threads_manager::request_target_result res{};
        {
            fast_task::shared_lock guard(pool->no_race);
            const bool is_closing = pool->closing.load(std::memory_order_acquire);
            res = pool->threads.request_target(target, is_closing, sleepers, spawn_count);
            if (res == threads_manager::request_target_result::grow) {
                if (sleepers != 0)
                    pool->dormant_event.notify_all();
                if (spawn_count != 0)
                    launch_pool_workers(*pool, spawn_count);
                return;
            }
        }
        if (res == threads_manager::request_target_result::closing_rejected)
            throw std::logic_error("worker_pool: cannot add workers to a stopping pool");
        if (res == threads_manager::request_target_result::shrink)
            wake_control(*pool);
    }

    void worker_pool::pause() {
        auto* pool = &storage_of(*this);
        pool->runtime.paused.store(true, std::memory_order_release);
        wake_control(*pool);
    }

    void worker_pool::resume() {
        auto* pool = &storage_of(*this);
        pool->runtime.paused.store(false, std::memory_order_release);
        wake_control(*pool);
        ensure_pool_worker(*pool);
    }

    bool worker_pool::is_paused() const noexcept {
        return storage_of(*this).runtime.paused.load(std::memory_order_acquire);
    }

    void worker_pool::set_min_workers(uint16_t min) {
        auto* pool = &storage_of(*this);
        if (pool->config.fixed_workers)
            throw std::logic_error("worker_pool: worker count is fixed");
        fast_task::lock_guard guard(pool->no_race);
        if (pool->closing)
            throw std::logic_error("worker_pool: cannot reconfigure a stopping pool");
        if (min > 1 && pool->config.queue == scheduler::queue_policy::work_stealing_lifo && pool->ops.queue.multi_worker_steal)
            pool->ops.queue.steal = pool->ops.queue.multi_worker_steal;
        pool->threads.set_min(min);
        const uint16_t target = pool->threads.target();
        if (target < min)
            spawn_pool_worker(*pool, static_cast<uint16_t>(min - target));
    }

    void worker_pool::set_max_workers(uint16_t max) {
        auto* pool = &storage_of(*this);
        if (pool->config.fixed_workers)
            throw std::logic_error("worker_pool: worker count is fixed");
        fast_task::lock_guard guard(pool->no_race);
        if (pool->closing)
            throw std::logic_error("worker_pool: cannot reconfigure a stopping pool");
        if (max > 1 && pool->config.queue == scheduler::queue_policy::work_stealing_lifo && pool->ops.queue.multi_worker_steal)
            pool->ops.queue.steal = pool->ops.queue.multi_worker_steal;
        pool->threads.set_max(max);
        const uint16_t target = pool->threads.target();
        if (target > max)
            shrink_pool_workers(*pool, static_cast<uint16_t>(target - max));
    }
}
