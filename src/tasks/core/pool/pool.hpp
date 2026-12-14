// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_CORE_POOL
#define FAST_TASK_CORE_POOL

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <type_traits>

#include <fast_task/internal/task_object.hpp>
#include <fast_task/native/condition_variable.hpp>
#include <fast_task/native/mutex.hpp>
#include <fast_task/native/spin_lock.hpp>
#include <fast_task/shared.hpp>
#include <fast_task/task/scheduler.hpp>
#include <tasks/core/notify/event.hpp>
#include <tasks/core/pool/executor_registry.hpp>
#include <tasks/core/pool/pool_balancer.hpp>
#include <tasks/core/pool/pool_ops.hpp>
#include <tasks/core/pool/queue_storage.hpp>
#include <tasks/core/pool/threads_manager.hpp>

namespace fast_task {
    constexpr uint8_t user_pool_count = 255;
    constexpr uint8_t global_pool_index = 255;
    constexpr size_t pool_table_size = 256;

    constexpr size_t worker_pool_storage_size = 12288;

    enum class worker_scale : uint8_t {
        single_fixed,
        multi_fixed,
        dynamic,
    };

    enum class counter_mode : uint8_t {
        enabled,
        disabled,
    };

    enum class driver_mode : uint8_t {
        enabled,
        disabled,
    };

    struct alignas(64) FT_API_LOCAL external_counter_shard {
        std::atomic<uint64_t> exec_packed{0}; // [32-bit seq | 32-bit int32_t delta]
        std::atomic<int64_t> in_run_delta{0};
        std::atomic<uint64_t> completed{0};
    };
    static_assert(sizeof(external_counter_shard) == 64, "external_counter_shard must be 64 bytes");

    struct FT_API_LOCAL worker_pool_runtime {
        std::atomic<uint32_t> affinity_failures{0};
        std::atomic<uint32_t> affinity_index{0};
        std::atomic<bool> stop_requested{false};
        std::atomic<bool> paused{false};
        std::atomic<uint64_t> overflow_busy_packed{0}; // [32-bit seq | 32-bit count]

        alignas(64) std::atomic<int64_t> retired_exec_delta{0};
        std::atomic<int64_t> retired_in_run{0};
        std::atomic<uint64_t> retired_completed{0};
        std::atomic<uint64_t> fold_seq{0};
        mutable fast_task::native::spin_lock counter_fold_lock;

        alignas(64) std::array<external_counter_shard, 4> external_shards{};

        alignas(64) std::atomic<uint32_t> idle_waiters{0};
        scheduler_event idle_event;
    };

    struct alignas(64) FT_API_LOCAL worker_pool_storage {
        scheduler::worker_pool_options config;
        worker_pool_runtime runtime;
        threads_manager threads;
        scheduler_event work_event;
        scheduler_event dormant_event;

        worker_pool_ops ops{};
        scheduler::worker_pool* public_handle = nullptr;

        fast_task::native::rw_mutex no_race;

        uint8_t pool_index = global_pool_index;
        bool is_global : 1 = false;
        bool started : 1 = false;
        bool explicitly_configured : 1 = false;
        bool lazily_initialized : 1 = false;
        bool counters_enabled : 1 = true;
        uint32_t pool_gen = 0;
        std::atomic<bool> closing{false};
        std::atomic<bool> slot_released{false};
        std::atomic<bool> global_queue_nonempty{false};
        alignas(64) std::atomic<uint32_t> host_waiters{0};
        std::atomic<uint32_t> driver_host_waiters{0};
        std::atomic<uint32_t> non_driver_host_waiters{0};

    protected:
        worker_pool_storage() noexcept = default;

    public:
        worker_pool_storage(const worker_pool_storage&) = delete;
        worker_pool_storage& operator=(const worker_pool_storage&) = delete;
        worker_pool_storage(worker_pool_storage&&) = delete;
        worker_pool_storage& operator=(worker_pool_storage&&) = delete;

        uint8_t index() const noexcept {
            return pool_index;
        }

        uint32_t slot_token() const noexcept {
            return task_object::make_pool_slot(pool_index, pool_gen);
        }

        bool queue_empty() const noexcept {
            return ops.queue.pending(*this) == 0;
        }
    };

    inline bool pool_counters_enabled(const worker_pool_storage& pool) noexcept {
        return pool.counters_enabled;
    }

    struct FT_API_LOCAL no_registry {};

    template <scheduler::queue_policy Q,
              scheduler::idle_policy I,
              scheduler::worker_balancer B,
              bool IsGlobal,
              worker_scale S,
              counter_mode C,
              driver_mode D>
    struct FT_API_LOCAL configured_worker_pool_storage : worker_pool_storage {
        static constexpr bool uses_global_registry =
            IsGlobal && Q == scheduler::queue_policy::work_stealing_lifo && S != worker_scale::single_fixed;
        static constexpr bool uses_local_registry =
            !IsGlobal && Q == scheduler::queue_policy::work_stealing_lifo && S != worker_scale::single_fixed;
        static constexpr bool uses_local_counter_bank = !IsGlobal && !uses_local_registry;
        static constexpr bool has_registry = uses_global_registry || uses_local_registry;

        using registry_storage_t = std::conditional_t<
            uses_local_registry,
            binded_executor_registry,
            std::conditional_t<uses_local_counter_bank, counter_bank<FT_BINDED_MAX_SLOTS>, no_registry>>;

        queue_storage<Q> queue_data;
        registry_storage_t registry_data;
        pool_balancer<B> balancer;

        configured_worker_pool_storage();

        configured_worker_pool_storage(const configured_worker_pool_storage&) = delete;
        configured_worker_pool_storage& operator=(const configured_worker_pool_storage&) = delete;
        configured_worker_pool_storage(configured_worker_pool_storage&&) = delete;
        configured_worker_pool_storage& operator=(configured_worker_pool_storage&&) = delete;
    };

    using global_pool_storage_type = configured_worker_pool_storage<
        scheduler::queue_policy::work_stealing_lifo,
        scheduler::idle_policy::wait,
        scheduler::worker_balancer::none,
        true,
        worker_scale::dynamic,
        counter_mode::enabled,
        driver_mode::enabled>;

    static_assert(sizeof(global_pool_storage_type) <= worker_pool_storage_size, "the global pool storage must fit into worker_pool_storage_size");
    static_assert(sizeof(configured_worker_pool_storage<scheduler::queue_policy::priority_fifo, scheduler::idle_policy::busy_spin, scheduler::worker_balancer::hill_climb, false, worker_scale::dynamic, counter_mode::enabled, driver_mode::enabled>) <= worker_pool_storage_size, "priority_fifo + busy_spin storage exceeds worker_pool_storage_size");
    static_assert(sizeof(configured_worker_pool_storage<scheduler::queue_policy::work_stealing_lifo, scheduler::idle_policy::busy_spin, scheduler::worker_balancer::hill_climb, false, worker_scale::dynamic, counter_mode::enabled, driver_mode::enabled>) <= worker_pool_storage_size, "work_stealing_lifo + hill_climb storage exceeds worker_pool_storage_size");
    static_assert(alignof(global_pool_storage_type) <= 64, "worker_pool_storage alignment must not exceed a cache line");
}

#endif /* FAST_TASK_CORE_POOL */
