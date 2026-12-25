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
        // Memory-ordering contract (C-11):
        // - fold_seq is bumped odd->even with release around retired counter folding under
        //   counter_fold_lock; lock-free readers retry while odd or changed, pairing acquire
        //   loads with the seq_cst fence emitted on worker counter retirement so stats never
        //   observe a half-folded slot.
        std::atomic<uint64_t> fold_seq{0};
        mutable fast_task::native::spin_lock counter_fold_lock;

        static constexpr size_t external_shard_count = 8;
        alignas(64) std::array<external_counter_shard, external_shard_count> external_shards{};

        alignas(64) std::atomic<uint32_t> idle_waiters{0};
        scheduler_event idle_event;
    };

    struct io_park_waiter;

    struct FT_API_LOCAL io_park_list {
        fast_task::native::spin_lock lock;
        io_park_waiter* head = nullptr;
        std::atomic<uint32_t> count{0};

        bool has_waiters() const noexcept {
            return count.load(std::memory_order_acquire) != 0;
        }
        void push(io_park_waiter* w) noexcept;
        void remove(io_park_waiter* w) noexcept;
        bool wake_one() noexcept;
        void wake_all() noexcept;
    };

    struct alignas(64) FT_API_LOCAL worker_pool_storage {
        scheduler::worker_pool_options config;
        worker_pool_runtime runtime;
        threads_manager threads;
        scheduler_event work_event;
        scheduler_event dormant_event;
        io_park_list io_park;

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
        alignas(64) std::atomic<bool> global_queue_nonempty{false};

        // Packed 64-bit host waiter counts (single seq_cst RMW per enter/exit, single load for driver):
        // [0..20]  total host waiters (worker_context::wait)
        // [21..41] driver-polling host waiters
        // [42..62] non-driver host waiters
        static constexpr uint64_t host_total_one = 1ull;
        static constexpr uint64_t host_driver_one = 1ull << 21;
        static constexpr uint64_t host_nondriver_one = 1ull << 42;
        static constexpr uint64_t host_field_mask = (1ull << 21) - 1ull;
        static constexpr uint64_t host_total_mask = host_field_mask;
        static constexpr uint64_t host_driver_mask = host_field_mask << 21;
        static constexpr uint64_t host_nondriver_mask = host_field_mask << 42;
        // Memory-ordering contract (C-11):
        // - All increments and park-side decrements use seq_cst so busy_spin wake paths
        //   (seq_cst fence + relaxed/acquire load) cannot miss a newly parked host waiter
        //   and cannot race a waking producer into a lost wakeup.
        alignas(64) std::atomic<uint64_t> host_waiter_word{0};

        void add_host_waiter(bool driver_capable, bool track_total) noexcept {
            const uint64_t delta = (track_total ? host_total_one : 0ull) |
                                   (driver_capable ? host_driver_one : host_nondriver_one);
            host_waiter_word.fetch_add(delta, std::memory_order_seq_cst);
        }

        void sub_host_waiter(bool driver_capable, bool track_total, std::memory_order order = std::memory_order_seq_cst) noexcept {
            const uint64_t delta = (track_total ? host_total_one : 0ull) |
                                   (driver_capable ? host_driver_one : host_nondriver_one);
            host_waiter_word.fetch_sub(delta, order);
        }

        uint64_t load_host_waiters(std::memory_order order = std::memory_order_seq_cst) const noexcept {
            return host_waiter_word.load(order);
        }

        static constexpr bool has_total_host_waiters(uint64_t word) noexcept {
            return (word & host_total_mask) != 0;
        }

        static constexpr bool has_driver_host_waiters(uint64_t word) noexcept {
            return (word & host_driver_mask) != 0;
        }

        static constexpr bool has_non_driver_host_waiters(uint64_t word) noexcept {
            return (word & host_nondriver_mask) != 0;
        }

        uint32_t driver_host_waiters_count(std::memory_order order = std::memory_order_seq_cst) const noexcept {
            return static_cast<uint32_t>((host_waiter_word.load(order) >> 21) & host_field_mask);
        }

        uint32_t non_driver_host_waiters_count(std::memory_order order = std::memory_order_seq_cst) const noexcept {
            return static_cast<uint32_t>((host_waiter_word.load(order) >> 42) & host_field_mask);
        }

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

    enum class registry_kind : uint8_t {
        global_slots, // Uses glob.pools.registry (no per-pool storage)
        local_reg,    // Uses per-pool binded_executor_registry
        local_bank,   // Uses per-pool counter_bank<FT_BINDED_MAX_SLOTS>
    };

    struct FT_API_LOCAL pool_policy_pack {
        scheduler::queue_policy queue = scheduler::queue_policy::work_stealing_lifo;
        scheduler::idle_policy idle = scheduler::idle_policy::wait;
        scheduler::worker_balancer balancer = scheduler::worker_balancer::none;
        bool is_global = false;
        worker_scale scale = worker_scale::dynamic;
        counter_mode counters = counter_mode::enabled;
        driver_mode driver = driver_mode::enabled;

        constexpr bool is_dynamic() const noexcept {
            return scale == worker_scale::dynamic;
        }

        constexpr bool has_registry() const noexcept {
            return queue == scheduler::queue_policy::work_stealing_lifo && scale != worker_scale::single_fixed;
        }

        constexpr registry_kind reg_kind() const noexcept {
            if (is_global)
                return registry_kind::global_slots;
            return has_registry() ? registry_kind::local_reg : registry_kind::local_bank;
        }
    };

    template <registry_kind R>
    using registry_storage_for = std::conditional_t<
        R == registry_kind::local_reg,
        binded_executor_registry,
        std::conditional_t<R == registry_kind::local_bank, counter_bank<FT_BINDED_MAX_SLOTS>, no_registry>>;

    // Factored layout bases keep registry/counter and queue helpers templated only
    // on registry_kind (3x) and queue_policy (2x) instead of the full 84-way matrix (C-04).
    template <registry_kind R>
    struct FT_API_LOCAL pool_registry_base : worker_pool_storage {
        registry_storage_for<R> registry_data;
    };

    template <scheduler::queue_policy Q, registry_kind R>
    struct FT_API_LOCAL pool_layout_base : pool_registry_base<R> {
        queue_storage<Q> queue_data;

        pool_layout_base() : queue_data() {}
    };

    template <scheduler::queue_policy Q, registry_kind R, scheduler::worker_balancer B>
    struct FT_API_LOCAL pool_destroy_base : pool_layout_base<Q, R> {
        pool_balancer<B> balancer;
    };

    template <pool_policy_pack P>
    struct FT_API_LOCAL configured_worker_pool_storage : pool_destroy_base<P.queue, P.reg_kind(), P.balancer> {
        static constexpr pool_policy_pack policy = P;
        static constexpr registry_kind reg_k = P.reg_kind();
        static constexpr bool uses_global_registry = P.is_global && P.has_registry();
        static constexpr bool uses_local_registry = !P.is_global && P.has_registry();
        static constexpr bool uses_local_counter_bank = !P.is_global && !uses_local_registry;
        static constexpr bool has_registry = uses_global_registry || uses_local_registry;

        configured_worker_pool_storage();

        configured_worker_pool_storage(const configured_worker_pool_storage&) = delete;
        configured_worker_pool_storage& operator=(const configured_worker_pool_storage&) = delete;
        configured_worker_pool_storage(configured_worker_pool_storage&&) = delete;
        configured_worker_pool_storage& operator=(configured_worker_pool_storage&&) = delete;
    };

    using global_pool_storage_type = configured_worker_pool_storage<pool_policy_pack{
        .queue = scheduler::queue_policy::work_stealing_lifo,
        .idle = scheduler::idle_policy::wait,
        .balancer = scheduler::worker_balancer::none,
        .is_global = true,
        .scale = worker_scale::dynamic,
        .counters = counter_mode::enabled,
        .driver = driver_mode::enabled,
    }>;

    static_assert(sizeof(global_pool_storage_type) <= worker_pool_storage_size, "the global pool storage must fit into worker_pool_storage_size");
    static_assert(sizeof(configured_worker_pool_storage<pool_policy_pack{
                      .queue = scheduler::queue_policy::priority_fifo,
                      .idle = scheduler::idle_policy::busy_spin,
                      .balancer = scheduler::worker_balancer::hill_climb,
                      .is_global = false,
                      .scale = worker_scale::dynamic,
                      .counters = counter_mode::enabled,
                      .driver = driver_mode::enabled,
                  }>) <= worker_pool_storage_size,
                  "priority_fifo + busy_spin storage exceeds worker_pool_storage_size");
    static_assert(sizeof(configured_worker_pool_storage<pool_policy_pack{
                      .queue = scheduler::queue_policy::work_stealing_lifo,
                      .idle = scheduler::idle_policy::busy_spin,
                      .balancer = scheduler::worker_balancer::hill_climb,
                      .is_global = false,
                      .scale = worker_scale::dynamic,
                      .counters = counter_mode::enabled,
                      .driver = driver_mode::enabled,
                  }>) <= worker_pool_storage_size,
                  "work_stealing_lifo + hill_climb storage exceeds worker_pool_storage_size");
    static_assert(alignof(global_pool_storage_type) <= 64, "worker_pool_storage alignment must not exceed a cache line");
}

#endif /* FAST_TASK_CORE_POOL */
