// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_CORE_EXECUTORS_LOCAL
#define FAST_TASK_CORE_EXECUTORS_LOCAL

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>

#include <fast_task/native/spin_lock.hpp>
#include <fast_task/shared.hpp>
#include <fast_task/task.hpp>
#include <tasks/core/execution/task_access.hpp>
#include <tasks/core/pool/executor_registry.hpp>
#include <tasks/core/pool/pool.hpp>
#include <tasks/core/runtime/stw.hpp>
#include <tasks/util/pcg32.hpp>
#include <tasks/util/work_stealing_deque.hpp>

namespace fast_task {
    namespace io {
        struct worker_io_state;
    }
    struct timer_node;
    class local_timing_wheel;

    struct FT_API_LOCAL executors_local {
        work_stealing_deque<task_object*> local_tasks{1024};
        stw_slot stw;

        worker_pool_storage* owner_pool = nullptr;

        uint8_t pool_index = global_pool_index;

        worker_counter_fields* counter_slot = nullptr;
        int64_t local_in_run = 0;
        uint64_t local_completed = 0;
        int32_t local_exec_delta = 0;
        uint32_t local_exec_seq = 0;
        uint32_t local_busy_seq = 0;
        uint64_t self_suspended_no_tasks_epoch = 0;

        std::exception_ptr ex_ptr;
        task curr_task = nullptr;
        pcg32 rand;
        scheduler::worker_context_options options{};
        uint32_t registry_slot = UINT32_MAX;

        uint8_t llc_id = 0;
        uint8_t slot_flags = 0;
        uint8_t local_timer_poll_tasks = 0;
        scheduler::worker_context* host_context = nullptr;

        struct consumer_token_storage {
            alignas(alignof(void*)) std::byte bytes[32]{};
        };
        std::array<consumer_token_storage, 8> consumer_tokens{};
        uint32_t consumer_token_slot = UINT32_MAX;

        bool is_task_thread : 1 = false;
        bool context_in_swap : 1 = false;
        bool yield_request : 1 = false;
        bool is_busy : 1 = false;
        bool self_suspended_no_tasks : 1 = false;
        bool counters_enabled : 1 = true;
        bool driver_polling_enabled : 1 = false;
        bool is_spawned : 1 = false;
        bool reaping_local_io : 1 = false;
        bool is_serving_timers : 1 = false;

        struct {
            uint32_t last_slot = UINT32_MAX;
        } steal_cache;

        struct {
            task pending;
#if FT_TASK_TRANSFERS_LIMIT > 0
            size_t transfers = 0;
#endif
        } transfer_state;

        fast_task::time_point pending_timer = fast_task::time_point::min();
        timer_node* pending_timer_node = nullptr;
        local_timing_wheel* local_timers = nullptr;
        size_t driver_poll_tasks = 0;
        io::worker_io_state* local_io = nullptr;
        native::spin_lock* pending_unlock_spin = nullptr;
        void (*pending_post_unlock_fn)(void*) = nullptr;
        void* pending_post_unlock_arg = nullptr;

        scheduler::preemption_policy& policy = options.policy;

        void reset();

        ~executors_local();
    };

    static_assert(sizeof(executors_local) <= 1024, "executors_local must fit into scheduler::worker_context::data[1024]");
    static_assert(alignof(executors_local) <= 64, "executors_local alignment must fit into scheduler::worker_context::data");

    inline void publish_slot_flags(executors_local* loc, worker_pool_storage& base) noexcept {
        if (loc->registry_slot == UINT32_MAX)
            return;
        base.ops.executors.store_flags(base, loc->registry_slot, loc->slot_flags);
    }

    inline void mark_local_nonempty(executors_local* loc, worker_pool_storage& base) noexcept {
        if ((loc->slot_flags & slot_flag_nonempty) != 0)
            return;
        loc->slot_flags |= slot_flag_nonempty;
        if (loc->counter_slot)
            loc->counter_slot->local_nonempty.store(1, std::memory_order_release);
        publish_slot_flags(loc, base);
    }

    inline void clear_local_nonempty(executors_local* loc, worker_pool_storage& base) noexcept {
        if ((loc->slot_flags & slot_flag_nonempty) == 0)
            return;
        loc->slot_flags &= static_cast<uint8_t>(~slot_flag_nonempty);
        if (loc->counter_slot)
            loc->counter_slot->local_nonempty.store(0, std::memory_order_release);
        publish_slot_flags(loc, base);
    }
}

#endif /* FAST_TASK_CORE_EXECUTORS_LOCAL */
