// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <fast_task/native.hpp>
#include <fast_task/task.hpp>
#include <fast_task/task/scheduler.hpp>
#include <tasks/core/execution/context_impl.hpp>
#include <tasks/core/pool/pool_table.hpp>
#include <tasks/core/pool/threads_manager.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/util/interrupt.hpp>
#include <tasks/util/light_stack.hpp>

namespace fast_task {
    std::atomic<size_t> task::max_running_tasks{0};

    void taskExecutor(worker_entry_options options) {
        set_interruptTask();

        {
            scheduler::worker_context_options ctx_options;
            ctx_options.prevent_thread_naming = options.prevent_naming;
            scheduler::worker_context ctx(ctx_options);
            try {
                scheduler::worker_context_impl::of(ctx).join(global_storage(), true, true);
            } catch (...) {
                threads_manager::count_thread_exit();
                return;
            }
            if (options.mode == worker_entry::until_drained)
                ctx.poll_drained();
            else
                ctx.poll_all();
        }

        threads_manager::count_thread_exit();
    }

    void pool_worker_main(uint32_t slot_token) {
        set_interruptTask();

        pool_ref ref = acquire_pool_ref_slot(slot_token);
        if (!ref) {
            threads_manager::count_thread_exit();
            return;
        }

        {
            scheduler::worker_context ctx;
            try {
                scheduler::worker_context_impl::of(ctx).join(*ref, true, true, true);
            } catch (...) {
                ref->threads.finish_pending_spawn();
                threads_manager::count_thread_exit();
                return;
            }
            ctx.poll_all();
        }

        threads_manager::count_thread_exit();
    }
}
