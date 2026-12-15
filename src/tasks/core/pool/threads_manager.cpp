// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <tasks/core/pool/threads_manager.hpp>
#include <tasks/core/runtime/runtime.hpp>

namespace fast_task {
    alignas(64) std::atomic<size_t> threads_manager::total_active_{0};
    alignas(64) std::atomic<size_t> threads_manager::thread_count_{0};

    void threads_manager::count_thread_launch() noexcept {
        thread_count_.fetch_add(1, std::memory_order_acq_rel);
    }

    void threads_manager::count_thread_exit() noexcept {
        thread_count_.fetch_sub(1, std::memory_order_acq_rel);
        glob.shutdown.lifecycle_wait.bump();
    }

    void threads_manager::notify_shutdown_lifecycle() noexcept {
        glob.shutdown.lifecycle_wait.bump();
    }
}
