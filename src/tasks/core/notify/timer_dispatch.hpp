// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_CORE_TIMER_DISPATCH
#define FAST_TASK_CORE_TIMER_DISPATCH

#include <cstddef>
#include <utility>

#include <fast_task/shared.hpp>
#include <tasks/util/hashed_timing_wheel.hpp>
#include <tasks/util/macro.hpp>

namespace fast_task {
    struct FT_API_LOCAL timer_fire_dispatcher {
        static constexpr size_t BATCH = 64;
        task wake_ups[BATCH];
        task cold_wakes[BATCH];
        task cancel_wakes[BATCH];
        size_t wake_count = 0;
        size_t cold_count = 0;
        size_t cancel_count = 0;
        bool flushed_any = false;

        void flush_wake_ups();
        void flush_cancel_wakes();
        void flush_cold();

        void enqueue_wake(task&& t) {
            wake_ups[wake_count++] = std::move(t);
            if (wake_count == BATCH)
                flush_wake_ups();
        }

        void enqueue_cold(task&& t) {
            cold_wakes[cold_count++] = std::move(t);
            if (cold_count == BATCH)
                flush_cold();
        }

        void enqueue_cancel(task&& t) {
            cancel_wakes[cancel_count++] = std::move(t);
            if (cancel_count == BATCH)
                flush_cancel_wakes();
        }

        void handle(timer_fire&& tmng);

        auto collector() noexcept {
            return [this](timer_fire&& tmng) {
                handle(std::move(tmng));
            };
        }

        void flush();
    };
} // namespace fast_task

#endif /* FAST_TASK_CORE_TIMER_DISPATCH */
