// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_TASK_PARALLEL
#define FAST_TASK_INCLUDE_TASK_PARALLEL

#include "../native/spin_lock.hpp"
#include "latch.hpp"
#include "scheduler.hpp"
#include "task.hpp"
#include <algorithm>
#include <atomic>
#include <cstddef>
#include <exception>
#include <memory>
#include <optional>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

namespace fast_task {
    namespace detail {
        inline size_t parallel_worker_count(size_t max_chunks, scheduler::worker_pool* pool) noexcept {
            const size_t hw = std::max<size_t>(1, std::thread::hardware_concurrency());
            size_t cap = hw;
            if (pool) {
                const auto st = pool->stats();
                const size_t pool_workers = st.target_workers ? st.target_workers : (st.active_workers + st.foreign_workers);
                if (pool_workers > 0)
                    cap = std::min<size_t>(cap, pool_workers);
            }
            return std::min<size_t>(cap, max_chunks);
        }
    } // namespace detail

    // Work-stealing chunked parallel_for over [begin, end).
    // Spawns at most (workers - 1) helper tasks + work-helps on the calling task.
    // Shared state prevents dangling stack references if task creation/post/wait throws.
    template <class Index, class RangeFn>
    void parallel_for(
        Index begin,
        Index end,
        RangeFn&& fn,
        size_t min_grain = 1,
        scheduler::worker_pool* pool = nullptr
    ) {
        if (end <= begin)
            return;

        const size_t total = static_cast<size_t>(end - begin);
        const size_t grain = std::max<size_t>(1, min_grain);
        const size_t max_chunks = (total + grain - 1) / grain;
        const size_t desired_workers = detail::parallel_worker_count(max_chunks, pool);

        if (desired_workers <= 1) {
            fn(begin, end);
            return;
        }

        // Partition into ~4x chunks per worker for dynamic load balancing.
        const size_t num_chunks = std::min<size_t>(max_chunks, desired_workers * 4);
        const size_t chunk_size = (total + num_chunks - 1) / num_chunks;
        const size_t helper_count = desired_workers - 1;

        struct shared_state {
            std::atomic<size_t> next_chunk{0};
            std::atomic<bool> has_ex{false};
            fast_task::native::spin_lock ex_lock;
            std::exception_ptr first_ex;
            latch done;
            std::decay_t<RangeFn> body;

            shared_state(size_t helpers, RangeFn&& f)
                : done(static_cast<std::ptrdiff_t>(helpers)), body(std::forward<RangeFn>(f)) {}
        };
        auto st = std::make_shared<shared_state>(helper_count, std::forward<RangeFn>(fn));

        auto run_slices = [st, begin, total, chunk_size] {
            for (;;) {
                if (st->has_ex.load(std::memory_order_acquire))
                    return;
                const size_t c = st->next_chunk.fetch_add(1, std::memory_order_relaxed);
                const size_t offset = c * chunk_size;
                if (offset >= total)
                    return;
                const size_t len = std::min<size_t>(chunk_size, total - offset);
                try {
                    st->body(static_cast<Index>(begin + offset), static_cast<Index>(begin + offset + len));
                } catch (...) {
                    fast_task::lock_guard<fast_task::native::spin_lock> g(st->ex_lock);
                    if (!st->first_ex) {
                        st->first_ex = std::current_exception();
                        st->has_ex.store(true, std::memory_order_release);
                    }
                    return;
                }
            }
        };

        size_t spawned = 0;
        try {
            for (; spawned < helper_count; ++spawned) {
                task t = task::create([st, run_slices] {
                    run_slices();
                    st->done.count_down();
                });
                if (pool)
                    pool->post(std::move(t));
                else
                    scheduler::start(std::move(t));
            }
        } catch (...) {
            st->has_ex.store(true, std::memory_order_release);
            st->done.count_down(static_cast<std::ptrdiff_t>(helper_count - spawned));
            if (std::uncaught_exceptions() == 0)
                st->done.wait();
            throw;
        }

        // Work-help on the calling task/thread so single-worker pools never deadlock.
        run_slices();
        st->done.wait();

        if (st->first_ex)
            std::rethrow_exception(st->first_ex);
    }

    // Work-stealing chunked parallel_reduce over [begin, end).
    // Each worker accumulates into its own cache-line-isolated slot (zero lock contention),
    // then combines partial results sequentially with `reduce_fn`.
    // Supports non-default-constructible T via std::optional<T>.
    template <class Index, class T, class MapRangeFn, class ReduceFn>
    T parallel_reduce(
        Index begin,
        Index end,
        T identity,
        MapRangeFn&& map_range,
        ReduceFn&& reduce_fn,
        size_t min_grain = 1,
        scheduler::worker_pool* pool = nullptr
    ) {
        if (end <= begin)
            return identity;

        const size_t total = static_cast<size_t>(end - begin);
        const size_t grain = std::max<size_t>(1, min_grain);
        const size_t max_chunks = (total + grain - 1) / grain;
        const size_t desired_workers = detail::parallel_worker_count(max_chunks, pool);

        if (desired_workers <= 1)
            return reduce_fn(std::move(identity), map_range(begin, end));

        struct alignas(64) partial_slot {
            std::optional<T> value;
        };

        const size_t num_chunks = std::min<size_t>(max_chunks, desired_workers * 4);
        const size_t chunk_size = (total + num_chunks - 1) / num_chunks;
        const size_t helper_count = desired_workers - 1;

        struct shared_state {
            std::vector<partial_slot> partials;
            std::atomic<size_t> next_chunk{0};
            std::atomic<bool> has_ex{false};
            fast_task::native::spin_lock ex_lock;
            std::exception_ptr first_ex;
            latch done;
            std::decay_t<MapRangeFn> map_fn;
            std::decay_t<ReduceFn> red_fn;

            shared_state(size_t workers, size_t helpers, MapRangeFn&& m, ReduceFn&& r)
                : partials(workers),
                  done(static_cast<std::ptrdiff_t>(helpers)),
                  map_fn(std::forward<MapRangeFn>(m)),
                  red_fn(std::forward<ReduceFn>(r)) {}
        };
        auto st = std::make_shared<shared_state>(
            desired_workers, helper_count, std::forward<MapRangeFn>(map_range), std::forward<ReduceFn>(reduce_fn));

        auto run_worker = [st, begin, total, chunk_size](size_t worker_idx) {
            auto& slot = st->partials[worker_idx];
            for (;;) {
                if (st->has_ex.load(std::memory_order_acquire))
                    return;
                const size_t c = st->next_chunk.fetch_add(1, std::memory_order_relaxed);
                const size_t offset = c * chunk_size;
                if (offset >= total)
                    return;
                const size_t len = std::min<size_t>(chunk_size, total - offset);
                try {
                    T sub = st->map_fn(static_cast<Index>(begin + offset), static_cast<Index>(begin + offset + len));
                    if (!slot.value.has_value())
                        slot.value.emplace(std::move(sub));
                    else
                        slot.value.emplace(st->red_fn(std::move(*slot.value), std::move(sub)));
                } catch (...) {
                    fast_task::lock_guard<fast_task::native::spin_lock> g(st->ex_lock);
                    if (!st->first_ex) {
                        st->first_ex = std::current_exception();
                        st->has_ex.store(true, std::memory_order_release);
                    }
                    return;
                }
            }
        };

        size_t spawned = 0;
        try {
            for (; spawned < helper_count; ++spawned) {
                const size_t worker_idx = spawned + 1;
                task t = task::create([st, run_worker, worker_idx] {
                    run_worker(worker_idx);
                    st->done.count_down();
                });
                if (pool)
                    pool->post(std::move(t));
                else
                    scheduler::start(std::move(t));
            }
        } catch (...) {
            st->has_ex.store(true, std::memory_order_release);
            st->done.count_down(static_cast<std::ptrdiff_t>(helper_count - spawned));
            if (std::uncaught_exceptions() == 0)
                st->done.wait();
            throw;
        }

        run_worker(0);
        st->done.wait();

        if (st->first_ex)
            std::rethrow_exception(st->first_ex);

        T acc = std::move(identity);
        for (auto& slot : st->partials) {
            if (slot.value.has_value())
                acc = st->red_fn(std::move(acc), std::move(*slot.value));
        }
        return acc;
    }
}

#endif /* FAST_TASK_INCLUDE_TASK_PARALLEL */
