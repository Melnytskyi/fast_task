// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

/*
 * Example: Ergonomic C++20 Tasks, Pools, Structured Concurrency & Channels
 * ========================================================================
 *
 * Demonstrates everyday C++ usage via `<fast_task.hpp>`:
 *   - Configuring `fast_task::scheduler::worker_pool`
 *   - `task::run`, `task::create`, `task::await_multiple`, and exception callbacks
 *   - `task_group` (RAII structured scope) & `parallel_for`
 *   - `future<T>::start`, `bounded_channel<T>`, `spsc_channel<T>`, `make_oneshot<T>`
 *   - `mutex`, `unique_lock`, `condition_variable`, `latch`, `cancellation_source`
 */

#include <fast_task.hpp>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <numeric>
#include <stdexcept>
#include <vector>

#define FT_CHECK(cond)                                                                             \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::fprintf(stderr, "CHECK FAILED (%s:%d): %s\n", __FILE__, __LINE__, #cond);         \
            std::abort();                                                                          \
        }                                                                                          \
    } while (0)

int main() {
    using namespace std::chrono_literals;

    /* 1) Configure a dedicated worker pool */
    fast_task::scheduler::worker_pool_options opts{};
    opts.name = "cpp_basics_pool";
    opts.min_workers = 1;
    opts.max_workers = 4;
    opts.initial_workers = 2;
    opts.start_with_worker_per_core = false;
    fast_task::scheduler::worker_pool pool(opts);

    /* 2) Structured concurrency with task_group + pool routing */
    {
        fast_task::task_group group;
        std::atomic<int> sum{0};
        for (int i = 1; i <= 5; ++i) {
            group.run(pool, [&sum, i] {
                sum.fetch_add(i, std::memory_order_relaxed);
            });
        }
        group.wait();
        FT_CHECK(sum.load(std::memory_order_relaxed) == 15);
    }

    /* 3) task::create with exception handler + await_multiple */
    {
        std::atomic<bool> caught{false};
        fast_task::task bad = fast_task::task::create(
            [] { throw std::runtime_error("example failure"); },
            [&caught](const std::exception_ptr& ex) {
                try {
                    if (ex)
                        std::rethrow_exception(ex);
                } catch (const std::runtime_error&) {
                    caught.store(true, std::memory_order_release);
                }
            }
        );

        std::atomic<int> ok_val{0};
        fast_task::task good = fast_task::task::create([&ok_val] {
            ok_val.store(7, std::memory_order_release);
        });

        pool.post(bad);
        pool.post(good);
        bad.await_task();
        good.await_task();
        FT_CHECK(caught.load(std::memory_order_acquire));
        FT_CHECK(ok_val.load(std::memory_order_acquire) == 7);
    }

    /* 4) Work-stealing parallel_for */
    {
        std::vector<int> values(128);
        std::iota(values.begin(), values.end(), 1);
        std::atomic<int> total{0};
        fast_task::parallel_for(
            size_t(0),
            values.size(),
            [&](size_t begin, size_t end) {
                int local = 0;
                for (size_t i = begin; i < end; ++i)
                    local += values[i];
                total.fetch_add(local, std::memory_order_relaxed);
            },
            size_t(16),
            &pool
        );
        FT_CHECK(total.load(std::memory_order_relaxed) == (128 * 129) / 2);
    }

    /* 5) Futures (value + chained/exception) */
    {
        auto fut = fast_task::future<int>::start(
            [] {
                fast_task::this_task::sleep_for(2ms);
                return 21 * 2;
            },
            &pool
        );
        FT_CHECK(fut->get() == 42);
    }

    /* 6) Channels: bounded_channel<T>, spsc_channel<T>, make_oneshot<T>() */
    {
        fast_task::bounded_channel<int> ch(8);
        std::atomic<int> consumed{0};

        fast_task::task prod = fast_task::task::create([&] {
            for (int i = 1; i <= 4; ++i)
                FT_CHECK(ch.send(i));
            ch.close();
        });
        fast_task::task cons = fast_task::task::create([&] {
            while (auto v = ch.recv())
                consumed.fetch_add(*v, std::memory_order_relaxed);
        });
        pool.post(prod);
        pool.post(cons);
        prod.await_task();
        cons.await_task();
        FT_CHECK(consumed.load(std::memory_order_relaxed) == 10);

        fast_task::spsc_channel<int> spsc(4);
        FT_CHECK(spsc.send(99));
        auto spsc_val = spsc.recv();
        FT_CHECK(spsc_val.has_value() && *spsc_val == 99);

        auto [tx, rx] = fast_task::make_oneshot<int>();
        fast_task::task responder = fast_task::task::create([tx = std::move(tx)]() mutable {
            tx.send(123);
        });
        pool.post(responder);
        FT_CHECK(rx.get() == 123);
        responder.await_task();
    }

    /* 7) Mutex, condition_variable, latch, and cancellation (token + task notify_cancel) */
    {
        fast_task::mutex mtx;
        fast_task::condition_variable cv;
        bool ready = false;
        fast_task::latch latched(2);
        fast_task::cancellation_source cancel_src;
        auto token = cancel_src.token();
        std::atomic<bool> saw_token_cancel{false};
        std::atomic<bool> task_started{false};
        std::atomic<bool> saw_task_cancel{false};

        fast_task::task waiter = fast_task::task::create([&] {
            fast_task::unique_lock<fast_task::mutex> lk(mtx);
            cv.wait(lk, [&] { return ready; });
            latched.count_down();
        });

        fast_task::task token_waiter = fast_task::task::create([&] {
            token.wait();
            saw_token_cancel.store(token.is_cancelled(), std::memory_order_release);
            latched.count_down();
        });

        fast_task::task cancellable = fast_task::task::create([&] {
            task_started.store(true, std::memory_order_release);
            try {
                while (true) {
                    fast_task::this_task::check_cancellation();
                    fast_task::this_task::yield();
                }
            } catch (const fast_task::task_cancellation&) {
                saw_task_cancel.store(true, std::memory_order_release);
                throw;
            }
        });

        pool.post(waiter);
        pool.post(token_waiter);
        pool.post(cancellable);

        {
            fast_task::lock_guard<fast_task::mutex> lk(mtx);
            ready = true;
        }
        cv.notify_one();
        cancel_src.cancel();

        /* Wait until `cancellable` entered its body so it observes cooperative cancellation. */
        while (!task_started.load(std::memory_order_acquire))
            fast_task::native::this_thread::yield();
        cancellable.await_notify_cancel();

        latched.wait();
        waiter.await_task();
        token_waiter.await_task();
        FT_CHECK(saw_token_cancel.load(std::memory_order_acquire));
        FT_CHECK(saw_task_cancel.load(std::memory_order_acquire));
        FT_CHECK(cancellable.is_cancellation_requested());
    }

    pool.wait_idle(fast_task::time_point::max());
    fast_task::scheduler::shut_down();
    return 0;
}
