// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

/*
 * Example: C++20 Stackless Coroutines, Custom `enter_state` Awaiters & Foreign Coroutines
 * =======================================================================================
 *
 * Demonstrates:
 *   1. `task_coro<T>` & `task_auto_start_coro<T>` with `async_sleep_for`,
 *      `async_switch_to(pool)`, `mutex::async_lock`, and `condition_variable::async_wait`
 *   2. Combinators (`when_all`, `when_any`, `with_timeout`) and `task_generator<T>`
 *   3. Building a custom zero-allocation C++20 awaitable with `fast_task::enter_state`
 *   4. Interoperating with a foreign C++20 coroutine (promise NOT inheriting
 *      `fast_task::task_promise_base`) via `fast_task::task_vtable` and built-in `co_await`
 */

#include <fast_task.hpp>
#include <fast_task/coroutine.hpp>

#include <atomic>
#include <chrono>
#include <coroutine>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#define FT_CHECK(cond)                                                                             \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::fprintf(stderr, "CHECK FAILED (%s:%d): %s\n", __FILE__, __LINE__, #cond);         \
            std::abort();                                                                          \
        }                                                                                          \
    } while (0)

using namespace std::chrono_literals;

/* ========================================================================= */
/*  1. Standard `task_coro<T>` & async sync primitives                       */
/* ========================================================================= */

static fast_task::task_coro<int> compute_on_pool(
    fast_task::scheduler::worker_pool& pool,
    int x
) {
    co_await fast_task::this_task::async_switch_to(pool);
    co_await fast_task::this_task::async_sleep_for(2ms);
    co_return x * 3;
}

static fast_task::task_coro<int> synchronized_coro(
    fast_task::mutex& mtx,
    fast_task::condition_variable& cv,
    bool& ready,
    int& state
) {
    co_await mtx.async_lock();
    fast_task::unique_lock<fast_task::mutex> lk(mtx, fast_task::adopt_lock);
    while (!ready)
        co_await cv.async_wait(lk);
    state += 10;
    co_return state;
}

/* ========================================================================= */
/*  2. Generator & Combinators                                               */
/* ========================================================================= */

static fast_task::task_generator<int> fibonacci_seq(int count) {
    int a = 0;
    int b = 1;
    for (int i = 0; i < count; ++i) {
        co_yield a;
        int next = a + b;
        a = b;
        b = next;
    }
}

static fast_task::task_coro<std::vector<int>> consume_generator() {
    std::vector<int> out;
    auto gen = fibonacci_seq(6);
    while (auto v = co_await gen.next())
        out.push_back(*v);
    co_return out;
}

/* ========================================================================= */
/*  3. Custom zero-allocation `enter_state` awaitable                        */
/* ========================================================================= */

struct custom_event_awaiter {
    fast_task::enter_state state;
    fast_task::manual_reset_event& ev;

    bool await_ready() noexcept {
        return ev.try_wait();
    }

    template <std::derived_from<fast_task::task_promise_base> Promise>
    bool await_suspend(std::coroutine_handle<Promise> h) {
        /* Returns true to suspend coroutine; returns false if already signaled. */
        return !ev.enter_wait(h.promise().task_object, state);
    }

    void await_resume() noexcept {
        state.release();
    }
};

static fast_task::task_coro<int> await_custom_enter_awaiter(fast_task::manual_reset_event& ev) {
    co_await custom_event_awaiter{{}, ev};
    co_return 77;
}

/* ========================================================================= */
/*  4. Foreign C++20 coroutine (promise does NOT inherit `task_promise_base`) */
/* ========================================================================= */

struct foreign_task_coro {
    struct promise_type {
        fast_task::oneshot_sender<int> tx;

        foreign_task_coro get_return_object() {
            auto [sender, receiver] = fast_task::make_oneshot<int>();
            tx = std::move(sender);
            return foreign_task_coro{
                std::coroutine_handle<promise_type>::from_promise(*this),
                std::move(receiver)
            };
        }

        std::suspend_always initial_suspend() noexcept {
            return {};
        }

        std::suspend_never final_suspend() noexcept {
            return {};
        }

        void return_value(int v) noexcept {
            tx.send(v);
        }

        void unhandled_exception() noexcept {
            tx.close();
        }
    };

    std::coroutine_handle<promise_type> handle;
    fast_task::oneshot_receiver<int> receiver;

    void start_on(fast_task::scheduler::worker_pool& pool) {
        /* Wrap initial handle resume inside a lightweight stackless callback task */
        static fast_task::task_vtable start_vt{
            nullptr,
            nullptr,
            [](void* addr) {
                std::coroutine_handle<>::from_address(addr).resume();
            },
            nullptr,
            nullptr,
            false
        };
        fast_task::task entry(handle.address(), &start_vt, /*is_restartable=*/false, /*is_on_scheduler=*/true);
        handle = {};
        pool.post(entry);
    }
};

/* Explicit opt-in: disabled by default so foreign runtimes never silently resume on a fast_task worker. */
template <>
struct fast_task::foreign_coro_traits<foreign_task_coro::promise_type>
    : fast_task::resume_on_scheduler_foreign_coro_traits<foreign_task_coro::promise_type> {};

/* Alternative opt-in: route foreign coroutine resumption back through your own executor. */
struct foreign_exec_coro {
    struct promise_type {
        fast_task::scheduler::worker_pool* target_pool = nullptr;
        std::atomic<int> resume_count{0};
        fast_task::oneshot_sender<int> tx;

        foreign_exec_coro get_return_object() {
            auto [sender, receiver] = fast_task::make_oneshot<int>();
            tx = std::move(sender);
            return foreign_exec_coro{
                std::coroutine_handle<promise_type>::from_promise(*this),
                std::move(receiver)
            };
        }

        std::suspend_always initial_suspend() noexcept { return {}; }
        std::suspend_never final_suspend() noexcept { return {}; }
        void return_value(int v) noexcept { tx.send(v); }
        void unhandled_exception() noexcept { tx.close(); }
    };

    std::coroutine_handle<promise_type> handle;
    fast_task::oneshot_receiver<int> receiver;

    void start_on(fast_task::scheduler::worker_pool& pool) {
        handle.promise().target_pool = &pool;
        auto h = handle;
        handle = {};
        pool.post(fast_task::task::create([h] { h.resume(); }));
    }
};

template <>
struct fast_task::foreign_coro_traits<foreign_exec_coro::promise_type> {
    static constexpr bool enabled = true;

    static fast_task::task make_bridge_task(std::coroutine_handle<foreign_exec_coro::promise_type> h) {
        static fast_task::task_vtable vt{
            nullptr,
            nullptr,
            [](void* addr) {
                auto handle = std::coroutine_handle<foreign_exec_coro::promise_type>::from_address(addr);
                auto& p = handle.promise();
                p.resume_count.fetch_add(1, std::memory_order_release);
                p.target_pool->post(fast_task::task::create([handle] { handle.resume(); }));
            },
            nullptr,
            nullptr,
            false
        };
        return fast_task::task(h.address(), &vt, /*is_restartable=*/false, /*is_on_scheduler=*/true);
    }
};

static foreign_exec_coro run_foreign_exec_coro(
    fast_task::manual_reset_event& ev,
    std::atomic<int>& seen_resumes
) {
    co_await ev.async_wait();
    seen_resumes.fetch_add(1, std::memory_order_release);
    co_return 99;
}

struct custom_foreign_task_bridge {
    fast_task::task awaited;

    bool await_ready() noexcept {
        return !awaited || awaited.is_ended();
    }

    bool await_suspend(std::coroutine_handle<> h) {
        static fast_task::task_vtable resume_vt{
            nullptr,
            nullptr,
            [](void* addr) {
                std::coroutine_handle<>::from_address(addr).resume();
            },
            nullptr,
            nullptr,
            false
        };
        fast_task::task bridge(h.address(), &resume_vt, false, true);
        if (awaited.is_ended())
            return false;
        awaited.callback(bridge);
        fast_task::scheduler::start(awaited);
        return true;
    }

    void await_resume() noexcept {}
};

static foreign_task_coro run_foreign_cpp_coro(
    fast_task::manual_reset_event& ev,
    std::atomic<int>& external_step
) {
    /* Option A: events/latches accept any std::coroutine_handle<>; for file, net, and
     * mutex/cv primitives in foreign schedulers, use their enter_* methods with enter_state
     * / opaque_file_state / opaque_network_state (while async_* targets fast_task coroutines). */
    co_await ev.async_wait();

    /* Option B: custom foreign bridge waiting on an arbitrary fast_task::task */
    fast_task::task work = fast_task::task::create([&] {
        external_step.store(20, std::memory_order_release);
    });
    co_await custom_foreign_task_bridge{work};

    co_return external_step.load(std::memory_order_acquire) + 22;
}

int main() {
    fast_task::scheduler::worker_pool_options opts{};
    opts.name = "cpp_coro_pool";
    opts.min_workers = 1;
    opts.max_workers = 4;
    opts.initial_workers = 2;
    opts.start_with_worker_per_core = false;
    fast_task::scheduler::worker_pool pool(opts);

    /* 1) Combinators: when_all + when_any + task_auto_start_coro */
    {
        auto all_coro = fast_task::when_all(
            compute_on_pool(pool, 4),
            compute_on_pool(pool, 10)
        );
        fast_task::scheduler::start(all_coro.get_task());
        auto [a, b] = all_coro.sync_get();
        FT_CHECK(a == 12 && b == 30);

        auto fast_branch = []() -> fast_task::task_coro<std::string> {
            co_return "fast";
        }();
        auto slow_branch = []() -> fast_task::task_coro<int> {
            co_await fast_task::this_task::async_sleep_for(200ms);
            co_return 999;
        }();
        auto race = fast_task::when_any(std::move(fast_branch), std::move(slow_branch));
        fast_task::scheduler::start(race.get_task());
        auto [winner, variant_val] = race.sync_get();
        FT_CHECK(winner == 0 && std::get<0>(variant_val) == "fast");
    }

    /* 2) Async mutex + condition_variable */
    {
        fast_task::mutex mtx;
        fast_task::condition_variable cv;
        bool ready = false;
        int state = 32;

        auto c = synchronized_coro(mtx, cv, ready, state);
        pool.post(c.get_task());

        while (!cv.has_waiters())
            fast_task::native::this_thread::yield();
        {
            fast_task::lock_guard<fast_task::mutex> lk(mtx);
            ready = true;
        }
        cv.notify_one();
        FT_CHECK(c.sync_get() == 42);
    }

    /* 3) task_generator<int> */
    {
        auto consumer = consume_generator();
        pool.post(consumer.get_task());
        auto seq = consumer.sync_get();
        const std::vector<int> expected{0, 1, 1, 2, 3, 5};
        FT_CHECK(seq == expected);
    }

    /* 4) Custom enter_state awaitable */
    {
        fast_task::manual_reset_event ev;
        auto waiter = await_custom_enter_awaiter(ev);
        pool.post(waiter.get_task());
        ev.set();
        FT_CHECK(waiter.sync_get() == 77);
    }

    /* 5) Foreign C++20 coroutine (non-fast_task promise_type) */
    {
        fast_task::manual_reset_event ev;
        std::atomic<int> step{0};
        auto fc = run_foreign_cpp_coro(ev, step);
        fc.start_on(pool);
        ev.set();
        FT_CHECK(fc.receiver.get() == 42);

        fast_task::manual_reset_event ev2;
        std::atomic<int> seen{0};
        auto fc2 = run_foreign_exec_coro(ev2, seen);
        fc2.start_on(pool);
        ev2.set();
        FT_CHECK(fc2.receiver.get() == 99 && seen.load(std::memory_order_acquire) == 1);
    }

    pool.wait_idle(fast_task::time_point::max());
    fast_task::scheduler::shut_down();
    return 0;
}
