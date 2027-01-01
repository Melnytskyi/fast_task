// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <fast_task.hpp>
#include <helpers.hpp>
#include "e2e_helpers.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <memory>
#include <set>
#include <stdexcept>
#include <thread>
#include <tuple>
#include <vector>

namespace {
    using fast_task::e2e::eventually;
    using fast_task::e2e::make_base_opts;
    using fast_task::e2e::wait_idle_for;
    using fast_task::e2e::wait_workers;
    using fast_task::scheduler::idle_policy;
    using fast_task::scheduler::queue_policy;
    using fast_task::scheduler::worker_pool;
    using fast_task::scheduler::worker_pool_options;

    worker_pool_options make_fixed_opts(
        uint16_t workers,
        bool enable_counters,
        queue_policy qp = queue_policy::work_stealing_lifo,
        idle_policy ip = idle_policy::wait
    ) {
        auto opts = make_base_opts(workers, workers);
        opts.fixed_workers = true;
        opts.initial_workers = workers;
        opts.enable_counters = enable_counters;
        opts.queue = qp;
        opts.idle = ip;
        return opts;
    }

    struct ping_pong_state {
        fast_task::task partner;
        int64_t remaining = 0;
        bool yielded = false;
        fast_task::enter_state state;
        std::atomic<int>* total_hops = nullptr;
    };

    fast_task::task_vtable ping_pong_vt{
        nullptr,
        nullptr,
        [](void* ptr) {
            auto* s = static_cast<ping_pong_state*>(ptr);
            if (s->remaining > 0) {
                if (!s->yielded) {
                    --s->remaining;
                    s->total_hops->fetch_add(1, std::memory_order_relaxed);
                } else {
                    s->yielded = false;
                }

                if (!s->partner.is_ended()) {
                    if (!fast_task::this_task::transfer_to(s->partner)) {
                        s->yielded = true;
                        fast_task::this_task::enter_yield(s->state);
                        return;
                    }
                }

                if (s->remaining == 0) {
                    fast_task::this_task::the_coroutine_ended(
                        fast_task::scheduler::current_context_task()
                    );
                } else if (s->partner.is_ended()) {
                    s->yielded = false;
                    fast_task::this_task::enter_yield(s->state);
                }
            } else {
                fast_task::this_task::the_coroutine_ended(
                    fast_task::scheduler::current_context_task()
                );
            }
        },
        nullptr,
        nullptr,
        false
    };

    void run_transfer_chain_and_ping_pong(bool counters_enabled) {
        auto pool = worker_pool::create(make_fixed_opts(2, counters_enabled));
        ASSERT_TRUE(wait_workers(pool, 2));

        // 1. 50-hop chain exceeding FT_TASK_TRANSFERS_LIMIT (default 8)
        {
            constexpr int kChainLen = 50;
            std::atomic<int> seq{0};
            std::atomic<int> hops{0};
            std::atomic<int> direct_transfers{0};
            std::atomic<int> fallback_posts{0};
            std::vector<int> order(kChainLen, -1);
            std::vector<fast_task::task> chain(kChainLen);

            for (int i = 0; i < kChainLen; ++i) {
                chain[i] = fast_task::task::create(
                    [&, i] {
                        order[i] = seq.fetch_add(1, std::memory_order_acq_rel);
                        hops.fetch_add(1, std::memory_order_release);
                        if (i + 1 < kChainLen) {
                            if (fast_task::this_task::transfer_to(chain[i + 1])) {
                                direct_transfers.fetch_add(1, std::memory_order_relaxed);
                            } else {
                                fallback_posts.fetch_add(1, std::memory_order_relaxed);
                                pool.post(chain[i + 1]);
                            }
                        }
                    },
                    nullptr,
                    fast_task::task_priority::normal,
                    true
                );
            }

            pool.post(chain[0]);
            ASSERT_TRUE(wait_idle_for(pool, std::chrono::seconds(5)));
            fast_task::task::await_task(chain.back(), false);

            EXPECT_EQ(hops.load(std::memory_order_acquire), kChainLen);
            EXPECT_GT(direct_transfers.load(std::memory_order_acquire), 0);
            EXPECT_GT(fallback_posts.load(std::memory_order_acquire), 0);
            for (int i = 0; i < kChainLen; ++i)
                EXPECT_EQ(order[i], i);
        }

        // 2. Cooperative ping-pong across 100 total hops (50 each)
        {
            std::atomic<int> total_hops{0};
            ping_pong_state a;
            ping_pong_state b;
            a.remaining = 50;
            b.remaining = 50;
            a.total_hops = &total_hops;
            b.total_hops = &total_hops;

            auto task_a = fast_task::task(&a, &ping_pong_vt, true, true);
            auto task_b = fast_task::task(&b, &ping_pong_vt, true, true);
            a.partner = task_b;
            b.partner = task_a;

            pool.post(task_a);
            ASSERT_TRUE(wait_idle_for(pool, std::chrono::seconds(5)));
            fast_task::task::await_task(task_a, false);
            fast_task::task::await_task(task_b, false);

            EXPECT_EQ(total_hops.load(std::memory_order_acquire), 100);
            EXPECT_EQ(a.remaining, 0);
            EXPECT_EQ(b.remaining, 0);
        }
    }

    fast_task::task_coro<int> coro_switch_and_lock(
        worker_pool& src,
        worker_pool& dst,
        fast_task::mutex& mut,
        int& guarded,
        std::atomic<bool>& switched
    ) {
        EXPECT_EQ(&fast_task::this_task::current_pool(), &src);
        co_await mut.async_lock();
        {
            fast_task::unique_lock<fast_task::mutex> lk(mut, fast_task::adopt_lock);
            guarded += 10;
        }
        co_await fast_task::this_task::async_switch_to(dst);
        EXPECT_EQ(&fast_task::this_task::current_pool(), &dst);
        switched.store(true, std::memory_order_release);
        co_return 77;
    }

    fast_task::task_coro<int> coro_lock_and_switch(
        fast_task::mutex& mut,
        int& guarded,
        worker_pool& dst,
        int val
    ) {
        co_await mut.async_lock();
        {
            fast_task::unique_lock<fast_task::mutex> lk(mut, fast_task::adopt_lock);
            guarded += val;
        }
        co_await fast_task::this_task::async_switch_to(dst);
        EXPECT_EQ(&fast_task::this_task::current_pool(), &dst);
        co_return val * 2;
    }

    fast_task::task_auto_start_coro<void> coro_auto_start_lock(
        fast_task::mutex& mut,
        int& guarded,
        std::atomic<bool>& ran
    ) {
        co_await mut.async_lock();
        {
            fast_task::unique_lock<fast_task::mutex> lk(mut, fast_task::adopt_lock);
            guarded += 5;
        }
        ran.store(true, std::memory_order_release);
        co_return;
    }

    fast_task::task_coro<bool> coro_reject_stackful_switch(worker_pool& pool) {
        bool threw = false;
        try {
            fast_task::this_task::switch_to(pool);
        } catch (const std::logic_error&) {
            threw = true;
        }
        co_return threw;
    }

    fast_task::task_coro<void> coro_channel_producer(
        fast_task::bounded_channel<int>& ch,
        fast_task::semaphore& sem,
        worker_pool& dst,
        std::atomic<int>& producers_done,
        int total_producers,
        fast_task::latch& done,
        int base
    ) {
        for (int i = 1; i <= 10; ++i) {
            co_await sem.async_lock();
            bool sent = co_await ch.async_send(base + i);
            sem.release();
            EXPECT_TRUE(sent);
        }
        if (producers_done.fetch_add(1, std::memory_order_acq_rel) + 1 == total_producers)
            ch.close();
        co_await fast_task::this_task::async_switch_to(dst);
        EXPECT_EQ(&fast_task::this_task::current_pool(), &dst);
        done.count_down();
        co_return;
    }

    fast_task::task_coro<void> coro_channel_consumer(
        fast_task::bounded_channel<int>& ch,
        std::atomic<int>& sum,
        fast_task::latch& done
    ) {
        while (auto v = co_await ch.async_recv())
            sum.fetch_add(*v, std::memory_order_relaxed);
        done.count_down();
        co_return;
    }
} // namespace

// ===========================================================================
// Tier 1: Core Feature Coverage (>= 7 tests)
// ===========================================================================

TEST(ConcurrencySyncTier1, MpmcNativeProducersAndRecursiveSpawnsCounterDisabled) {
    constexpr int kProducers = 8;
    constexpr int kRootsPerProducer = 30;
    constexpr int kChildrenPerRoot = 3;
    constexpr int kGrandchildrenPerChild = 2;
    constexpr int kTasksPerRoot = 1 + kChildrenPerRoot + (kChildrenPerRoot * kGrandchildrenPerChild);
    constexpr int kExpectedTotal = kProducers * kRootsPerProducer * kTasksPerRoot;

    std::atomic<int> executed{0};
    {
        auto pool = worker_pool::create(make_fixed_opts(4, false));
        ASSERT_TRUE(wait_workers(pool, 4));
        EXPECT_FALSE(pool.stats().counters_enabled);
        EXPECT_TRUE(pool.stats().fixed_workers);

        std::vector<std::thread> producers;
        producers.reserve(kProducers);
        for (int p = 0; p < kProducers; ++p) {
            producers.emplace_back([&pool, &executed] {
                for (int r = 0; r < kRootsPerProducer; ++r) {
                    pool.post(fast_task::task::create([&pool, &executed] {
                        for (int c = 0; c < kChildrenPerRoot; ++c) {
                            pool.post(fast_task::task::create([&pool, &executed] {
                                for (int g = 0; g < kGrandchildrenPerChild; ++g) {
                                    pool.post(fast_task::task::create([&executed] {
                                        executed.fetch_add(1, std::memory_order_release);
                                    }));
                                }
                                executed.fetch_add(1, std::memory_order_release);
                            }));
                        }
                        executed.fetch_add(1, std::memory_order_release);
                    }));
                }
            });
        }
        for (auto& th : producers)
            th.join();

        ASSERT_TRUE(wait_idle_for(pool, std::chrono::seconds(10)));
        EXPECT_EQ(executed.load(std::memory_order_acquire), kExpectedTotal);
        EXPECT_EQ(pool.stats().completed_tasks, 0u);
    }
}

TEST(ConcurrencySyncTier1, StackfulMutexAndConditionVariableContention) {
    constexpr int kProducers = 4;
    constexpr int kConsumers = 4;
    constexpr int kItemsPerProducer = 80;
    constexpr int kTotalItems = kProducers * kItemsPerProducer;

    fast_task::mutex mtx;
    fast_task::condition_variable cv_not_empty;
    fast_task::condition_variable cv_not_full;
    std::deque<int> buffer;
    constexpr size_t kCap = 8;
    bool closed = false;
    int active_producers = kProducers;
    std::atomic<int> consumed_sum{0};
    std::atomic<int> consumed_count{0};

    {
        auto pool = worker_pool::create(make_fixed_opts(4, false));
        ASSERT_TRUE(wait_workers(pool, 4));

        for (int p = 0; p < kProducers; ++p) {
            pool.post(fast_task::task::create([&] {
                for (int i = 1; i <= kItemsPerProducer; ++i) {
                    fast_task::unique_lock<fast_task::mutex> lk(mtx);
                    cv_not_full.wait(lk, [&] { return buffer.size() < kCap; });
                    buffer.push_back(i);
                    lk.unlock();
                    cv_not_empty.notify_one();
                }
                {
                    fast_task::lock_guard<fast_task::mutex> lk(mtx);
                    if (--active_producers == 0) {
                        closed = true;
                        cv_not_empty.notify_all();
                    }
                }
            }));
        }

        for (int c = 0; c < kConsumers; ++c) {
            pool.post(fast_task::task::create([&] {
                for (;;) {
                    fast_task::unique_lock<fast_task::mutex> lk(mtx);
                    cv_not_empty.wait(lk, [&] { return !buffer.empty() || closed; });
                    if (buffer.empty() && closed)
                        return;
                    int val = buffer.front();
                    buffer.pop_front();
                    lk.unlock();
                    cv_not_full.notify_one();

                    consumed_sum.fetch_add(val, std::memory_order_relaxed);
                    consumed_count.fetch_add(1, std::memory_order_release);
                }
            }));
        }

        ASSERT_TRUE(wait_idle_for(pool, std::chrono::seconds(10)));
    }

    EXPECT_EQ(consumed_count.load(std::memory_order_acquire), kTotalItems);
    EXPECT_EQ(
        consumed_sum.load(std::memory_order_acquire),
        kProducers * (kItemsPerProducer * (kItemsPerProducer + 1) / 2)
    );
}

TEST(ConcurrencySyncTier1, RwMutexConcurrentReadersAndWriters) {
    fast_task::rw_mutex rwm;
    uint64_t field_a = 0;
    uint64_t field_b = 0;
    std::atomic<bool> torn_read{false};
    std::atomic<int> active_readers{0};
    std::atomic<int> active_writers{0};
    std::atomic<int> max_concurrent_readers{0};
    std::atomic<bool> overlap_violation{false};
    std::atomic<int> writers_done{0};
    std::atomic<int> readers_ready{0};

    constexpr int kWriters = 4;
    constexpr int kWritesPerWriter = 50;
    constexpr int kReaders = 8;

    {
        auto pool = worker_pool::create(make_fixed_opts(4, false));
        ASSERT_TRUE(wait_workers(pool, 4));

        for (int w = 0; w < kWriters; ++w) {
            pool.post(fast_task::task::create([&] {
                while (readers_ready.load(std::memory_order_acquire) == 0)
                    fast_task::this_task::yield();
                for (int i = 0; i < kWritesPerWriter; ++i) {
                    {
                        fast_task::write_lock wg(rwm);
                        if (active_readers.load(std::memory_order_acquire) != 0)
                            overlap_violation.store(true, std::memory_order_relaxed);
                        if (active_writers.fetch_add(1, std::memory_order_acq_rel) != 0)
                            overlap_violation.store(true, std::memory_order_relaxed);
                        ++field_a;
                        fast_task::this_task::yield();
                        ++field_b;
                        active_writers.fetch_sub(1, std::memory_order_release);
                    }
                    fast_task::this_task::yield();
                }
                writers_done.fetch_add(1, std::memory_order_release);
            }));
        }

        for (int r = 0; r < kReaders; ++r) {
            pool.post(fast_task::task::create([&] {
                readers_ready.fetch_add(1, std::memory_order_release);
                while (writers_done.load(std::memory_order_acquire) < kWriters) {
                    {
                        fast_task::read_lock rg(rwm);
                        if (active_writers.load(std::memory_order_acquire) != 0)
                            overlap_violation.store(true, std::memory_order_relaxed);
                        int cur = active_readers.fetch_add(1, std::memory_order_acq_rel) + 1;
                        int prev_max = max_concurrent_readers.load(std::memory_order_relaxed);
                        while (cur > prev_max &&
                               !max_concurrent_readers.compare_exchange_weak(prev_max, cur)) {
                        }
                        if (field_a != field_b)
                            torn_read.store(true, std::memory_order_relaxed);
                        fast_task::this_task::yield();
                        active_readers.fetch_sub(1, std::memory_order_release);
                    }
                    fast_task::this_task::yield();
                }
            }));
        }

        ASSERT_TRUE(wait_idle_for(pool, std::chrono::seconds(10)));
    }

    EXPECT_FALSE(torn_read.load());
    EXPECT_FALSE(overlap_violation.load());
    EXPECT_EQ(field_a, static_cast<uint64_t>(kWriters * kWritesPerWriter));
    EXPECT_EQ(field_b, field_a);
    EXPECT_GE(max_concurrent_readers.load(), 1);
}

TEST(ConcurrencySyncTier1, SemaphoreAndLimiterBoundedConcurrency) {
    fast_task::semaphore sem;
    sem.set_max_threshold(3);
    fast_task::limiter lim;
    lim.set_max_threshold(2);

    std::atomic<int> sem_in_cs{0};
    std::atomic<int> sem_max_cs{0};
    std::atomic<bool> sem_violation{false};
    std::atomic<int> sem_done{0};

    std::atomic<int> lim_in_cs{0};
    std::atomic<int> lim_max_cs{0};
    std::atomic<bool> lim_violation{false};
    std::atomic<int> lim_done{0};

    {
        auto pool = worker_pool::create(make_fixed_opts(4, false));
        ASSERT_TRUE(wait_workers(pool, 4));

        for (int i = 0; i < 24; ++i) {
            pool.post(fast_task::task::create([&] {
                sem.lock();
                int cur = sem_in_cs.fetch_add(1, std::memory_order_acq_rel) + 1;
                if (cur > 3)
                    sem_violation.store(true, std::memory_order_relaxed);
                int prev = sem_max_cs.load(std::memory_order_relaxed);
                while (cur > prev && !sem_max_cs.compare_exchange_weak(prev, cur)) {
                }
                fast_task::this_task::yield();
                sem_in_cs.fetch_sub(1, std::memory_order_release);
                sem.release();
                sem_done.fetch_add(1, std::memory_order_release);
            }));
        }

        for (int i = 0; i < 20; ++i) {
            pool.post(fast_task::task::create([&] {
                lim.lock();
                int cur = lim_in_cs.fetch_add(1, std::memory_order_acq_rel) + 1;
                if (cur > 2)
                    lim_violation.store(true, std::memory_order_relaxed);
                int prev = lim_max_cs.load(std::memory_order_relaxed);
                while (cur > prev && !lim_max_cs.compare_exchange_weak(prev, cur)) {
                }
                fast_task::this_task::yield();
                lim_in_cs.fetch_sub(1, std::memory_order_release);
                lim.unlock();
                lim_done.fetch_add(1, std::memory_order_release);
            }));
        }

        ASSERT_TRUE(wait_idle_for(pool, std::chrono::seconds(10)));
    }

    EXPECT_FALSE(sem_violation.load());
    EXPECT_FALSE(lim_violation.load());
    EXPECT_EQ(sem_done.load(), 24);
    EXPECT_EQ(lim_done.load(), 20);
    EXPECT_LE(sem_max_cs.load(), 3);
    EXPECT_LE(lim_max_cs.load(), 2);
    EXPECT_FALSE(sem.is_locked());
    EXPECT_FALSE(lim.is_locked());
}

TEST(ConcurrencySyncTier1, LatchAndBarrierAcrossWorkersAndNativeThreads) {
    constexpr int kWorkerParticipants = 4;
    constexpr int kPhases = 5;
    fast_task::latch start_gate(1);
    fast_task::latch all_done(kWorkerParticipants + 1);
    std::atomic<int> phase_completions{0};
    fast_task::barrier bar(kWorkerParticipants + 1, [&]() noexcept {
        phase_completions.fetch_add(1, std::memory_order_relaxed);
    });
    std::atomic<int> total_steps{0};

    {
        auto pool = worker_pool::create(make_fixed_opts(4, false));
        ASSERT_TRUE(wait_workers(pool, 4));

        for (int i = 0; i < kWorkerParticipants; ++i) {
            pool.post(fast_task::task::create([&] {
                start_gate.wait();
                for (int p = 0; p < kPhases; ++p) {
                    total_steps.fetch_add(1, std::memory_order_relaxed);
                    bar.arrive_and_wait();
                }
                all_done.count_down();
            }));
        }

        std::thread native_participant([&] {
            start_gate.wait();
            for (int p = 0; p < kPhases; ++p) {
                total_steps.fetch_add(1, std::memory_order_relaxed);
                bar.arrive_and_wait();
            }
            all_done.count_down();
        });

        start_gate.count_down();
        all_done.wait();
        native_participant.join();
        ASSERT_TRUE(wait_idle_for(pool, std::chrono::seconds(5)));
    }

    EXPECT_EQ(phase_completions.load(), kPhases);
    EXPECT_EQ(total_steps.load(), (kWorkerParticipants + 1) * kPhases);
}

TEST(ConcurrencySyncTier1, BoundedAndUnboundedChannelMpmcPipelines) {
    constexpr int kProducers = 4;
    constexpr int kConsumers = 4;
    constexpr int kPerProducer = 250;
    constexpr int kExpectedSum = kProducers * (kPerProducer * (kPerProducer + 1) / 2);

    // Bounded channel MPMC
    {
        fast_task::bounded_channel<int> ch(8);
        std::atomic<int> done_producers{0};
        std::atomic<int> sum{0};
        std::atomic<int> count{0};

        {
            auto pool = worker_pool::create(make_fixed_opts(4, false));
            ASSERT_TRUE(wait_workers(pool, 4));

            for (int p = 0; p < kProducers; ++p) {
                pool.post(fast_task::task::create([&] {
                    for (int i = 1; i <= kPerProducer; ++i)
                        EXPECT_TRUE(ch.send(i));
                    if (done_producers.fetch_add(1, std::memory_order_acq_rel) + 1 == kProducers)
                        ch.close();
                }));
            }
            for (int c = 0; c < kConsumers; ++c) {
                pool.post(fast_task::task::create([&] {
                    while (auto v = ch.recv()) {
                        sum.fetch_add(*v, std::memory_order_relaxed);
                        count.fetch_add(1, std::memory_order_relaxed);
                    }
                }));
            }

            ASSERT_TRUE(wait_idle_for(pool, std::chrono::seconds(10)));
        }

        EXPECT_TRUE(ch.is_closed());
        EXPECT_EQ(count.load(), kProducers * kPerProducer);
        EXPECT_EQ(sum.load(), kExpectedSum);
    }

    // Unbounded channel MPMC
    {
        fast_task::unbounded_channel<int> ch;
        std::atomic<int> done_producers{0};
        std::atomic<int> sum{0};
        std::atomic<int> count{0};

        {
            auto pool = worker_pool::create(make_fixed_opts(4, false));
            ASSERT_TRUE(wait_workers(pool, 4));

            for (int p = 0; p < kProducers; ++p) {
                pool.post(fast_task::task::create([&] {
                    for (int i = 1; i <= kPerProducer; ++i)
                        EXPECT_TRUE(ch.send(i));
                    if (done_producers.fetch_add(1, std::memory_order_acq_rel) + 1 == kProducers)
                        ch.close();
                }));
            }
            for (int c = 0; c < kConsumers; ++c) {
                pool.post(fast_task::task::create([&] {
                    while (auto v = ch.recv()) {
                        sum.fetch_add(*v, std::memory_order_relaxed);
                        count.fetch_add(1, std::memory_order_relaxed);
                    }
                }));
            }

            ASSERT_TRUE(wait_idle_for(pool, std::chrono::seconds(10)));
        }

        EXPECT_TRUE(ch.is_closed());
        EXPECT_EQ(count.load(), kProducers * kPerProducer);
        EXPECT_EQ(sum.load(), kExpectedSum);
    }
}

TEST(ConcurrencySyncTier1, CoroutineAsyncMutexWhenAllAndAsyncSwitchTo) {
    fast_task::mutex mut;
    int guarded = 0;
    std::atomic<bool> switched_to_b{false};
    std::atomic<bool> auto_started_ran{false};

    {
        ensure_global_workers(2);
        auto pool_a = worker_pool::create(make_fixed_opts(2, false, queue_policy::work_stealing_lifo));
        auto pool_b = worker_pool::create(make_fixed_opts(2, false, queue_policy::priority_fifo));
        ASSERT_TRUE(wait_workers(pool_a, 2));
        ASSERT_TRUE(wait_workers(pool_b, 2));

        // Direct task_coro posted on pool_a switching via co_await async_switch_to(pool_b)
        auto switch_coro = coro_switch_and_lock(pool_a, pool_b, mut, guarded, switched_to_b);

        pool_a.post(switch_coro.get_task());
        EXPECT_EQ(switch_coro.sync_get(), 77);
        EXPECT_TRUE(switched_to_b.load(std::memory_order_acquire));

        // when_all combining task_coro<int>, task_auto_start_coro<void>, and mutex::async_lock
        auto combined = fast_task::when_all(
            coro_lock_and_switch(mut, guarded, pool_b, 11),
            coro_lock_and_switch(mut, guarded, pool_b, 19),
            coro_auto_start_lock(mut, guarded, auto_started_ran)
        );
        auto tuple_res = combined.sync_get();
        EXPECT_EQ(std::get<0>(tuple_res), 22);
        EXPECT_EQ(std::get<1>(tuple_res), 38);
        EXPECT_TRUE(auto_started_ran.load(std::memory_order_acquire));
        EXPECT_EQ(guarded, 10 + 11 + 19 + 5);

        ASSERT_TRUE(wait_idle_for(pool_a, std::chrono::seconds(5)));
        ASSERT_TRUE(wait_idle_for(pool_b, std::chrono::seconds(5)));
    }
    fast_task::scheduler::shut_down();
}

TEST(ConcurrencySyncTier1, TransferToChainAndPingPongExceedingLimit) {
    run_transfer_chain_and_ping_pong(false);
}

TEST(ConcurrencySyncTier1, TaskGroupAndParallelForOnFixedCounterDisabledPool) {
    auto pool = worker_pool::create(make_fixed_opts(4, false));
    ASSERT_TRUE(wait_workers(pool, 4));

    // task_group running on fixed counter-disabled pool
    {
        std::atomic<int> sum{0};
        fast_task::task_group group;
        for (int i = 1; i <= 32; ++i) {
            group.run(pool, [&sum, i] {
                fast_task::this_task::yield();
                sum.fetch_add(i, std::memory_order_relaxed);
            });
        }
        group.wait();
        EXPECT_TRUE(group.empty());
        EXPECT_EQ(sum.load(), 32 * 33 / 2);
    }

    // parallel_for & parallel_reduce targeting the fixed counter-disabled pool
    constexpr size_t kN = 10'000;
    std::vector<int> values(kN, 0);
    fast_task::parallel_for(
        size_t(0),
        kN,
        [&values](size_t begin, size_t end) {
            for (size_t i = begin; i < end; ++i)
                values[i] = static_cast<int>((i % 10) + 1);
        },
        128,
        &pool
    );

    const int64_t total = fast_task::parallel_reduce(
        size_t(0),
        kN,
        int64_t(0),
        [&values](size_t begin, size_t end) {
            int64_t local = 0;
            for (size_t i = begin; i < end; ++i)
                local += values[i];
            return local;
        },
        std::plus<int64_t>{},
        128,
        &pool
    );
    EXPECT_EQ(total, static_cast<int64_t>(kN / 10) * 55);
    EXPECT_TRUE(wait_idle_for(pool, std::chrono::seconds(5)));
}

// ===========================================================================
// Tier 2: Boundary & Corner Cases (>= 6 tests)
// ===========================================================================

TEST(ConcurrencySyncTier2, SingleFixedPoolMutexAndCvFiberSuspension) {
    fast_task::mutex mtx;
    fast_task::condition_variable cv;
    bool ready = false;
    std::atomic<int> phase_done{0};
    std::atomic<bool> timed_out{false};

    {
        // Only 1 OS worker: blocking on mutex/cv MUST suspend the fiber, never deadlock.
        auto pool = worker_pool::create(make_fixed_opts(1, false));
        ASSERT_TRUE(wait_workers(pool, 1));

        pool.post(fast_task::task::create([&] {
            fast_task::unique_lock<fast_task::mutex> lk(mtx);
            cv.wait(lk, [&] { return ready; });
            phase_done.fetch_add(1, std::memory_order_release);
        }));

        pool.post(fast_task::task::create([&] {
            fast_task::unique_lock<fast_task::mutex> lk(mtx);
            bool ok = cv.wait_for(lk, std::chrono::milliseconds(15), [] { return false; });
            timed_out.store(!ok, std::memory_order_release);
        }));

        pool.post(fast_task::task::create([&] {
            fast_task::this_task::yield();
            {
                fast_task::lock_guard<fast_task::mutex> lg(mtx);
                ready = true;
            }
            cv.notify_all();
            phase_done.fetch_add(1, std::memory_order_release);
        }));

        ASSERT_TRUE(wait_idle_for(pool, std::chrono::seconds(5)));
    }

    EXPECT_TRUE(ready);
    EXPECT_TRUE(timed_out.load());
    EXPECT_EQ(phase_done.load(), 2);
}

TEST(ConcurrencySyncTier2, SingleFixedPoolRwMutexAndParallelForNoDeadlock) {
    fast_task::rw_mutex rwm;
    int shared_val = 0;
    std::atomic<int> read_seen{0};
    std::atomic<bool> read_timeout{false};
    std::atomic<bool> write_timeout{false};

    constexpr size_t kN = 1024;
    std::vector<int> arr(kN, 0);

    {
        auto pool = worker_pool::create(make_fixed_opts(1, false));
        ASSERT_TRUE(wait_workers(pool, 1));

        pool.post(fast_task::task::create([&] {
            fast_task::write_lock wg(rwm);
            shared_val = 123;
            fast_task::this_task::yield();
        }));

        pool.post(fast_task::task::create([&] {
            fast_task::read_lock rg(rwm);
            read_seen.store(shared_val, std::memory_order_release);
        }));

        ASSERT_TRUE(wait_idle_for(pool, std::chrono::seconds(5)));

        // Timed read/write acquisition failure when writer holds lock
        rwm.write_lock();
        pool.post(fast_task::task::create([&] {
            read_timeout.store(!rwm.try_read_lock_for(std::chrono::milliseconds(10)));
            write_timeout.store(!rwm.try_write_lock_for(std::chrono::milliseconds(10)));
        }));
        ASSERT_TRUE(wait_idle_for(pool, std::chrono::seconds(5)));
        rwm.write_unlock();

        // parallel_for inside single-fixed pool (work-helping avoids deadlock)
        auto pf_task = fast_task::task::create([&] {
            fast_task::parallel_for(
                size_t(0),
                kN,
                [&arr](size_t b, size_t e) {
                    for (size_t i = b; i < e; ++i)
                        arr[i] = 1;
                },
                64,
                &pool
            );
        });
        pool.post(pf_task);
        ASSERT_TRUE(wait_idle_for(pool, std::chrono::seconds(5)));
    }

    for (int v : arr)
        EXPECT_EQ(v, 1);

    EXPECT_EQ(read_seen.load(), 123);
    EXPECT_TRUE(read_timeout.load());
    EXPECT_TRUE(write_timeout.load());
}

TEST(ConcurrencySyncTier2, SemaphoreZeroInitAndLimiterReentrantError) {
    // semaphore starts at threshold 0
    fast_task::semaphore sem;
    EXPECT_FALSE(sem.try_lock());
    sem.set_max_threshold(2);
    EXPECT_TRUE(sem.try_lock());
    EXPECT_TRUE(sem.try_lock());
    EXPECT_FALSE(sem.try_lock());
    sem.release();
    sem.release();
    EXPECT_FALSE(sem.is_locked());

    // limiter starts at 1, rejects reentrant lock and invalid unlock
    fast_task::limiter lim;
    EXPECT_FALSE(lim.is_locked());
    EXPECT_THROW(lim.unlock(), std::logic_error);
    lim.lock();
    EXPECT_TRUE(lim.is_locked());
    EXPECT_THROW(lim.lock(), std::logic_error);
    lim.unlock();
    EXPECT_FALSE(lim.is_locked());

    // mutex rejects double-lock and non-owned unlock
    fast_task::mutex mtx;
    EXPECT_THROW(mtx.unlock(), std::logic_error);
    mtx.lock();
    EXPECT_THROW(mtx.lock(), std::logic_error);
    mtx.unlock();
}

TEST(ConcurrencySyncTier2, LatchBarrierAndChannelBoundaryConditions) {
    // Latch boundaries
    EXPECT_THROW(fast_task::latch(-1), std::invalid_argument);
    {
        fast_task::latch zero_latch(0);
        EXPECT_TRUE(zero_latch.try_wait());
        zero_latch.wait();
    }

    // Barrier boundaries and arrive_and_drop
    EXPECT_THROW(fast_task::barrier<>(0), std::invalid_argument);
    {
        std::atomic<int> completions{0};
        fast_task::barrier bar(2, [&]() noexcept {
            completions.fetch_add(1, std::memory_order_relaxed);
        });

        auto pool = worker_pool::create(make_fixed_opts(2, false));
        ASSERT_TRUE(wait_workers(pool, 2));

        // Phase 0: one worker drops, one arrives and waits
        pool.post(fast_task::task::create([&] { bar.arrive_and_drop(); }));
        pool.post(fast_task::task::create([&] { bar.arrive_and_wait(); }));
        ASSERT_TRUE(wait_idle_for(pool, std::chrono::seconds(5)));
        EXPECT_EQ(completions.load(), 1);

        // Phase 1: expected count is now 1, so single arrival completes phase
        pool.post(fast_task::task::create([&] { bar.arrive_and_wait(); }));
        ASSERT_TRUE(wait_idle_for(pool, std::chrono::seconds(5)));
        EXPECT_EQ(completions.load(), 2);
    }

    // Channel boundaries: capacity 0 throws, capacity 1 backpressure, timeouts, close drain
    EXPECT_THROW(fast_task::bounded_channel<int>(0), std::invalid_argument);
    {
        fast_task::bounded_channel<int> ch(1);
        EXPECT_TRUE(ch.try_send(42));
        EXPECT_FALSE(ch.try_send(43));

        bool recv_timeout = false;
        bool send_timeout = false;
        auto pool = worker_pool::create(make_fixed_opts(1, false));
        ASSERT_TRUE(wait_workers(pool, 1));

        pool.post(fast_task::task::create([&] {
            send_timeout = !ch.send_for(99, std::chrono::milliseconds(15));
            EXPECT_EQ(ch.recv(), 42);
            recv_timeout = !ch.recv_for(std::chrono::milliseconds(15)).has_value();
            EXPECT_TRUE(ch.try_send(77));
            ch.close();
            EXPECT_FALSE(ch.send(88));
            EXPECT_EQ(ch.recv(), 77);
            EXPECT_EQ(ch.recv(), std::nullopt);
        }));
        ASSERT_TRUE(wait_idle_for(pool, std::chrono::seconds(5)));

        EXPECT_TRUE(send_timeout);
        EXPECT_TRUE(recv_timeout);
    }
}

TEST(ConcurrencySyncTier2, SwitchToInvalidContextAndCoroutineRejection) {
    auto pool_a = worker_pool::create(make_fixed_opts(1, false));
    auto pool_b = worker_pool::create(make_fixed_opts(1, false));
    ASSERT_TRUE(wait_workers(pool_a, 1));
    ASSERT_TRUE(wait_workers(pool_b, 1));

    // Native thread calling switch_to throws invalid_context
    EXPECT_THROW(fast_task::this_task::switch_to(pool_a), fast_task::invalid_context);

    // Same-pool switch_to in stackful task is a safe no-op
    bool same_pool_ok = false;
    pool_a.post(fast_task::task::create([&] {
        fast_task::this_task::switch_to(pool_a);
        same_pool_ok = (&fast_task::this_task::current_pool() == &pool_a);
    }));
    ASSERT_TRUE(wait_idle_for(pool_a, std::chrono::seconds(5)));
    EXPECT_TRUE(same_pool_ok);

    // Stackless task_coro calling stackful switch_to to a different pool throws std::logic_error
    auto bad_coro = coro_reject_stackful_switch(pool_b);
    pool_a.post(bad_coro.get_task());
    EXPECT_TRUE(bad_coro.sync_get());
    ASSERT_TRUE(wait_idle_for(pool_a, std::chrono::seconds(5)));
    ASSERT_TRUE(wait_idle_for(pool_b, std::chrono::seconds(5)));
}

TEST(ConcurrencySyncTier2, TransferToFailureModesAndReturnValues) {
    auto pool_a = worker_pool::create(make_fixed_opts(1, false));
    auto pool_b = worker_pool::create(make_fixed_opts(1, false));
    ASSERT_TRUE(wait_workers(pool_a, 1));
    ASSERT_TRUE(wait_workers(pool_b, 1));

    auto dummy_sched = fast_task::task::create([] {}, nullptr, fast_task::task_priority::normal, true);

    // 1. Native thread -> returns false
    EXPECT_FALSE(fast_task::this_task::transfer_to(dummy_sched));

    // 2. Non-scheduler task calling transfer_to -> returns false
    bool non_sched_caller_failed = false;
    pool_a.post(fast_task::task::create([&] {
        non_sched_caller_failed = !fast_task::this_task::transfer_to(dummy_sched);
    }));
    ASSERT_TRUE(wait_idle_for(pool_a, std::chrono::seconds(5)));
    EXPECT_TRUE(non_sched_caller_failed);

    // 3. Self-transfer, non-scheduler target, and cross-pool target -> all return false
    auto non_sched_target = fast_task::task::create([] {});
    auto cross_pool_target = fast_task::task::create([] {}, nullptr, fast_task::task_priority::normal, true);
    pool_b.bind(cross_pool_target);

    bool self_failed = false;
    bool target_non_sched_failed = false;
    bool cross_pool_failed = false;
    fast_task::task self_task;
    self_task = fast_task::task::create(
        [&] {
            self_failed = !fast_task::this_task::transfer_to(self_task);
            target_non_sched_failed = !fast_task::this_task::transfer_to(non_sched_target);
            cross_pool_failed = !fast_task::this_task::transfer_to(cross_pool_target);
        },
        nullptr,
        fast_task::task_priority::normal,
        true
    );
    pool_a.post(self_task);
    ASSERT_TRUE(wait_idle_for(pool_a, std::chrono::seconds(5)));

    EXPECT_TRUE(self_failed);
    EXPECT_TRUE(target_non_sched_failed);
    EXPECT_TRUE(cross_pool_failed);
}

TEST(ConcurrencySyncTier2, TaskGroupCancellationAndDestructorDrain) {
    auto pool = worker_pool::create(make_fixed_opts(2, false));
    ASSERT_TRUE(wait_workers(pool, 2));

    std::atomic<int> cancelled_seen{0};
    fast_task::latch started(4);
    {
        fast_task::task_group group;
        for (int i = 0; i < 4; ++i) {
            group.run(pool, [&started, &cancelled_seen] {
                started.count_down();
                while (!fast_task::this_task::is_cancellation_requested())
                    fast_task::this_task::yield();
                cancelled_seen.fetch_add(1, std::memory_order_release);
            });
        }
        EXPECT_EQ(group.size(), 4u);
        EXPECT_TRUE(started.wait_for(std::chrono::seconds(5)));
        // Destructor calls cancel() then wait().
    }

    EXPECT_EQ(cancelled_seen.load(std::memory_order_acquire), 4);
    EXPECT_TRUE(wait_idle_for(pool, std::chrono::seconds(5)));
}

// ===========================================================================
// Tier 3: Cross-Feature Combinations (>= 3 tests)
// ===========================================================================

TEST(ConcurrencySyncTier3, MpmcNativeProducersAndTransferChainCountersEnabled) {
    // Verify transfer_to chain + ping-pong with counters enabled
    run_transfer_chain_and_ping_pong(true);

    // High-contention MPMC native producers + recursive spawns with counters enabled
    constexpr int kProducers = 8;
    constexpr int kRoots = 25;
    constexpr int kTotal = kProducers * kRoots * 3;
    std::atomic<int> ran{0};

    {
        auto pool = worker_pool::create(make_fixed_opts(4, true));
        ASSERT_TRUE(wait_workers(pool, 4));
        EXPECT_TRUE(pool.stats().counters_enabled);

        std::vector<std::thread> threads;
        threads.reserve(kProducers);
        for (int p = 0; p < kProducers; ++p) {
            threads.emplace_back([&pool, &ran] {
                for (int r = 0; r < kRoots; ++r) {
                    pool.post(fast_task::task::create([&pool, &ran] {
                        pool.post(fast_task::task::create([&ran] {
                            ran.fetch_add(1, std::memory_order_release);
                        }));
                        pool.post(fast_task::task::create([&ran] {
                            ran.fetch_add(1, std::memory_order_release);
                        }));
                        ran.fetch_add(1, std::memory_order_release);
                    }));
                }
            });
        }
        for (auto& th : threads)
            th.join();

        ASSERT_TRUE(wait_idle_for(pool, std::chrono::seconds(10)));
        EXPECT_EQ(ran.load(std::memory_order_acquire), kTotal);
        EXPECT_EQ(pool.stats().executing_tasks, 0u);
        EXPECT_EQ(pool.stats().in_run_tasks, 0u);
        EXPECT_GE(pool.stats().completed_tasks, static_cast<uint64_t>(kTotal));
    }
}

TEST(ConcurrencySyncTier3, HeterogeneousPoolSwitchToMatrix) {
    auto run_pair = [](bool pool_b_counters) {
        auto pool_a = worker_pool::create(
            make_fixed_opts(2, false, queue_policy::work_stealing_lifo, idle_policy::wait)
        );
        auto pool_b = worker_pool::create(
            make_fixed_opts(2, pool_b_counters, queue_policy::priority_fifo, idle_policy::busy_spin)
        );
        ASSERT_TRUE(wait_workers(pool_a, 2));
        ASSERT_TRUE(wait_workers(pool_b, 2));

        constexpr int kTasks = 20;
        std::atomic<int> completed{0};
        std::atomic<int> mismatch{0};

        for (int i = 0; i < kTasks; ++i) {
            pool_a.post(fast_task::task::create([&] {
                if (&fast_task::this_task::current_pool() != &pool_a)
                    mismatch.fetch_add(1, std::memory_order_relaxed);
                fast_task::this_task::switch_to(pool_b);
                if (&fast_task::this_task::current_pool() != &pool_b)
                    mismatch.fetch_add(1, std::memory_order_relaxed);
                fast_task::this_task::yield();
                fast_task::this_task::switch_to(pool_a);
                if (&fast_task::this_task::current_pool() != &pool_a)
                    mismatch.fetch_add(1, std::memory_order_relaxed);
                completed.fetch_add(1, std::memory_order_release);
            }));
        }

        ASSERT_TRUE(eventually([&] { return completed.load(std::memory_order_acquire) == kTasks; }));
        EXPECT_TRUE(wait_idle_for(pool_a, std::chrono::seconds(5)));
        EXPECT_TRUE(wait_idle_for(pool_b, std::chrono::seconds(5)));
        EXPECT_EQ(mismatch.load(), 0);
    };

    run_pair(false);
    run_pair(true);
}

TEST(ConcurrencySyncTier3, BurstWakeupReliabilityWaitAndBusySpinStaggeredProducers) {
    auto run_burst_case = [](idle_policy ip, bool counters_enabled) {
        auto pool = worker_pool::create(
            make_fixed_opts(4, counters_enabled, queue_policy::work_stealing_lifo, ip)
        );
        ASSERT_TRUE(wait_workers(pool, 4));

        constexpr int kWaves = 4;
        constexpr int kThreads = 4;
        constexpr int kPerThread = 25;
        std::atomic<int> total_ran{0};

        for (int w = 0; w < kWaves; ++w) {
            std::atomic<int> wave_ran{0};
            std::vector<std::thread> producers;
            producers.reserve(kThreads);
            for (int t = 0; t < kThreads; ++t) {
                producers.emplace_back([&, t] {
                    if (t > 0)
                        std::this_thread::sleep_for(std::chrono::milliseconds(t));
                    for (int i = 0; i < kPerThread; ++i) {
                        pool.post(fast_task::task::create([&wave_ran, &total_ran] {
                            wave_ran.fetch_add(1, std::memory_order_release);
                            total_ran.fetch_add(1, std::memory_order_release);
                        }));
                    }
                });
            }
            for (auto& th : producers)
                th.join();

            ASSERT_TRUE(wait_idle_for(pool, std::chrono::seconds(5)));
            EXPECT_EQ(wave_ran.load(std::memory_order_acquire), kThreads * kPerThread);
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }

        EXPECT_EQ(total_ran.load(std::memory_order_acquire), kWaves * kThreads * kPerThread);
    };

    run_burst_case(idle_policy::wait, false);
    run_burst_case(idle_policy::busy_spin, false);
    run_burst_case(idle_policy::wait, true);
    run_burst_case(idle_policy::busy_spin, true);
}

TEST(ConcurrencySyncTier3, CoroutinesChannelsAndSyncAcrossPools) {
    fast_task::bounded_channel<int> ch(4);
    fast_task::semaphore sem;
    sem.set_max_threshold(2);
    fast_task::latch done(4);
    std::atomic<int> producers_done{0};
    std::atomic<int> sum{0};

    {
        auto pool_a = worker_pool::create(
            make_fixed_opts(2, false, queue_policy::work_stealing_lifo, idle_policy::wait)
        );
        auto pool_b = worker_pool::create(
            make_fixed_opts(2, false, queue_policy::priority_fifo, idle_policy::busy_spin)
        );
        ASSERT_TRUE(wait_workers(pool_a, 2));
        ASSERT_TRUE(wait_workers(pool_b, 2));

        std::vector<fast_task::task_coro<void>> coros;
        coros.reserve(4);

        for (int p = 0; p < 2; ++p) {
            coros.push_back(coro_channel_producer(ch, sem, pool_b, producers_done, 2, done, p * 10));
            pool_a.post(coros.back().get_task());
        }

        for (int c = 0; c < 2; ++c) {
            coros.push_back(coro_channel_consumer(ch, sum, done));
            pool_b.post(coros.back().get_task());
        }

        done.wait();
        for (auto& c : coros)
            c.sync_get();

        EXPECT_TRUE(wait_idle_for(pool_a, std::chrono::seconds(5)));
        EXPECT_TRUE(wait_idle_for(pool_b, std::chrono::seconds(5)));
    }

    // Sum of (1..10) + (11..20) = 55 + 155 = 210
    EXPECT_EQ(sum.load(), 210);
}
