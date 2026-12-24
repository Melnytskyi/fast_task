// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include "benchmark_helpers.hpp"
#include <fast_task/task.hpp>
#include <thread>
#include <vector>

static void task_spawn_empty_task_create_start_await() {
    const scale_point scales[] = {
        {"1K", 1'000},
        {"10K", 10'000},
        {"50K", 50'000},
        {"100K", 100'000},
        {"1M", 1'000'000},
    };

    std::cout << "# task_spawn_empty_task_create_start_await\n\n";
    std::cout << "|Scale        |   Create/ms  |   Start/ms   |     Await/ms    |     Total/ms    |   Tasks/s  |";
    print_bench_extra_headers();
    std::cout << "\n|:------------|-------------:|-------------:|----------------:|----------------:|-----------:|";
    print_bench_extra_separators();
    std::cout << '\n';

    warm_up();

    const size_t sample_count = std::max<size_t>(1, bench_samples());
    for (auto const& sp : scales) {
        std::vector<double> create_times(sample_count, 0.0);
        std::vector<double> start_times(sample_count, 0.0);
        std::vector<double> await_times(sample_count, 0.0);
        std::vector<double> total_times(sample_count, 0.0);

        bench_perf_session perf;
        perf.open();

        for (size_t i = 0; i < sample_count; ++i) {
            double create_ms = 0, start_ms = 0, await_ms = 0;
            {
                std::vector<fast_task::task> tasks;
                tasks.reserve(sp.iterations);

                perf.resume();
                benchmark_timer timer;
                for (uint64_t j = 0; j < sp.iterations; ++j)
                    tasks.push_back(fast_task::task::create([] { /* empty */ }));
                create_ms = timer.elapsed_ms();

                timer.reset();
                for (auto& t : tasks)
                    t.start();
                start_ms = timer.elapsed_ms();

                timer.reset();
                for (auto& t : tasks)
                    t.await_task();
                await_ms = timer.elapsed_ms();
                perf.pause();
            }
            create_times[i] = create_ms;
            start_times[i] = start_ms;
            await_times[i] = await_ms;
            total_times[i] = create_ms + start_ms + await_ms;
        }

        const auto perf_stats = perf.finish();
        const double avg_create = avg_bench_time(create_times);
        const double avg_start = avg_bench_time(start_times);
        const double avg_await = avg_bench_time(await_times);
        const double avg_total = avg_create + avg_start + avg_await;

        // clang-format off
        std::cout << '|' << std::left << std::setw(13) << sp.label
                  << '|' << std::right << std::fixed << std::setw(14) << std::setprecision(2) << avg_create
                  << '|' << std::setw(14) << std::right << std::fixed << std::setprecision(2) << avg_start
                  << '|' << std::setw(17) << std::right << std::fixed << std::setprecision(2) << avg_await
                  << '|' << std::setw(17) << std::right << std::fixed << std::setprecision(2) << avg_total
                  << '|' << std::setw(12) << std::right << std::fixed << std::setprecision(2) << (sp.iterations / (avg_total / 1000.0))
                  << '|';
        // clang-format on

        print_bench_extra_cells(sp.iterations, sample_count, total_times.data(), &perf_stats);
        std::cout << '\n';
    }
}

struct task_spawn_empty_task_create_start_await_wrapper {
    task_spawn_empty_task_create_start_await_wrapper() {
        size_t n = std::max(2u, std::thread::hardware_concurrency());
        ensure_workers(n);
        task_spawn_empty_task_create_start_await();
        fast_task::scheduler::shut_down();
        fast_task::scheduler::clean_up();
    }
};

namespace {
    BENCH_KEEP_ALIVE static const int _reg_task_spawn_empty_task_create_start_await =
        (benchmark_registry::add("task_spawn_empty_task_create_start_await", [] { task_spawn_empty_task_create_start_await_wrapper(); }, false), 0);
}

struct big_payload {
    char data[256];
    int id;

    void operator()() const {
        volatile char c = data[0];
        (void)c;
    }
};

static const scale_point task_spawn_large_scales[] = {
    {"1K", 1'000},
    {"10K", 10'000},
    {"50K", 50'000},
    {"100K", 100'000},
    {"1M", 1'000'000},
};

BENCHMARK(task_spawn_task_large_payload, task_spawn_large_scales) {
    std::vector<fast_task::task> tasks;
    tasks.reserve(scale);

    for (uint64_t i = 0; i < scale; ++i) {
        big_payload bp{};
        bp.id = static_cast<int>(i);
        bp.data[0] = static_cast<char>(i);
        tasks.push_back(fast_task::task::run(bp));
    }

    for (auto& t : tasks)
        t.await_task();
}

static const scale_point task_spawn_run_await_scales[] = {
    {"1K", 1'000},
    {"10K", 10'000},
    {"50K", 50'000},
    {"100K", 100'000},
    {"1M", 1'000'000},
};

BENCHMARK(task_spawn_run_and_await, task_spawn_run_await_scales) {
    std::vector<fast_task::task> tasks;
    tasks.reserve(scale);

    for (uint64_t i = 0; i < scale; ++i)
        tasks.push_back(fast_task::task::run([] { /* empty */ }));

    for (auto& t : tasks)
        t.await_task();
}
