// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_BENCHMARK_HELPERS
#define FAST_TASK_BENCHMARK_HELPERS
#ifdef _WIN32
    #define NOMINMAX
    #define WIN32_LEAN_AND_MEAN
    #include <windows.h>

    #include <psapi.h>
    #pragma comment(lib, "psapi.lib")
#else
    #include <dirent.h>
    #ifdef __linux__
        #include <linux/perf_event.h>
        #include <sys/prctl.h>
        #include <sys/syscall.h>
    #endif
    #include <sched.h>
    #include <sys/ioctl.h>
    #include <sys/resource.h>
    #include <sys/wait.h>
    #include <unistd.h>
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <fast_task/task.hpp>
// Benchmark wall-clock measurements stay independent of the library clock: the
// harness measures wall time, the scheduler itself uses fast_task::clock.
using Clock = std::chrono::steady_clock;

#if defined(__linux__) || defined(__unix__)
    #define BENCH_KEEP_ALIVE __attribute__((used))
#elif defined(_MSC_VER)
    #define BENCH_KEEP_ALIVE
#else
    #define BENCH_KEEP_ALIVE
#endif

namespace benchmark_registry {
    struct benchmark_entry {
        const char* name;
        void (*run_fn)();
        bool tracks_memory;

        benchmark_entry(const char* name, void (*run_fn)(), bool tracks_memory)
            : name(name), run_fn(run_fn), tracks_memory(tracks_memory) {}

        benchmark_entry() = default;
        benchmark_entry(const benchmark_entry&) = default;
        benchmark_entry& operator=(const benchmark_entry&) = default;
    };

    inline std::vector<benchmark_entry>& get_registry() {
        static std::vector<benchmark_entry> registry;
        return registry;
    }

    inline int add(const char* name, void (*run_fn)(), bool tracks_memory) {
        get_registry().push_back({name, run_fn, tracks_memory});
        return 0;
    }
}

struct benchmark_timer {
    Clock::time_point start;

    benchmark_timer() : start(Clock::now()) {}

    void reset() {
        start = Clock::now();
    }

    uint64_t elapsed_us() const {
        return std::chrono::duration_cast<std::chrono::microseconds>(
                   Clock::now() - start
        )
            .count();
    }

    double elapsed_ms() const {
        return static_cast<double>(elapsed_us()) / 1000.0;
    }

    double elapsed_s() const {
        return static_cast<double>(elapsed_us()) / 1'000'000.0;
    }

    template <class Rep, class Period>
    uint64_t elapsed_us(const std::chrono::duration<Rep, Period>& duration) const {
        return std::chrono::duration_cast<std::chrono::microseconds>(
                   Clock::now() - start - duration
        )
            .count();
    }

    template <class Rep, class Period>
    double elapsed_ms(const std::chrono::duration<Rep, Period>& duration) const {
        return static_cast<double>(elapsed_us(duration)) / 1000.0;
    }

    template <class Rep, class Period>
    double elapsed_s(const std::chrono::duration<Rep, Period>& duration) const {
        return static_cast<double>(elapsed_us(duration)) / 1'000'000.0;
    }
};

struct scale_point {
    const char* label;
    uint64_t iterations;
};

inline bool& bench_percentiles_enabled() noexcept {
    static bool enabled = false;
    return enabled;
}

inline bool& bench_perf_enabled() noexcept {
    static bool enabled = false;
    return enabled;
}

inline size_t& bench_samples() noexcept {
    static size_t samples = 20;
    return samples;
}

inline int& bench_pin_cpu() noexcept {
    static int cpu = -1;
    return cpu;
}

inline uint64_t& bench_timeout_ms() noexcept {
    static uint64_t ms = 0;
    return ms;
}

inline bool& bench_trace_on_timeout() noexcept {
    static bool enabled = false;
    return enabled;
}

inline void bench_dump_all_thread_stacks() noexcept {
#ifdef __linux__
    #ifdef PR_SET_PTRACER
    ::prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
    #endif
    char pid_buf[32];
    std::snprintf(pid_buf, sizeof(pid_buf), "%ld", static_cast<long>(::getpid()));

    auto run_tracer = [](const char* const* argv) noexcept -> bool {
        const pid_t child = ::fork();
        if (child < 0)
            return false;
        if (child == 0) {
            ::dup2(STDERR_FILENO, STDOUT_FILENO);
            ::execvp(argv[0], const_cast<char* const*>(argv));
            ::_exit(127);
        }
        int status = 0;
        while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {}
        return WIFEXITED(status) && WEXITSTATUS(status) == 0;
    };

    const char* gdb_argv[] = {"gdb", "-batch", "-n", "-ex", "thread apply all bt", "-p", pid_buf, nullptr};
    std::fprintf(stderr, "--- Stack trace dump (pid %s) ---\n", pid_buf);
    std::fflush(stderr);
    if (run_tracer(gdb_argv))
        return;

    const char* eu_argv[] = {"eu-stack", "-p", pid_buf, nullptr};
    if (run_tracer(eu_argv))
        return;

    std::fprintf(stderr, "gdb/eu-stack unavailable; falling back to /proc/self/task/*/stack\n");
    if (DIR* dir = ::opendir("/proc/self/task")) {
        while (dirent* ent = ::readdir(dir)) {
            if (ent->d_name[0] == '.')
                continue;
            std::string path = std::string("/proc/self/task/") + ent->d_name + "/stack";
            std::ifstream in(path);
            if (!in)
                continue;
            std::fprintf(stderr, "Thread %s:\n", ent->d_name);
            std::string line;
            while (std::getline(in, line))
                std::fprintf(stderr, "  %s\n", line.c_str());
        }
        ::closedir(dir);
    }
    std::fflush(stderr);
#elif defined(_WIN32)
    std::fprintf(stderr, "--- Stack trace dump (Windows) not available in header without dbghelp link ---\n");
    std::fflush(stderr);
#endif
}

class bench_item_watchdog {
    std::mutex mtx_{};
    std::condition_variable cv_{};
    std::thread worker_{};
    Clock::time_point deadline_{};
    uint64_t timeout_ms_ = 0;
    uint64_t gen_ = 0;
    const char* bench_name_ = "";
    const char* scale_label_ = "";
    size_t sample_idx_ = 0;
    bool armed_ = false;
    bool stop_ = false;
    bool trace_ = false;

    void loop() {
        std::unique_lock<std::mutex> lk(mtx_);
        for (;;) {
            cv_.wait(lk, [&] { return stop_ || armed_; });
            if (stop_)
                return;
            const uint64_t my_gen = gen_;
            const Clock::time_point my_deadline = deadline_;
            const bool timed_out = !cv_.wait_until(lk, my_deadline, [&] {
                return stop_ || !armed_ || gen_ != my_gen;
            });
            if (stop_)
                return;
            if (timed_out && armed_ && gen_ == my_gen) {
                const char* bname = bench_name_;
                const char* slabel = scale_label_;
                const size_t sidx = sample_idx_;
                const uint64_t tms = timeout_ms_;
                const bool do_trace = trace_;
                lk.unlock();

                std::printf("|%-13s| TIMEOUT (>%llu ms) |\n", slabel, static_cast<unsigned long long>(tms));
                std::fflush(stdout);
                std::fprintf(
                    stderr,
                    "\n[TIMEOUT] Benchmark '%s' scale='%s' sample=%zu exceeded %llu ms\n",
                    bname,
                    slabel,
                    sidx,
                    static_cast<unsigned long long>(tms)
                );
                std::fflush(stderr);
                if (do_trace)
                    bench_dump_all_thread_stacks();
                std::fflush(stdout);
                std::fflush(stderr);
                ::_exit(124);
            }
        }
    }

public:
    explicit bench_item_watchdog(const char* bench_name)
        : timeout_ms_(bench_timeout_ms()),
          bench_name_(bench_name),
          trace_(bench_trace_on_timeout()) {
        if (timeout_ms_ > 0)
            worker_ = std::thread([this] { loop(); });
    }

    ~bench_item_watchdog() {
        if (!worker_.joinable())
            return;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            stop_ = true;
            armed_ = false;
            ++gen_;
        }
        cv_.notify_all();
        worker_.join();
    }

    bench_item_watchdog(const bench_item_watchdog&) = delete;
    bench_item_watchdog& operator=(const bench_item_watchdog&) = delete;

    void arm(const char* scale_label, size_t sample_idx) noexcept {
        if (timeout_ms_ == 0)
            return;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            scale_label_ = scale_label;
            sample_idx_ = sample_idx;
            deadline_ = Clock::now() + std::chrono::milliseconds(timeout_ms_);
            armed_ = true;
            ++gen_;
        }
        cv_.notify_one();
    }

    void disarm() noexcept {
        if (timeout_ms_ == 0)
            return;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            armed_ = false;
            ++gen_;
        }
        cv_.notify_one();
    }
};

struct watchdog_item_scope {
    bench_item_watchdog& wd;
    watchdog_item_scope(bench_item_watchdog& w, const char* scale_label, size_t sample_idx = 0) noexcept : wd(w) {
        wd.arm(scale_label, sample_idx);
    }
    ~watchdog_item_scope() noexcept {
        wd.disarm();
    }
    watchdog_item_scope(const watchdog_item_scope&) = delete;
    watchdog_item_scope& operator=(const watchdog_item_scope&) = delete;
};

struct bench_percentiles_stats {
    double p50 = 0.0;
    double p80 = 0.0;
    double p90 = 0.0;
    double p99 = 0.0;
    double p999 = 0.0;
    double worst = 0.0;
};

struct bench_perf_stats {
    uint64_t cycles = 0;
    uint64_t instructions = 0;
    uint64_t cache_refs = 0;
    uint64_t cache_misses = 0;
    uint64_t branches = 0;
    uint64_t branch_misses = 0;
    uint64_t ctx_switches = 0;
    uint64_t minor_faults = 0;
    bool has_cycles = false;
    bool has_instructions = false;
    bool has_cache_refs = false;
    bool has_cache_misses = false;
    bool has_branches = false;
    bool has_branch_misses = false;
    bool has_rusage = false;
};

class bench_perf_session {
    static constexpr size_t metric_count = 6;
#ifdef __linux__
    std::array<std::vector<int>, metric_count> fds_{};
    struct rusage ru_before_{};
    uint64_t ctx_switches_ = 0;
    uint64_t minor_faults_ = 0;
    bool active_ = false;
    bool opened_ = false;

    static int open_tid_event(pid_t tid, uint32_t type, uint64_t config) noexcept {
        perf_event_attr pe{};
        pe.type = type;
        pe.size = sizeof(pe);
        pe.config = config;
        pe.disabled = 1;
        pe.exclude_kernel = 1;
        pe.exclude_hv = 1;
        pe.inherit = 1;
        pe.read_format = PERF_FORMAT_TOTAL_TIME_ENABLED | PERF_FORMAT_TOTAL_TIME_RUNNING;
        return static_cast<int>(::syscall(SYS_perf_event_open, &pe, tid, -1, -1, PERF_FLAG_FD_CLOEXEC));
    }

    void close_all() noexcept {
        for (auto& vec : fds_) {
            for (int fd : vec) {
                if (fd >= 0)
                    ::close(fd);
            }
            vec.clear();
        }
        opened_ = false;
    }
#endif

public:
    bench_perf_session() = default;
    ~bench_perf_session() {
#ifdef __linux__
        close_all();
#endif
    }
    bench_perf_session(const bench_perf_session&) = delete;
    bench_perf_session& operator=(const bench_perf_session&) = delete;

    void open() {
        if (!bench_perf_enabled())
            return;
#ifdef __linux__
        close_all();
        ctx_switches_ = 0;
        minor_faults_ = 0;

        struct metric_desc {
            uint32_t type;
            uint64_t config;
        };
        const std::array<metric_desc, metric_count> descs{{
            {PERF_TYPE_HARDWARE, PERF_COUNT_HW_CPU_CYCLES},
            {PERF_TYPE_HARDWARE, PERF_COUNT_HW_INSTRUCTIONS},
            {PERF_TYPE_HARDWARE, PERF_COUNT_HW_CACHE_REFERENCES},
            {PERF_TYPE_HARDWARE, PERF_COUNT_HW_CACHE_MISSES},
            {PERF_TYPE_HARDWARE, PERF_COUNT_HW_BRANCH_INSTRUCTIONS},
            {PERF_TYPE_HARDWARE, PERF_COUNT_HW_BRANCH_MISSES},
        }};

        std::vector<pid_t> tids;
        std::error_code ec;
        for (const auto& entry : std::filesystem::directory_iterator("/proc/self/task", ec)) {
            const std::string fname = entry.path().filename().string();
            char* endptr = nullptr;
            long val = std::strtol(fname.c_str(), &endptr, 10);
            if (endptr && *endptr == '\0' && val > 0)
                tids.push_back(static_cast<pid_t>(val));
        }
        if (tids.empty())
            tids.push_back(0);

        for (pid_t tid : tids) {
            for (size_t m = 0; m < metric_count; ++m) {
                int fd = open_tid_event(tid, descs[m].type, descs[m].config);
                if (fd >= 0)
                    fds_[m].push_back(fd);
            }
        }
        opened_ = true;
#endif
    }

    void resume() noexcept {
        if (!bench_perf_enabled())
            return;
#ifdef __linux__
        if (!opened_)
            return;
        ::getrusage(RUSAGE_SELF, &ru_before_);
        for (auto& vec : fds_) {
            for (int fd : vec)
                ::ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
        }
        active_ = true;
#endif
    }

    void pause() noexcept {
        if (!bench_perf_enabled())
            return;
#ifdef __linux__
        if (!active_)
            return;
        for (auto& vec : fds_) {
            for (int fd : vec)
                ::ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
        }
        struct rusage ru_after{};
        ::getrusage(RUSAGE_SELF, &ru_after);
        const long vol = ru_after.ru_nvcsw - ru_before_.ru_nvcsw;
        const long invol = ru_after.ru_nivcsw - ru_before_.ru_nivcsw;
        const long minflt = ru_after.ru_minflt - ru_before_.ru_minflt;
        if (vol + invol > 0)
            ctx_switches_ += static_cast<uint64_t>(vol + invol);
        if (minflt > 0)
            minor_faults_ += static_cast<uint64_t>(minflt);
        active_ = false;
#endif
    }

    bench_perf_stats finish() noexcept {
        bench_perf_stats out{};
        if (!bench_perf_enabled())
            return out;
#ifdef __linux__
        pause();
        out.ctx_switches = ctx_switches_;
        out.minor_faults = minor_faults_;
        out.has_rusage = true;

        std::array<uint64_t, metric_count> sums{};
        std::array<bool, metric_count> present{};
        for (size_t m = 0; m < metric_count; ++m) {
            for (int fd : fds_[m]) {
                uint64_t vals[3]{};
                if (::read(fd, vals, sizeof(vals)) == sizeof(vals)) {
                    present[m] = true;
                    uint64_t scaled = vals[0];
                    if (vals[2] > 0 && vals[1] > vals[2]) {
                        scaled = static_cast<uint64_t>(
                            static_cast<long double>(vals[0]) *
                            (static_cast<long double>(vals[1]) / static_cast<long double>(vals[2]))
                        );
                    }
                    sums[m] += scaled;
                }
            }
        }
        close_all();

        out.has_cycles = present[0];
        out.cycles = sums[0];
        out.has_instructions = present[1];
        out.instructions = sums[1];
        out.has_cache_refs = present[2];
        out.cache_refs = sums[2];
        out.has_cache_misses = present[3];
        out.cache_misses = sums[3];
        out.has_branches = present[4];
        out.branches = sums[4];
        out.has_branch_misses = present[5];
        out.branch_misses = sums[5];
#endif
        return out;
    }
};

inline double interpolate_percentile(const std::vector<double>& sorted, double pct) noexcept {
    if (sorted.empty())
        return 0.0;
    if (sorted.size() == 1)
        return sorted[0];
    const double pos = (pct / 100.0) * static_cast<double>(sorted.size() - 1);
    const size_t lo = static_cast<size_t>(pos);
    const size_t hi = std::min(sorted.size() - 1, lo + 1);
    const double frac = pos - static_cast<double>(lo);
    return sorted[lo] + (sorted[hi] - sorted[lo]) * frac;
}

inline bench_percentiles_stats compute_percentiles(const double* samples, size_t count) {
    bench_percentiles_stats out;
    if (!samples || count == 0)
        return out;
    std::vector<double> sorted(samples, samples + count);
    std::sort(sorted.begin(), sorted.end());
    out.p50 = interpolate_percentile(sorted, 50.0);
    out.p80 = interpolate_percentile(sorted, 80.0);
    out.p90 = interpolate_percentile(sorted, 90.0);
    out.p99 = interpolate_percentile(sorted, 99.0);
    out.p999 = interpolate_percentile(sorted, 99.9);
    out.worst = sorted.back();
    return out;
}

inline void print_bench_extra_headers() {
    if (bench_percentiles_enabled()) {
        std::cout << "   p50(ms)|   p80(ms)|   p90(ms)|   p99(ms)| p99.9(ms)| Worst(ms)|";
    }
    if (bench_perf_enabled()) {
        std::cout << "   Inst/op|     IPC|    Cyc/op|   Miss/op|  Miss%| BrMiss%|     CtxSw|    MinFlt|";
    }
}

inline void print_bench_extra_separators() {
    if (bench_percentiles_enabled()) {
        std::cout << "---------:|---------:|---------:|---------:|---------:|---------:|";
    }
    if (bench_perf_enabled()) {
        std::cout << "---------:|-------:|---------:|---------:|------:|-------:|---------:|---------:|";
    }
}

inline void print_bench_extra_cells(
    uint64_t ops,
    size_t sample_count,
    const double* samples,
    const bench_perf_stats* perf
) {
    if (bench_percentiles_enabled()) {
        const auto pct = compute_percentiles(samples, sample_count);
        // clang-format off
        std::cout << std::right << std::fixed << std::setprecision(2)
                  << std::setw(10) << pct.p50  << '|'
                  << std::setw(10) << pct.p80  << '|'
                  << std::setw(10) << pct.p90  << '|'
                  << std::setw(10) << pct.p99  << '|'
                  << std::setw(10) << pct.p999 << '|'
                  << std::setw(10) << pct.worst << '|';
        // clang-format on
    }
    if (bench_perf_enabled()) {
        const double total_ops = static_cast<double>(ops) * static_cast<double>(std::max<size_t>(1, sample_count));
        const double sc = static_cast<double>(std::max<size_t>(1, sample_count));
        auto print_val = [](int width, int prec, double v) {
            std::cout << std::right << std::fixed << std::setprecision(prec) << std::setw(width) << v << '|';
        };
        auto print_na = [](int width) {
            std::cout << std::right << std::setw(width) << "N/A" << '|';
        };

        if (perf && perf->has_instructions && total_ops > 0.0)
            print_val(10, 1, static_cast<double>(perf->instructions) / total_ops);
        else
            print_na(10);

        if (perf && perf->has_instructions && perf->has_cycles && perf->cycles > 0)
            print_val(8, 2, static_cast<double>(perf->instructions) / static_cast<double>(perf->cycles));
        else
            print_na(8);

        if (perf && perf->has_cycles && total_ops > 0.0)
            print_val(10, 1, static_cast<double>(perf->cycles) / total_ops);
        else
            print_na(10);

        if (perf && perf->has_cache_misses && total_ops > 0.0)
            print_val(10, 3, static_cast<double>(perf->cache_misses) / total_ops);
        else
            print_na(10);

        if (perf && perf->has_cache_misses && perf->has_cache_refs && perf->cache_refs > 0)
            print_val(7, 2, 100.0 * static_cast<double>(perf->cache_misses) / static_cast<double>(perf->cache_refs));
        else
            print_na(7);

        if (perf && perf->has_branch_misses && perf->has_branches && perf->branches > 0)
            print_val(8, 2, 100.0 * static_cast<double>(perf->branch_misses) / static_cast<double>(perf->branches));
        else
            print_na(8);

        if (perf && perf->has_rusage)
            print_val(10, 1, static_cast<double>(perf->ctx_switches) / sc);
        else
            print_na(10);

        if (perf && perf->has_rusage)
            print_val(10, 1, static_cast<double>(perf->minor_faults) / sc);
        else
            print_na(10);
    }
}

inline void print_bench_row(
    const char* scale_label,
    uint64_t ops,
    double elapsed_ms,
    const double* samples = nullptr,
    size_t sample_count = 0,
    const bench_perf_stats* perf = nullptr
) {
    double latency_us = (ops > 0) ? (elapsed_ms * 1000.0) / static_cast<double>(ops) : 0.0;
    const int lat_prec = (latency_us > 0.0 && latency_us < 1.0) ? 3 : 2;
    double throughput = (elapsed_ms > 0.0)
                            ? (static_cast<double>(ops) / (elapsed_ms / 1000.0))
                            : 0.0;

    // clang-format off
    std::cout << '|' << std::left << std::setw(13) << scale_label
              << '|' << std::right << std::setw(10) << ops
              << '|' << std::setw(11) << std::fixed << std::setprecision(2) << elapsed_ms
              << '|' << std::setw(13) << std::fixed << std::setprecision(lat_prec) << latency_us
              << '|' << std::setw(17) << std::fixed << std::setprecision(0) << throughput
              << '|';
    // clang-format on

    print_bench_extra_cells(ops, sample_count, samples, perf);
    std::cout << '\n';
}

inline void print_bench_row(
    const char* scale_label,
    uint64_t ops,
    double elapsed_ms,
    uint64_t bytes_allocated,
    const double* samples = nullptr,
    size_t sample_count = 0,
    const bench_perf_stats* perf = nullptr
) {
    double latency_us = (ops > 0) ? (elapsed_ms * 1000.0) / static_cast<double>(ops) : 0.0;
    const int lat_prec = (latency_us > 0.0 && latency_us < 1.0) ? 3 : 2;
    double throughput = (elapsed_ms > 0.0)
                            ? (static_cast<double>(ops) / (elapsed_ms / 1000.0))
                            : 0.0;
    double mb = static_cast<double>(bytes_allocated) / (1024.0 * 1024.0);

    // clang-format off
    std::cout << '|' << std::left << std::setw(13) << scale_label
              << '|' << std::right << std::setw(10) << ops
              << '|' << std::setw(11) << std::fixed << std::setprecision(2) << elapsed_ms
              << '|' << std::setw(13) << std::fixed << std::setprecision(lat_prec) << latency_us
              << '|' << std::setw(17) << std::fixed << std::setprecision(0) << throughput
              << '|' << std::setw(10) << std::fixed << std::setprecision(2) << mb
              << '|';
    // clang-format on

    print_bench_extra_cells(ops, sample_count, samples, perf);
    std::cout << '\n';
}

inline void print_bench_header(const char* title, bool show_memory = false) {
    std::cout << "\n# " << title << "\n\n";
    std::cout << "|Scale        |       Ops|   Time(ms)|  Latency(us)|Throughput(ops/s)|";
    if (show_memory)
        std::cout << "   Mem(MB)|";
    print_bench_extra_headers();

    std::cout << "\n|:------------|---------:|----------:|------------:|----------------:|";
    if (show_memory)
        std::cout << "---------:|";
    print_bench_extra_separators();
    std::cout << '\n';
}

inline void warm_up() {
    volatile uint64_t sink = 0;
    for (int i = 0; i < 100'000; ++i)
        sink += i;
    (void)sink;
}

static size_t current_rss_kb() {
#ifdef __linux__
    std::ifstream status("/proc/self/status");
    std::string line;
    while (std::getline(status, line)) {
        if (line.compare(0, 6, "VmRSS:") == 0) {
            std::istringstream iss(line.substr(6));
            size_t kb;
            iss >> kb;
            return kb;
        }
    }
#elif defined(_WIN32)
    PROCESS_MEMORY_COUNTERS pmc;
    if (GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc)))
        return pmc.WorkingSetSize / 1024;
#endif
    return 0;
}

inline void pin_current_thread(int cpu) noexcept {
    if (cpu < 0)
        return;
#ifdef _WIN32
    if (cpu < static_cast<int>(sizeof(DWORD_PTR) * 8))
        SetThreadAffinityMask(GetCurrentThread(), static_cast<DWORD_PTR>(1) << cpu);
#elif defined(__linux__)
    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    CPU_SET(static_cast<unsigned>(cpu), &cpuset);
    sched_setaffinity(0, sizeof(cpuset), &cpuset);
#endif
}

inline double avg_bench_time(const std::vector<double>& times) {
    double res = 0;
    for (double t : times)
        res += t;
    return times.empty() ? 0.0 : res / static_cast<double>(times.size());
}

inline size_t avg_bench_mem(const std::vector<size_t>& usage) {
    size_t res = 0;
    for (size_t u : usage)
        res += u;
    return usage.empty() ? 0 : res / usage.size();
}

inline void ensure_workers(size_t n) {
    auto& pool = fast_task::scheduler::worker_pool::global();
    const auto st = pool.stats();
    if (st.target_workers < n)
        pool.add_workers(static_cast<uint16_t>(n - st.target_workers));
    while (pool.stats().active_workers < n)
        std::this_thread::yield();
}

#define BENCH_MAKE_CALL ()

#define BENCH_MAKE_CUSTOM_CALL (sp.iterations)

#define BENCHMARK(name, scales, ...)                                                                        \
    struct name {                                                                                           \
        void run(size_t scale);                                                                             \
        name() {                                                                                            \
            size_t n = std::max(2u, std::thread::hardware_concurrency());                                   \
            ensure_workers(n);                                                                              \
            print_bench_header(#name);                                                                      \
            warm_up();                                                                                      \
            bench_item_watchdog watchdog(#name);                                                            \
            const size_t sample_count = std::max<size_t>(1, bench_samples());                               \
            for (auto const& sp : (scales)) {                                                               \
                std::vector<double> times(sample_count, 0.0);                                               \
                bench_perf_session perf;                                                                    \
                perf.open();                                                                                \
                for (size_t i = 0; i < sample_count; i++) {                                                 \
                    watchdog_item_scope wd_scope(watchdog, sp.label, i);                                    \
                    perf.resume();                                                                          \
                    benchmark_timer timer;                                                                  \
                    run(sp.iterations);                                                                     \
                    times[i] = timer.elapsed_ms(__VA_ARGS__);                                               \
                    perf.pause();                                                                           \
                }                                                                                           \
                const auto perf_stats = perf.finish();                                                      \
                print_bench_row(                                                                            \
                    sp.label, sp.iterations, avg_bench_time(times), times.data(), times.size(), &perf_stats \
                );                                                                                          \
            }                                                                                               \
            fast_task::scheduler::shut_down();                                                              \
            std::cout << std::endl;                                                                         \
        }                                                                                                   \
    };                                                                                                      \
    namespace {                                                                                             \
        BENCH_KEEP_ALIVE static const int _reg_##name =                                                     \
            (benchmark_registry::add(#name, [] { name(); }, false), 0);                                     \
    }                                                                                                       \
    void name::run(size_t scale)

#define BENCHMARK_CPU(name, scales)                                       \
    struct name {                                                         \
        void run(size_t scale);                                           \
        name() {                                                          \
            size_t n = std::max(2u, std::thread::hardware_concurrency()); \
            ensure_workers(n);                                            \
            print_bench_header(#name);                                    \
            warm_up();                                                    \
            bench_item_watchdog watchdog(#name);                          \
            for (auto const& sp : (scales)) {                             \
                bench_perf_session perf;                                  \
                perf.open();                                              \
                double time = 0.0;                                        \
                {                                                         \
                    watchdog_item_scope wd_scope(watchdog, sp.label, 0);  \
                    perf.resume();                                        \
                    benchmark_timer timer;                                \
                    run(sp.iterations);                                   \
                    time = timer.elapsed_ms();                            \
                    perf.pause();                                         \
                }                                                         \
                const auto perf_stats = perf.finish();                    \
                print_bench_row(                                          \
                    sp.label, sp.iterations, time, &time, 1, &perf_stats  \
                );                                                        \
            }                                                             \
            fast_task::scheduler::shut_down();                            \
            std::cout << std::endl;                                       \
        }                                                                 \
    };                                                                    \
    namespace {                                                           \
        BENCH_KEEP_ALIVE static const int _reg_##name =                   \
            (benchmark_registry::add(#name, [] { name(); }, false), 0);   \
    }                                                                     \
    void name::run(size_t scale)

#define BENCHMARK_IO(name, scales, prepare)                               \
    struct name {                                                         \
        void run(size_t scale, const std::filesystem::path& path);        \
        name() {                                                          \
            size_t n = std::max(2u, std::thread::hardware_concurrency()); \
            ensure_workers(n);                                            \
            print_bench_header(#name);                                    \
            warm_up();                                                    \
            bench_item_watchdog watchdog(#name);                          \
            for (auto const& sp : (scales)) {                             \
                auto path = prepare BENCH_MAKE_CALL;                      \
                bench_perf_session perf;                                  \
                perf.open();                                              \
                double time = 0.0;                                        \
                {                                                         \
                    watchdog_item_scope wd_scope(watchdog, sp.label, 0);  \
                    perf.resume();                                        \
                    benchmark_timer timer;                                \
                    run(sp.iterations, path);                             \
                    time = timer.elapsed_ms();                            \
                    perf.pause();                                         \
                }                                                         \
                const auto perf_stats = perf.finish();                    \
                print_bench_row(                                          \
                    sp.label, sp.iterations, time, &time, 1, &perf_stats  \
                );                                                        \
                std::filesystem::remove_all(path);                        \
            }                                                             \
            fast_task::scheduler::shut_down();                            \
            std::cout << std::endl;                                       \
        }                                                                 \
    };                                                                    \
    namespace {                                                           \
        BENCH_KEEP_ALIVE static const int _reg_##name =                   \
            (benchmark_registry::add(#name, [] { name(); }, false), 0);   \
    }                                                                     \
    void name::run(size_t scale, const std::filesystem::path& path)

#define BENCHMARK_CUSTOM(name, scales, prepare)                           \
    struct name {                                                         \
        template <class T>                                                \
        void run(size_t scale, T&& item);                                 \
        name() {                                                          \
            size_t n = std::max(2u, std::thread::hardware_concurrency()); \
            ensure_workers(n);                                            \
            print_bench_header(#name);                                    \
            warm_up();                                                    \
            bench_item_watchdog watchdog(#name);                          \
            for (auto const& sp : (scales)) {                             \
                auto item = prepare BENCH_MAKE_CUSTOM_CALL;               \
                bench_perf_session perf;                                  \
                perf.open();                                              \
                double time = 0.0;                                        \
                {                                                         \
                    watchdog_item_scope wd_scope(watchdog, sp.label, 0);  \
                    perf.resume();                                        \
                    benchmark_timer timer;                                \
                    run(sp.iterations, item);                             \
                    time = timer.elapsed_ms();                            \
                    perf.pause();                                         \
                }                                                         \
                const auto perf_stats = perf.finish();                    \
                print_bench_row(                                          \
                    sp.label, sp.iterations, time, &time, 1, &perf_stats  \
                );                                                        \
            }                                                             \
            fast_task::scheduler::shut_down();                            \
            std::cout << std::endl;                                       \
        }                                                                 \
    };                                                                    \
    namespace {                                                           \
        BENCH_KEEP_ALIVE static const int _reg_##name =                   \
            (benchmark_registry::add(#name, [] { name(); }, false), 0);   \
    }                                                                     \
    template <class T>                                                    \
    void name::run(size_t scale, T&& item)

#define BENCHMARK_MEM(name, scales, ...)                                                                        \
    struct name {                                                                                               \
        void run(size_t scale);                                                                                 \
        void cleanup() {                                                                                        \
            fast_task::scheduler::shut_down();                                                                  \
            fast_task::scheduler::clean_up();                                                                   \
            size_t n = std::max(2u, std::thread::hardware_concurrency());                                       \
            ensure_workers(n);                                                                                  \
        }                                                                                                       \
        name() {                                                                                                \
            size_t n = std::max(2u, std::thread::hardware_concurrency());                                       \
            ensure_workers(n);                                                                                  \
            print_bench_header(#name, true);                                                                    \
            warm_up();                                                                                          \
            bench_item_watchdog watchdog(#name);                                                                \
            size_t baseline_kb = current_rss_kb();                                                              \
            const size_t sample_count = std::max<size_t>(1, bench_samples());                                   \
            for (auto const& sp : (scales)) {                                                                   \
                std::vector<double> times(sample_count, 0.0);                                                   \
                std::vector<size_t> memuse(sample_count, 0);                                                    \
                bench_perf_session perf;                                                                        \
                perf.open();                                                                                    \
                for (size_t i = 0; i < sample_count; i++) {                                                     \
                    watchdog_item_scope wd_scope(watchdog, sp.label, i);                                        \
                    perf.resume();                                                                              \
                    benchmark_timer timer;                                                                      \
                    run(sp.iterations);                                                                         \
                    times[i] = timer.elapsed_ms(__VA_ARGS__);                                                   \
                    perf.pause();                                                                               \
                    size_t rss_kb = current_rss_kb();                                                           \
                    size_t delta_kb = (baseline_kb > 0 && rss_kb > baseline_kb) ? (rss_kb - baseline_kb) : 0;   \
                    memuse[i] = delta_kb * 1024;                                                                \
                }                                                                                               \
                const auto perf_stats = perf.finish();                                                          \
                print_bench_row(                                                                                \
                    sp.label,                                                                                   \
                    sp.iterations,                                                                              \
                    avg_bench_time(times),                                                                      \
                    avg_bench_mem(memuse),                                                                      \
                    times.data(),                                                                               \
                    times.size(),                                                                               \
                    &perf_stats                                                                                 \
                );                                                                                              \
            }                                                                                                   \
            fast_task::scheduler::shut_down();                                                                  \
            fast_task::scheduler::clean_up();                                                                   \
            std::cout << std::endl;                                                                             \
        }                                                                                                       \
    };                                                                                                          \
    namespace {                                                                                                 \
        BENCH_KEEP_ALIVE static const int _reg_##name =                                                         \
            (benchmark_registry::add(#name, [] { name(); }, true), 0);                                          \
    }                                                                                                           \
    void name::run(size_t scale)

inline const scale_point scales_small[] = {
    {"1K", 1'000},
    {"10K", 10'000},
    {"100K", 100'000},
    {"1M", 1'000'000},
};

inline const scale_point scales_tiny[] = {
    {"100", 100},
    {"1K", 1'000},
    {"10K", 10'000},
    {"50K", 50'000},
};

inline const scale_point scales_large[] = {
    {"1K", 1'000},
    {"10K", 10'000},
    {"100K", 100'000},
    {"500K", 500'000},
    {"1M", 1'000'000},
};

inline const scale_point scales_xxl_large[] = {
    {"100", 100},
    {"1K", 1'000},
    {"10K", 10'000},
    {"50K", 50'000},
    {"100K", 100'000},
    {"500K", 500'000},
    {"1M", 1'000'000},
};

#endif // FAST_TASK_BENCHMARK_HELPERS