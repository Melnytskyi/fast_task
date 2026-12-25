// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include "benchmark_helpers.hpp"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <regex>
#include <string>

#ifdef _WIN32
    #include <windows.h>

    #include <winbase.h>
#else
    #include <sys/wait.h>
    #include <unistd.h>
#endif

static void print_usage(const char* prog) {
    std::cerr << "Usage: " << prog
              << " [--pin <cpu>] [--percentiles] [--perf] [--samples <n>]"
              << " [--filter|-F <regex>] [--timeout <ms>] [--trace-on-timeout] <command> [args]\n"
              << "Commands:\n"
              << "  list                  List registered benchmarks (optionally filtered)\n"
              << "  count                 Print count of registered benchmarks (optionally filtered)\n"
              << "  run <name>            Run a single benchmark by exact name\n"
              << "  run-regex <pattern>   Run all benchmarks matching regex pattern\n"
              << "  run-all               Run all benchmarks sequentially (optionally filtered)\n";
}

struct bench_cli_options {
    int pin_cpu = -1;
    bool percentiles = false;
    bool perf = false;
    size_t samples = 20;
    std::string filter_regex;
    uint64_t timeout_ms = 0;
    bool trace_on_timeout = false;
};

static bool filter_benchmarks(
    const std::vector<benchmark_registry::benchmark_entry>& all,
    const std::string& pattern,
    std::vector<benchmark_registry::benchmark_entry>& out
) {
    out.clear();
    if (pattern.empty()) {
        out = all;
        return true;
    }
    try {
        std::regex re(pattern);
        for (const auto& entry : all) {
            if (std::regex_search(entry.name, re))
                out.push_back(entry);
        }
        return true;
    } catch (const std::regex_error& e) {
        std::cerr << "Invalid regex '" << pattern << "': " << e.what() << "\n";
        return false;
    }
}

static void run_benchmark(const benchmark_registry::benchmark_entry& entry) {
    entry.run_fn();
}

#ifdef _WIN32

static int spawn_child(const char* prog, const char* name, const bench_cli_options& opts) {
    std::string cmd = std::string(prog) + " --_run_child " + name;
    if (opts.pin_cpu >= 0)
        cmd += " --pin " + std::to_string(opts.pin_cpu);
    if (opts.percentiles)
        cmd += " --percentiles";
    if (opts.perf)
        cmd += " --perf";
    if (opts.samples != 20)
        cmd += " --samples " + std::to_string(opts.samples);
    if (opts.timeout_ms > 0)
        cmd += " --timeout " + std::to_string(opts.timeout_ms);
    if (opts.trace_on_timeout)
        cmd += " --trace-on-timeout";
    STARTUPINFO si = {};
    PROCESS_INFORMATION pi = {};
    si.cb = sizeof(si);

    if (!CreateProcess(nullptr, cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        std::cerr << "Failed to spawn child process for benchmark: " << name << "\n";
        return 1;
    }

    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD exit_code = 0;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return static_cast<int>(exit_code);
}

#else

static int spawn_child(const char* prog, const char* name, const bench_cli_options& opts) {
    pid_t pid = fork();
    if (pid < 0) {
        std::cerr << "fork() failed for benchmark: " << name << "\n";
        return 1;
    }
    if (pid == 0) {
        std::string pin_str = std::to_string(opts.pin_cpu);
        std::string samples_str = std::to_string(opts.samples);
        std::string timeout_str = std::to_string(opts.timeout_ms);
        std::vector<const char*> child_argv;
        child_argv.reserve(14);
        child_argv.push_back(prog);
        child_argv.push_back("--_run_child");
        child_argv.push_back(name);
        if (opts.pin_cpu >= 0) {
            child_argv.push_back("--pin");
            child_argv.push_back(pin_str.c_str());
        }
        if (opts.percentiles)
            child_argv.push_back("--percentiles");
        if (opts.perf)
            child_argv.push_back("--perf");
        if (opts.samples != 20) {
            child_argv.push_back("--samples");
            child_argv.push_back(samples_str.c_str());
        }
        if (opts.timeout_ms > 0) {
            child_argv.push_back("--timeout");
            child_argv.push_back(timeout_str.c_str());
        }
        if (opts.trace_on_timeout)
            child_argv.push_back("--trace-on-timeout");
        child_argv.push_back(nullptr);
        execv(prog, const_cast<char* const*>(child_argv.data()));
        std::cerr << "execv() failed for benchmark: " << name << "\n";
        _exit(1);
    }

    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    if (WIFEXITED(status))
        return WEXITSTATUS(status);
    return 128 + (WIFSIGNALED(status) ? WTERMSIG(status) : 0);
}

#endif

static void run_benchmark_child(const char* prog, const benchmark_registry::benchmark_entry& entry, const bench_cli_options& opts) {
    int rc = spawn_child(prog, entry.name, opts);
    if (rc == 124)
        std::cerr << "Benchmark " << entry.name << " timed out.\n";
    else if (rc != 0)
        std::cerr << "Benchmark " << entry.name << " failed (exit " << rc << ").\n";
}

class number_sep : public std::numpunct<char> {
    virtual char do_thousands_sep() const {
        return '\'';
    }

    virtual char do_decimal_point() const {
        return '.';
    }

    virtual std::string do_grouping() const {
        return "\03";
    }
};

int main(int argc, char** argv) {
    std::cout.imbue(std::locale(std::locale::classic(), new number_sep()));
    bench_cli_options opts{};
    std::vector<const char*> pos_args;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--percentiles") == 0) {
            opts.percentiles = true;
        } else if (std::strcmp(argv[i], "--perf") == 0) {
            opts.perf = true;
        } else if (std::strcmp(argv[i], "--trace-on-timeout") == 0) {
            opts.trace_on_timeout = true;
        } else if (std::strcmp(argv[i], "--pin") == 0 && i + 1 < argc) {
            opts.pin_cpu = std::atoi(argv[++i]);
        } else if (std::strcmp(argv[i], "--samples") == 0 && i + 1 < argc) {
            long val = std::atol(argv[++i]);
            opts.samples = val > 0 ? static_cast<size_t>(val) : 1;
        } else if (std::strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) {
            long long val = std::atoll(argv[++i]);
            opts.timeout_ms = val > 0 ? static_cast<uint64_t>(val) : 0;
        } else if ((std::strcmp(argv[i], "--filter") == 0 || std::strcmp(argv[i], "-F") == 0) && i + 1 < argc) {
            opts.filter_regex = argv[++i];
        } else if (std::strcmp(argv[i], "--help") == 0 || std::strcmp(argv[i], "-h") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            pos_args.push_back(argv[i]);
        }
    }
    bench_pin_cpu() = opts.pin_cpu;
    bench_percentiles_enabled() = opts.percentiles;
    bench_perf_enabled() = opts.perf;
    bench_samples() = opts.samples;
    bench_timeout_ms() = opts.timeout_ms;
    bench_trace_on_timeout() = opts.trace_on_timeout;
    if (opts.pin_cpu >= 0)
        pin_current_thread(opts.pin_cpu);

    if (pos_args.size() == 2 && std::strcmp(pos_args[0], "--_run_child") == 0) {
        const char* name = pos_args[1];
        auto& registry = benchmark_registry::get_registry();
        for (auto& entry : registry) {
            if (std::strcmp(entry.name, name) == 0) {
                run_benchmark(entry);
                return 0;
            }
        }
        std::cerr << "Benchmark not found: " << name << "\n";
        return 1;
    }

    auto registry = benchmark_registry::get_registry();
    std::sort(registry.begin(), registry.end(), [](auto& it, auto& it2) {
        return std::strcmp(it.name, it2.name) > 0;
    });

    std::vector<benchmark_registry::benchmark_entry> selected;
    if (pos_args.empty()) {
        if (!filter_benchmarks(registry, opts.filter_regex, selected))
            return 1;
        for (auto& entry : selected)
            run_benchmark_child(argv[0], entry, opts);
        return 0;
    }

    const char* command = pos_args[0];
    if (std::strcmp(command, "list") == 0) {
        if (!filter_benchmarks(registry, opts.filter_regex, selected))
            return 1;
        for (auto& entry : selected)
            std::cout << entry.name << (entry.tracks_memory ? " [memory]" : "") << "\n";
    } else if (std::strcmp(command, "count") == 0) {
        if (!filter_benchmarks(registry, opts.filter_regex, selected))
            return 1;
        std::cout << selected.size() << "\n";
    } else if (std::strcmp(command, "run") == 0) {
        if (pos_args.size() < 2) {
            std::cerr << "run requires a benchmark name\n";
            return 1;
        }
        const char* name = pos_args[1];
        bool found = false;
        for (auto& entry : registry) {
            if (std::strcmp(entry.name, name) == 0) {
                run_benchmark_child(argv[0], entry, opts);
                found = true;
                break;
            }
        }
        if (!found) {
            std::cerr << "Benchmark not found: " << name << "\n";
            return 1;
        }
    } else if (std::strcmp(command, "run-regex") == 0) {
        if (pos_args.size() < 2) {
            std::cerr << "run-regex requires a regex pattern\n";
            return 1;
        }
        if (!filter_benchmarks(registry, pos_args[1], selected))
            return 1;
        if (selected.empty()) {
            std::cerr << "No benchmarks matched regex: " << pos_args[1] << "\n";
            return 1;
        }
        for (auto& entry : selected)
            run_benchmark_child(argv[0], entry, opts);
    } else if (std::strcmp(command, "run-all") == 0) {
        if (!filter_benchmarks(registry, opts.filter_regex, selected))
            return 1;
        for (auto& entry : selected)
            run_benchmark_child(argv[0], entry, opts);
    } else {
        std::cerr << "Unknown command: " << command << "\n";
        print_usage(argv[0]);
        return 1;
    }

    return 0;
}