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
#include <string>

#ifdef _WIN32
    #include <windows.h>

    #include <winbase.h>
#else
    #include <sys/wait.h>
    #include <unistd.h>
#endif

static void print_usage(const char* prog) {
    std::cerr << "Usage: " << prog << " [--pin <cpu>] [--percentiles] [--perf] [--samples <n>] <command> [args]\n"
              << "Commands:\n"
              << "  list          List all registered benchmarks\n"
              << "  count         Print the number of registered benchmarks\n"
              << "  run <name>    Run a single benchmark by name\n"
              << "  run-all       Run all benchmarks sequentially\n";
}

struct bench_cli_options {
    int pin_cpu = -1;
    bool percentiles = false;
    bool perf = false;
    size_t samples = 20;
};

static void run_benchmark(const benchmark_registry::benchmark_entry& entry) {
    entry.run_fn();
}

#ifdef _WIN32

static bool spawn_child(const char* prog, const char* name, const bench_cli_options& opts) {
    std::string cmd = std::string(prog) + " --_run_child " + name;
    if (opts.pin_cpu >= 0)
        cmd += " --pin " + std::to_string(opts.pin_cpu);
    if (opts.percentiles)
        cmd += " --percentiles";
    if (opts.perf)
        cmd += " --perf";
    if (opts.samples != 20)
        cmd += " --samples " + std::to_string(opts.samples);
    STARTUPINFO si = {};
    PROCESS_INFORMATION pi = {};
    si.cb = sizeof(si);

    if (!CreateProcess(nullptr, cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        std::cerr << "Failed to spawn child process for benchmark: " << name << "\n";
        return false;
    }

    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD exit_code = 0;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return exit_code == 0;
}

#else

static bool spawn_child(const char* prog, const char* name, const bench_cli_options& opts) {
    pid_t pid = fork();
    if (pid < 0) {
        std::cerr << "fork() failed for benchmark: " << name << "\n";
        return false;
    }
    if (pid == 0) {
        std::string pin_str = std::to_string(opts.pin_cpu);
        std::string samples_str = std::to_string(opts.samples);
        std::vector<const char*> child_argv;
        child_argv.reserve(10);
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
        child_argv.push_back(nullptr);
        execv(prog, const_cast<char* const*>(child_argv.data()));
        std::cerr << "execv() failed for benchmark: " << name << "\n";
        _exit(1);
    }

    int status = 0;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

#endif

static void run_benchmark_child(const char* prog, const benchmark_registry::benchmark_entry& entry, const bench_cli_options& opts) {
    bool ok = spawn_child(prog, entry.name, opts);
    if (!ok)
        std::cerr << "Benchmark " << entry.name << " failed.\n";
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
        } else if (std::strcmp(argv[i], "--pin") == 0 && i + 1 < argc) {
            opts.pin_cpu = std::atoi(argv[++i]);
        } else if (std::strcmp(argv[i], "--samples") == 0 && i + 1 < argc) {
            long val = std::atol(argv[++i]);
            opts.samples = val > 0 ? static_cast<size_t>(val) : 1;
        } else {
            pos_args.push_back(argv[i]);
        }
    }
    bench_pin_cpu() = opts.pin_cpu;
    bench_percentiles_enabled() = opts.percentiles;
    bench_perf_enabled() = opts.perf;
    bench_samples() = opts.samples;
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
    if (pos_args.empty()) {
        for (auto& entry : registry)
            run_benchmark_child(argv[0], entry, opts);
        return 0;
    }

    const char* command = pos_args[0];
    if (std::strcmp(command, "list") == 0) {
        for (auto& entry : registry)
            std::cout << entry.name << (entry.tracks_memory ? " [memory]" : "") << "\n";
    } else if (std::strcmp(command, "count") == 0) {
        std::cout << registry.size() << "\n";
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
    } else if (std::strcmp(command, "run-all") == 0) {
        for (auto& entry : registry)
            run_benchmark_child(argv[0], entry, opts);
    } else {
        std::cerr << "Unknown command: " << command << "\n";
        print_usage(argv[0]);
        return 1;
    }

    return 0;
}