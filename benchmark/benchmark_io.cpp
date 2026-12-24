// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include "benchmark_helpers.hpp"
#include <cstring>
#include <fast_task/coroutine.hpp>
#include <fast_task/file.hpp>
#include <fast_task/task.hpp>
#include <fast_task/task/future.hpp>
#include <filesystem>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

struct bench_io_env {
    fs::path dir;

    bench_io_env()
        : dir(fs::temp_directory_path() / ("fast_task_io_bench_" + std::to_string(rand()))) {
        fs::create_directories(dir);
    }

    fs::path temp_path(const char* suffix = "") {
        return dir / ("bench_" + std::to_string(rand()) + suffix);
    }

    ~bench_io_env() {
        std::error_code ec;
        fs::remove_all(dir, ec);
    }
};

static bench_io_env& env() {
    static bench_io_env e;
    return e;
}

const scale_point io_fast_scales[] = {
    {"1K", 1'000},
    {"10K", 10'000},
    {"100K", 100'000},
};

const scale_point io_read_scales[] = {
    {"100", 100},
    {"500", 500},
    {"1K", 1000},
};

auto file_open_close_prepare() {
    auto path = env().temp_path();
    auto fh = fast_task::file::file_handle::open(
        path,
        fast_task::file::open_mode::write,
        fast_task::file::on_open_action::always_new
    );
    fh.close();
    return path;
}

auto prepare_for_read() {
    auto p = env().temp_path("_fr");
    constexpr uint64_t file_size = 256ULL * 1024;

    auto fh = fast_task::file::file_handle::open(
        p,
        fast_task::file::open_mode::write,
        fast_task::file::on_open_action::always_new
    );
    std::vector<uint8_t> block(4096, 0xEF);
    for (uint64_t written = 0; written < file_size; written += 4096)
        fh.write(block.data(), 4096);
    fh.close();

    return p;
}

struct open_only_s {
    std::vector<fast_task::file::file_handle> handles;
    fs::path path;

    open_only_s(size_t scale) : path(env().temp_path()) {
        std::vector<fast_task::file::file_handle> handles;
        handles.reserve(scale);
    }

    ~open_only_s() {
        for (auto& h : handles)
            h.close();
        fs::remove_all(path);
    }
};

BENCHMARK_IO(io_file_file_open_close, io_fast_scales, file_open_close_prepare) {
    for (uint64_t i = 0; i < scale; ++i) {
        auto fh = fast_task::file::file_handle::open(
            path,
            fast_task::file::open_mode::write,
            fast_task::file::on_open_action::open
        );
        fh.close();
    }
}

BENCHMARK_CUSTOM(io_file_open_only, io_fast_scales, open_only_s) {
    for (uint64_t i = 0; i < scale; ++i)
        item.handles.push_back(
            fast_task::file::file_handle::open(
                item.path / std::to_string(i),
                fast_task::file::open_mode::write,
                fast_task::file::on_open_action::always_new
            )
        );
}

BENCHMARK_IO(io_file_sync_read, io_read_scales, prepare_for_read) {
    uint64_t blocks = 256ULL * 1024 / 4096;
    for (uint64_t i = 0; i < scale; ++i) {
        auto fh = fast_task::file::file_handle::open(
            path,
            fast_task::file::open_mode::read,
            fast_task::file::on_open_action::open_exists
        );

        std::vector<uint8_t> buf(4096);
        (void)fh.read(buf.data(), 4096);
        (void)buf;
        fh.close();
    }
}

BENCHMARK_IO(io_file_future_read, io_read_scales, prepare_for_read) {
    for (uint64_t i = 0; i < scale; ++i) {
        auto fh = fast_task::file::file_handle::open(
            path,
            fast_task::file::open_mode::read,
            fast_task::file::on_open_action::open_exists
        );
        auto future = fh.fut_read(4096);
        volatile auto count = future->get().size();
        (void)count;
        fh.close();
    }
}


// ---- Expanded File I/O Benchmarks (pre-opened handle, task vs OS thread, eager vs lazy) ----
namespace {
    constexpr uint64_t bench_file_size = 256ULL * 1024;
    constexpr uint32_t bench_block_size = 4096;
    constexpr uint64_t bench_blocks = bench_file_size / bench_block_size;

    const scale_point io_rw_scales[] = {
        {"1K", 1'000},
        {"10K", 10'000},
        {"50K", 50'000},
    };

    const scale_point io_conc_scales[] = {
        {"100", 100},
        {"500", 500},
        {"1K", 1'000},
    };

    struct bench_op_u32_aw {
        fast_task::file::io_operation<uint32_t>& op;
        fast_task::enter_state es{};
        bool await_ready() const noexcept { return op.is_done(); }
        template <class P>
        bool await_suspend(std::coroutine_handle<P> h) { return !op.enter_wait(h.promise().task_object, es); }
        uint32_t await_resume() { return op.get(); }
    };

    struct bench_enter_read_aw {
        fast_task::file::file_handle& fh;
        fast_task::file::opaque_file_state& st;
        uint64_t off;
        std::span<uint8_t> buf;
        uint32_t bytes = 0;
        bool await_ready() const noexcept { return false; }
        template <class P>
        bool await_suspend(std::coroutine_handle<P> h) {
            return !fh.enter_read_at(h.promise().task_object, st, off, buf, bytes);
        }
        uint32_t await_resume() const noexcept { return bytes; }
    };
}

// --- Sync (pre-opened handle) ---
BENCHMARK_IO(io_file_sync_read_os_thread, io_rw_scales, prepare_for_read) {
    auto fh = fast_task::file::file_handle::open(
        path,
        fast_task::file::open_mode::read,
        fast_task::file::on_open_action::open_exists
    );
    std::vector<uint8_t> buf(bench_block_size);
    volatile uint64_t sum = 0;
    for (uint64_t i = 0; i < scale; ++i) {
        const uint64_t off = (i % bench_blocks) * bench_block_size;
        sum += fh.read_at(off, buf.data(), bench_block_size);
    }
    (void)sum;
    fh.close();
}

BENCHMARK_IO(io_file_sync_read_in_task, io_rw_scales, prepare_for_read) {
    auto fh = fast_task::file::file_handle::open(
        path,
        fast_task::file::open_mode::read,
        fast_task::file::on_open_action::open_exists
    );
    auto t = fast_task::task::create([&] {
        std::vector<uint8_t> buf(bench_block_size);
        volatile uint64_t sum = 0;
        for (uint64_t i = 0; i < scale; ++i) {
            const uint64_t off = (i % bench_blocks) * bench_block_size;
            sum += fh.read_at(off, buf.data(), bench_block_size);
        }
        (void)sum;
    });
    fast_task::scheduler::start(t);
    t.await_task();
    fh.close();
}

BENCHMARK_IO(io_file_sync_write_os_thread, io_rw_scales, prepare_for_read) {
    auto fh = fast_task::file::file_handle::open(
        path,
        fast_task::file::open_mode::read_write,
        fast_task::file::on_open_action::open_exists
    );
    std::vector<uint8_t> buf(bench_block_size, 0xAB);
    for (uint64_t i = 0; i < scale; ++i) {
        const uint64_t off = (i % bench_blocks) * bench_block_size;
        fh.write_at(off, buf.data(), bench_block_size);
    }
    fh.close();
}

BENCHMARK_IO(io_file_sync_write_in_task, io_rw_scales, prepare_for_read) {
    auto fh = fast_task::file::file_handle::open(
        path,
        fast_task::file::open_mode::read_write,
        fast_task::file::on_open_action::open_exists
    );
    auto t = fast_task::task::create([&] {
        std::vector<uint8_t> buf(bench_block_size, 0xAB);
        for (uint64_t i = 0; i < scale; ++i) {
            const uint64_t off = (i % bench_blocks) * bench_block_size;
            fh.write_at(off, buf.data(), bench_block_size);
        }
    });
    fast_task::scheduler::start(t);
    t.await_task();
    fh.close();
}

// --- Futures (direct-completion, owned vs borrowed, OS thread vs in task) ---
BENCHMARK_IO(io_file_future_read_owned_in_task, io_rw_scales, prepare_for_read) {
    auto fh = fast_task::file::file_handle::open(
        path,
        fast_task::file::open_mode::read,
        fast_task::file::on_open_action::open_exists
    );
    auto t = fast_task::task::create([&] {
        volatile uint64_t sum = 0;
        for (uint64_t i = 0; i < scale; ++i) {
            const uint64_t off = (i % bench_blocks) * bench_block_size;
            auto fut = fh.fut_read_at(off, bench_block_size);
            sum += fut->get().size();
        }
        (void)sum;
    });
    fast_task::scheduler::start(t);
    t.await_task();
    fh.close();
}

BENCHMARK_IO(io_file_future_read_borrowed_os_thread, io_rw_scales, prepare_for_read) {
    auto fh = fast_task::file::file_handle::open(
        path,
        fast_task::file::open_mode::read,
        fast_task::file::on_open_action::open_exists
    );
    std::vector<uint8_t> buf(bench_block_size);
    volatile uint64_t sum = 0;
    for (uint64_t i = 0; i < scale; ++i) {
        const uint64_t off = (i % bench_blocks) * bench_block_size;
        auto fut = fh.fut_read_at(off, buf.data(), bench_block_size);
        sum += fut->get();
    }
    (void)sum;
    fh.close();
}

BENCHMARK_IO(io_file_future_read_borrowed_in_task, io_rw_scales, prepare_for_read) {
    auto fh = fast_task::file::file_handle::open(
        path,
        fast_task::file::open_mode::read,
        fast_task::file::on_open_action::open_exists
    );
    auto t = fast_task::task::create([&] {
        std::vector<uint8_t> buf(bench_block_size);
        volatile uint64_t sum = 0;
        for (uint64_t i = 0; i < scale; ++i) {
            const uint64_t off = (i % bench_blocks) * bench_block_size;
            auto fut = fh.fut_read_at(off, buf.data(), bench_block_size);
            sum += fut->get();
        }
        (void)sum;
    });
    fast_task::scheduler::start(t);
    t.await_task();
    fh.close();
}

BENCHMARK_IO(io_file_future_write_in_task, io_rw_scales, prepare_for_read) {
    auto fh = fast_task::file::file_handle::open(
        path,
        fast_task::file::open_mode::read_write,
        fast_task::file::on_open_action::open_exists
    );
    auto t = fast_task::task::create([&] {
        std::vector<uint8_t> buf(bench_block_size, 0xCD);
        for (uint64_t i = 0; i < scale; ++i) {
            const uint64_t off = (i % bench_blocks) * bench_block_size;
            auto fut = fh.fut_write_at(off, buf.data(), bench_block_size);
            fut->get();
        }
    });
    fast_task::scheduler::start(t);
    t.await_task();
    fh.close();
}

// --- Eager Async (pooled medium_256_allocator) ---
BENCHMARK_IO(io_file_make_read_borrowed_in_task, io_rw_scales, prepare_for_read) {
    auto fh = fast_task::file::file_handle::open(
        path,
        fast_task::file::open_mode::read,
        fast_task::file::on_open_action::open_exists
    );
    auto coro = [&]() -> fast_task::task_coro<void> {
        std::vector<uint8_t> buf(bench_block_size);
        volatile uint64_t sum = 0;
        for (uint64_t i = 0; i < scale; ++i) {
            const uint64_t off = (i % bench_blocks) * bench_block_size;
            auto op = fh.make_read_at(off, buf.data(), bench_block_size);
            sum += co_await bench_op_u32_aw{op};
        }
        (void)sum;
    };
    auto c = coro();
    fast_task::scheduler::start(c.get_task());
    c->await_task();
    fh.close();
}

BENCHMARK_IO(io_file_eager_coro_read_borrowed, io_rw_scales, prepare_for_read) {
    auto fh = fast_task::file::file_handle::open(
        path,
        fast_task::file::open_mode::read,
        fast_task::file::on_open_action::open_exists
    );
    auto coro = [&]() -> fast_task::task_coro<void> {
        std::vector<uint8_t> buf(bench_block_size);
        volatile uint64_t sum = 0;
        for (uint64_t i = 0; i < scale; ++i) {
            const uint64_t off = (i % bench_blocks) * bench_block_size;
            sum += co_await fh.async_read_at(off, buf.data(), bench_block_size);
        }
        (void)sum;
    };
    auto c = coro();
    fast_task::scheduler::start(c.get_task());
    c->await_task();
    fh.close();
}

BENCHMARK_IO(io_file_eager_coro_read_owned, io_rw_scales, prepare_for_read) {
    auto fh = fast_task::file::file_handle::open(
        path,
        fast_task::file::open_mode::read,
        fast_task::file::on_open_action::open_exists
    );
    auto coro = [&]() -> fast_task::task_coro<void> {
        volatile uint64_t sum = 0;
        for (uint64_t i = 0; i < scale; ++i) {
            const uint64_t off = (i % bench_blocks) * bench_block_size;
            auto v = co_await fh.async_read_at(off, bench_block_size);
            sum += v.size();
        }
        (void)sum;
    };
    auto c = coro();
    fast_task::scheduler::start(c.get_task());
    c->await_task();
    fh.close();
}

BENCHMARK_IO(io_file_eager_coro_write, io_rw_scales, prepare_for_read) {
    auto fh = fast_task::file::file_handle::open(
        path,
        fast_task::file::open_mode::read_write,
        fast_task::file::on_open_action::open_exists
    );
    auto coro = [&]() -> fast_task::task_coro<void> {
        std::vector<uint8_t> buf(bench_block_size, 0x55);
        for (uint64_t i = 0; i < scale; ++i) {
            const uint64_t off = (i % bench_blocks) * bench_block_size;
            co_await fh.async_write_at(off, buf.data(), bench_block_size);
        }
    };
    auto c = coro();
    fast_task::scheduler::start(c.get_task());
    c->await_task();
    fh.close();
}

// --- Lazy Async (strict zero-alloc, inline in coroutine frame / opaque_file_state) ---
BENCHMARK_IO(io_file_enter_read_in_task, io_rw_scales, prepare_for_read) {
    auto fh = fast_task::file::file_handle::open(
        path,
        fast_task::file::open_mode::read,
        fast_task::file::on_open_action::open_exists
    );
    auto coro = [&]() -> fast_task::task_coro<void> {
        std::vector<uint8_t> buf(bench_block_size);
        fast_task::file::opaque_file_state st{};
        volatile uint64_t sum = 0;
        for (uint64_t i = 0; i < scale; ++i) {
            const uint64_t off = (i % bench_blocks) * bench_block_size;
            sum += co_await bench_enter_read_aw{fh, st, off, buf};
        }
        (void)sum;
    };
    auto c = coro();
    fast_task::scheduler::start(c.get_task());
    c->await_task();
    fh.close();
}

BENCHMARK_IO(io_file_lazy_coro_read, io_rw_scales, prepare_for_read) {
    auto fh = fast_task::file::file_handle::open(
        path,
        fast_task::file::open_mode::read,
        fast_task::file::on_open_action::open_exists
    );
    auto coro = [&]() -> fast_task::task_coro<void> {
        std::vector<uint8_t> buf(bench_block_size);
        volatile uint64_t sum = 0;
        for (uint64_t i = 0; i < scale; ++i) {
            const uint64_t off = (i % bench_blocks) * bench_block_size;
            sum += co_await fh.lazy_async_read_at(off, buf.data(), bench_block_size);
        }
        (void)sum;
    };
    auto c = coro();
    fast_task::scheduler::start(c.get_task());
    c->await_task();
    fh.close();
}

BENCHMARK_IO(io_file_lazy_coro_write, io_rw_scales, prepare_for_read) {
    auto fh = fast_task::file::file_handle::open(
        path,
        fast_task::file::open_mode::read_write,
        fast_task::file::on_open_action::open_exists
    );
    auto coro = [&]() -> fast_task::task_coro<void> {
        std::vector<uint8_t> buf(bench_block_size, 0x77);
        for (uint64_t i = 0; i < scale; ++i) {
            const uint64_t off = (i % bench_blocks) * bench_block_size;
            co_await fh.lazy_async_write_at(off, buf.data(), bench_block_size);
        }
    };
    auto c = coro();
    fast_task::scheduler::start(c.get_task());
    c->await_task();
    fh.close();
}

// --- Concurrent / Batched File I/O (batch size = 32) ---
BENCHMARK_IO(io_file_concurrent_make_read, io_conc_scales, prepare_for_read) {
    static constexpr size_t batch_size = 32;
    auto fh = fast_task::file::file_handle::open(
        path,
        fast_task::file::open_mode::read,
        fast_task::file::on_open_action::open_exists
    );
    auto coro = [&]() -> fast_task::task_coro<void> {
        std::vector<std::vector<uint8_t>> bufs(batch_size, std::vector<uint8_t>(bench_block_size));
        std::vector<fast_task::file::io_operation<uint32_t>> ops;
        ops.reserve(batch_size);
        volatile uint64_t sum = 0;
        for (uint64_t b = 0; b < scale; ++b) {
            ops.clear();
            for (size_t k = 0; k < batch_size; ++k) {
                const uint64_t off = ((b * batch_size + k) % bench_blocks) * bench_block_size;
                ops.push_back(fh.make_read_at(off, bufs[k].data(), bench_block_size));
            }
            for (size_t k = 0; k < batch_size; ++k)
                sum += co_await bench_op_u32_aw{ops[k]};
        }
        (void)sum;
    };
    auto c = coro();
    fast_task::scheduler::start(c.get_task());
    c->await_task();
    fh.close();
}

BENCHMARK_IO(io_file_concurrent_coro_read, io_conc_scales, prepare_for_read) {
    static constexpr size_t num_tasks = 32;
    auto fh = fast_task::file::file_handle::open(
        path,
        fast_task::file::open_mode::read,
        fast_task::file::on_open_action::open_exists
    );
    std::vector<fast_task::task> tasks;
    tasks.reserve(num_tasks);
    std::atomic<uint64_t> total{0};
    for (size_t k = 0; k < num_tasks; ++k) {
        auto coro = [&, k]() -> fast_task::task_coro<void> {
            std::vector<uint8_t> buf(bench_block_size);
            uint64_t local = 0;
            for (uint64_t i = 0; i < scale; ++i) {
                const uint64_t off = ((i * num_tasks + k) % bench_blocks) * bench_block_size;
                local += co_await fh.lazy_async_read_at(off, buf.data(), bench_block_size);
            }
            total.fetch_add(local, std::memory_order_relaxed);
        };
        auto c = coro();
        tasks.push_back(c.get_task());
        fast_task::scheduler::start(tasks.back());
    }
    fast_task::task::await_multiple(tasks, false);
    volatile uint64_t sink = total.load(std::memory_order_relaxed);
    (void)sink;
    fh.close();
}
