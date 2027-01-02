// Copyright Danyil Melnytskyi 2025-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <fast_task/file.hpp>
#include <fast_task/file/stream.hpp>
#include <helpers.hpp>

#include <array>
#include <cstdlib>
#include <filesystem>
#include <span>
#include <string>

#if defined(__has_feature)
    #define FT_TEST_HAS_ASAN __has_feature(address_sanitizer)
    #define FT_TEST_HAS_TSAN __has_feature(thread_sanitizer)
#else
    #define FT_TEST_HAS_ASAN defined(__SANITIZE_ADDRESS__)
    #define FT_TEST_HAS_TSAN defined(__SANITIZE_THREAD__)
#endif

#if !FT_TEST_HAS_ASAN && !FT_TEST_HAS_TSAN
namespace {
    thread_local bool g_count_file_allocs = false;
    thread_local size_t g_file_alloc_count = 0;
}

void* operator new(std::size_t n) {
    if (g_count_file_allocs)
        ++g_file_alloc_count;
    if (void* p = std::malloc(n ? n : 1))
        return p;
    throw std::bad_alloc();
}

void operator delete(void* p) noexcept {
    std::free(p);
}

void operator delete(void* p, std::size_t) noexcept {
    std::free(p);
}
#endif

namespace ff = fast_task::file;

namespace {
    struct test_op_u32_aw {
        ff::io_operation<uint32_t>& op;
        fast_task::enter_state es{};
        bool await_ready() noexcept { return op.is_done(); }
        template <class P>
        bool await_suspend(std::coroutine_handle<P> h) { return !op.enter_wait(h.promise().task_object, es); }
        uint32_t await_resume() { return op.get(); }
    };

    struct test_enter_write_aw {
        ff::file_handle& fh;
        uint64_t off;
        std::span<const uint8_t> data;
        ff::opaque_file_state st{};
        bool await_ready() const noexcept { return false; }
        template <class P>
        bool await_suspend(std::coroutine_handle<P> h) {
            return !fh.enter_write_at(h.promise().task_object, st, off, data);
        }
        fast_task::io_error await_resume() const noexcept { return st.get_error(); }
    };

    struct test_enter_read_aw {
        ff::file_handle& fh;
        uint64_t off;
        std::span<uint8_t> buf;
        ff::opaque_file_state st{};
        uint32_t bytes = 0;
        bool await_ready() const noexcept { return false; }
        template <class P>
        bool await_suspend(std::coroutine_handle<P> h) {
            return !fh.enter_read_at(h.promise().task_object, st, off, buf, bytes);
        }
        std::pair<fast_task::io_error, uint32_t> await_resume() const noexcept {
            return {st.get_error(), bytes};
        }
    };
}

class FileAsyncTest : public SchedulerFixture {
protected:
    std::filesystem::path tmp_path;

    void SetUp() override {
        auto* info = ::testing::UnitTest::GetInstance()->current_test_info();
        tmp_path = std::filesystem::temp_directory_path() /
                   (std::string("ft_") + info->test_suite_name() + "_" + info->name());
        std::filesystem::remove(tmp_path);
    }

    void TearDown() override {
        std::filesystem::remove(tmp_path);
    }
};

TEST_F(FileAsyncTest, FutureWriteAndRead) {
    const std::string expected = "async file data";

    run_task([&] {
        auto f = ff::file_handle::open(tmp_path, ff::open_mode::read_write, ff::on_open_action::always_new);
        ASSERT_TRUE(f.is_open());

        f.fut_write(reinterpret_cast<const uint8_t*>(expected.data()),
                    static_cast<uint32_t>(expected.size()))
            ->get();

        f.seek_pos(0, ff::pointer_offset::begin);

        auto data = f.fut_read(static_cast<uint32_t>(expected.size()))->get();
        ASSERT_EQ(data.size(), expected.size());
        EXPECT_EQ(std::string(data.begin(), data.end()), expected);
    });
}

TEST_F(FileAsyncTest, FutureWriteAt) {
    run_task([&] {
        auto f = ff::file_handle::open(tmp_path, ff::open_mode::read_write, ff::on_open_action::always_new);
        ASSERT_TRUE(f.is_open());

        const uint8_t init[] = {'.', '.', '.', '.', 'X', '.', '.', '.', '.'};
        f.write(init, 9);

        const uint8_t patch = 'O';
        f.fut_write_at(4, &patch, 1)->get();

        uint8_t buf[9]{};
        f.read_at(0, buf, 9);
        EXPECT_EQ(buf[4], 'O');
        // surrounding bytes are unchanged
        EXPECT_EQ(buf[3], '.');
        EXPECT_EQ(buf[5], '.');
    });
}

TEST_F(FileAsyncTest, FutureReadAt) {
    run_task([&] {
        auto f = ff::file_handle::open(tmp_path, ff::open_mode::read_write, ff::on_open_action::always_new);
        ASSERT_TRUE(f.is_open());

        const uint8_t data[] = {'A', 'B', 'C', 'D', 'E'};
        f.write(data, 5);

        auto result = f.fut_read_at(2, 3)->get();
        ASSERT_EQ(result.size(), 3u);
        EXPECT_EQ(result[0], 'C');
        EXPECT_EQ(result[1], 'D');
        EXPECT_EQ(result[2], 'E');
    });
}

TEST_F(FileAsyncTest, FutureAppend) {
    run_task([&] {
        auto f = ff::file_handle::open(tmp_path, ff::open_mode::read_write, ff::on_open_action::always_new);
        ASSERT_TRUE(f.is_open());

        const uint8_t a[] = {'A', 'B'};
        f.fut_append(a, 2)->get();

        const uint8_t b[] = {'C', 'D'};
        f.fut_append(b, 2)->get();

        auto result = f.fut_read_at(0, 4)->get();
        ASSERT_EQ(result.size(), 4u);
        EXPECT_EQ(result[0], 'A');
        EXPECT_EQ(result[1], 'B');
        EXPECT_EQ(result[2], 'C');
        EXPECT_EQ(result[3], 'D');
    });
}

TEST_F(FileAsyncTest, AsyncWriteAndRead) {
    const std::string expected = "io_operation test";
    using namespace fast_task;
    auto test = [&]() -> fast_task::task_coro<std::string> {
        auto f = ff::file_handle::open(tmp_path, ff::open_mode::read_write, ff::on_open_action::always_new);

        co_await f.async_write(reinterpret_cast<const uint8_t*>(expected.data()), static_cast<uint32_t>(expected.size()));
        f.seek_pos(0, ff::pointer_offset::begin);

        auto data = co_await f.async_read(static_cast<uint32_t>(expected.size()));
        co_return std::string(data.begin(), data.end());
    };

    auto data = test().sync_get();
    ASSERT_EQ(data.size(), expected.size());
    EXPECT_EQ(data, expected);
}

TEST_F(FileAsyncTest, AsyncWriteAt) {
    using namespace fast_task;
    auto test = [&]() -> fast_task::task_coro<std::vector<uint8_t>> {
        auto f = ff::file_handle::open(tmp_path, ff::open_mode::read_write, ff::on_open_action::always_new);

        const uint8_t zeros[8]{};
        co_await f.async_write(zeros, 8);

        const uint8_t val[] = {0xDE, 0xAD};
        co_await f.async_write_at(3, val, 2);

        co_return co_await f.async_read_at(3, 2);
    };

    auto data = test().sync_get();
    ASSERT_EQ(data.size(), 2u);
    EXPECT_EQ(data[0], 0xDE);
    EXPECT_EQ(data[1], 0xAD);
}

TEST_F(FileAsyncTest, SequentialFutureWrites) {
    run_task([&] {
        auto f = ff::file_handle::open(tmp_path, ff::open_mode::read_write, ff::on_open_action::always_new);
        ASSERT_TRUE(f.is_open());

        for (int i = 0; i < 4; ++i) {
            auto ch = static_cast<uint8_t>('A' + i);
            f.fut_write(&ch, 1)->get();
        }

        auto data = f.fut_read_at(0, 4)->get();
        ASSERT_EQ(data.size(), 4u);
        EXPECT_EQ(data[0], 'A');
        EXPECT_EQ(data[1], 'B');
        EXPECT_EQ(data[2], 'C');
        EXPECT_EQ(data[3], 'D');
    });
}

TEST_F(FileAsyncTest, AppendOnReadWriteOffsetMax) {
    run_task([&] {
        // 1. fut_write (pwrite, leaves OS f_pos == 0) followed by fut_append on read_write
        {
            auto f = ff::file_handle::open(tmp_path, ff::open_mode::read_write, ff::on_open_action::always_new);
            ASSERT_TRUE(f.is_open());

            const std::string init = "FIRST_10__";
            f.fut_write(reinterpret_cast<const uint8_t*>(init.data()), static_cast<uint32_t>(init.size()))->get();

            const std::string app = "APPEND";
            f.fut_append(reinterpret_cast<const uint8_t*>(app.data()), static_cast<uint32_t>(app.size()))->get();

            EXPECT_EQ(f.size(), 16);
            auto result = f.fut_read_at(0, 16)->get();
            ASSERT_EQ(result.size(), 16u);
            EXPECT_EQ(std::string(result.begin(), result.end()), "FIRST_10__APPEND");
        }

        // 2. open_exists on non-empty read_write file followed by fut_append
        {
            auto f = ff::file_handle::open(tmp_path, ff::open_mode::read_write, ff::on_open_action::open_exists);
            ASSERT_TRUE(f.is_open());

            const std::string tail = "_TAIL";
            f.fut_append(reinterpret_cast<const uint8_t*>(tail.data()), static_cast<uint32_t>(tail.size()))->get();

            EXPECT_EQ(f.size(), 21);
            auto result = f.fut_read_at(0, 21)->get();
            ASSERT_EQ(result.size(), 21u);
            EXPECT_EQ(std::string(result.begin(), result.end()), "FIRST_10__APPEND_TAIL");
        }

        // 3. Concurrent fut_append calls on read_write file
        {
            auto f = ff::file_handle::open(tmp_path, ff::open_mode::read_write, ff::on_open_action::open_exists);
            ASSERT_TRUE(f.is_open());

            constexpr int N = 8;
            std::vector<fast_task::future_ptr<void>> futs;
            std::vector<std::string> chunks;
            chunks.reserve(N);
            futs.reserve(N);
            for (int i = 0; i < N; ++i)
                chunks.emplace_back(16, static_cast<char>('a' + i));
            for (int i = 0; i < N; ++i)
                futs.push_back(f.fut_append(reinterpret_cast<const uint8_t*>(chunks[i].data()), 16));
            for (auto& fut : futs)
                fut->get();

            EXPECT_EQ(f.size(), 21 + N * 16);
            auto prefix = f.fut_read_at(0, 21)->get();
            EXPECT_EQ(std::string(prefix.begin(), prefix.end()), "FIRST_10__APPEND_TAIL");
        }
    });
}

TEST_F(FileAsyncTest, LargeAndConcurrentAsyncReadWrite) {
    constexpr size_t TOTAL_SIZE = 256 * 1024;
    constexpr size_t SLICE_SIZE = 8 * 1024;
    constexpr size_t NUM_TASKS = 8;

    std::vector<uint8_t> initial(TOTAL_SIZE);
    for (size_t i = 0; i < TOTAL_SIZE; ++i)
        initial[i] = static_cast<uint8_t>((i * 7 + 3) & 0xFF);

    run_task([&] {
        auto f = ff::file_handle::open(tmp_path, ff::open_mode::read_write, ff::on_open_action::always_new);
        ASSERT_TRUE(f.is_open());

        f.fut_write_at(0, initial.data(), static_cast<uint32_t>(initial.size()))->get();
        EXPECT_EQ(f.size(), static_cast<int64_t>(TOTAL_SIZE));

        auto slice_worker = [&](size_t tid) -> fast_task::task_coro<void> {
            const uint64_t offset = static_cast<uint64_t>(tid * SLICE_SIZE);
            auto read_back = co_await f.async_read_at(offset, static_cast<uint32_t>(SLICE_SIZE));
            EXPECT_EQ(read_back.size(), SLICE_SIZE);
            for (size_t i = 0; i < read_back.size(); ++i)
                read_back[i] ^= static_cast<uint8_t>(0x5A ^ tid);
            co_await f.async_write_at(offset, read_back.data(), static_cast<uint32_t>(read_back.size()));
            auto verify = co_await f.async_read_at(offset, static_cast<uint32_t>(SLICE_SIZE));
            EXPECT_EQ(verify, read_back);
        };

        std::vector<fast_task::task_coro<void>> coros;
        coros.reserve(NUM_TASKS);
        for (size_t tid = 0; tid < NUM_TASKS; ++tid) {
            auto coro = slice_worker(tid);
            fast_task::scheduler::start(coro.get_task());
            coros.push_back(std::move(coro));
        }

        for (auto& c : coros)
            c->await_task();
    });
}

TEST_F(FileAsyncTest, CancelAndConcurrentReadWrite) {
    constexpr size_t SLICE_SIZE = 4096;
    constexpr size_t NUM_TASKS = 6;
    std::vector<uint8_t> seed(SLICE_SIZE * NUM_TASKS, 0x3C);

    run_task([&] {
        auto f = ff::file_handle::open(tmp_path, ff::open_mode::read_write, ff::on_open_action::always_new);
        ASSERT_TRUE(f.is_open());
        f.fut_write_at(0, seed.data(), static_cast<uint32_t>(seed.size()))->get();

        // Explicit cancel() and destructor cancel on in-flight eager file operations
        auto cancel_coro = [&]() -> fast_task::task_coro<void> {
            {
                auto h = f.make_read_at(0, static_cast<uint32_t>(SLICE_SIZE));
                h.cancel();
                (void)co_await h.as_expected();
            }
            {
                auto h2 = f.make_read_at(SLICE_SIZE, static_cast<uint32_t>(SLICE_SIZE));
                // Destroy h2 without awaiting -> ~io_operation() triggers cancel & drain
                (void)h2;
            }
        };
        auto cc = cancel_coro();
        fast_task::scheduler::start(cc.get_task());

        auto write_read_coro = [&](size_t idx) -> fast_task::task_coro<void> {
            const uint64_t off = static_cast<uint64_t>(idx * SLICE_SIZE);
            std::vector<uint8_t> payload(SLICE_SIZE, static_cast<uint8_t>(0xA0 + idx));
            co_await f.async_write_at(off, payload.data(), static_cast<uint32_t>(payload.size()));
            auto back = co_await f.async_read_at(off, static_cast<uint32_t>(SLICE_SIZE));
            EXPECT_EQ(back, payload);
        };
        std::vector<fast_task::task_coro<void>> workers;
        workers.reserve(NUM_TASKS);
        for (size_t i = 0; i < NUM_TASKS; ++i) {
            auto w = write_read_coro(i);
            fast_task::scheduler::start(w.get_task());
            workers.push_back(std::move(w));
        }

        cc->await_task();
        for (auto& w : workers)
            w->await_task();
        f.close();
    });
}

TEST_F(FileAsyncTest, CloseAndReusePathDoesNotCorruptSubsequentFile) {
    const std::filesystem::path second_path = tmp_path.string() + "_reused";
    std::filesystem::remove(second_path);

    run_task([&] {
        {
            auto f1 = ff::file_handle::open(tmp_path, ff::open_mode::read_write, ff::on_open_action::always_new);
            ASSERT_TRUE(f1.is_open());
            const std::vector<uint8_t> data1(4096, static_cast<uint8_t>('A'));
            auto fut = f1.fut_write_at(0, data1.data(), static_cast<uint32_t>(data1.size()));
            f1.close();
            try {
                fut->wait();
            } catch (const std::exception&) {
            }
        }
        {
            auto f2 = ff::file_handle::open(second_path, ff::open_mode::read_write, ff::on_open_action::always_new);
            ASSERT_TRUE(f2.is_open());
            const std::vector<uint8_t> data2(4096, static_cast<uint8_t>('B'));
            f2.fut_write_at(0, data2.data(), static_cast<uint32_t>(data2.size()))->get();
            auto read_back = f2.fut_read_at(0, static_cast<uint32_t>(data2.size()))->get();
            EXPECT_EQ(read_back, data2);
            f2.close();
        }
    });

    std::filesystem::remove(second_path);
}

TEST_F(FileAsyncTest, RepeatedCancelAndReopenCleansEpochAndFilePoolState) {
    run_task([&] {
        const std::vector<uint8_t> payload(4096, 0x5Au);
        for (int iter = 0; iter < 32; ++iter) {
            auto f = ff::file_handle::open(tmp_path, ff::open_mode::read_write, ff::on_open_action::always_new);
            ASSERT_TRUE(f.is_open());
            auto cancel_coro = [&]() -> fast_task::task_coro<void> {
                auto h = f.make_write_at(0, payload.data(), static_cast<uint32_t>(payload.size()));
                h.cancel();
                try {
                    (void)co_await h.as_expected();
                } catch (const std::exception&) {
                }
            };
            auto cc = cancel_coro();
            fast_task::scheduler::start(cc.get_task());
            cc->await_task();
            auto f2_fut = f.fut_write_at(0, payload.data(), static_cast<uint32_t>(payload.size()));
            f2_fut->get();
            auto read_back = f.fut_read_at(0, static_cast<uint32_t>(payload.size()))->get();
            EXPECT_EQ(read_back, payload);
            f.close();
        }
    });
}

TEST_F(FileAsyncTest, ShutdownDrainsAbandonedFilePoolOperations) {
    const std::vector<uint8_t> payload(4096, 0x33u);
    {
        auto f = ff::file_handle::open(tmp_path, ff::open_mode::read_write, ff::on_open_action::always_new);
        ASSERT_TRUE(f.is_open());

        std::vector<fast_task::future_ptr<void>> futs;
        futs.reserve(24);
        for (size_t i = 0; i < 24; ++i)
            futs.push_back(f.fut_write_at(static_cast<uint64_t>(i * 4096), payload.data(), static_cast<uint32_t>(payload.size())));

        // Close handle immediately while futures are in flight and tear down scheduler.
        f.close();
        for (auto& fut : futs) {
            try {
                fut->wait();
            } catch (const std::exception&) {
            }
        }
    }
    fast_task::scheduler::shut_down();
}

TEST_F(FileAsyncTest, BorrowedReadOverloadsFutureMakeAsyncSafe) {
    run_task([&] {
        auto f = ff::file_handle::open(tmp_path, ff::open_mode::read_write, ff::on_open_action::always_new);
        ASSERT_TRUE(f.is_open());

        const std::string data = "BorrowedZeroAllocPayload!";
        f.fut_write_at(0, reinterpret_cast<const uint8_t*>(data.data()), static_cast<uint32_t>(data.size()))->get();

        // Borrowed fut_read*
        std::array<uint8_t, 64> buf{};
        uint32_t n = f.fut_read_at(0, std::span<uint8_t>(buf.data(), data.size()))->get();
        EXPECT_EQ(n, static_cast<uint32_t>(data.size()));
        EXPECT_EQ(std::string(reinterpret_cast<const char*>(buf.data()), n), data);

        buf.fill(0);
        n = f.fut_read_fixed_at(0, buf.data(), static_cast<uint32_t>(data.size()))->get();
        EXPECT_EQ(n, static_cast<uint32_t>(data.size()));
        EXPECT_EQ(std::string(reinterpret_cast<const char*>(buf.data()), n), data);

        // Borrowed short read past EOF (non-fixed returns actual bytes)
        buf.fill(0);
        n = f.fut_read_at(0, buf.data(), static_cast<uint32_t>(buf.size()))->get();
        EXPECT_EQ(n, static_cast<uint32_t>(data.size()));

        // Borrowed make_read*
        buf.fill(0);
        auto mop = f.make_read_at(0, std::span<uint8_t>(buf.data(), data.size()));
        uint32_t make_got = 0;
        auto wait_coro = [&]() -> fast_task::task_coro<void> {
            make_got = co_await test_op_u32_aw{mop};
        };
        auto wt = wait_coro();
        fast_task::scheduler::start(wt.get_task());
        wt->await_task();
        EXPECT_EQ(make_got, static_cast<uint32_t>(data.size()));
        EXPECT_EQ(std::string(reinterpret_cast<const char*>(buf.data()), data.size()), data);

        // Borrowed async_read* and async_read*(as_expected, ...)
        bool ok = false;
        auto coro = [&]() -> fast_task::task_coro<void> {
            std::array<uint8_t, 64> local{};
            uint32_t got = co_await f.async_read_at(0, std::span<uint8_t>(local.data(), data.size()));
            if (got != data.size() || std::string(reinterpret_cast<const char*>(local.data()), got) != data)
                co_return;

            local.fill(0);
            auto safe_ok = co_await f.async_read_fixed_at(0, std::span<uint8_t>(local.data(), data.size())).as_expected();
            if (!safe_ok || *safe_ok != data.size())
                co_return;

            // Fixed read past EOF returns eof error via async_read_fixed_at(...).as_expected()
            auto safe_eof = co_await f.async_read_fixed_at(0, local).as_expected();
            if (safe_eof.has_value() || safe_eof.error() != fast_task::io_error::eof)
                co_return;

            ok = true;
        };
        auto c = coro();
        fast_task::scheduler::start(c.get_task());
        c->await_task();
        EXPECT_TRUE(ok);
    });
}

TEST_F(FileAsyncTest, OpaqueFileStateEnterAndLazyAwaiters) {
    run_task([&] {
        auto f = ff::file_handle::open(tmp_path, ff::open_mode::read_write, ff::on_open_action::always_new);
        ASSERT_TRUE(f.is_open());

        const std::string payload = "HelloStrictZeroAlloc!";
        const std::string tail = "_END";
        bool ok = false;

        auto coro = [&]() -> fast_task::task_coro<void> {
            // Unawaited lazy awaiter must be a no-op.
            {
                auto unused = f.async_write_at(0, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(payload.data()), payload.size()));
                (void)unused;
            }
            if (f.size() != 0)
                co_return;

            // Lazy write + append + read + safe read
            co_await f.async_write(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(payload.data()), payload.size()));
            co_await f.async_append(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(tail.data()), tail.size()));

            std::array<uint8_t, 64> rbuf{};
            uint32_t got = co_await f.async_read_at(0, rbuf);
            if (got != payload.size() + tail.size())
                co_return;
            if (std::string(reinterpret_cast<const char*>(rbuf.data()), got) != payload + tail)
                co_return;

            auto se = co_await f.async_read_fixed_at(0, rbuf).as_expected();
            if (se.has_value() || se.error() != fast_task::io_error::eof)
                co_return;

            // Direct enter_write_at / enter_read_at using opaque_file_state
            const std::string patch = "PATCH";
            if (co_await test_enter_write_aw{f, 0, {reinterpret_cast<const uint8_t*>(patch.data()), patch.size()}} != fast_task::io_error::none)
                co_return;

            std::array<uint8_t, 5> pbuf{};
            auto [rerr, rbytes] = co_await test_enter_read_aw{f, 0, pbuf};
            if (rerr != fast_task::io_error::none || rbytes != patch.size())
                co_return;
            if (std::string(reinterpret_cast<const char*>(pbuf.data()), rbytes) != patch)
                co_return;

            ok = true;
        };

        auto c = coro();
        fast_task::scheduler::start(c.get_task());
        c->await_task();
        EXPECT_TRUE(ok);
    });
}

TEST_F(FileAsyncTest, InlineAsyncIofstreamAndAtomicAsyncOfstream) {
    run_task([&] {
        {
            ff::task_fstream out(tmp_path, std::ios::out | std::ios::trunc);
            ASSERT_TRUE(out.is_open());
            out << "InlineBufferLine1\nInlineBufferLine2";
            out.flush();
        }
        {
            ff::task_fstream in(tmp_path, std::ios::in);
            ASSERT_TRUE(in.is_open());
            std::string l1, l2;
            std::getline(in, l1);
            std::getline(in, l2);
            EXPECT_EQ(l1, "InlineBufferLine1");
            EXPECT_EQ(l2, "InlineBufferLine2");
        }
        {
            auto atomic_path = tmp_path;
            atomic_path += ".atomic";
            std::filesystem::remove(atomic_path);
            {
                ff::atomic_task_ofstream aout(atomic_path);
                ASSERT_TRUE(aout.is_open());
                aout << "AtomicContent";
            }
            {
                ff::task_fstream ain(atomic_path, std::ios::in);
                ASSERT_TRUE(ain.is_open());
                std::string content;
                ain >> content;
                EXPECT_EQ(content, "AtomicContent");
            }
            std::filesystem::remove(atomic_path);
        }
    });
}

#if !FT_TEST_HAS_ASAN && !FT_TEST_HAS_TSAN
TEST_F(FileAsyncTest, WarmFileOperationsDoZeroHeapAllocations) {
    run_task([&] {
        auto f = ff::file_handle::open(tmp_path, ff::open_mode::read_write, ff::on_open_action::always_new);
        ASSERT_TRUE(f.is_open());

        std::array<uint8_t, 128> wbuf{};
        std::array<uint8_t, 128> rbuf{};
        wbuf.fill(0x42);

        // Warm up reactor, pools, and file pages.
        f.write_at(0, wbuf.data(), static_cast<uint32_t>(wbuf.size()));
        EXPECT_EQ(f.read_at(0, rbuf.data(), static_cast<uint32_t>(rbuf.size())), wbuf.size());

        // 1. Sync write_at / read_at: zero heap allocations.
        g_file_alloc_count = 0;
        g_count_file_allocs = true;
        f.write_at(0, wbuf.data(), static_cast<uint32_t>(wbuf.size()));
        const uint32_t rn = f.read_at(0, rbuf.data(), static_cast<uint32_t>(rbuf.size()));
        g_count_file_allocs = false;
        EXPECT_EQ(rn, wbuf.size());
        EXPECT_EQ(g_file_alloc_count, 0u);

        // 2. Eager make_write_at / make_read_at (borrowed): zero heap allocations (pooled in medium_256_allocator).
        {
            auto w = f.make_write_at(0, wbuf.data(), static_cast<uint32_t>(wbuf.size()));
            while (!w.is_done())
                fast_task::this_task::yield();
            w.get();
            auto r = f.make_read_at(0, rbuf.data(), static_cast<uint32_t>(rbuf.size()));
            while (!r.is_done())
                fast_task::this_task::yield();
            EXPECT_EQ(r.get(), wbuf.size());
        }
        g_file_alloc_count = 0;
        g_count_file_allocs = true;
        {
            auto w = f.make_write_at(0, wbuf.data(), static_cast<uint32_t>(wbuf.size()));
            while (!w.is_done())
                fast_task::this_task::yield();
            w.get();
            auto r = f.make_read_at(0, rbuf.data(), static_cast<uint32_t>(rbuf.size()));
            while (!r.is_done())
                fast_task::this_task::yield();
            EXPECT_EQ(r.get(), wbuf.size());
        }
        g_count_file_allocs = false;
        EXPECT_EQ(g_file_alloc_count, 0u);

        // 3. Strict zero-alloc async_write_at / async_read_at: zero heap allocations on hot path.
        size_t lazy_allocs = 999;
        auto coro = [&]() -> fast_task::task_coro<void> {
            co_await f.async_write_at(0, std::span<const uint8_t>(wbuf));
            (void)co_await f.async_read_at(0, std::span<uint8_t>(rbuf));

            g_file_alloc_count = 0;
            g_count_file_allocs = true;
            co_await f.async_write_at(0, std::span<const uint8_t>(wbuf));
            const uint32_t got = co_await f.async_read_at(0, std::span<uint8_t>(rbuf));
            g_count_file_allocs = false;
            EXPECT_EQ(got, wbuf.size());
            lazy_allocs = g_file_alloc_count;
        };
        auto c = coro();
        fast_task::scheduler::start(c.get_task());
        c->await_task();
        EXPECT_EQ(lazy_allocs, 0u);
    });
}
#endif

TEST_F(FileAsyncTest, SyncEnterReadWriteReportsBytesAndError) {
    run_task([&] {
        auto f = ff::file_handle::open(tmp_path, ff::open_mode::read_write, ff::on_open_action::always_new);
        ASSERT_TRUE(f.is_open());

        const std::string payload = "Hello, fast_task sync enter fast path!";
        ff::opaque_file_state wst;
        auto write_coro = [&]() -> fast_task::task_coro<void> {
            co_await f.async_write_at(0, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(payload.data()), payload.size()));
            EXPECT_EQ(f.read_at(0, reinterpret_cast<uint8_t*>(const_cast<char*>(payload.data())), 0), 0u);
        };
        auto wc = write_coro();
        fast_task::scheduler::start(wc.get_task());
        wc->await_task();

        // Direct enter_write_at + enter_read_at verifying get_bytes()/get_error()
        struct enter_check_aw {
            ff::file_handle& fh;
            ff::opaque_file_state& st;
            uint64_t off;
            std::span<uint8_t> buf;
            bool fixed;
            uint32_t out = 999;
            bool await_ready() const noexcept { return false; }
            bool await_suspend(std::coroutine_handle<fast_task::task_coro<void>::promise_type> h) {
                return fixed ? !fh.enter_read_fixed_at(h.promise().task_object, st, off, buf, out)
                             : !fh.enter_read_at(h.promise().task_object, st, off, buf, out);
            }
            uint32_t await_resume() const noexcept { return out; }
        };

        std::vector<uint8_t> rbuf(payload.size());
        auto read_coro = [&]() -> fast_task::task_coro<void> {
            // Normal read
            const uint32_t got = co_await enter_check_aw{f, wst, 0, rbuf, false};
            EXPECT_EQ(got, payload.size());
            EXPECT_EQ(wst.get_bytes(), payload.size());
            EXPECT_EQ(wst.get_error(), fast_task::io_error::none);
            EXPECT_EQ(std::string(rbuf.begin(), rbuf.end()), payload);

            // Zero-length read
            const uint32_t z = co_await enter_check_aw{f, wst, 0, std::span<uint8_t>{}, false};
            EXPECT_EQ(z, 0u);
            EXPECT_EQ(wst.get_bytes(), 0u);
            EXPECT_EQ(wst.get_error(), fast_task::io_error::none);

            // Fixed read past EOF must report eof
            const uint32_t eof_got = co_await enter_check_aw{f, wst, payload.size() + 64, rbuf, true};
            EXPECT_EQ(eof_got, 0u);
            EXPECT_EQ(wst.get_bytes(), 0u);
            EXPECT_EQ(wst.get_error(), fast_task::io_error::eof);
        };
        auto rc = read_coro();
        fast_task::scheduler::start(rc.get_task());
        rc->await_task();
    });
}

TEST_F(FileAsyncTest, DeferredMakeReadBatchFlushesCleanly) {
    run_task([&] {
        constexpr size_t kOps = 40;
        constexpr size_t kBlock = 512;
        auto f = ff::file_handle::open(tmp_path, ff::open_mode::read_write, ff::on_open_action::always_new);
        ASSERT_TRUE(f.is_open());

        std::vector<uint8_t> data(kOps * kBlock);
        for (size_t i = 0; i < data.size(); ++i)
            data[i] = static_cast<uint8_t>((i * 31u + 7u) & 0xFFu);
        f.write_at(0, data.data(), static_cast<uint32_t>(data.size()));

        std::vector<std::vector<uint8_t>> bufs(kOps, std::vector<uint8_t>(kBlock));
        std::vector<ff::io_operation<uint32_t>> ops;
        ops.reserve(kOps);
        for (size_t i = 0; i < kOps; ++i)
            ops.push_back(f.make_read_at(i * kBlock, bufs[i].data(), static_cast<uint32_t>(kBlock)));

        // Mix is_done() polling, yield, and cancel on tail ops to verify TLS batch flushing.
        ops.back().cancel();
        for (size_t i = 0; i < kOps; ++i) {
            while (!ops[i].is_done())
                fast_task::this_task::yield();
            if (i + 1 < kOps) {
                EXPECT_EQ(ops[i].get(), kBlock);
                EXPECT_EQ(std::memcmp(bufs[i].data(), data.data() + i * kBlock, kBlock), 0);
            }
        }
    });
}

TEST_F(FileAsyncTest, ConcurrentCloseRacingActiveReadsAndWrites) {
    run_task([&] {
        for (int round = 0; round < 32; ++round) {
            auto f = ff::file_handle::open(tmp_path, ff::open_mode::read_write, ff::on_open_action::always_new);
            ASSERT_TRUE(f.is_open());
            std::vector<uint8_t> init(4096, 0x5A);
            f.write_at(0, init.data(), static_cast<uint32_t>(init.size()));

            std::vector<std::vector<uint8_t>> rbufs(8, std::vector<uint8_t>(512));
            std::vector<uint8_t> wbuf(512, 0xA5);
            std::vector<ff::io_operation<uint32_t>> rops;
            std::vector<ff::io_operation<void>> wops;
            for (int i = 0; i < 8; ++i) {
                rops.push_back(f.make_read_at(static_cast<uint64_t>(i) * 512, rbufs[i].data(), 512));
                wops.push_back(f.make_write_at(static_cast<uint64_t>(i) * 512, wbuf.data(), 512));
            }
            // Close immediately while ops may still be queued/in-flight (exercises close_waiter_bit & drain).
            f.close();
            for (auto& op : rops) {
                while (!op.is_done())
                    fast_task::this_task::yield();
            }
            for (auto& op : wops) {
                while (!op.is_done())
                    fast_task::this_task::yield();
            }
        }
    });
}

TEST_F(FileAsyncTest, CrossWorkerFixedFdCloseAndReuseCoherence) {
    fast_task::scheduler::worker_pool_options opts;
    opts.min_workers = 1;
    opts.max_workers = 1;
    opts.initial_workers = 1;
    opts.fixed_workers = true;
    opts.start_with_worker_per_core = false;

    fast_task::scheduler::worker_pool pool_a(opts);
    fast_task::scheduler::worker_pool pool_b(opts);

    const auto path_a = std::filesystem::current_path() / "ft_fixed_fd_reuse_a.bin";
    const auto path_b = std::filesystem::current_path() / "ft_fixed_fd_reuse_b.bin";
    std::filesystem::remove(path_a);
    std::filesystem::remove(path_b);
    {
        auto fa = ff::file_handle::open(path_a, ff::open_mode::read_write, ff::on_open_action::always_new);
        auto fb = ff::file_handle::open(path_b, ff::open_mode::read_write, ff::on_open_action::always_new);
        std::vector<uint8_t> buf_a(512, 'A');
        std::vector<uint8_t> buf_b(512, 'B');
        fa.write_at(0, buf_a.data(), static_cast<uint32_t>(buf_a.size()));
        fb.write_at(0, buf_b.data(), static_cast<uint32_t>(buf_b.size()));
    }

    for (int round = 0; round < 32; ++round) {
        ff::file_handle fh_a;
        ff::file_handle fh_b;
        std::vector<uint8_t> out(512, 0);

        auto open_and_read_a = fast_task::task::create([&] {
            fh_a = ff::file_handle::open(path_a, ff::open_mode::read, ff::on_open_action::open_exists);
            ASSERT_TRUE(fh_a.is_open());
            auto op = fh_a.make_read_at(0, out.data(), static_cast<uint32_t>(out.size()));
            while (!op.is_done())
                fast_task::this_task::yield();
            ASSERT_EQ(op.get(), 512u);
            EXPECT_EQ(out[0], 'A');
            EXPECT_EQ(out[511], 'A');
        });
        pool_a.post(open_and_read_a);
        open_and_read_a.await_task();

        auto close_a_open_b = fast_task::task::create([&] {
            fh_a.close();
            fh_b = ff::file_handle::open(path_b, ff::open_mode::read, ff::on_open_action::open_exists);
            ASSERT_TRUE(fh_b.is_open());
        });
        pool_b.post(close_a_open_b);
        close_a_open_b.await_task();

        auto read_b_on_a = fast_task::task::create([&] {
            std::fill(out.begin(), out.end(), 0);
            auto op = fh_b.make_read_at(0, out.data(), static_cast<uint32_t>(out.size()));
            while (!op.is_done())
                fast_task::this_task::yield();
            ASSERT_EQ(op.get(), 512u);
            EXPECT_EQ(out[0], 'B') << "stale fixed-file entry observed at round " << round;
            EXPECT_EQ(out[511], 'B') << "stale fixed-file entry observed at round " << round;
            fh_b.close();
        });
        pool_a.post(read_b_on_a);
        read_b_on_a.await_task();
    }

    std::filesystem::remove(path_a);
    std::filesystem::remove(path_b);
}

namespace fast_task::io::testing {
    FT_API void reset_backend() noexcept;
}

TEST_F(FileAsyncTest, IoConfigValidationFallbackAndDisabledMode) {
    namespace sio = fast_task::scheduler::io;
    fast_task::io::testing::reset_backend();
    struct restore_guard {
        ~restore_guard() noexcept {
            fast_task::io::testing::reset_backend();
        }
    } guard;

#if defined(PLATFORM_LINUX)
    EXPECT_EQ(sio::configure(sio::backend::iocp{}), sio::configure_result::invalid_os);

    {
        sio::backend::io_uring bad;
        bad.worker_entries = 100; // not a power of two
        EXPECT_EQ(sio::configure(bad), sio::configure_result::invalid_config);
    }
    {
        sio::backend::io_uring bad;
        bad.fixed_file_slots = 40000; // > 32768
        EXPECT_EQ(sio::configure(bad), sio::configure_result::invalid_config);
    }
    {
        sio::backend::io_uring bad;
        bad.submit_batch_size = 0;
        EXPECT_EQ(sio::configure(bad), sio::configure_result::invalid_config);
    }
    {
        sio::backend::epoll bad;
        bad.fast_fd_table_limit = 8; // < 64
        EXPECT_EQ(sio::configure(bad), sio::configure_result::invalid_config);
    }
    {
        sio::backend::epoll bad;
        bad.polling = sio::polling_mode::dedicated_threads;
        bad.poller_threads = 2; // epoll supports 1 dedicated poller
        EXPECT_EQ(sio::configure(bad), sio::configure_result::invalid_config);
    }
#elif defined(PLATFORM_APPLE) || defined(PLATFORM_FREEBSD)
    EXPECT_EQ(sio::configure(sio::backend::iocp{}), sio::configure_result::invalid_os);
    EXPECT_EQ(sio::configure(sio::backend::io_uring{}), sio::configure_result::invalid_os);
    EXPECT_EQ(sio::configure(sio::backend::epoll{}), sio::configure_result::invalid_os);
    {
        sio::backend::kqueue bad;
        bad.fast_fd_table_limit = 8; // < 64
        EXPECT_EQ(sio::configure(bad), sio::configure_result::invalid_config);
    }
    {
        sio::backend::kqueue bad;
        bad.polling = sio::polling_mode::dedicated_threads;
        bad.poller_threads = 2; // kqueue supports 1 dedicated poller
        EXPECT_EQ(sio::configure(bad), sio::configure_result::invalid_config);
    }
#else
    EXPECT_EQ(sio::configure(sio::backend::io_uring{}), sio::configure_result::invalid_os);
    EXPECT_EQ(sio::configure(sio::backend::epoll{}), sio::configure_result::invalid_os);
    {
        sio::backend::iocp bad;
        bad.dequeue_batch_size = 0;
        EXPECT_EQ(sio::configure(bad), sio::configure_result::invalid_config);
    }
    {
        sio::backend::iocp bad;
        bad.polling = sio::polling_mode::dedicated_threads;
        bad.poller_threads = 0;
        EXPECT_EQ(sio::configure(bad), sio::configure_result::invalid_config);
    }
#endif

    // Explicit disabled mode rejects reactor I/O immediately with ENOSYS.
    ASSERT_EQ(sio::configure(sio::backend::disabled{}), sio::configure_result::ok);
    EXPECT_EQ(sio::current_backend(), sio::active_backend::disabled);
    {
        auto f = ff::file_handle::open(tmp_path, ff::open_mode::read_write, ff::on_open_action::always_new);
        ASSERT_TRUE(f.is_open());
        const uint8_t payload[] = {'D', 'I', 'S'};
        bool threw_enosys = false;
        try {
            auto op = f.make_write_at(0, payload, 3);
            op.get();
        } catch (const fast_task::io_exception& e) {
            threw_enosys = (e.error() == fast_task::io_error::not_supported);
        }
        EXPECT_TRUE(threw_enosys);
    }

#if defined(PLATFORM_LINUX)
    // Configuring a second time after disabled() initialization must return already_in_use.
    EXPECT_EQ(sio::configure(sio::backend::epoll{}), sio::configure_result::already_in_use);

    // Re-enable (via test reset) with epoll + dedicated poller + inline_on_worker file I/O.
    fast_task::io::testing::reset_backend();
    {
        sio::backend::epoll cfg;
        cfg.polling = sio::polling_mode::dedicated_threads;
        cfg.poller_threads = 1;
        cfg.file_mode = sio::backend::epoll_file_mode::inline_on_worker;
        ASSERT_EQ(sio::configure(cfg), sio::configure_result::ok);
        EXPECT_EQ(sio::current_backend(), sio::active_backend::epoll);
        run_task([&] {
            auto f = ff::file_handle::open(tmp_path, ff::open_mode::read_write, ff::on_open_action::always_new);
            ASSERT_TRUE(f.is_open());
            const std::string msg = "epoll_inline_dedicated";
            auto wop = f.make_write_at(0, reinterpret_cast<const uint8_t*>(msg.data()), static_cast<uint32_t>(msg.size()));
            while (!wop.is_done())
                fast_task::this_task::yield();
            wop.get();
            std::vector<uint8_t> out(msg.size(), 0);
            auto rop = f.make_read_at(0, out.data(), static_cast<uint32_t>(out.size()));
            while (!rop.is_done())
                fast_task::this_task::yield();
            ASSERT_EQ(rop.get(), msg.size());
            EXPECT_EQ(std::string(out.begin(), out.end()), msg);
        });
    }

    // Switch to epoll + workers + dedicated file pool.
    fast_task::io::testing::reset_backend();
    {
        sio::backend::epoll cfg;
        cfg.polling = sio::polling_mode::workers;
        cfg.file_mode = sio::backend::epoll_file_mode::dedicated_pool;
        cfg.file_pool_threads = 2;
        ASSERT_EQ(sio::configure(cfg), sio::configure_result::ok);
        run_task([&] {
            auto f = ff::file_handle::open(tmp_path, ff::open_mode::read_write, ff::on_open_action::always_new);
            ASSERT_TRUE(f.is_open());
            const std::string msg = "epoll_pool_workers";
            auto wop = f.make_write_at(0, reinterpret_cast<const uint8_t*>(msg.data()), static_cast<uint32_t>(msg.size()));
            while (!wop.is_done())
                fast_task::this_task::yield();
            wop.get();
            std::vector<uint8_t> out(msg.size(), 0);
            auto rop = f.make_read_at(0, out.data(), static_cast<uint32_t>(out.size()));
            while (!rop.is_done())
                fast_task::this_task::yield();
            ASSERT_EQ(rop.get(), msg.size());
            EXPECT_EQ(std::string(out.begin(), out.end()), msg);
        });
    }

    // Try io_uring shared_only + dedicated_threads; if unsupported (e.g. sandbox), lazy fallback must still work.
    fast_task::io::testing::reset_backend();
    {
        sio::backend::io_uring cfg;
        cfg.mode = sio::backend::uring_mode::shared_only;
        cfg.polling = sio::polling_mode::dedicated_threads;
        const auto rc = sio::configure(cfg);
        EXPECT_TRUE(rc == sio::configure_result::ok || rc == sio::configure_result::unsupported_backend);
        run_task([&] {
            auto f = ff::file_handle::open(tmp_path, ff::open_mode::read_write, ff::on_open_action::always_new);
            ASSERT_TRUE(f.is_open());
            const std::string msg = "uring_shared_dedicated";
            auto wop = f.make_write_at(0, reinterpret_cast<const uint8_t*>(msg.data()), static_cast<uint32_t>(msg.size()));
            while (!wop.is_done())
                fast_task::this_task::yield();
            wop.get();
            std::vector<uint8_t> out(msg.size(), 0);
            auto rop = f.make_read_at(0, out.data(), static_cast<uint32_t>(out.size()));
            while (!rop.is_done())
                fast_task::this_task::yield();
            ASSERT_EQ(rop.get(), msg.size());
            EXPECT_EQ(std::string(out.begin(), out.end()), msg);
        });
    }
#elif defined(PLATFORM_APPLE) || defined(PLATFORM_FREEBSD)
    // Configuring a second time after disabled() initialization must return already_in_use.
    EXPECT_EQ(sio::configure(sio::backend::kqueue{}), sio::configure_result::already_in_use);

    fast_task::io::testing::reset_backend();
    {
        sio::backend::kqueue cfg;
        cfg.polling = sio::polling_mode::dedicated_threads;
        cfg.poller_threads = 1;
        ASSERT_EQ(sio::configure(cfg), sio::configure_result::ok);
        EXPECT_EQ(sio::current_backend(), sio::active_backend::kqueue);
        run_task([&] {
            auto f = ff::file_handle::open(tmp_path, ff::open_mode::read_write, ff::on_open_action::always_new);
            ASSERT_TRUE(f.is_open());
            const std::string msg = "kqueue_dedicated";
            auto wop = f.make_write_at(0, reinterpret_cast<const uint8_t*>(msg.data()), static_cast<uint32_t>(msg.size()));
            while (!wop.is_done())
                fast_task::this_task::yield();
            wop.get();
            std::vector<uint8_t> out(msg.size(), 0);
            auto rop = f.make_read_at(0, out.data(), static_cast<uint32_t>(out.size()));
            while (!rop.is_done())
                fast_task::this_task::yield();
            ASSERT_EQ(rop.get(), msg.size());
            EXPECT_EQ(std::string(out.begin(), out.end()), msg);
        });
    }
#endif
}

TEST_F(FileAsyncTest, ConfigureRacingLazyInitNoDeadlock) {
    namespace sio = fast_task::scheduler::io;
    namespace ff = fast_task::file;
    fast_task::io::testing::reset_backend();
    struct restore_guard {
        ~restore_guard() { fast_task::io::testing::reset_backend(); }
    } restore;

    {
        auto f = ff::file_handle::open(tmp_path, ff::open_mode::write, ff::on_open_action::always_new);
        ASSERT_TRUE(f.is_open());
        const std::vector<uint8_t> seed(4096, 0x42);
        f.write(seed.data(), static_cast<uint32_t>(seed.size()));
    }

    // A-01: Concurrent configure() vs lazy backend creation / first I/O must never deadlock.
    std::atomic<bool> stop{false};
    std::thread cfg_thread([&] {
        for (int i = 0; i < 64 && !stop.load(std::memory_order_relaxed); ++i) {
#if defined(PLATFORM_LINUX)
            if ((i & 1) == 0)
                (void)sio::configure(sio::backend::epoll{});
            else
                (void)sio::configure(sio::backend::automatic{});
#elif defined(PLATFORM_APPLE) || defined(PLATFORM_FREEBSD)
            if ((i & 1) == 0)
                (void)sio::configure(sio::backend::kqueue{});
            else
                (void)sio::configure(sio::backend::automatic{});
#else
            if ((i & 1) == 0)
                (void)sio::configure(sio::backend::iocp{});
            else
                (void)sio::configure(sio::backend::automatic{});
#endif
            std::this_thread::yield();
        }
    });

    run_task([&] {
        auto f = ff::file_handle::open(tmp_path, ff::open_mode::read, ff::on_open_action::open_exists);
        ASSERT_TRUE(f.is_open());
        std::vector<uint8_t> buf(4096, 0);
        for (int i = 0; i < 64; ++i) {
            auto op = f.make_read_at(0, buf.data(), static_cast<uint32_t>(buf.size()));
            while (!op.is_done())
                fast_task::this_task::yield();
            EXPECT_EQ(op.get(), 4096u);
        }
    });

    stop.store(true, std::memory_order_relaxed);
    cfg_thread.join();
}

TEST_F(FileAsyncTest, ShardedFileHandleConcurrentReadsAndClose) {
    namespace ff = fast_task::file;
    {
        auto f = ff::file_handle::open(tmp_path, ff::open_mode::write, ff::on_open_action::always_new);
        ASSERT_TRUE(f.is_open());
        std::vector<uint8_t> seed(64 * 4096, 0x5A);
        f.write(seed.data(), static_cast<uint32_t>(seed.size()));
    }

    auto f = ff::file_handle::open(tmp_path, ff::open_mode::read, ff::on_open_action::open_exists);
    ASSERT_TRUE(f.is_open());
    constexpr int kWorkers = 16;
    constexpr int kBatches = 8;
    constexpr int kBatchSize = 16;
    std::atomic<uint64_t> bytes_read{0};
    std::vector<fast_task::task> tasks;
    tasks.reserve(kWorkers);
    for (int w = 0; w < kWorkers; ++w) {
        tasks.push_back(fast_task::task::create([&, w] {
            std::vector<std::vector<uint8_t>> bufs(kBatchSize, std::vector<uint8_t>(4096));
            std::vector<ff::io_operation<uint32_t>> ops;
            ops.reserve(kBatchSize);
            uint64_t local = 0;
            for (int b = 0; b < kBatches; ++b) {
                ops.clear();
                for (int k = 0; k < kBatchSize; ++k) {
                    const uint64_t off = static_cast<uint64_t>((w * 7 + b * kBatchSize + k) % 64) * 4096u;
                    ops.push_back(f.make_read_at(off, bufs[k].data(), 4096u));
                }
                for (auto& op : ops) {
                    while (!op.is_done())
                        fast_task::this_task::yield();
                    local += op.get();
                }
            }
            bytes_read.fetch_add(local, std::memory_order_relaxed);
        }));
        fast_task::scheduler::start(tasks.back());
    }
    fast_task::task::await_multiple(tasks, false);
    f.close();
    EXPECT_EQ(bytes_read.load(std::memory_order_relaxed), static_cast<uint64_t>(kWorkers) * kBatches * kBatchSize * 4096u);
}

#if defined(PLATFORM_LINUX) || defined(PLATFORM_APPLE) || defined(PLATFORM_FREEBSD)
TEST_F(FileAsyncTest, ConfigurePendingTlsBatchReturnsAlreadyInUse) {
    namespace sio = fast_task::scheduler::io;
    namespace ff = fast_task::file;
    fast_task::io::testing::reset_backend();
    struct restore_guard {
        ~restore_guard() { fast_task::io::testing::reset_backend(); }
    } restore;

#if defined(PLATFORM_LINUX)
    sio::backend::epoll ecfg;
    ecfg.file_mode = sio::backend::epoll_file_mode::dedicated_pool;
    ecfg.file_pool_threads = 2;
    ASSERT_EQ(sio::configure(ecfg), sio::configure_result::ok);
#else
    sio::backend::kqueue kcfg;
    ASSERT_EQ(sio::configure(kcfg), sio::configure_result::ok);
#endif

    run_task([&] {
        auto f = ff::file_handle::open(tmp_path, ff::open_mode::read_write, ff::on_open_action::always_new);
        ASSERT_TRUE(f.is_open());
        const uint8_t payload[] = {'A', '1', '0', '!'};
        // Queue 1 op without flushing tl_io_batch (below batch cap of 32).
        auto wop = f.make_write_at(0, payload, 4);
        // Calling configure() from another thread while a TLS batch is buffered must report already_in_use.
        std::atomic<sio::configure_result> cfg_rc{sio::configure_result::ok};
        std::thread t([&] { cfg_rc.store(sio::configure(sio::backend::disabled{}), std::memory_order_release); });
        t.join();
        EXPECT_EQ(cfg_rc.load(std::memory_order_acquire), sio::configure_result::already_in_use);
        while (!wop.is_done())
            fast_task::this_task::yield();
        wop.get();
    });
}
#endif

TEST_F(FileAsyncTest, CoAwaitIoOperationAndModifiers) {
    using namespace std::chrono_literals;
    run_task([&] {
        auto f = ff::file_handle::open(tmp_path, ff::open_mode::read_write, ff::on_open_action::always_new);
        ASSERT_TRUE(f.is_open());

        bool ok = false;
        auto coro = [&]() -> fast_task::task_coro<void> {
            const std::string msg = "DIRECT_IO_OP_AWAIT";
            auto wop = f.make_write_at(0, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(msg.data()), msg.size()));
            co_await wop;

            std::array<uint8_t, 32> buf{};
            auto rop = f.make_read_at(0, buf.data(), static_cast<uint32_t>(msg.size()));
            auto got = co_await rop.with_timeout(500ms);
            if (!got.has_value() || *got != msg.size())
                co_return;
            if (std::string(reinterpret_cast<const char*>(buf.data()), *got) != msg)
                co_return;

            auto vec_op = f.make_read_at(0, static_cast<uint32_t>(msg.size()));
            auto vgot = co_await vec_op.as_expected();
            if (!vgot.has_value() || std::string(vgot->begin(), vgot->end()) != msg)
                co_return;

            // Lazy async + .with_timeout(...).as_expected() past EOF yields expected<optional, io_errors> with error(eof)
            auto eof_res = co_await f.async_read_fixed_at(0, buf).with_timeout(500ms).as_expected();
            if (eof_res.has_value() || eof_res.error() != fast_task::io_error::eof)
                co_return;

            // Already-expired deadline triggers early timeout without throwing (nullopt)
            auto expired = co_await f.async_read_at(0, 4).with_deadline(fast_task::clock::now() - 1ms);
            if (expired.has_value())
                co_return;

            ok = true;
        };
        auto c = coro();
        fast_task::scheduler::start(c.get_task());
        c->await_task();
        EXPECT_TRUE(ok);
    });
}
