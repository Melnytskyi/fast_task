// Copyright Danyil Melnytskyi 2025-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <fast_task/file.hpp>
#include <helpers.hpp>

#include <filesystem>
#include <string>

namespace ff = fast_task::file;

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

        // Explicit co_await cancel() and destructor cancel on in-flight file operations
        auto cancel_coro = [&]() -> fast_task::task_coro<void> {
            {
                auto h = f.async_read_at(0, static_cast<uint32_t>(SLICE_SIZE));
                co_await h.cancel();
            }
            {
                auto h2 = f.async_read_at(SLICE_SIZE, static_cast<uint32_t>(SLICE_SIZE));
                // Destroy h2 without awaiting -> ~io_handle() triggers op.cancel()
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
