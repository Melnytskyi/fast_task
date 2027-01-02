// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <fast_task.hpp>
#include <helpers.hpp>

#include "e2e_helpers.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <deque>
#include <filesystem>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {
    using namespace std::chrono_literals;
    namespace ff = fast_task::file;
    namespace fn = fast_task::net;

    using fast_task::e2e::eventually;
    using fast_task::e2e::make_base_opts;
    using fast_task::e2e::wait_idle_for;
    using fast_task::e2e::wait_workers;
    using fast_task::scheduler::idle_policy;
    using fast_task::scheduler::queue_policy;
    using fast_task::scheduler::worker_context;
    using fast_task::scheduler::worker_context_options;
    using fast_task::scheduler::worker_pool;
    using fast_task::scheduler::worker_pool_options;

    std::atomic<uint64_t> g_temp_seq{0};

    struct temp_file_guard {
        std::filesystem::path path;

        explicit temp_file_guard(const std::string& suffix = "bin") {
            const auto* info = ::testing::UnitTest::GetInstance()->current_test_info();
            const std::string suite = info ? info->test_suite_name() : "io";
            const std::string name = info ? info->name() : "test";
            const uint64_t seq = g_temp_seq.fetch_add(1, std::memory_order_relaxed);
            path = std::filesystem::temp_directory_path() /
                   ("ft_e2e_io_" + suite + "_" + name + "_" + std::to_string(seq) + "." + suffix);
            cleanup();
        }

        ~temp_file_guard() {
            cleanup();
        }

        void cleanup() const noexcept {
            std::error_code ec;
            std::filesystem::remove(path, ec);
            std::filesystem::remove(std::filesystem::path(path.string() + ".atomic.tmp"), ec);
        }

        temp_file_guard(const temp_file_guard&) = delete;
        temp_file_guard& operator=(const temp_file_guard&) = delete;
    };

    struct global_cleanup_guard {
        ~global_cleanup_guard() {
            fast_task::e2e::shutdown_and_reset_global();
        }
    };

    struct net_cleanup_guard {
        net_cleanup_guard() {
            fn::init_networking();
        }

        ~net_cleanup_guard() {
            fn::deinit_networking();
        }
    };

    worker_pool_options make_io_pool_opts(
        uint16_t workers,
        bool fixed,
        bool enable_counters,
        bool allow_driver_polling,
        idle_policy idle = idle_policy::wait
    ) {
        auto opts = make_base_opts(
            fixed ? workers : (workers == 0 ? 0 : 1),
            fixed ? workers : std::max<uint16_t>(workers, 4)
        );
        opts.start_with_worker_per_core = false;
        opts.initial_workers = workers;
        opts.fixed_workers = fixed;
        opts.enable_counters = enable_counters;
        opts.allow_driver_polling = allow_driver_polling;
        opts.idle = idle;
        return opts;
    }

    template <class Fn>
    void run_on_pool(worker_pool& pool, Fn&& fn) {
        std::exception_ptr ex;
        auto t = fast_task::task::create([&]() {
            try {
                std::forward<Fn>(fn)();
            } catch (...) {
                fast_task::rethrow_if_unwind();
                ex = std::current_exception();
            }
        });
        pool.post(t);
        t.await_task();
        if (ex)
            std::rethrow_exception(ex);
    }

    template <class T>
    T run_coro_on_pool(worker_pool& pool, fast_task::task_coro<T>& coro) {
        pool.post(coro);
        return coro.sync_get();
    }

    std::span<const uint8_t> as_bytes(const std::string& s) {
        return std::span<const uint8_t>{reinterpret_cast<const uint8_t*>(s.data()), s.size()};
    }

    fast_task::task_coro<void> slice_rw_coro(
        std::filesystem::path path,
        int slice_idx,
        uint32_t slice_size,
        std::atomic<int>& file_ok
    ) {
        auto fh = ff::file_handle::open(path, ff::open_mode::read_write, ff::on_open_action::open_exists);
        if (!fh.is_open())
            co_return;
        std::vector<uint8_t> wbuf(slice_size, static_cast<uint8_t>(slice_idx + 1));
        co_await fh.async_write_at(static_cast<uint64_t>(slice_idx) * slice_size, wbuf.data(), slice_size);
        auto rbuf = co_await fh.async_read_at(static_cast<uint64_t>(slice_idx) * slice_size, slice_size);
        fh.close();
        if (rbuf == wbuf)
            file_ok.fetch_add(1, std::memory_order_relaxed);
    }

    fast_task::task_coro<void> tcp_echo_handler_coro(fn::tcp_socket sk) {
        std::array<uint8_t, 64> buf{};
        while (true) {
            int32_t n = co_await sk.async_recv(std::span<uint8_t>(buf));
            if (n <= 0)
                break;
            int32_t off = 0;
            while (off < n) {
                int32_t sn = co_await sk.async_send(
                    std::span<const uint8_t>{buf.data() + off, static_cast<size_t>(n - off)}
                );
                if (sn <= 0)
                    break;
                off += sn;
            }
        }
        co_await sk.async_close();
    }

    fast_task::task_coro<bool> tcp_echo_client_coro(uint16_t port, int client_id, int msgs) {
        auto sk = co_await fn::tcp_socket::async_connect(fn::address("127.0.0.1", port)).as_expected();
        if (!sk.has_value())
            co_return false;
        for (int m = 0; m < msgs; ++m) {
            const std::string msg = "m" + std::to_string(client_id) + "_" + std::to_string(m);
            int32_t sent = 0;
            while (sent < static_cast<int32_t>(msg.size())) {
                int32_t n = co_await sk->async_send(
                    std::span<const uint8_t>{
                        reinterpret_cast<const uint8_t*>(msg.data() + sent),
                        msg.size() - static_cast<size_t>(sent)
                    }
                );
                if (n <= 0)
                    co_return false;
                sent += n;
            }
            std::string rep(msg.size(), '\0');
            int32_t got = 0;
            while (got < static_cast<int32_t>(msg.size())) {
                int32_t n = co_await sk->async_recv(
                    std::span<uint8_t>{
                        reinterpret_cast<uint8_t*>(rep.data() + got),
                        rep.size() - static_cast<size_t>(got)
                    }
                );
                if (n <= 0)
                    co_return false;
                got += n;
            }
            if (rep != msg)
                co_return false;
        }
        co_await sk->async_close();
        co_return true;
    }

    fast_task::task_coro<void> stw_file_worker_coro(
        std::filesystem::path path,
        int idx,
        std::atomic<int>& file_done
    ) {
        auto fh = ff::file_handle::open(path, ff::open_mode::read_write, ff::on_open_action::always_new);
        if (!fh.is_open())
            co_return;
        std::vector<uint8_t> data(2048, static_cast<uint8_t>(0x30 + idx));
        co_await fh.async_write(data.data(), static_cast<uint32_t>(data.size()));
        auto back = co_await fh.async_read_at(0, static_cast<uint32_t>(data.size()));
        fh.close();
        if (back == data)
            file_done.fetch_add(1, std::memory_order_relaxed);
    }

    fast_task::task_coro<bool> stw_tcp_pair_client_coro(uint16_t port, int idx) {
        auto sk = co_await fn::tcp_socket::async_connect(fn::address("127.0.0.1", port)).as_expected();
        if (!sk.has_value())
            co_return false;
        const std::string msg = "PAIR_" + std::to_string(idx);
        co_await sk->async_send(as_bytes(msg));
        std::array<uint8_t, 16> rep{};
        int32_t n = co_await sk->async_recv(std::span<uint8_t>(rep));
        co_await sk->async_close();
        co_return (n == static_cast<int32_t>(msg.size())) &&
                 (std::string(reinterpret_cast<char*>(rep.data()), static_cast<size_t>(n)) == msg);
    }

    fast_task::task_coro<bool> s7_handle_conn_coro(
        fn::tcp_socket conn,
        int idx,
        size_t payload_size,
        std::filesystem::path out_path,
        uint16_t udp_port,
        worker_pool& compute_pool,
        worker_pool& net_pool
    ) {
        std::vector<uint8_t> buf(payload_size);
        size_t got = 0;
        while (got < payload_size) {
            int32_t n = co_await conn.async_recv(
                std::span<uint8_t>{buf.data() + got, payload_size - got}
            );
            if (n <= 0)
                co_return false;
            got += static_cast<size_t>(n);
        }

        fast_task::deadline_timer dt(1ms);
        if (co_await dt.async_wait() != fast_task::deadline_timer::status::timed_out)
            co_return false;

        co_await fast_task::this_task::async_switch_to(compute_pool);
        uint32_t checksum = 0;
        for (auto& b : buf) {
            b ^= 0x5Au;
            checksum += b;
        }

        co_await fast_task::this_task::async_switch_to(net_pool);
        auto fh = ff::file_handle::open(
            out_path,
            ff::open_mode::read_write,
            ff::on_open_action::always_new
        );
        if (!fh.is_open())
            co_return false;
        co_await fh.async_write_at(0, buf.data(), static_cast<uint32_t>(buf.size()));
        fh.close();

        const std::string ack = "ACK:" + std::to_string(idx);
        int32_t ack_sent = 0;
        while (ack_sent < static_cast<int32_t>(ack.size())) {
            int32_t n = co_await conn.async_send(
                std::span<const uint8_t>{
                    reinterpret_cast<const uint8_t*>(ack.data() + ack_sent),
                    ack.size() - static_cast<size_t>(ack_sent)
                }
            );
            if (n <= 0)
                co_return false;
            ack_sent += n;
        }
        co_await conn.async_close();

        auto hb_tx = fn::udp_socket::bind(fast_task::as_expected, fn::address("127.0.0.1", 0));
        if (!hb_tx.has_value())
            co_return false;
        const std::string hb = "HB:" + std::to_string(idx) + ":" + std::to_string(checksum);
        co_await hb_tx->async_send(as_bytes(hb), fn::address("127.0.0.1", udp_port));
        co_await hb_tx->async_close();
        co_return true;
    }

    fast_task::task_coro<bool> s7_client_coro(uint16_t tcp_port, std::vector<uint8_t> raw) {
        auto sk = co_await fn::tcp_socket::async_connect(fn::address("127.0.0.1", tcp_port)).as_expected();
        if (!sk.has_value())
            co_return false;

        size_t sent = 0;
        while (sent < raw.size()) {
            int32_t n = co_await sk->async_send(
                std::span<const uint8_t>{raw.data() + sent, raw.size() - sent}
            );
            if (n <= 0)
                co_return false;
            sent += static_cast<size_t>(n);
        }

        std::array<uint8_t, 16> ack_buf{};
        int32_t n = co_await sk->async_recv(std::span<uint8_t>(ack_buf));
        co_await sk->async_close();
        if (n <= 0)
            co_return false;
        const std::string got(reinterpret_cast<char*>(ack_buf.data()), static_cast<size_t>(n));
        co_return got.rfind("ACK:", 0) == 0;
    }
} // namespace

// ===========================================================================
// Tier 1: Feature Coverage (`IOFallbackT1` — 6 tests)
// ===========================================================================

TEST(IOFallbackT1, FileSyncAndAsyncRoundTrip) {
    ASSERT_EQ(worker_pool::global().stats().active_workers, 0u);
    temp_file_guard guard("dat");

    auto pool = worker_pool::create(make_io_pool_opts(2, true, false, true));
    ASSERT_TRUE(wait_workers(pool, 2));

    run_on_pool(pool, [&] {
        auto fh = ff::file_handle::open(guard.path, ff::open_mode::read_write, ff::on_open_action::always_new);
        ASSERT_TRUE(fh.is_open());

        const std::string initial = "ABCD____";
        fh.write(as_bytes(initial));
        EXPECT_TRUE(fh.flush());
        EXPECT_EQ(fh.size(), static_cast<int64_t>(initial.size()));
        EXPECT_TRUE(fh.seek_pos(0, ff::pointer_offset::begin, ff::pointer::read));
        EXPECT_EQ(fh.tell_pos(ff::pointer::read), 0);

        std::vector<uint8_t> sync_buf(initial.size(), 0);
        EXPECT_EQ(fh.read(std::span<uint8_t>(sync_buf)), initial.size());
        EXPECT_EQ(std::string(sync_buf.begin(), sync_buf.end()), initial);

        const std::string patch = "WXYZ";
        fh.write_at(4, as_bytes(patch));
        std::array<uint8_t, 8> patched{};
        EXPECT_EQ(fh.read_at(0, std::span<uint8_t>(patched)), 8u);
        EXPECT_EQ(std::string(patched.begin(), patched.end()), "ABCDWXYZ");
        fh.close();
    });

    auto make_async = [&]() -> fast_task::task_coro<bool> {
        auto fh = ff::file_handle::open(guard.path, ff::open_mode::read_write, ff::on_open_action::always_new);
        if (!fh.is_open())
            co_return false;

        const std::string base = "0123456789ABCDEF";
        co_await fh.async_write(reinterpret_cast<const uint8_t*>(base.data()), static_cast<uint32_t>(base.size()));
        if (!fh.seek_pos(0, ff::pointer_offset::begin))
            co_return false;

        auto rd = co_await fh.async_read(static_cast<uint32_t>(base.size()));
        if (std::string(rd.begin(), rd.end()) != base)
            co_return false;

        const std::string rep = "PATCH";
        co_await fh.async_write_at(5, reinterpret_cast<const uint8_t*>(rep.data()), static_cast<uint32_t>(rep.size()));
        auto rd_at = co_await fh.async_read_at(5, static_cast<uint32_t>(rep.size()));
        if (std::string(rd_at.begin(), rd_at.end()) != rep)
            co_return false;

        auto safe = co_await fh.async_read_at(0, static_cast<uint32_t>(base.size())).as_expected();
        if (!safe.has_value())
            co_return false;
        const std::string full(safe->begin(), safe->end());
        fh.close();
        co_return full == "01234PATCHABCDEF";
    };

    auto async_coro = make_async();
    EXPECT_TRUE(run_coro_on_pool(pool, async_coro));
    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_EQ(worker_pool::global().stats().active_workers, 0u);
}

TEST(IOFallbackT1, FileFutWriteAndFutAppendOnReadWrite) {
    fast_task::scheduler::shut_down();
    global_cleanup_guard g_guard;
    temp_file_guard guard("fut");

    {
        auto opts = make_io_pool_opts(2, true, false, true);
        opts.allow_driver_polling = true;
        worker_pool::configure_global(opts);
    }

    run_task([&] {
        {
            auto fh = ff::file_handle::open(guard.path, ff::open_mode::read_write, ff::on_open_action::always_new);
            ASSERT_TRUE(fh.is_open());

            const std::string first = "HEAD_";
            const std::string second = "APPEND";
            fh.fut_write(reinterpret_cast<const uint8_t*>(first.data()), static_cast<uint32_t>(first.size()))->get();
            fh.fut_append(reinterpret_cast<const uint8_t*>(second.data()), static_cast<uint32_t>(second.size()))->get();

            EXPECT_EQ(fh.size(), 11);
            auto rd = fh.fut_read_at(0, 11)->get();
            EXPECT_EQ(std::string(rd.begin(), rd.end()), "HEAD_APPEND");
            fh.close();
        }

        {
            auto fh = ff::file_handle::open(guard.path, ff::open_mode::read_write, ff::on_open_action::open_exists);
            ASSERT_TRUE(fh.is_open());

            const std::string tail = "_END";
            fh.fut_append(reinterpret_cast<const uint8_t*>(tail.data()), static_cast<uint32_t>(tail.size()))->get();
            auto rd = fh.fut_read_fixed_at(0, 15)->get();
            EXPECT_EQ(std::string(rd.begin(), rd.end()), "HEAD_APPEND_END");
            fh.close();
        }

        {
            auto fh = ff::file_handle::open(guard.path, ff::open_mode::read_write, ff::on_open_action::open_exists);
            ASSERT_TRUE(fh.is_open());

            constexpr int kConcurrent = 8;
            constexpr size_t kChunkLen = 4;
            std::vector<fast_task::future_ptr<void>> futs;
            futs.reserve(kConcurrent);
            std::vector<std::string> chunks;
            chunks.reserve(kConcurrent);
            for (int i = 0; i < kConcurrent; ++i) {
                chunks.push_back("C" + std::to_string(i) + "__");
                futs.push_back(fh.fut_append(
                    reinterpret_cast<const uint8_t*>(chunks.back().data()),
                    static_cast<uint32_t>(kChunkLen)
                ));
            }
            for (auto& f : futs)
                f->get();

            EXPECT_EQ(fh.size(), static_cast<int64_t>(15 + kConcurrent * kChunkLen));
            fh.close();
        }
    });
}

TEST(IOFallbackT1, TcpLoopbackAsyncConnectAcceptVectoredAndShutdown) {
    ASSERT_EQ(worker_pool::global().stats().active_workers, 0u);
    auto pool = worker_pool::create(make_io_pool_opts(2, true, false, true));
    ASSERT_TRUE(wait_workers(pool, 2));

    auto listener = fn::tcp_listener::bind(fast_task::as_expected, fn::address("127.0.0.1", 0));
    ASSERT_TRUE(listener.has_value());
    const uint16_t port = listener->local_address().port();
    ASSERT_GT(port, 0u);

    auto make_server = [&]() -> fast_task::task_coro<bool> {
        auto conn = co_await listener->async_accept().as_expected();
        if (!conn.has_value() || !conn->remote_address().is_loopback())
            co_return false;

        std::array<uint8_t, 2> r1{};
        std::array<uint8_t, 4> r2{};
        std::array<std::span<uint8_t>, 2> rbufs{std::span<uint8_t>(r1), std::span<uint8_t>(r2)};
        int32_t got = 0;
        while (got < 6) {
            int32_t n = co_await conn->async_recvv(std::span(rbufs));
            if (n <= 0)
                co_return false;
            got += n;
        }
        const std::string received =
            std::string(r1.begin(), r1.end()) + std::string(r2.begin(), r2.end());
        if (received != "ABCDEF")
            co_return false;

        const std::string reply = "REPLY!";
        auto sres = co_await conn->async_send(as_bytes(reply)).as_expected();
        if (!sres.has_value() || *sres != static_cast<int32_t>(reply.size()))
            co_return false;

        std::array<uint8_t, 16> eof_buf{};
        auto eof_res = co_await conn->async_recv(std::span<uint8_t>(eof_buf)).as_expected();
        co_await conn->async_close();
        co_return eof_res.has_value() && *eof_res == 0;
    };

    auto make_client = [&]() -> fast_task::task_coro<bool> {
        auto sock = co_await fn::tcp_socket::async_connect(fn::address("127.0.0.1", port)).as_expected();
        if (!sock.has_value())
            co_return false;

        const uint8_t a[] = {'A', 'B'};
        const uint8_t b[] = {'C', 'D', 'E', 'F'};
        std::array<std::span<const uint8_t>, 2> sbufs{
            std::span<const uint8_t>(a, 2),
            std::span<const uint8_t>(b, 4)
        };
        if (co_await sock->async_sendv(std::span(sbufs)) != 6)
            co_return false;

        co_await sock->async_shutdown(fn::shutdown_mode::write);

        std::array<uint8_t, 6> reply{};
        size_t off = 0;
        while (off < reply.size()) {
            auto rres = co_await sock->async_recv(
                std::span<uint8_t>{reply.data() + off, reply.size() - off}
            ).as_expected();
            if (!rres.has_value() || *rres <= 0)
                co_return false;
            off += static_cast<size_t>(*rres);
        }

        co_await sock->async_close();
        co_return std::string(reply.begin(), reply.end()) == "REPLY!";
    };

    auto server_coro = make_server();
    auto client_coro = make_client();
    pool.post(server_coro);
    pool.post(client_coro);

    EXPECT_TRUE(server_coro.sync_get());
    EXPECT_TRUE(client_coro.sync_get());

    listener->close();
    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_EQ(worker_pool::global().stats().active_workers, 0u);
}

TEST(IOFallbackT1, TcpSendFileSmallPayload) {
    ASSERT_EQ(worker_pool::global().stats().active_workers, 0u);
    temp_file_guard guard("sendfile");

    constexpr size_t kFileSize = 8192;
    std::vector<uint8_t> pattern(kFileSize);
    for (size_t i = 0; i < kFileSize; ++i)
        pattern[i] = static_cast<uint8_t>((i * 13 + 7) & 0xFF);

    auto pool = worker_pool::create(make_io_pool_opts(2, true, false, true));
    ASSERT_TRUE(wait_workers(pool, 2));

    run_on_pool(pool, [&] {
        auto fh = ff::file_handle::open(guard.path, ff::open_mode::read_write, ff::on_open_action::always_new);
        ASSERT_TRUE(fh.is_open());
        fh.write(pattern.data(), static_cast<uint32_t>(pattern.size()));
        fh.flush();
        fh.close();
    });

    auto listener = fn::tcp_listener::bind(fast_task::as_expected, fn::address("127.0.0.1", 0));
    ASSERT_TRUE(listener.has_value());
    const uint16_t port = listener->local_address().port();

    // Part A: send_file(file_handle&, 8192, 0, 0)
    {
        auto make_server = [&]() -> fast_task::task_coro<std::vector<uint8_t>> {
            auto conn = co_await listener->async_accept().as_expected();
            std::vector<uint8_t> out;
            if (!conn.has_value())
                co_return out;
            out.reserve(kFileSize);
            std::array<uint8_t, 2048> tmp{};
            while (out.size() < kFileSize) {
                int32_t n = co_await conn->async_recv(std::span<uint8_t>(tmp));
                if (n <= 0)
                    break;
                out.insert(out.end(), tmp.begin(), tmp.begin() + n);
            }
            co_await conn->async_close();
            co_return out;
        };

        auto make_client = [&]() -> fast_task::task_coro<int32_t> {
            auto fh = ff::file_handle::open(guard.path, ff::open_mode::read, ff::on_open_action::open_exists);
            auto sock = co_await fn::tcp_socket::async_connect(fn::address("127.0.0.1", port)).as_expected();
            if (!fh.is_open() || !sock.has_value())
                co_return -1;
            int32_t sent = co_await sock->async_send_file(fh, static_cast<uint32_t>(kFileSize), 0, 0);
            co_await sock->async_shutdown(fn::shutdown_mode::write);
            co_await sock->async_close();
            fh.close();
            co_return sent;
        };

        auto server_coro = make_server();
        auto client_coro = make_client();
        pool.post(server_coro);
        pool.post(client_coro);

        EXPECT_EQ(client_coro.sync_get(), static_cast<int32_t>(kFileSize));
        EXPECT_EQ(server_coro.sync_get(), pattern);
    }

    // Part B: async_send_file(path, len, 2048, 4096, 0)
    {
        constexpr uint64_t kOffset = 4096;
        constexpr uint32_t kSliceLen = 2048;
        const std::string path_str = guard.path.string();

        auto make_server = [&]() -> fast_task::task_coro<std::vector<uint8_t>> {
            auto conn = co_await listener->async_accept().as_expected();
            std::vector<uint8_t> out;
            if (!conn.has_value())
                co_return out;
            out.reserve(kSliceLen);
            std::array<uint8_t, 1024> tmp{};
            while (out.size() < kSliceLen) {
                int32_t n = co_await conn->async_recv(std::span<uint8_t>(tmp));
                if (n <= 0)
                    break;
                out.insert(out.end(), tmp.begin(), tmp.begin() + n);
            }
            co_await conn->async_close();
            co_return out;
        };

        auto make_client = [&]() -> fast_task::task_coro<int32_t> {
            auto sock = co_await fn::tcp_socket::async_connect(fn::address("127.0.0.1", port)).as_expected();
            if (!sock.has_value())
                co_return -1;
            int32_t sent = co_await sock->async_send_file(path_str.c_str(), path_str.size(), kSliceLen, kOffset, 0);
            co_await sock->async_shutdown(fn::shutdown_mode::write);
            co_await sock->async_close();
            co_return sent;
        };

        auto server_coro = make_server();
        auto client_coro = make_client();
        pool.post(server_coro);
        pool.post(client_coro);

        EXPECT_EQ(client_coro.sync_get(), static_cast<int32_t>(kSliceLen));
        const std::vector<uint8_t> expected_slice(pattern.begin() + kOffset, pattern.begin() + kOffset + kSliceLen);
        EXPECT_EQ(server_coro.sync_get(), expected_slice);
    }

    listener->close();
    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_EQ(worker_pool::global().stats().active_workers, 0u);
}

TEST(IOFallbackT1, UdpSocketAndUdpPeerDatagramLoopback) {
    ASSERT_EQ(worker_pool::global().stats().active_workers, 0u);
    auto pool = worker_pool::create(make_io_pool_opts(2, true, false, true));
    ASSERT_TRUE(wait_workers(pool, 2));

    auto make_coro = []() -> fast_task::task_coro<bool> {
        auto server = fn::udp_socket::bind(fast_task::as_expected, fn::address("127.0.0.1", 0));
        auto client = fn::udp_socket::bind(fast_task::as_expected, fn::address("127.0.0.1", 0));
        if (!server.has_value() || !client.has_value())
            co_return false;

        const uint16_t srv_port = server->local_address().port();
        const uint16_t cli_port = client->local_address().port();

        const std::string ping = "UDP_PING";
        if (co_await client->async_send(as_bytes(ping), fn::address("127.0.0.1", srv_port)) != ping.size())
            co_return false;

        std::array<uint8_t, 32> buf{};
        fn::address from;
        uint32_t rn = co_await server->async_recv(std::span<uint8_t>(buf), from);
        if (rn != ping.size() || from.port() != cli_port)
            co_return false;
        if (std::string(reinterpret_cast<char*>(buf.data()), rn) != ping)
            co_return false;

        const uint8_t v1[] = {'V', 'E'};
        const uint8_t v2[] = {'C', 'T'};
        std::array<std::span<const uint8_t>, 2> svec{std::span<const uint8_t>(v1, 2), std::span<const uint8_t>(v2, 2)};
        if (co_await client->async_sendv(std::span(svec), fn::address("127.0.0.1", srv_port)) != 4)
            co_return false;

        std::array<uint8_t, 2> rv1{};
        std::array<uint8_t, 2> rv2{};
        std::array<std::span<uint8_t>, 2> rvec{std::span<uint8_t>(rv1), std::span<uint8_t>(rv2)};
        fn::address vfrom;
        if (co_await server->async_recvv(std::span(rvec), vfrom) != 4)
            co_return false;
        if (rv1[0] != 'V' || rv1[1] != 'E' || rv2[0] != 'C' || rv2[1] != 'T')
            co_return false;

        auto peer = fn::udp_peer::connect(fast_task::as_expected, fn::address("127.0.0.1", srv_port));
        if (!peer.has_value())
            co_return false;

        const std::string pmsg = "PEER_HELLO";
        if (co_await peer->async_send(as_bytes(pmsg)) != pmsg.size())
            co_return false;

        fn::address pfrom;
        uint32_t prn = co_await server->async_recv(std::span<uint8_t>(buf), pfrom);
        if (prn != pmsg.size() || pfrom.port() != peer->local_address().port())
            co_return false;

        const std::string pack = "PEER_ACK";
        if (co_await server->async_send(as_bytes(pack), pfrom) != pack.size())
            co_return false;

        std::array<uint8_t, 32> pbuf{};
        auto safe_ack = co_await peer->async_recv(std::span<uint8_t>(pbuf)).as_expected();
        if (!safe_ack.has_value() || *safe_ack != pack.size())
            co_return false;
        if (std::string(reinterpret_cast<char*>(pbuf.data()), *safe_ack) != pack)
            co_return false;

        co_await peer->async_close();
        co_await client->async_close();
        co_await server->async_close();
        co_return true;
    };

    auto test_coro = make_coro();
    EXPECT_TRUE(run_coro_on_pool(pool, test_coro));
    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_EQ(worker_pool::global().stats().active_workers, 0u);
}

TEST(IOFallbackT1, AsyncDnsResolveAndAtomicFileStreams) {
    fast_task::scheduler::shut_down();
    global_cleanup_guard g_guard;
    net_cleanup_guard n_guard;
    temp_file_guard guard("stream");

    {
        auto opts = make_io_pool_opts(2, true, false, true);
        opts.allow_driver_polling = true;
        worker_pool::configure_global(opts);
    }

    auto make_coro = [&]() -> fast_task::task_coro<bool> {
        auto addr = co_await fn::address::async_resolve("127.0.0.1", "8080");
        if (!addr.is_loopback() || addr.port() != 8080u)
            co_return false;

        auto safe_addr = co_await fn::address::async_resolve("localhost", "0", 9090).as_expected();
        if (!safe_addr.has_value() || !safe_addr->is_loopback() || safe_addr->port() != 9090u)
            co_return false;

        co_return true;
    };

    auto coro = make_coro();
    fast_task::scheduler::start(coro);
    EXPECT_TRUE(coro.sync_get());

    run_task([&] {
        const std::string content = "atomic_stream_line_1\natomic_stream_line_2";
        {
            ff::atomic_task_ofstream out(guard.path);
            ASSERT_TRUE(out.is_open());
            out.write(content.data(), static_cast<std::streamsize>(content.size()));
            ASSERT_TRUE(out.good());
        }

        EXPECT_FALSE(std::filesystem::exists(guard.path.string() + ".atomic.tmp"));

        std::string read_back(content.size(), '\0');
        {
            ff::task_fstream in(guard.path, std::ios::in | std::ios::binary);
            ASSERT_TRUE(in.is_open());
            in.read(read_back.data(), static_cast<std::streamsize>(read_back.size()));
            EXPECT_EQ(in.gcount(), static_cast<std::streamsize>(content.size()));
        }
        EXPECT_EQ(read_back, content);
    });
}

// ===========================================================================
// Tier 2: Boundary & Corner Cases (`IOFallbackT2` — 6 tests)
// ===========================================================================

TEST(IOFallbackT2, FileOpenErrorsClosedHandleAndDeleteOnClose) {
    ASSERT_EQ(worker_pool::global().stats().active_workers, 0u);
    temp_file_guard missing_guard("missing");
    temp_file_guard create_guard("create");
    temp_file_guard del_guard("delclose");

    auto pool = worker_pool::create(make_io_pool_opts(2, true, false, true));
    ASSERT_TRUE(wait_workers(pool, 2));

    run_on_pool(pool, [&] {
        auto missing = ff::file_handle::open(fast_task::as_expected, missing_guard.path, ff::open_mode::read, ff::on_open_action::open_exists);
        EXPECT_FALSE(missing.has_value());

        EXPECT_THROW(
            (void)ff::file_handle::open(missing_guard.path, ff::open_mode::read, ff::on_open_action::open_exists),
            std::runtime_error
        );

        {
            auto created = ff::file_handle::open(create_guard.path, ff::open_mode::write, ff::on_open_action::create_new);
            ASSERT_TRUE(created.is_open());
            created.close();
        }
        auto dup = ff::file_handle::open(fast_task::as_expected, create_guard.path, ff::open_mode::write, ff::on_open_action::create_new);
        EXPECT_FALSE(dup.has_value());

        ff::file_handle closed_fh;
        uint8_t byte = 0;
        EXPECT_THROW((void)closed_fh.read(&byte, 1), fast_task::file_closed);
        EXPECT_THROW(closed_fh.write(&byte, 1), fast_task::file_closed);
        EXPECT_THROW((void)closed_fh.size(), fast_task::file_closed);
        EXPECT_THROW((void)closed_fh.flush(), fast_task::file_closed);

        ff::file_flags flags{};
        flags.delete_on_close = true;
        auto del_fh = ff::file_handle::open(del_guard.path, ff::open_mode::read_write, ff::on_open_action::always_new, flags);
        ASSERT_TRUE(del_fh.is_open());
        const uint8_t payload[] = {1, 2, 3, 4};
        del_fh.write(payload, 4);
        EXPECT_TRUE(std::filesystem::exists(del_guard.path));
        del_fh.close();
        EXPECT_FALSE(del_fh.is_open());
        EXPECT_FALSE(std::filesystem::exists(del_guard.path));
    });

    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_EQ(worker_pool::global().stats().active_workers, 0u);
}

TEST(IOFallbackT2, FileSafeAsyncReadFixedEofAndZeroByteOps) {
    ASSERT_EQ(worker_pool::global().stats().active_workers, 0u);
    temp_file_guard guard("eof");

    auto pool = worker_pool::create(make_io_pool_opts(2, true, false, true));
    ASSERT_TRUE(wait_workers(pool, 2));

    auto make_coro = [&]() -> fast_task::task_coro<bool> {
        auto fh = ff::file_handle::open(guard.path, ff::open_mode::read_write, ff::on_open_action::always_new);
        if (!fh.is_open())
            co_return false;

        co_await fh.async_write(nullptr, 0);
        if (fh.size() != 0)
            co_return false;

        auto zero_rd = co_await fh.async_read(0);
        if (!zero_rd.empty())
            co_return false;

        const std::string twelve = "TWELVE_BYTES";
        co_await fh.async_write(reinterpret_cast<const uint8_t*>(twelve.data()), static_cast<uint32_t>(twelve.size()));
        if (!fh.seek_pos(0, ff::pointer_offset::begin))
            co_return false;

        auto fixed_res = co_await fh.async_read_fixed(64).as_expected();
        if (fixed_res.has_value() || fixed_res.error() != fast_task::io_error::eof)
            co_return false;

        if (!fh.seek_pos(0, ff::pointer_offset::begin))
            co_return false;
        auto var_res = co_await fh.async_read(64).as_expected();
        if (!var_res.has_value())
            co_return false;

        fh.close();
        co_return std::string(var_res->begin(), var_res->end()) == twelve;
    };

    auto coro = make_coro();
    EXPECT_TRUE(run_coro_on_pool(pool, coro));
    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_EQ(worker_pool::global().stats().active_workers, 0u);
}

TEST(IOFallbackT2, FileIoOperationCancelAndTimedWait) {
    ASSERT_EQ(worker_pool::global().stats().active_workers, 0u);
    temp_file_guard guard("cancel");

    auto pool = worker_pool::create(make_io_pool_opts(2, true, false, true));
    ASSERT_TRUE(wait_workers(pool, 2));

    auto make_coro = [&]() -> fast_task::task_coro<bool> {
        auto fh = ff::file_handle::open(guard.path, ff::open_mode::read_write, ff::on_open_action::always_new);
        if (!fh.is_open())
            co_return false;

        std::vector<uint8_t> block(4096, 0x5A);
        auto wop = fh.make_write(block.data(), static_cast<uint32_t>(block.size()));
        wop.cancel();
        while (!wop.is_done())
            co_await fast_task::this_task::async_yield();

        auto werr = wop.get_error();
        if (werr.has_value() &&
            *werr != fast_task::io_error::none &&
            *werr != fast_task::io_error::canceled) {
            co_return false;
        }

        const std::string msg = "TIMED_READ_DATA";
        auto wtimed = co_await fh.async_write_at(
            0,
            reinterpret_cast<const uint8_t*>(msg.data()),
            static_cast<uint32_t>(msg.size())
        ).with_timeout(500ms);
        if (!wtimed)
            co_return false;

        auto rtimed = co_await fh.async_read_at(0, static_cast<uint32_t>(msg.size())).with_timeout(500ms);
        if (!rtimed.has_value() || std::string(rtimed->begin(), rtimed->end()) != msg)
            co_return false;

        auto stime = co_await fh.async_read_at(0, static_cast<uint32_t>(msg.size())).with_timeout(500ms).as_expected();
        if (!stime.has_value() || !stime->has_value())
            co_return false;

        const auto& bytes = **stime;
        fh.close();
        co_return std::string(bytes.begin(), bytes.end()) == msg;
    };

    auto coro = make_coro();
    EXPECT_TRUE(run_coro_on_pool(pool, coro));
    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_EQ(worker_pool::global().stats().active_workers, 0u);
}

TEST(IOFallbackT2, TcpConnectRefusedPeerCloseAndReset) {
    ASSERT_EQ(worker_pool::global().stats().active_workers, 0u);
    auto pool = worker_pool::create(make_io_pool_opts(2, true, false, true));
    ASSERT_TRUE(wait_workers(pool, 2));

    // 1) Connect to a closed port -> !has_value()
    {
        uint16_t closed_port = 0;
        {
            auto tmp_listener = fn::tcp_listener::bind(fn::address("127.0.0.1", 0));
            ASSERT_TRUE(tmp_listener.is_open());
            closed_port = tmp_listener.local_address().port();
            tmp_listener.close();
            EXPECT_FALSE(tmp_listener.is_open());
        }

        auto make_refused = [&]() -> fast_task::task_coro<bool> {
            fn::tcp_configuration cfg{};
            cfg.connection_timeout_ms = 500;
            auto sock = co_await fn::tcp_socket::async_connect(fn::address("127.0.0.1", closed_port), cfg).as_expected();
            co_return !sock.has_value();
        };
        auto refused_coro = make_refused();
        EXPECT_TRUE(run_coro_on_pool(pool, refused_coro));
    }

    // 2) Peer close -> clean EOF/error without SIGPIPE; async_reset() -> !is_open()
    {
        auto listener = fn::tcp_listener::bind(fast_task::as_expected, fn::address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        const uint16_t port = listener->local_address().port();

        auto make_srv = [&]() -> fast_task::task_coro<void> {
            auto c1 = co_await listener->async_accept().as_expected();
            if (c1.has_value())
                co_await c1->async_close();

            auto c2 = co_await listener->async_accept().as_expected();
            if (c2.has_value()) {
                std::array<uint8_t, 16> tmp{};
                (void)co_await c2->async_recv(std::span<uint8_t>(tmp)).as_expected();
                co_await c2->async_close();
            }
        };

        auto make_cli = [&]() -> fast_task::task_coro<bool> {
            auto s1 = co_await fn::tcp_socket::async_connect(fn::address("127.0.0.1", port)).as_expected();
            if (!s1.has_value())
                co_return false;

            std::array<uint8_t, 16> buf{};
            auto r1 = co_await s1->async_recv(std::span<uint8_t>(buf)).as_expected();
            const bool peer_eof_ok = (!r1.has_value() || *r1 == 0);
            co_await s1->async_close();

            auto s2 = co_await fn::tcp_socket::async_connect(fn::address("127.0.0.1", port)).as_expected();
            if (!s2.has_value())
                co_return false;
            co_await s2->async_reset();
            const bool reset_closed = !s2->is_open();

            co_return peer_eof_ok && reset_closed;
        };

        auto srv = make_srv();
        auto cli = make_cli();
        pool.post(srv);
        pool.post(cli);
        srv.sync_get();
        EXPECT_TRUE(cli.sync_get());

        listener->close();
    }

    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_EQ(worker_pool::global().stats().active_workers, 0u);
}

TEST(IOFallbackT2, SocketDestructorFdReuseAndListenerClose) {
    ASSERT_EQ(worker_pool::global().stats().active_workers, 0u);
    auto pool = worker_pool::create(make_io_pool_opts(2, true, false, true));
    ASSERT_TRUE(wait_workers(pool, 2));

    run_on_pool(pool, [&] {
        auto listener = fn::tcp_listener::bind(fast_task::as_expected, fn::address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        const uint16_t port = listener->local_address().port();

        std::atomic<bool> stop_c1{false};
        auto c1_task = fast_task::task::create([&] {
            auto s = fn::tcp_socket::connect(fast_task::as_expected, fn::address("127.0.0.1", port));
            if (s.has_value()) {
                while (!stop_c1.load(std::memory_order_acquire))
                    fast_task::this_task::sleep_for(2ms);
                s->close();
            }
        });
        pool.post(c1_task);

        std::optional<fn::tcp_socket> s1 = listener->accept();
        ASSERT_TRUE(s1.has_value());

        fn::opaque_network_state st_old;
        int32_t br = 0;
        std::array<uint8_t, 16> tmp{};
        auto dummy = fast_task::task::create([] {});
        pool.bind(dummy);
        ASSERT_FALSE(s1->enter_recv(dummy, st_old, br, std::span<uint8_t>(tmp)));
        std::this_thread::sleep_for(15ms);

        std::atomic<bool> send_now{false};
        auto c2_task = fast_task::task::create([&] {
            auto s2_cli = fn::tcp_socket::connect(fast_task::as_expected, fn::address("127.0.0.1", port));
            ASSERT_TRUE(s2_cli.has_value());
            while (!send_now.load(std::memory_order_acquire))
                fast_task::this_task::sleep_for(1ms);
            fast_task::this_task::sleep_for(30ms);
            const uint8_t msg[3] = {'O', 'K', '!'};
            EXPECT_EQ(s2_cli->send(std::span<const uint8_t>(msg, 3)), 3);
            s2_cli->close();
        });
        pool.post(c2_task);
        std::this_thread::sleep_for(15ms);

        // Destroy s1 without explicit close() while st_old still outlives it.
        s1.reset();
        auto s2 = listener->accept(fast_task::as_expected);
        ASSERT_TRUE(s2.has_value());
        send_now.store(true, std::memory_order_release);

        std::array<uint8_t, 8> buf{};
        EXPECT_EQ(s2->recv(std::span<uint8_t>(buf.data(), 3)), 3);
        EXPECT_EQ(buf[0], 'O');
        EXPECT_EQ(buf[1], 'K');
        EXPECT_EQ(buf[2], '!');

        s2->close();
        st_old.release();
        stop_c1.store(true, std::memory_order_release);
        c2_task.await_task();
        c1_task.await_task();

        listener->close();
        EXPECT_FALSE(listener->is_open());
    });

    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_EQ(worker_pool::global().stats().active_workers, 0u);
}

TEST(IOFallbackT2, FullDuplexTcpAndConcurrentUdpSameSocket) {
    ASSERT_EQ(worker_pool::global().stats().active_workers, 0u);
    auto pool = worker_pool::create(make_io_pool_opts(2, true, false, true));
    ASSERT_TRUE(wait_workers(pool, 2));

    // Part A: Simultaneous TCP full-duplex (32 KiB each direction in 1 KiB chunks)
    {
        constexpr size_t kTotalBytes = 32 * 1024;
        constexpr size_t kChunk = 1024;
        std::vector<uint8_t> c2s(kTotalBytes);
        std::vector<uint8_t> s2c(kTotalBytes);
        for (size_t i = 0; i < kTotalBytes; ++i) {
            c2s[i] = static_cast<uint8_t>((i + 11) & 0xFF);
            s2c[i] = static_cast<uint8_t>((i * 5 + 3) & 0xFF);
        }

        auto listener = fn::tcp_listener::bind(fast_task::as_expected, fn::address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        const uint16_t port = listener->local_address().port();

        std::optional<fn::tcp_socket> srv_sock;
        std::optional<fn::tcp_socket> cli_sock;

        auto make_acc = [&]() -> fast_task::task_coro<void> {
            srv_sock = co_await listener->async_accept();
        };
        auto make_con = [&]() -> fast_task::task_coro<void> {
            cli_sock = co_await fn::tcp_socket::async_connect(fn::address("127.0.0.1", port));
        };
        auto acc = make_acc();
        auto con = make_con();
        pool.post(acc);
        pool.post(con);
        acc.sync_get();
        con.sync_get();
        ASSERT_TRUE(srv_sock.has_value());
        ASSERT_TRUE(cli_sock.has_value());
        listener->close();

        auto make_reader = [&](fn::tcp_socket& s) -> fast_task::task_coro<std::vector<uint8_t>> {
            std::vector<uint8_t> out;
            out.reserve(kTotalBytes);
            std::array<uint8_t, 2048> buf{};
            while (out.size() < kTotalBytes) {
                const size_t want = std::min(buf.size(), kTotalBytes - out.size());
                int32_t n = co_await s.async_recv(std::span<uint8_t>(buf.data(), want));
                if (n <= 0)
                    break;
                out.insert(out.end(), buf.begin(), buf.begin() + n);
            }
            co_return out;
        };

        auto make_writer = [&](fn::tcp_socket& s, const std::vector<uint8_t>& src) -> fast_task::task_coro<bool> {
            size_t sent = 0;
            while (sent < src.size()) {
                const size_t step = std::min(kChunk, src.size() - sent);
                int32_t n = co_await s.async_send(std::span<const uint8_t>(src.data() + sent, step));
                if (n <= 0)
                    co_return false;
                sent += static_cast<size_t>(n);
            }
            co_return true;
        };

        auto sr = make_reader(*srv_sock);
        auto cr = make_reader(*cli_sock);
        auto sw = make_writer(*srv_sock, s2c);
        auto cw = make_writer(*cli_sock, c2s);
        pool.post(sr);
        pool.post(cr);
        pool.post(sw);
        pool.post(cw);

        EXPECT_TRUE(sw.sync_get());
        EXPECT_TRUE(cw.sync_get());
        EXPECT_EQ(sr.sync_get(), c2s);
        EXPECT_EQ(cr.sync_get(), s2c);

        srv_sock->close();
        cli_sock->close();
    }

    // Part B: Simultaneous UDP recv + send on the same udp_socket
    {
        auto sock_a = fn::udp_socket::bind(fast_task::as_expected, fn::address("127.0.0.1", 0));
        auto sock_b = fn::udp_socket::bind(fast_task::as_expected, fn::address("127.0.0.1", 0));
        ASSERT_TRUE(sock_a.has_value());
        ASSERT_TRUE(sock_b.has_value());
        const uint16_t port_a = sock_a->local_address().port();
        const uint16_t port_b = sock_b->local_address().port();

        constexpr int kDatagrams = 16;

        auto make_a_recv = [&]() -> fast_task::task_coro<int> {
            int sum = 0;
            for (int i = 0; i < kDatagrams; ++i) {
                uint8_t val = 0;
                fn::address from;
                uint32_t n = co_await sock_a->async_recv(std::span<uint8_t>(&val, 1), from);
                if (n == 1)
                    sum += val;
            }
            co_return sum;
        };

        auto make_a_send = [&]() -> fast_task::task_coro<void> {
            for (int i = 1; i <= kDatagrams; ++i) {
                uint8_t v = static_cast<uint8_t>(i);
                co_await sock_a->async_send(std::span<const uint8_t>(&v, 1), fn::address("127.0.0.1", port_b));
            }
        };

        auto make_b_echo = [&]() -> fast_task::task_coro<void> {
            for (int i = 0; i < kDatagrams; ++i) {
                uint8_t v = 0;
                fn::address from;
                uint32_t n = co_await sock_b->async_recv(std::span<uint8_t>(&v, 1), from);
                if (n == 1)
                    co_await sock_b->async_send(std::span<const uint8_t>(&v, 1), fn::address("127.0.0.1", port_a));
            }
        };

        auto a_recv = make_a_recv();
        auto a_send = make_a_send();
        auto b_echo = make_b_echo();
        pool.post(a_recv);
        pool.post(b_echo);
        pool.post(a_send);

        a_send.sync_get();
        b_echo.sync_get();
        EXPECT_EQ(a_recv.sync_get(), (kDatagrams * (kDatagrams + 1)) / 2);
        sock_a->close();
        sock_b->close();
    }

    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_EQ(worker_pool::global().stats().active_workers, 0u);
}

// ===========================================================================
// Tier 3: Cross-Feature & Coexistence Combinations (`IOFallbackT3` — 4 tests)
// ===========================================================================

TEST(IOFallbackT3, IoAcrossPoolStrategiesFixedAndCountersMatrix) {
    ASSERT_EQ(worker_pool::global().stats().active_workers, 0u);

    for (bool fixed : {true, false}) {
        for (bool counters : {false, true}) {
            for (idle_policy idle : {idle_policy::wait, idle_policy::busy_spin}) {
                temp_file_guard guard("mat");
                auto pool = worker_pool::create(make_io_pool_opts(2, fixed, counters, true, idle));
                ASSERT_TRUE(wait_workers(pool, 2));

                // Pre-create file for parallel slice writes
                run_on_pool(pool, [&] {
                    auto fh = ff::file_handle::open(guard.path, ff::open_mode::read_write, ff::on_open_action::always_new);
                    ASSERT_TRUE(fh.is_open());
                    std::vector<uint8_t> zeros(8 * 4096, 0);
                    fh.write(zeros.data(), static_cast<uint32_t>(zeros.size()));
                    fh.close();
                });

                constexpr int kSlices = 8;
                constexpr uint32_t kSliceSize = 4096;
                std::atomic<int> file_ok{0};
                std::vector<fast_task::task_coro<void>> file_coros;
                file_coros.reserve(kSlices);
                for (int s = 0; s < kSlices; ++s) {
                    file_coros.push_back(slice_rw_coro(guard.path, s, kSliceSize, file_ok));
                    pool.post(file_coros.back());
                }

                // Concurrent TCP echo burst (4 clients x 8 messages)
                auto listener = fn::tcp_listener::bind(fast_task::as_expected, fn::address("127.0.0.1", 0));
                ASSERT_TRUE(listener.has_value());
                const uint16_t port = listener->local_address().port();
                constexpr int kClients = 4;
                constexpr int kMsgs = 8;

                auto make_srv = [&]() -> fast_task::task_coro<bool> {
                    std::vector<fast_task::task_coro<void>> handlers;
                    handlers.reserve(kClients);
                    for (int c = 0; c < kClients; ++c) {
                        auto conn = co_await listener->async_accept().as_expected();
                        if (!conn.has_value())
                            co_return false;
                        handlers.push_back(tcp_echo_handler_coro(std::move(*conn)));
                        pool.post(handlers.back());
                    }
                    for (auto& h : handlers)
                        co_await h;
                    co_return true;
                };
                auto srv = make_srv();
                pool.post(srv);

                std::vector<fast_task::task_coro<bool>> cli_coros;
                cli_coros.reserve(kClients);
                for (int c = 0; c < kClients; ++c) {
                    cli_coros.push_back(tcp_echo_client_coro(port, c, kMsgs));
                    pool.post(cli_coros.back());
                }

                for (auto& fc : file_coros)
                    fc.sync_get();
                for (auto& cc : cli_coros)
                    EXPECT_TRUE(cc.sync_get());
                EXPECT_TRUE(srv.sync_get());
                listener->close();

                EXPECT_EQ(file_ok.load(), kSlices);
                EXPECT_TRUE(wait_idle_for(pool));

                const auto st = pool.stats();
                EXPECT_EQ(st.fixed_workers, fixed);
                EXPECT_EQ(st.counters_enabled, counters);
                EXPECT_EQ(st.executing_tasks, 0u);
                EXPECT_EQ(st.in_run_tasks, 0u);
                if (!counters)
                    EXPECT_EQ(st.completed_tasks, 0u);
                else
                    EXPECT_GE(st.completed_tasks, static_cast<uint64_t>(kSlices + kClients * 2 + 2));
            }
        }
    }

    EXPECT_EQ(worker_pool::global().stats().active_workers, 0u);
}

TEST(IOFallbackT3, DriverDisabledComputePoolCoexistsWithDriverEnabledIoPool) {
    ASSERT_EQ(worker_pool::global().stats().active_workers, 0u);
    temp_file_guard guard("coex");

    auto compute_pool = worker_pool::create(make_io_pool_opts(2, true, false, false, idle_policy::busy_spin));
    auto io_pool = worker_pool::create(make_io_pool_opts(2, true, false, true, idle_policy::wait));
    ASSERT_TRUE(wait_workers(compute_pool, 2));
    ASSERT_TRUE(wait_workers(io_pool, 2));

    auto listener = fn::tcp_listener::bind(fast_task::as_expected, fn::address("127.0.0.1", 0));
    ASSERT_TRUE(listener.has_value());
    const uint16_t port = listener->local_address().port();

    auto make_echo_srv = [&]() -> fast_task::task_coro<bool> {
        for (int i = 0; i < 2; ++i) {
            auto conn = co_await listener->async_accept().as_expected();
            if (!conn.has_value())
                co_return false;
            std::array<uint8_t, 16> buf{};
            int32_t n = co_await conn->async_recv(std::span<uint8_t>(buf));
            if (n <= 0)
                co_return false;
            co_await conn->async_send(std::span<const uint8_t>(buf.data(), static_cast<size_t>(n)));
            co_await conn->async_close();
        }
        co_return true;
    };
    auto echo_srv = make_echo_srv();
    io_pool.post(echo_srv);

    auto make_hop_task = [&]() -> fast_task::task_coro<bool> {
        co_await fast_task::this_task::async_switch_to(io_pool);
        auto fh = ff::file_handle::open(guard.path, ff::open_mode::read_write, ff::on_open_action::always_new);
        if (!fh.is_open())
            co_return false;
        const std::string data = "HOP_IO";
        co_await fh.async_write(reinterpret_cast<const uint8_t*>(data.data()), static_cast<uint32_t>(data.size()));
        fh.close();

        auto sk = co_await fn::tcp_socket::async_connect(fn::address("127.0.0.1", port)).as_expected();
        if (!sk.has_value())
            co_return false;
        co_await sk->async_send(as_bytes(data));
        std::array<uint8_t, 16> rep{};
        int32_t n = co_await sk->async_recv(std::span<uint8_t>(rep));
        co_await sk->async_close();

        co_await fast_task::this_task::async_switch_to(compute_pool);
        co_return (&fast_task::this_task::current_pool() == &compute_pool) &&
                 (n == static_cast<int32_t>(data.size())) &&
                 (std::string(reinterpret_cast<char*>(rep.data()), static_cast<size_t>(n)) == data);
    };

    auto make_direct_task = [&]() -> fast_task::task_coro<bool> {
        const std::string data = "DIRECT";
        auto sk = co_await fn::tcp_socket::async_connect(fn::address("127.0.0.1", port)).as_expected();
        if (!sk.has_value())
            co_return false;
        co_await sk->async_send(as_bytes(data));
        std::array<uint8_t, 16> rep{};
        int32_t n = co_await sk->async_recv(std::span<uint8_t>(rep));
        co_await sk->async_close();
        co_return (n == static_cast<int32_t>(data.size())) &&
                 (std::string(reinterpret_cast<char*>(rep.data()), static_cast<size_t>(n)) == data);
    };

    std::atomic<int> timers_ok{0};
    std::vector<fast_task::task> timer_tasks;
    for (int i = 0; i < 4; ++i) {
        auto t = fast_task::task::create([&timers_ok] {
            fast_task::this_task::sleep_for(10ms);
            timers_ok.fetch_add(1, std::memory_order_relaxed);
        });
        io_pool.post(t);
        timer_tasks.push_back(std::move(t));
    }

    auto hop_task = make_hop_task();
    auto direct_task = make_direct_task();
    compute_pool.post(hop_task);
    compute_pool.post(direct_task);

    // Wait for compute_pool coroutines without calling await_task()/sync_get() while driver_needed()
    // is true on a driver-disabled pool (which would trigger ensure_global_worker()).
    EXPECT_TRUE(eventually([&] { return hop_task->is_ended() && direct_task->is_ended(); }));
    EXPECT_TRUE(echo_srv.sync_get());
    for (auto& t : timer_tasks)
        t.await_task();

    EXPECT_TRUE(hop_task.sync_get());
    EXPECT_TRUE(direct_task.sync_get());
    EXPECT_EQ(timers_ok.load(), 4);

    listener->close();
    EXPECT_TRUE(wait_idle_for(compute_pool));
    EXPECT_TRUE(wait_idle_for(io_pool));
    EXPECT_EQ(worker_pool::global().stats().active_workers, 0u);
}

TEST(IOFallbackT3, HostWorkerContextWithAllowDriverPollingDrivesTcpAndFileIo) {
    ASSERT_EQ(worker_pool::global().stats().active_workers, 0u);
    // Disallow global fallback spawning so the host worker_context solely drives all IO.
    global_cleanup_guard g_guard;
    {
        auto gopts = make_io_pool_opts(0, true, false, true);
        worker_pool::configure_global(gopts);
    }
    temp_file_guard guard("hostctx");

    auto pool = worker_pool::create(make_io_pool_opts(0, true, false, true));
    EXPECT_EQ(pool.stats().active_workers, 0u);

    auto listener = fn::tcp_listener::bind(fast_task::as_expected, fn::address("127.0.0.1", 0));
    ASSERT_TRUE(listener.has_value());
    const uint16_t port = listener->local_address().port();

    std::atomic<bool> io_ok{false};
    std::atomic<bool> finished{false};

    std::thread host([&] {
        worker_context_options copts{};
        copts.allow_driver_polling = true;
        worker_context ctx(copts);
        pool.join_pool(ctx);

        auto make_srv = [&]() -> fast_task::task_coro<bool> {
            auto conn = co_await listener->async_accept().as_expected();
            if (!conn.has_value())
                co_return false;
            std::array<uint8_t, 16> buf{};
            int32_t n = co_await conn->async_recv(std::span<uint8_t>(buf));
            if (n <= 0)
                co_return false;
            co_await conn->async_send(std::span<const uint8_t>(buf.data(), static_cast<size_t>(n)));
            co_await conn->async_close();
            co_return true;
        };

        auto make_cli = [&]() -> fast_task::task_coro<bool> {
            auto fh = ff::file_handle::open(guard.path, ff::open_mode::read_write, ff::on_open_action::always_new);
            if (!fh.is_open())
                co_return false;
            const std::string payload = "HOST_CTX_IO";
            co_await fh.async_write(reinterpret_cast<const uint8_t*>(payload.data()), static_cast<uint32_t>(payload.size()));
            auto fback = co_await fh.async_read_at(0, static_cast<uint32_t>(payload.size()));
            fh.close();
            if (std::string(fback.begin(), fback.end()) != payload)
                co_return false;

            auto sk = co_await fn::tcp_socket::async_connect(fn::address("127.0.0.1", port)).as_expected();
            if (!sk.has_value())
                co_return false;
            co_await sk->async_send(as_bytes(payload));
            std::array<uint8_t, 16> rep{};
            int32_t n = co_await sk->async_recv(std::span<uint8_t>(rep));
            co_await sk->async_close();
            co_return (n == static_cast<int32_t>(payload.size())) &&
                     (std::string(reinterpret_cast<char*>(rep.data()), static_cast<size_t>(n)) == payload);
        };

        auto srv = make_srv();
        auto cli = make_cli();
        pool.post(srv);
        pool.post(cli);

        const auto deadline = fast_task::clock::now() + 5s;
        while ((!srv->is_ended() || !cli->is_ended()) && fast_task::clock::now() < deadline)
            ctx.poll_for(5ms);

        if (srv->is_ended() && cli->is_ended()) {
            io_ok.store(srv.sync_get() && cli.sync_get(), std::memory_order_release);
        }
        listener->close();
        finished.store(true, std::memory_order_release);
        pool.leave_pool(ctx);
    });

    host.join();
    EXPECT_TRUE(finished.load());
    EXPECT_TRUE(io_ok.load());
    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_EQ(worker_pool::global().stats().active_workers, 0u);
}

TEST(IOFallbackT3, ConcurrentIoWithPauseResumeAndRequestStw) {
    ASSERT_EQ(worker_pool::global().stats().active_workers, 0u);
    auto pool = worker_pool::create(make_io_pool_opts(3, true, false, true));
    ASSERT_TRUE(wait_workers(pool, 3));

    constexpr int kFiles = 8;
    std::deque<temp_file_guard> guards;
    for (int i = 0; i < kFiles; ++i)
        guards.emplace_back("stw_" + std::to_string(i));

    std::atomic<int> file_done{0};
    std::vector<fast_task::task_coro<void>> file_coros;
    file_coros.reserve(kFiles);
    for (int i = 0; i < kFiles; ++i) {
        file_coros.push_back(stw_file_worker_coro(guards[i].path, i, file_done));
        pool.post(file_coros.back());
    }

    auto listener = fn::tcp_listener::bind(fast_task::as_expected, fn::address("127.0.0.1", 0));
    ASSERT_TRUE(listener.has_value());
    const uint16_t port = listener->local_address().port();
    constexpr int kPairs = 4;

    auto make_srv = [&]() -> fast_task::task_coro<bool> {
        for (int i = 0; i < kPairs; ++i) {
            auto conn = co_await listener->async_accept().as_expected();
            if (!conn.has_value())
                co_return false;
            std::array<uint8_t, 16> buf{};
            int32_t n = co_await conn->async_recv(std::span<uint8_t>(buf));
            if (n <= 0)
                co_return false;
            co_await conn->async_send(std::span<const uint8_t>(buf.data(), static_cast<size_t>(n)));
            co_await conn->async_close();
        }
        co_return true;
    };
    auto srv = make_srv();
    pool.post(srv);

    std::vector<fast_task::task_coro<bool>> cli_coros;
    cli_coros.reserve(kPairs);
    for (int i = 0; i < kPairs; ++i) {
        cli_coros.push_back(stw_tcp_pair_client_coro(port, i));
        pool.post(cli_coros.back());
    }

    std::atomic<int> stw_runs{0};
    std::thread stw_thread([&] {
        for (int i = 0; i < 4; ++i) {
            std::this_thread::sleep_for(2ms);
            fast_task::scheduler::request_stw([&] {
                stw_runs.fetch_add(1, std::memory_order_relaxed);
            });
        }
    });

    std::thread pause_thread([&] {
        std::this_thread::sleep_for(3ms);
        pool.pause();
        std::this_thread::sleep_for(20ms);
        pool.resume();
    });

    stw_thread.join();
    pause_thread.join();

    for (auto& fc : file_coros)
        fc.sync_get();
    for (auto& cc : cli_coros)
        EXPECT_TRUE(cc.sync_get());
    EXPECT_TRUE(srv.sync_get());

    listener->close();
    EXPECT_EQ(stw_runs.load(), 4);
    EXPECT_EQ(file_done.load(), kFiles);
    EXPECT_TRUE(wait_idle_for(pool));
    EXPECT_EQ(worker_pool::global().stats().active_workers, 0u);
}

// ===========================================================================
// Tier 4: Real-World Application Scenario (`IOFallbackT4` — S7)
// ===========================================================================

TEST(IOFallbackT4, Scenario7_MultiPoolAsyncTcpFileIngestionPipelineWithUdpTelemetryAndStw) {
    ASSERT_EQ(worker_pool::global().stats().active_workers, 0u);

    auto net_pool = worker_pool::create(make_io_pool_opts(2, true, false, true, idle_policy::wait));
    auto compute_pool = worker_pool::create(make_io_pool_opts(2, true, false, false, idle_policy::busy_spin));
    ASSERT_TRUE(wait_workers(net_pool, 2));
    ASSERT_TRUE(wait_workers(compute_pool, 2));

    constexpr int kClients = 6;
    constexpr size_t kPayloadSize = 4096;

    std::deque<temp_file_guard> output_files;
    for (int i = 0; i < kClients; ++i)
        output_files.emplace_back("s7_out_" + std::to_string(i));

    auto listener = fn::tcp_listener::bind(fast_task::as_expected, fn::address("127.0.0.1", 0));
    auto telemetry_rx = fn::udp_socket::bind(fast_task::as_expected, fn::address("127.0.0.1", 0));
    ASSERT_TRUE(listener.has_value());
    ASSERT_TRUE(telemetry_rx.has_value());

    const uint16_t tcp_port = listener->local_address().port();
    const uint16_t udp_port = telemetry_rx->local_address().port();

    fast_task::cancellation_source watchdog_cancel;
    auto watchdog_token = watchdog_cancel.token();
    std::atomic<int> watchdog_ticks{0};

    auto watchdog_task = fast_task::task::create([&] {
        fast_task::ticker tk(10ms, fast_task::missed_tick_policy::skip);
        while (!watchdog_token.is_canceled()) {
            watchdog_ticks.fetch_add(1, std::memory_order_relaxed);
            tk.tick();
        }
    });
    net_pool.post(watchdog_task);

    std::atomic<int> udp_received{0};
    auto make_udp_collector = [&]() -> fast_task::task_coro<bool> {
        std::array<uint8_t, 64> buf{};
        for (int i = 0; i < kClients; ++i) {
            fn::address from;
            uint32_t n = co_await telemetry_rx->async_recv(std::span<uint8_t>(buf), from);
            if (n == 0)
                co_return false;
            udp_received.fetch_add(1, std::memory_order_relaxed);
        }
        co_return true;
    };
    auto udp_collector = make_udp_collector();
    net_pool.post(udp_collector);

    auto make_accept_loop = [&]() -> fast_task::task_coro<bool> {
        std::vector<fast_task::task_coro<bool>> workers;
        workers.reserve(kClients);
        for (int i = 0; i < kClients; ++i) {
            auto conn = co_await listener->async_accept().as_expected();
            if (!conn.has_value())
                co_return false;
            workers.push_back(s7_handle_conn_coro(
                std::move(*conn),
                i,
                kPayloadSize,
                output_files[i].path,
                udp_port,
                compute_pool,
                net_pool
            ));
            net_pool.post(workers.back());
        }
        bool ok = true;
        for (auto& w : workers) {
            if (!co_await w)
                ok = false;
        }
        co_return ok;
    };
    auto accept_loop = make_accept_loop();
    net_pool.post(accept_loop);

    std::vector<std::vector<uint8_t>> expected_transformed(kClients, std::vector<uint8_t>(kPayloadSize));
    std::vector<fast_task::task_coro<bool>> clients;
    clients.reserve(kClients);

    for (int i = 0; i < kClients; ++i) {
        std::vector<uint8_t> raw(kPayloadSize);
        for (size_t j = 0; j < kPayloadSize; ++j) {
            raw[j] = static_cast<uint8_t>((i * 37 + j) & 0xFF);
            expected_transformed[i][j] = static_cast<uint8_t>(raw[j] ^ 0x5Au);
        }
        clients.push_back(s7_client_coro(tcp_port, std::move(raw)));
        net_pool.post(clients.back());
    }

    // Trigger STW twice mid-flight from a native thread
    std::atomic<int> stw_runs{0};
    for (int i = 0; i < 2; ++i) {
        std::this_thread::sleep_for(5ms);
        fast_task::scheduler::request_stw([&] {
            stw_runs.fetch_add(1, std::memory_order_relaxed);
        });
    }

    for (auto& cli : clients)
        EXPECT_TRUE(cli.sync_get());
    EXPECT_TRUE(accept_loop.sync_get());
    EXPECT_TRUE(udp_collector.sync_get());

    watchdog_cancel.cancel();
    watchdog_task.await_task();

    listener->close();
    telemetry_rx->close();

    EXPECT_EQ(stw_runs.load(), 2);
    EXPECT_EQ(udp_received.load(), kClients);
    EXPECT_GE(watchdog_ticks.load(), 1);

    std::vector<std::vector<uint8_t>> actual_files;
    actual_files.reserve(kClients);
    run_on_pool(net_pool, [&] {
        for (int i = 0; i < kClients; ++i) {
            auto fh = ff::file_handle::open(
                output_files[i].path,
                ff::open_mode::read,
                ff::on_open_action::open_exists
            );
            ASSERT_TRUE(fh.is_open());
            ASSERT_EQ(fh.size(), static_cast<int64_t>(kPayloadSize));
            std::vector<uint8_t> rd(kPayloadSize);
            EXPECT_EQ(fh.read_at(0, rd.data(), static_cast<uint32_t>(rd.size())), kPayloadSize);
            fh.close();
            actual_files.push_back(std::move(rd));
        }
    });

    for (const auto& exp : expected_transformed) {
        EXPECT_NE(std::find(actual_files.begin(), actual_files.end(), exp), actual_files.end());
    }

    EXPECT_TRUE(wait_idle_for(net_pool));
    EXPECT_TRUE(wait_idle_for(compute_pool));

    EXPECT_FALSE(net_pool.stats().counters_enabled);
    EXPECT_EQ(net_pool.stats().completed_tasks, 0u);
    EXPECT_FALSE(compute_pool.stats().counters_enabled);
    EXPECT_EQ(compute_pool.stats().completed_tasks, 0u);
    EXPECT_EQ(worker_pool::global().stats().active_workers, 0u);
}

TEST(IOFallbackT3, FileCancelFollowedByCustomPoolDoesNotLeakGlobalDriverWorker) {
    // Regression test for D-18 / M-17: running file I/O + cancel + timed wait in an isolated pool
    // and then destroying subsequent custom pools must not leave a stray active worker in global pool.
    ASSERT_EQ(worker_pool::global().stats().active_workers, 0u);
    temp_file_guard guard("d18_matrix");

    {
        auto pool = worker_pool::create(make_io_pool_opts(2, true, false, true));
        ASSERT_TRUE(wait_workers(pool, 2));

        auto make_coro = [&]() -> fast_task::task_coro<bool> {
            auto fh = ff::file_handle::open(guard.path, ff::open_mode::read_write, ff::on_open_action::always_new);
            if (!fh.is_open())
                co_return false;
            std::vector<uint8_t> block(4096, 0x3A);
            auto wop = fh.make_write(block.data(), static_cast<uint32_t>(block.size()));
            wop.cancel();
            const auto cancel_deadline = fast_task::clock::now() + 5s;
            while (!wop.is_done() && fast_task::clock::now() < cancel_deadline)
                co_await fast_task::this_task::async_yield();
            if (!wop.is_done())
                co_return false;
            const std::string msg = "D18_OK";
            if (!co_await fh.async_write_at(0, reinterpret_cast<const uint8_t*>(msg.data()), static_cast<uint32_t>(msg.size())).with_timeout(500ms))
                co_return false;
            auto rd = co_await fh.async_read_at(0, static_cast<uint32_t>(msg.size())).with_timeout(500ms);
            fh.close();
            co_return rd.has_value() && std::string(rd->begin(), rd->end()) == msg;
        };
        auto coro = make_coro();
        EXPECT_TRUE(run_coro_on_pool(pool, coro));
        EXPECT_TRUE(wait_idle_for(pool));
    }
    EXPECT_EQ(worker_pool::global().stats().active_workers, 0u);

    {
        auto pool = worker_pool::create(make_io_pool_opts(2, false, true, true));
        ASSERT_TRUE(wait_workers(pool, 2));
        auto listener = fn::tcp_listener::bind(fast_task::as_expected, fn::address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        const uint16_t port = listener->local_address().port();

        auto make_srv = [&]() -> fast_task::task_coro<bool> {
            auto c = co_await listener->async_accept().as_expected();
            if (!c.has_value())
                co_return false;
            std::array<uint8_t, 8> buf{};
            auto n = co_await c->async_recv(std::span<uint8_t>(buf));
            if (n > 0)
                (void)co_await c->async_send(std::span<const uint8_t>(buf.data(), static_cast<size_t>(n)));
            co_await c->async_close();
            co_return true;
        };
        auto make_cli = [&]() -> fast_task::task_coro<bool> {
            auto c = co_await fn::tcp_socket::async_connect(fn::address("127.0.0.1", port)).as_expected();
            if (!c.has_value())
                co_return false;
            const std::array<uint8_t, 4> ping{'p', 'i', 'n', 'g'};
            if (co_await c->async_send(std::span<const uint8_t>(ping)) != 4)
                co_return false;
            std::array<uint8_t, 4> pong{};
            if (co_await c->async_recv(std::span<uint8_t>(pong)) != 4)
                co_return false;
            co_await c->async_close();
            co_return ping == pong;
        };
        auto srv = make_srv();
        auto cli = make_cli();
        pool.post(srv);
        pool.post(cli);
        EXPECT_TRUE(cli.sync_get());
        EXPECT_TRUE(srv.sync_get());
        listener->close();
        EXPECT_TRUE(wait_idle_for(pool));
    }
    EXPECT_EQ(worker_pool::global().stats().active_workers, 0u);
}

namespace fast_task::io::testing {
    FT_API void reset_backend() noexcept;
}

TEST(IOFallbackT3, PosixPollThreadPoolAndCustomBackendExtension) {
#ifdef _WIN32
    GTEST_SKIP() << "posix_poll/thread_pool/custom IO backends are POSIX-only";
#else
    struct restore_guard {
        ~restore_guard() { fast_task::io::testing::reset_backend(); }
    } restore;

    // 1. posix_poll backend: TCP loopback + async file round-trip.
    {
        fast_task::io::testing::reset_backend();
        fast_task::scheduler::io::backend::posix_poll cfg{};
        cfg.blocking_pool.fast_threads = 2;
        cfg.blocking_pool.slow_threads = 1;
        ASSERT_EQ(fast_task::scheduler::io::configure(cfg), fast_task::scheduler::io::configure_result::ok);
        ASSERT_EQ(fast_task::scheduler::io::current_backend(), fast_task::scheduler::io::active_backend::posix_poll);

        auto pool = worker_pool::create(make_io_pool_opts(2, false, true, true));
        ASSERT_TRUE(wait_workers(pool, 2));

        // TCP echo
        auto listener = fn::tcp_listener::bind(fast_task::as_expected, fn::address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        const uint16_t port = listener->local_address().port();
        auto make_srv = [&]() -> fast_task::task_coro<bool> {
            auto c = co_await listener->async_accept().as_expected();
            if (!c.has_value()) co_return false;
            std::array<uint8_t, 8> buf{};
            auto n = co_await c->async_recv(std::span<uint8_t>(buf));
            if (n > 0) (void)co_await c->async_send(std::span<const uint8_t>(buf.data(), static_cast<size_t>(n)));
            co_await c->async_close();
            co_return n == 4;
        };
        auto make_cli = [&]() -> fast_task::task_coro<bool> {
            auto c = co_await fn::tcp_socket::async_connect(fn::address("127.0.0.1", port)).as_expected();
            if (!c.has_value()) co_return false;
            const std::array<uint8_t, 4> ping{'p', 'o', 'l', 'l'};
            if (co_await c->async_send(std::span<const uint8_t>(ping)) != 4) co_return false;
            std::array<uint8_t, 4> pong{};
            if (co_await c->async_recv(std::span<uint8_t>(pong)) != 4) co_return false;
            co_await c->async_close();
            co_return ping == pong;
        };
        auto srv = make_srv();
        auto cli = make_cli();
        pool.post(srv);
        pool.post(cli);
        EXPECT_TRUE(cli.sync_get());
        EXPECT_TRUE(srv.sync_get());
        listener->close();

        // File round-trip routed to blocking_pool fast lane.
        temp_file_guard tf("posix_poll_file");
        const auto& path = tf.path;
        auto make_file_coro = [&]() -> fast_task::task_coro<bool> {
            auto fh = ff::file_handle::open(path, ff::open_mode::read_write, ff::on_open_action::always_new);
            const std::string msg = "POLL_FILE_OK";
            co_await fh.async_write_at(0, reinterpret_cast<const uint8_t*>(msg.data()), static_cast<uint32_t>(msg.size()));
            auto rd = co_await fh.async_read_at(0, static_cast<uint32_t>(msg.size()));
            fh.close();
            co_return std::string(rd.begin(), rd.end()) == msg;
        };
        auto file_coro = make_file_coro();
        EXPECT_TRUE(run_coro_on_pool(pool, file_coro));
        std::filesystem::remove(path);
        EXPECT_TRUE(wait_idle_for(pool));
    }

    // 2. Public thread_pool fallback backend.
    {
        fast_task::io::testing::reset_backend();
        fast_task::scheduler::io::backend::thread_pool cfg{};
        cfg.blocking_pool.fast_threads = 2;
        ASSERT_EQ(fast_task::scheduler::io::configure(cfg), fast_task::scheduler::io::configure_result::ok);
        ASSERT_EQ(fast_task::scheduler::io::current_backend(), fast_task::scheduler::io::active_backend::thread_pool);

        auto pool = worker_pool::create(make_io_pool_opts(2, false, true, true));
        ASSERT_TRUE(wait_workers(pool, 2));
        temp_file_guard tf("tp_backend_file");
        const auto& path = tf.path;
        auto make_file_coro = [&]() -> fast_task::task_coro<bool> {
            auto fh = ff::file_handle::open(path, ff::open_mode::read_write, ff::on_open_action::always_new);
            const std::string msg = "TP_OK";
            co_await fh.async_write_at(0, reinterpret_cast<const uint8_t*>(msg.data()), static_cast<uint32_t>(msg.size()));
            auto rd = co_await fh.async_read_at(0, static_cast<uint32_t>(msg.size()));
            fh.close();
            co_return std::string(rd.begin(), rd.end()) == msg;
        };
        auto file_coro = make_file_coro();
        EXPECT_TRUE(run_coro_on_pool(pool, file_coro));
        std::filesystem::remove(path);
        EXPECT_TRUE(wait_idle_for(pool));
    }

    // 3. Custom backend extension point: rejects bad ABI version; auto-routes unset file cap to blocking_pool.
    {
        fast_task::io::testing::reset_backend();
        struct mock_ctx {
            const fast_task::scheduler::io::custom_host_api* host = nullptr;
            std::atomic<int> submit_calls{0};
            std::atomic<int> shutdown_calls{0};
            std::atomic<bool> scratch_ok{false};
        } mctx;

        fast_task::scheduler::io::custom_backend_vtable bad_vt{};
        bad_vt.struct_size = sizeof(bad_vt);
        bad_vt.abi_version = fast_task::abi_version() + 1;
        bad_vt.submit = [](void*, fast_task::scheduler::io::custom_request_handle*, const fast_task::scheduler::io::custom_op_desc*) noexcept { return 0; };
        fast_task::scheduler::io::backend::custom bad_cfg{};
        bad_cfg.vtable = &bad_vt;
        EXPECT_EQ(fast_task::scheduler::io::configure(bad_cfg), fast_task::scheduler::io::configure_result::invalid_config);

        fast_task::scheduler::io::custom_backend_vtable vt{};
        vt.struct_size = sizeof(vt);
        vt.abi_version = fast_task::abi_version();
        // Deliberately leave native_file_io unset so file ops auto-route to glob.io.blocking_pool!
        vt.capabilities = static_cast<uint32_t>(fast_task::scheduler::io::capability::native_sockets);
        vt.user_data = &mctx;
        vt.init = [](void* ud, const fast_task::scheduler::io::custom_host_api* host) noexcept {
            static_cast<mock_ctx*>(ud)->host = host;
            return 0;
        };
        vt.shutdown = [](void* ud) noexcept {
            static_cast<mock_ctx*>(ud)->shutdown_calls.fetch_add(1, std::memory_order_relaxed);
        };
        vt.submit = [](void* ud, fast_task::scheduler::io::custom_request_handle* req, const fast_task::scheduler::io::custom_op_desc*) noexcept {
            auto* c = static_cast<mock_ctx*>(ud);
            c->submit_calls.fetch_add(1, std::memory_order_relaxed);
            int marker = 7;
            c->host->set_scratch(req, &marker);
            c->scratch_ok.store(c->host->get_scratch(req) == &marker, std::memory_order_relaxed);
            c->host->complete(req, -ENOTSUP, 0);
            return 0;
        };

        fast_task::scheduler::io::backend::custom cfg{};
        cfg.vtable = &vt;
        cfg.blocking_pool.fast_threads = 2;
        ASSERT_EQ(fast_task::scheduler::io::configure(cfg), fast_task::scheduler::io::configure_result::ok);
        ASSERT_EQ(fast_task::scheduler::io::current_backend(), fast_task::scheduler::io::active_backend::custom);

        auto pool = worker_pool::create(make_io_pool_opts(2, false, true, true));
        ASSERT_TRUE(wait_workers(pool, 2));

        // File op must succeed via blocking_pool without invoking custom submit!
        temp_file_guard tf("custom_backend_file");
        const auto& path = tf.path;
        auto make_file_coro = [&]() -> fast_task::task_coro<bool> {
            auto fh = ff::file_handle::open(path, ff::open_mode::read_write, ff::on_open_action::always_new);
            const std::string msg = "CUSTOM_FALLBACK_OK";
            co_await fh.async_write_at(0, reinterpret_cast<const uint8_t*>(msg.data()), static_cast<uint32_t>(msg.size()));
            auto rd = co_await fh.async_read_at(0, static_cast<uint32_t>(msg.size()));
            fh.close();
            co_return std::string(rd.begin(), rd.end()) == msg;
        };
        auto file_coro = make_file_coro();
        EXPECT_TRUE(run_coro_on_pool(pool, file_coro));
        std::filesystem::remove(path);
        EXPECT_EQ(mctx.submit_calls.load(), 0);

        // Socket connect hits custom submit and verifies scratch slot round-trip.
        auto make_sock_coro = [&]() -> fast_task::task_coro<bool> {
            auto r = co_await fn::tcp_socket::async_connect(fn::address("127.0.0.1", 1)).as_expected();
            co_return !r.has_value();
        };
        auto sock_coro = make_sock_coro();
        EXPECT_TRUE(run_coro_on_pool(pool, sock_coro));
        EXPECT_GE(mctx.submit_calls.load(), 1);
        EXPECT_TRUE(mctx.scratch_ok.load());
        EXPECT_TRUE(wait_idle_for(pool));

        fast_task::io::testing::reset_backend();
        EXPECT_GE(mctx.shutdown_calls.load(), 1);
    }
#endif
}
