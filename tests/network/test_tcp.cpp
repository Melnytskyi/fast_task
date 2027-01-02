// Copyright Danyil Melnytskyi 2025-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <fast_task/file.hpp>
#include <fast_task/net.hpp>
#include <helpers.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
    #ifndef WIN32_LEAN_AND_MEAN
        #define WIN32_LEAN_AND_MEAN
    #endif
    #ifndef NOMINMAX
        #define NOMINMAX
    #endif
    #include <Windows.h>
#endif

using namespace fast_task::net;
namespace ft = fast_task;

class TcpTest : public SchedulerFixture {};

// ---------------------------------------------------------------------------
// Basic connect / send / recv
// ---------------------------------------------------------------------------

TEST_F(TcpTest, ConnectSendRecv) {
    run_task([] {
        auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        uint16_t port = listener->local_address().port();

        const std::string msg = "hello tcp";

        auto client = ft::task::create([&] {
            auto sock = tcp_socket::connect(fast_task::as_expected, address("127.0.0.1", port));
            ASSERT_TRUE(sock.has_value());
            int32_t sent = sock->send(
                std::span<const uint8_t>{reinterpret_cast<const uint8_t*>(msg.data()), msg.size()});
            EXPECT_EQ(sent, static_cast<int32_t>(msg.size()));
            sock->close();
        });
        ft::scheduler::start(client);

        auto conn = listener->accept(fast_task::as_expected);
        ASSERT_TRUE(conn.has_value());

        std::vector<uint8_t> buf(64, 0);
        int32_t n = conn->recv(std::span(buf));
        EXPECT_EQ(n, static_cast<int32_t>(msg.size()));
        EXPECT_EQ(std::string(buf.begin(), buf.begin() + n), msg);

        conn->close();
        listener->close();
        client.await_task();
    });
}

// ---------------------------------------------------------------------------
// Large transfer (exercises buffered sends/recvs)
// ---------------------------------------------------------------------------

TEST_F(TcpTest, LargeTransfer) {
    constexpr size_t DATA_SIZE = 128 * 1024;
    std::vector<uint8_t> send_data(DATA_SIZE);
    for (size_t i = 0; i < DATA_SIZE; ++i)
        send_data[i] = static_cast<uint8_t>(i & 0xFF);

    run_task([&] {
        auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        uint16_t port = listener->local_address().port();

        auto sender = ft::task::create([&] {
            auto sock = tcp_socket::connect(fast_task::as_expected, address("127.0.0.1", port));
            ASSERT_TRUE(sock.has_value());
            size_t sent_total = 0;
            while (sent_total < DATA_SIZE) {
                int32_t n = sock->send(std::span<const uint8_t>{send_data.data() + sent_total,
                                                                 DATA_SIZE - sent_total});
                ASSERT_GT(n, 0);
                sent_total += static_cast<size_t>(n);
            }
            sock->shutdown(shutdown_mode::write);
        });
        ft::scheduler::start(sender);

        auto conn = listener->accept(fast_task::as_expected);
        ASSERT_TRUE(conn.has_value());
        listener->close();

        std::vector<uint8_t> recv_data;
        recv_data.reserve(DATA_SIZE);
        std::array<uint8_t, 8192> tmp{};
        while (true) {
            int32_t n = conn->recv(std::span(tmp));
            if (n <= 0)
                break;
            recv_data.insert(recv_data.end(), tmp.begin(), tmp.begin() + n);
        }
        conn->close();
        sender.await_task();

        ASSERT_EQ(recv_data.size(), DATA_SIZE);
        EXPECT_EQ(recv_data, send_data);
    });
}

// ---------------------------------------------------------------------------
// Vectored send / recv
// ---------------------------------------------------------------------------

TEST_F(TcpTest, VectoredSendRecv) {
    run_task([] {
        auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        uint16_t port = listener->local_address().port();

        auto client = ft::task::create([&] {
            auto sock = tcp_socket::connect(fast_task::as_expected, address("127.0.0.1", port));
            ASSERT_TRUE(sock.has_value());

            const uint8_t a[] = {'A', 'B'};
            const uint8_t b[] = {'C', 'D', 'E'};
            std::array<std::span<const uint8_t>, 2> bufs{std::span<const uint8_t>(a, 2),
                                                          std::span<const uint8_t>(b, 3)};
            int32_t sent = sock->sendv(std::span(bufs));
            EXPECT_EQ(sent, 5);
            sock->close();
        });
        ft::scheduler::start(client);

        auto conn = listener->accept(fast_task::as_expected);
        ASSERT_TRUE(conn.has_value());

        std::array<uint8_t, 2> r1{};
        std::array<uint8_t, 3> r2{};
        std::array<std::span<uint8_t>, 2> rbufs{std::span<uint8_t>(r1), std::span<uint8_t>(r2)};
        int32_t n = conn->recvv(std::span(rbufs));
        EXPECT_EQ(n, 5);
        EXPECT_EQ(r1[0], 'A');
        EXPECT_EQ(r1[1], 'B');
        EXPECT_EQ(r2[0], 'C');
        EXPECT_EQ(r2[1], 'D');
        EXPECT_EQ(r2[2], 'E');

        conn->close();
        listener->close();
        client.await_task();
    });
}

// ---------------------------------------------------------------------------
// Multiple sequential accepts
// ---------------------------------------------------------------------------

TEST_F(TcpTest, MultipleAccepts) {
    run_task([] {
        auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        uint16_t port = listener->local_address().port();

        constexpr int N = 4;
        std::vector<ft::task> clients;
        clients.reserve(N);

        for (int i = 0; i < N; ++i) {
            auto t = ft::task::create([&, i] {
                auto sock = tcp_socket::connect(fast_task::as_expected, address("127.0.0.1", port));
                ASSERT_TRUE(sock.has_value());
                auto val = static_cast<uint8_t>(i + 1);
                sock->send(std::span<const uint8_t>(&val, 1));
                sock->close();
            });
            ft::scheduler::start(t);
            clients.push_back(std::move(t));
        }

        int total = 0;
        for (int i = 0; i < N; ++i) {
            auto conn = listener->accept(fast_task::as_expected);
            ASSERT_TRUE(conn.has_value());
            uint8_t buf{};
            conn->recv(std::span<uint8_t>(&buf, 1));
            total += buf;
            conn->close();
        }
        listener->close();

        for (auto& t : clients)
            t.await_task();

        EXPECT_EQ(total, 1 + 2 + 3 + 4);
    });
}

// ---------------------------------------------------------------------------
// Shutdown write half then read remaining data
// ---------------------------------------------------------------------------

TEST_F(TcpTest, ShutdownWrite) {
    run_task([] {
        auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        uint16_t port = listener->local_address().port();

        auto client = ft::task::create([&] {
            auto sock = tcp_socket::connect(fast_task::as_expected, address("127.0.0.1", port));
            ASSERT_TRUE(sock.has_value());
            const uint8_t data[] = {'X', 'Y', 'Z'};
            sock->send(std::span<const uint8_t>(data, 3));
            sock->shutdown(shutdown_mode::write); // signal EOF to server
        });
        ft::scheduler::start(client);

        auto conn = listener->accept(fast_task::as_expected);
        ASSERT_TRUE(conn.has_value());

        std::vector<uint8_t> all;
        std::array<uint8_t, 16> tmp{};
        while (true) {
            int32_t n = conn->recv(std::span(tmp));
            if (n <= 0)
                break;
            all.insert(all.end(), tmp.begin(), tmp.begin() + n);
        }
        conn->close();
        listener->close();
        client.await_task();

        ASSERT_EQ(all.size(), 3u);
        EXPECT_EQ(all[0], 'X');
        EXPECT_EQ(all[1], 'Y');
        EXPECT_EQ(all[2], 'Z');
    });
}

// ---------------------------------------------------------------------------
// local_address / remote_address
// ---------------------------------------------------------------------------

TEST_F(TcpTest, LocalAndRemoteAddress) {
    run_task([] {
        auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        uint16_t listen_port = listener->local_address().port();
        EXPECT_GT(listen_port, 0u);

        std::atomic<uint16_t> client_local_port{0};
        auto client = ft::task::create([&] {
            auto sock = tcp_socket::connect(fast_task::as_expected, address("127.0.0.1", listen_port));
            ASSERT_TRUE(sock.has_value());
            client_local_port = sock->local_address().port();
            EXPECT_EQ(sock->remote_address().port(), listen_port);
            sock->close();
        });
        ft::scheduler::start(client);

        auto conn = listener->accept(fast_task::as_expected);
        ASSERT_TRUE(conn.has_value());
        EXPECT_EQ(conn->local_address().port(), listen_port);

        conn->close();
        listener->close();
        client.await_task();
        EXPECT_GT(client_local_port.load(), 0u);
    });
}

// ---------------------------------------------------------------------------
// send_file / sendv_file / active cancellation
// ---------------------------------------------------------------------------

TEST_F(TcpTest, SendFileLargeAndSliced) {
    constexpr size_t FILE_SIZE = 150 * 1024;
    constexpr size_t SLICE_OFFSET = 4096;
    constexpr size_t SLICE_LEN = 80000;

    std::vector<uint8_t> file_bytes(FILE_SIZE);
    for (size_t i = 0; i < FILE_SIZE; ++i)
        file_bytes[i] = static_cast<uint8_t>(i & 0xFF);

    const auto tmp_path = std::filesystem::temp_directory_path() / "ft_tcp_sendfile_test.bin";
    std::filesystem::remove(tmp_path);

    run_task([&] {
        {
            auto f = ft::file::file_handle::open(tmp_path, ft::file::open_mode::read_write, ft::file::on_open_action::always_new);
            ASSERT_TRUE(f.is_open());
            f.write(file_bytes.data(), static_cast<uint32_t>(file_bytes.size()));
            f.flush();
        }

        auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        uint16_t port = listener->local_address().port();

        // Part A: full file via path (data_len == 0 -> UINT32_MAX)
        {
            auto sender = ft::task::create([&] {
                auto sock = tcp_socket::connect(fast_task::as_expected, address("127.0.0.1", port));
                ASSERT_TRUE(sock.has_value());
                std::string path_str = tmp_path.string();
                int32_t sent = sock->send_file(path_str.c_str(), path_str.size(), 0, 0, 0);
                EXPECT_EQ(sent, static_cast<int32_t>(FILE_SIZE));
                sock->shutdown(shutdown_mode::write);
            });
            ft::scheduler::start(sender);

            auto conn = listener->accept(fast_task::as_expected);
            ASSERT_TRUE(conn.has_value());
            std::vector<uint8_t> recvd;
            recvd.reserve(FILE_SIZE);
            std::array<uint8_t, 8192> buf{};
            while (true) {
                int32_t n = conn->recv(std::span(buf));
                if (n <= 0)
                    break;
                recvd.insert(recvd.end(), buf.begin(), buf.begin() + n);
            }
            conn->close();
            sender.await_task();
            EXPECT_EQ(recvd.size(), FILE_SIZE);
            EXPECT_EQ(recvd, file_bytes);
        }

        // Part B: sliced file_handle (offset = 4096, data_len = 80000)
        {
            auto fh = ft::file::file_handle::open(tmp_path, ft::file::open_mode::read, ft::file::on_open_action::open_exists);
            ASSERT_TRUE(fh.is_open());

            auto sender = ft::task::create([&] {
                auto sock = tcp_socket::connect(fast_task::as_expected, address("127.0.0.1", port));
                ASSERT_TRUE(sock.has_value());
                int32_t sent = sock->send_file(fh, static_cast<uint32_t>(SLICE_LEN), SLICE_OFFSET, 0);
                EXPECT_EQ(sent, static_cast<int32_t>(SLICE_LEN));
                sock->shutdown(shutdown_mode::write);
            });
            ft::scheduler::start(sender);

            auto conn = listener->accept(fast_task::as_expected);
            ASSERT_TRUE(conn.has_value());
            std::vector<uint8_t> recvd;
            recvd.reserve(SLICE_LEN);
            std::array<uint8_t, 8192> buf{};
            while (true) {
                int32_t n = conn->recv(std::span(buf));
                if (n <= 0)
                    break;
                recvd.insert(recvd.end(), buf.begin(), buf.begin() + n);
            }
            conn->close();
            sender.await_task();

            std::vector<uint8_t> expected(
                file_bytes.begin() + SLICE_OFFSET,
                file_bytes.begin() + SLICE_OFFSET + SLICE_LEN
            );
            EXPECT_EQ(recvd, expected);
        }

        listener->close();
    });

    std::filesystem::remove(tmp_path);
}

TEST_F(TcpTest, SendvFilePrefixAndPostfix) {
    constexpr size_t SLICE_OFFSET = 1024;
    constexpr size_t SLICE_LEN = 100 * 1024;
    constexpr size_t FILE_SIZE = SLICE_OFFSET + SLICE_LEN + 512;

    std::vector<uint8_t> file_bytes(FILE_SIZE);
    for (size_t i = 0; i < FILE_SIZE; ++i)
        file_bytes[i] = static_cast<uint8_t>((i * 5 + 11) & 0xFF);

    const std::string prefix_str = "HDR:";
    const std::string postfix_str = ":TRL";
    const auto tmp_path = std::filesystem::temp_directory_path() / "ft_tcp_sendvfile_test.bin";
    std::filesystem::remove(tmp_path);

    run_task([&] {
        {
            auto f = ft::file::file_handle::open(tmp_path, ft::file::open_mode::read_write, ft::file::on_open_action::always_new);
            ASSERT_TRUE(f.is_open());
            f.write(file_bytes.data(), static_cast<uint32_t>(file_bytes.size()));
            f.flush();
        }
        auto fh = ft::file::file_handle::open(tmp_path, ft::file::open_mode::read, ft::file::on_open_action::open_exists);
        ASSERT_TRUE(fh.is_open());

        auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        uint16_t port = listener->local_address().port();

        auto sender = ft::task::create([&] {
            auto sock = tcp_socket::connect(fast_task::as_expected, address("127.0.0.1", port));
            ASSERT_TRUE(sock.has_value());
            std::span<const uint8_t> prefix{reinterpret_cast<const uint8_t*>(prefix_str.data()), prefix_str.size()};
            std::span<const uint8_t> postfix{reinterpret_cast<const uint8_t*>(postfix_str.data()), postfix_str.size()};
            int32_t sent = sock->sendv_file(prefix, postfix, fh, static_cast<uint32_t>(SLICE_LEN), SLICE_OFFSET, 0);
            EXPECT_EQ(sent, static_cast<int32_t>(prefix_str.size() + SLICE_LEN + postfix_str.size()));
            sock->shutdown(shutdown_mode::write);
        });
        ft::scheduler::start(sender);

        auto conn = listener->accept(fast_task::as_expected);
        ASSERT_TRUE(conn.has_value());
        listener->close();

        std::vector<uint8_t> recvd;
        recvd.reserve(prefix_str.size() + SLICE_LEN + postfix_str.size());
        std::array<uint8_t, 8192> buf{};
        while (true) {
            int32_t n = conn->recv(std::span(buf));
            if (n <= 0)
                break;
            recvd.insert(recvd.end(), buf.begin(), buf.begin() + n);
        }
        conn->close();
        sender.await_task();

        EXPECT_EQ(recvd.size(), prefix_str.size() + SLICE_LEN + postfix_str.size());
        std::vector<uint8_t> expected;
        expected.reserve(prefix_str.size() + SLICE_LEN + postfix_str.size());
        expected.insert(expected.end(), prefix_str.begin(), prefix_str.end());
        expected.insert(expected.end(), file_bytes.begin() + SLICE_OFFSET, file_bytes.begin() + SLICE_OFFSET + SLICE_LEN);
        expected.insert(expected.end(), postfix_str.begin(), postfix_str.end());
        EXPECT_EQ(recvd, expected);
    });

    std::filesystem::remove(tmp_path);
}

TEST_F(TcpTest, CancelActiveAcceptAndRecv) {
    run_task([] {
        auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        uint16_t port = listener->local_address().port();

        // Cancel an active accept via ~native_state()
        {
            opaque_network_state st;
            std::optional<tcp_socket> res;
            auto dummy = ft::task::create([] {});
            ASSERT_FALSE(listener->enter_accept(dummy, st, res));
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
        }

        // Listener must remain usable after accept cancellation
        auto client = ft::task::create([&] {
            auto sock = tcp_socket::connect(fast_task::as_expected, address("127.0.0.1", port));
            ASSERT_TRUE(sock.has_value());
            std::this_thread::sleep_for(std::chrono::milliseconds(40));
            const std::string msg = "after_cancel";
            int32_t sent = sock->send(std::span<const uint8_t>{
                reinterpret_cast<const uint8_t*>(msg.data()), msg.size()
            });
            EXPECT_EQ(sent, static_cast<int32_t>(msg.size()));
            sock->close();
        });
        ft::scheduler::start(client);

        auto conn = listener->accept(fast_task::as_expected);
        ASSERT_TRUE(conn.has_value());

        // Cancel an active recv on conn via ~native_state()
        {
            opaque_network_state st;
            int32_t bytes_read = 0;
            std::array<uint8_t, 64> tmp{};
            auto dummy = ft::task::create([] {});
            ASSERT_FALSE(conn->enter_recv(dummy, st, bytes_read, std::span(tmp)));
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
        }

        // Socket must still receive cleanly after recv cancellation
        std::array<uint8_t, 64> buf{};
        int32_t n = conn->recv(std::span(buf));
        ASSERT_EQ(n, 12);
        EXPECT_EQ(std::string(reinterpret_cast<char*>(buf.data()), static_cast<size_t>(n)), "after_cancel");

        conn->close();
        listener->close();
        client.await_task();
    });
}

TEST_F(TcpTest, SendFileAndSendvFilePeerCloseNoSigpipe) {
    constexpr size_t FILE_SIZE = 512 * 1024;
    std::vector<uint8_t> file_bytes(FILE_SIZE, 0xAB);
    const auto tmp_path = std::filesystem::temp_directory_path() / "ft_tcp_sigpipe_test.bin";
    std::filesystem::remove(tmp_path);

    run_task([&] {
        {
            auto f = ft::file::file_handle::open(tmp_path, ft::file::open_mode::read_write, ft::file::on_open_action::always_new);
            ASSERT_TRUE(f.is_open());
            f.write(file_bytes.data(), static_cast<uint32_t>(file_bytes.size()));
            f.flush();
        }
        auto fh = ft::file::file_handle::open(tmp_path, ft::file::open_mode::read, ft::file::on_open_action::open_exists);
        ASSERT_TRUE(fh.is_open());

        auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        uint16_t port = listener->local_address().port();

        // Part A: send_file after peer closes socket -> must throw without SIGPIPE crash
        {
            std::atomic<bool> peer_closed{false};
            auto sender = ft::task::create([&] {
                auto sock = tcp_socket::connect(fast_task::as_expected, address("127.0.0.1", port));
                ASSERT_TRUE(sock.has_value());
                while (!peer_closed.load(std::memory_order_acquire))
                    ft::this_task::sleep_for(std::chrono::milliseconds(1));
                ft::this_task::sleep_for(std::chrono::milliseconds(20));
                EXPECT_THROW((void)sock->send_file(fh, static_cast<uint32_t>(FILE_SIZE), 0, 0), fast_task::io_exception);
                sock->close();
            });
            ft::scheduler::start(sender);

            auto conn = listener->accept(fast_task::as_expected);
            ASSERT_TRUE(conn.has_value());
            conn->close();
            peer_closed.store(true, std::memory_order_release);
            sender.await_task();
        }

        // Part B: sendv_file after peer closes socket -> must throw without SIGPIPE crash
        {
            std::atomic<bool> peer_closed{false};
            const std::string pre = "HDR:";
            const std::string post = ":TRL";
            auto sender = ft::task::create([&] {
                auto sock = tcp_socket::connect(fast_task::as_expected, address("127.0.0.1", port));
                ASSERT_TRUE(sock.has_value());
                while (!peer_closed.load(std::memory_order_acquire))
                    ft::this_task::sleep_for(std::chrono::milliseconds(1));
                ft::this_task::sleep_for(std::chrono::milliseconds(20));
                std::span<const uint8_t> p1(reinterpret_cast<const uint8_t*>(pre.data()), pre.size());
                std::span<const uint8_t> p2(reinterpret_cast<const uint8_t*>(post.data()), post.size());
                EXPECT_THROW((void)sock->sendv_file(p1, p2, fh, static_cast<uint32_t>(FILE_SIZE), 0, 0), fast_task::io_exception);
                sock->close();
            });
            ft::scheduler::start(sender);

            auto conn = listener->accept(fast_task::as_expected);
            ASSERT_TRUE(conn.has_value());
            conn->close();
            peer_closed.store(true, std::memory_order_release);
            sender.await_task();
        }

        listener->close();
    });

    std::filesystem::remove(tmp_path);
}

TEST_F(TcpTest, FdReuseAfterSocketDestructorWithOutlivingState) {
    run_task([] {
        auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        uint16_t port = listener->local_address().port();

        std::atomic<bool> stop_c1{false};
        auto c1_task = ft::task::create([&] {
            auto s = tcp_socket::connect(fast_task::as_expected, address("127.0.0.1", port));
            if (s.has_value()) {
                while (!stop_c1.load(std::memory_order_acquire))
                    ft::this_task::sleep_for(std::chrono::milliseconds(2));
                s->close();
            }
        });
        ft::scheduler::start(c1_task);

        std::optional<tcp_socket> s1 = listener->accept();
        ASSERT_TRUE(s1.has_value());

        // Arm enter_recv on s1, keep st_old alive AFTER s1 is destroyed via ~manager()
        opaque_network_state st_old;
        int32_t br = 0;
        std::array<uint8_t, 16> tmp{};
        auto dummy = ft::task::create([] {});
        ASSERT_FALSE(s1->enter_recv(dummy, st_old, br, std::span(tmp)));
        std::this_thread::sleep_for(std::chrono::milliseconds(15));

        std::atomic<bool> send_now{false};
        auto c2_task = ft::task::create([&] {
            auto s2_cli = tcp_socket::connect(fast_task::as_expected, address("127.0.0.1", port));
            ASSERT_TRUE(s2_cli.has_value());
            while (!send_now.load(std::memory_order_acquire))
                ft::this_task::sleep_for(std::chrono::milliseconds(1));
            ft::this_task::sleep_for(std::chrono::milliseconds(40));
            const uint8_t msg[3] = {'O', 'K', '!'};
            EXPECT_EQ(s2_cli->send(std::span<const uint8_t>(msg, 3)), 3);
            s2_cli->close();
        });
        ft::scheduler::start(c2_task);
        std::this_thread::sleep_for(std::chrono::milliseconds(15));

        // Destroy s1 without close() -> ~manager() must clean epoll slot before ::close(fd)
        s1.reset();
        auto s2 = listener->accept(fast_task::as_expected);
        ASSERT_TRUE(s2.has_value());
        send_now.store(true, std::memory_order_release);

        // New socket on potentially reused FD must recv cleanly even while st_old still exists
        std::array<uint8_t, 8> buf{};
        int32_t n = s2->recv(std::span<uint8_t>(buf.data(), 3));
        EXPECT_EQ(n, 3);
        EXPECT_EQ(buf[0], 'O');
        EXPECT_EQ(buf[1], 'K');
        EXPECT_EQ(buf[2], '!');

        s2->close();
        st_old.release();
        stop_c1.store(true, std::memory_order_release);
        c2_task.await_task();
        c1_task.await_task();
        listener->close();
    });
}

TEST(TcpDriverDeadlockTest, CancelInFlightStateInsideSingleFixedDriverWorker) {
    for (bool enable_counters : {false, true}) {
        ft::scheduler::shut_down();
        {
            ft::scheduler::worker_pool_options gopts;
            gopts.start_with_worker_per_core = false;
            gopts.fixed_workers = true;
            gopts.min_workers = 1;
            gopts.max_workers = 1;
            gopts.initial_workers = 1;
            gopts.allow_driver_polling = true;
            gopts.enable_counters = enable_counters;
            ft::scheduler::worker_pool::configure_global(gopts);
        }
        ft::scheduler::explicit_start_timer();

        std::atomic<bool> done{false};
        auto t = ft::task::create([&] {
            auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
            ASSERT_TRUE(listener.has_value());

            // Schedule a timer task so the single fixed driver worker parks on driver_context
            // and runs this task via the poll->run_batch cycle.
            std::atomic<bool> timer_cancelled_ok{false};
            auto cancel_timer_task = ft::task::create([&] {
                opaque_network_state st;
                std::optional<tcp_socket> res;
                auto dummy = ft::task::create([] {});
                ASSERT_FALSE(listener->enter_accept(dummy, st, res));
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
                // ~opaque_network_state() runs inside this scheduled task: must NOT deadlock on driver_lock!
                st.release();
                timer_cancelled_ok.store(true, std::memory_order_release);
            });
            ft::scheduler::schedule(cancel_timer_task, std::chrono::milliseconds(15));
            cancel_timer_task.await_task();
            EXPECT_TRUE(timer_cancelled_ok.load(std::memory_order_acquire));

            listener->close();
            done.store(true, std::memory_order_release);
        });
        ft::scheduler::start(t);
        t.await_task();
        EXPECT_TRUE(done.load(std::memory_order_acquire));

        ft::scheduler::shut_down();
        ft::scheduler::worker_pool::configure_global({});
    }
}

namespace {
    size_t count_open_fds() {
#ifdef _WIN32
        DWORD handle_count = 0;
        if (::GetProcessHandleCount(::GetCurrentProcess(), &handle_count))
            return static_cast<size_t>(handle_count);
        return 0;
#else
        size_t count = 0;
        std::error_code ec;
        for (auto it = std::filesystem::directory_iterator("/proc/self/fd", ec);
             !ec && it != std::filesystem::directory_iterator();
             it.increment(ec)) {
            std::error_code link_ec;
            const auto target = std::filesystem::read_symlink(it->path(), link_ec);
            if (!link_ec) {
                const auto s = target.native();
                // Exclude lazy per-worker io_uring rings and their wakeup eventfds.
                if (s == "anon_inode:[io_uring]" || s == "anon_inode:[eventfd]")
                    continue;
            }
            ++count;
        }
        return count;
#endif
    }

    std::string dump_open_fds() {
#ifdef _WIN32
        return "(unavailable on Windows)";
#else
        std::string out;
        std::error_code ec;
        for (auto it = std::filesystem::directory_iterator("/proc/self/fd", ec);
             !ec && it != std::filesystem::directory_iterator();
             it.increment(ec)) {
            std::error_code link_ec;
            const auto target = std::filesystem::read_symlink(it->path(), link_ec);
            if (!out.empty())
                out += ", ";
            out += it->path().filename().string();
            out += "->";
            out += link_ec ? std::string("?") : target.string();
        }
        return out;
#endif
    }
} // namespace

TEST_F(TcpTest, ConcurrentAcceptImmediateCancelNoFdLeak) {
    run_task([] {
        auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        const uint16_t port = listener->local_address().port();

        // Warm up with the same 2-client accept+cancel pattern before measuring baseline open FDs/handles
        // (avoids counting lazy worker/Winsock handle creation on Windows).
        {
            std::atomic<bool> stop_warmup{false};
            std::vector<ft::task> warmup_clients;
            for (int t = 0; t < 2; ++t) {
                auto ct = ft::task::create([port, &stop_warmup] {
                    while (!stop_warmup.load(std::memory_order_acquire)) {
                        auto s = tcp_socket::connect(fast_task::as_expected, address("127.0.0.1", port));
                        if (s.has_value())
                            s->close();
                    }
                });
                ft::scheduler::start(ct);
                warmup_clients.push_back(std::move(ct));
            }
            for (int i = 0; i < 4; ++i) {
                opaque_network_state st;
                std::optional<tcp_socket> res;
                auto dummy = ft::task::create([] {});
                if (!listener->enter_accept(dummy, st, res)) {
                    std::this_thread::yield();
                    st.release();
                }
                if (res.has_value())
                    res->close();
            }
            stop_warmup.store(true, std::memory_order_release);
            for (auto& ct : warmup_clients)
                ct.await_task();
        }
        const size_t baseline_fds = count_open_fds();

        constexpr int kIterations = 40;
        std::atomic<bool> stop_clients{false};
        std::vector<ft::task> clients;
        for (int t = 0; t < 2; ++t) {
            auto ct = ft::task::create([port, &stop_clients] {
                while (!stop_clients.load(std::memory_order_acquire)) {
                    auto s = tcp_socket::connect(fast_task::as_expected, address("127.0.0.1", port));
                    if (s.has_value())
                        s->close();
                }
            });
            ft::scheduler::start(ct);
            clients.push_back(std::move(ct));
        }

        for (int i = 0; i < kIterations; ++i) {
            opaque_network_state st;
            std::optional<tcp_socket> res;
            auto dummy = ft::task::create([] {});
            if (!listener->enter_accept(dummy, st, res)) {
                if ((i & 1) == 0)
                    std::this_thread::yield();
                st.release();
            }
            if (res.has_value())
                res->close();
        }

        stop_clients.store(true, std::memory_order_release);
        for (auto& ct : clients)
            ct.await_task();

        // Drain any remaining queued backlog connections on listener before closing.
        listener->close();
        const size_t after_fds = count_open_fds();
        EXPECT_LE(after_fds, baseline_fds) << "open fds: " << dump_open_fds();
    });
}

TEST(TcpDriverDeadlockTest, NativeCloseWithGlobalMaxWorkersZero) {
    auto configure_zero_global = [] {
        ft::scheduler::shut_down();
        ft::scheduler::worker_pool_options gopts;
        gopts.start_with_worker_per_core = false;
        gopts.fixed_workers = true;
        gopts.min_workers = 0;
        gopts.max_workers = 0;
        gopts.initial_workers = 0;
        gopts.allow_driver_polling = true;
        ft::scheduler::worker_pool::configure_global(gopts);
    };

    // Case A: 0 pools and 0 global workers -> native close/reset must not deadlock or spawn global workers.
    configure_zero_global();
    {
        auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        EXPECT_TRUE(listener->is_open());
        listener->close();
        EXPECT_FALSE(listener->is_open());
        EXPECT_EQ(ft::scheduler::worker_pool::global().stats().active_workers, 0u);
    }

    // Case B: isolated pool active while global max_workers == 0 -> native close and reset must succeed.
    {
        ft::scheduler::worker_pool_options popts;
        popts.start_with_worker_per_core = false;
        popts.fixed_workers = true;
        popts.min_workers = 2;
        popts.max_workers = 2;
        popts.initial_workers = 2;
        popts.allow_driver_polling = true;
        auto pool = ft::scheduler::worker_pool::create(popts);

        auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        const uint16_t port = listener->local_address().port();

        std::optional<tcp_socket> client_sock;
        std::optional<tcp_socket> server_sock;

        auto accept_task = ft::task::create([&] {
            server_sock = listener->accept();
        });
        auto connect_task = ft::task::create([&] {
            client_sock = tcp_socket::connect(address("127.0.0.1", port));
        });
        pool.post(accept_task);
        pool.post(connect_task);
        accept_task.await_task();
        connect_task.await_task();

        ASSERT_TRUE(server_sock.has_value());
        ASSERT_TRUE(client_sock.has_value());
        EXPECT_TRUE(server_sock->is_open());
        EXPECT_TRUE(client_sock->is_open());

        // Close & reset directly from native test thread.
        server_sock->close();
        client_sock->reset();
        listener->close();

        EXPECT_FALSE(server_sock->is_open());
        EXPECT_FALSE(client_sock->is_open());
        EXPECT_FALSE(listener->is_open());
        EXPECT_EQ(ft::scheduler::worker_pool::global().stats().active_workers, 0u);
    }

    ft::scheduler::shut_down();
    ft::scheduler::worker_pool::configure_global({});
}

TEST(TcpShutdownDrainTest, CancelFastConnectLinkedSqeAndShutdownDrain) {
    ft::scheduler::shut_down();
    ft::scheduler::worker_pool_options gopts;
    gopts.start_with_worker_per_core = false;
    gopts.fixed_workers = true;
    gopts.min_workers = 1;
    gopts.max_workers = 1;
    gopts.initial_workers = 1;
    gopts.allow_driver_polling = true;
    ft::scheduler::worker_pool::configure_global(gopts);

    {
        auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        const uint16_t port = listener->local_address().port();

        // Repeatedly start fast_connect (linked connect+send SQEs on io_uring) and immediately cancel.
        for (int i = 0; i < 32; ++i) {
            std::vector<uint8_t> payload(64, static_cast<uint8_t>(i & 0xFF));
            int32_t sent_len = static_cast<int32_t>(payload.size());
            std::optional<tcp_socket> sock_res;
            opaque_network_state st;
            auto dummy = ft::task::create([] {});
            if (!tcp_socket::enter_connect(
                    dummy,
                    st,
                    sock_res,
                    address("127.0.0.1", port),
                    payload.data(),
                    sent_len
                )) {
                st.release();
            }
            if (sock_res.has_value())
                sock_res->close();
        }

        // Leave an in-flight accept and fast_connect active through scheduler::shut_down().
        std::vector<uint8_t> final_payload(128, 0x5A);
        int32_t final_len = static_cast<int32_t>(final_payload.size());
        std::optional<tcp_socket> final_client;
        std::optional<tcp_socket> final_accepted;
        opaque_network_state accept_state;
        opaque_network_state connect_state;
        auto accept_task = ft::task::create([] {});
        auto connect_task = ft::task::create([] {});

        (void)listener->enter_accept(accept_task, accept_state, final_accepted);
        (void)tcp_socket::enter_connect(
            connect_task,
            connect_state,
            final_client,
            address("127.0.0.1", port),
            final_payload.data(),
            final_len
        );

        ft::scheduler::shut_down();
    }

    ft::scheduler::shut_down();
    ft::scheduler::worker_pool::configure_global({});
}

#if !defined(_WIN32)
TEST(TcpShutdownDrainTest, ProcessExitRunsIoReactorShutdownDrainWithLiveOps) {
    const std::string prev_style = GTEST_FLAG_GET(death_test_style);
    struct style_restore_guard {
        std::string prev;
        ~style_restore_guard() { GTEST_FLAG_SET(death_test_style, prev); }
    } restore_guard{prev_style};
    // Use threadsafe (fork+exec) so the child starts with its own fresh io_uring ring
    // instead of mutating a parent ring inherited across fork().
    GTEST_FLAG_SET(death_test_style, "threadsafe");
    ASSERT_EXIT(
        {
            ft::scheduler::shut_down();
            ft::scheduler::worker_pool_options gopts;
            gopts.start_with_worker_per_core = false;
            gopts.fixed_workers = true;
            gopts.min_workers = 1;
            gopts.max_workers = 1;
            gopts.initial_workers = 1;
            gopts.allow_driver_polling = true;
            ft::scheduler::worker_pool::configure_global(gopts);

            // Keep live accept/connect handles active until std::exit -> ~scheduler_runtime().
            static auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
            if (!listener.has_value())
                std::exit(2);
            const uint16_t port = listener->local_address().port();
            static std::vector<uint8_t> payload(64, 0x3C);
            static int32_t sent_len = static_cast<int32_t>(payload.size());
            static std::optional<tcp_socket> sock_res;
            static std::optional<tcp_socket> accepted_res;
            static opaque_network_state accept_state;
            static opaque_network_state connect_state;
            static auto accept_task = ft::task::create([] {});
            static auto connect_task = ft::task::create([] {});
            (void)listener->enter_accept(accept_task, accept_state, accepted_res);
            (void)tcp_socket::enter_connect(
                connect_task,
                connect_state,
                sock_res,
                address("127.0.0.1", port),
                payload.data(),
                sent_len
            );
            std::exit(0);
        },
        ::testing::ExitedWithCode(0),
        ""
    );
}
#endif

TEST(TcpShutdownDrainTest, MultiRestartAndHighConcurrencySaturationCleanlyDrains) {
    for (int round = 0; round < 3; ++round) {
        ft::scheduler::shut_down();
        ft::scheduler::worker_pool_options gopts;
        gopts.start_with_worker_per_core = false;
        gopts.min_workers = 2;
        gopts.max_workers = 4;
        gopts.initial_workers = 2;
        gopts.allow_driver_polling = true;
        ft::scheduler::worker_pool::configure_global(gopts);

        auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        const uint16_t port = listener->local_address().port();

        const int batch = 32;
        std::atomic<int> accepted_ok{0};
        std::atomic<int> client_ok{0};

        auto srv = ft::task::create([&] {
            for (int i = 0; i < batch; ++i) {
                auto conn = listener->accept(fast_task::as_expected);
                if (!conn.has_value())
                    break;
                ft::scheduler::start(ft::task::create([s = std::move(*conn), &accepted_ok]() mutable {
                    uint8_t buf[64];
                    int32_t n = s.recv(std::span<uint8_t>(buf, sizeof(buf)));
                    if (n > 0) {
                        int32_t sent = s.send(std::span<const uint8_t>(buf, static_cast<size_t>(n)));
                        if (sent == n)
                            accepted_ok.fetch_add(1, std::memory_order_relaxed);
                    }
                    s.close();
                }));
            }
        });
        ft::scheduler::start(srv);

        std::vector<ft::task> clients;
        clients.reserve(static_cast<size_t>(batch));
        for (int i = 0; i < batch; ++i) {
            auto c = ft::task::create([&, i] {
                auto sock = tcp_socket::connect(fast_task::as_expected, address("127.0.0.1", port));
                if (!sock.has_value())
                    return;
                const uint8_t msg[8] = {'P', 'I', 'N', 'G', static_cast<uint8_t>(i & 0xFF), 1, 0, 1};
                uint8_t reply[8]{};
                if (sock->send(std::span<const uint8_t>(msg, sizeof(msg))) == static_cast<int32_t>(sizeof(msg)) &&
                    sock->recv(std::span<uint8_t>(reply, sizeof(reply))) == static_cast<int32_t>(sizeof(reply)))
                    client_ok.fetch_add(1, std::memory_order_relaxed);
                sock->close();
            });
            ft::scheduler::start(c);
            clients.push_back(std::move(c));
        }

        srv.await_task();
        for (auto& c : clients)
            c.await_task();
        listener->close();

        EXPECT_EQ(accepted_ok.load(), batch) << "round " << round;
        EXPECT_EQ(client_ok.load(), batch) << "round " << round;
    }

    // Exercise >1200 concurrent reactor ops (saturates default 1024-SQE io_uring queue with 1 FD).
    {
        auto udp_rx = udp_socket::bind(fast_task::as_expected, address("127.0.0.1", 0));
        ASSERT_TRUE(udp_rx.has_value());
        constexpr int kOps = 1300;
        struct pending_recv {
            opaque_network_state st;
            uint32_t bytes = 0;
            address sender;
            std::array<uint8_t, 16> buf{};
            ft::task dummy = ft::task::create([] {});
        };
        std::vector<pending_recv> ops(kOps);
        for (int i = 0; i < kOps; ++i) {
            (void)udp_rx->enter_recv(ops[i].dummy, ops[i].st, ops[i].bytes, ops[i].buf, ops[i].sender);
        }
        udp_rx->close();
        for (int i = 0; i < kOps; ++i) {
            ops[i].st.release();
        }
    }

    ft::scheduler::shut_down();
    ft::scheduler::worker_pool::configure_global({});
}
