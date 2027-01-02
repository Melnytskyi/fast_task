// Copyright Danyil Melnytskyi 2025-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifdef _WIN32
    #ifndef WIN32_LEAN_AND_MEAN
        #define WIN32_LEAN_AND_MEAN
    #endif
    #ifndef NOMINMAX
        #define NOMINMAX
    #endif
    #include <winsock2.h>
#endif

#include <fast_task/net.hpp>
#include <helpers.hpp>

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

using namespace fast_task::net;
namespace ft = fast_task;

namespace {
    std::span<const uint8_t> as_bytes(const std::string& s) {
        return std::span<const uint8_t>{reinterpret_cast<const uint8_t*>(s.data()), s.size()};
    }
}

class NetAsyncTest : public SchedulerFixture {};

// ---------------------------------------------------------------------------
// TCP: connect / send / recv driven entirely through coroutine awaiters
// ---------------------------------------------------------------------------

TEST_F(NetAsyncTest, TcpAsyncConnectSendRecv) {
    run_task([&] {
        auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        uint16_t port = listener->local_address().port();

        const std::string msg = "hello async tcp";

        auto server = [&]() -> ft::task_coro<std::string> {
            auto conn = co_await listener->async_accept().as_expected();
            if (!conn.has_value())
                co_return std::string{};

            std::vector<uint8_t> buf(64, 0);
            int32_t n = co_await conn->async_recv(std::span(buf));
            std::string out;
            if (n > 0)
                out.assign(buf.begin(), buf.begin() + n);

            co_await conn->async_close();
            co_return out;
        };

        auto client = [&]() -> ft::task_coro<bool> {
            auto sock = co_await tcp_socket::async_connect(address("127.0.0.1", port)).as_expected();
            if (!sock.has_value())
                co_return false;

            int32_t sent = co_await sock->async_send(as_bytes(msg));
            co_await sock->async_close();
            co_return sent == static_cast<int32_t>(msg.size());
        };

        auto server_coro = server();
        auto client_coro = client();
        ft::scheduler::start(server_coro.get_task());
        ft::scheduler::start(client_coro.get_task());

        server_coro->await_task();
        client_coro->await_task();

        EXPECT_TRUE(get_coro_result(client_coro));
        EXPECT_EQ(get_coro_result(server_coro), msg);

        listener->close();
    });
}

// ---------------------------------------------------------------------------
// TCP: vectored send / recv
// ---------------------------------------------------------------------------

TEST_F(NetAsyncTest, TcpAsyncVectored) {
    run_task([&] {
        auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        uint16_t port = listener->local_address().port();

        auto server = [&]() -> ft::task_coro<std::vector<uint8_t>> {
            auto conn = co_await listener->async_accept().as_expected();
            if (!conn.has_value())
                co_return std::vector<uint8_t>{};

            std::array<uint8_t, 3> r1{};
            std::array<uint8_t, 2> r2{};
            std::array<std::span<uint8_t>, 2> rbufs{std::span<uint8_t>(r1), std::span<uint8_t>(r2)};

            std::vector<uint8_t> out;
            int32_t received = 0;
            while (received < 5) {
                int32_t n = co_await conn->async_recvv(std::span(rbufs));
                if (n <= 0)
                    break;
                received += n;
            }
            out.insert(out.end(), r1.begin(), r1.end());
            out.insert(out.end(), r2.begin(), r2.end());

            co_await conn->async_close();
            co_return out;
        };

        auto client = [&]() -> ft::task_coro<void> {
            auto sock = co_await tcp_socket::async_connect(address("127.0.0.1", port)).as_expected();
            if (sock.has_value()) {
                const uint8_t a[] = {1, 2, 3};
                const uint8_t b[] = {4, 5};
                std::array<std::span<const uint8_t>, 2> sbufs{std::span<const uint8_t>(a, 3),
                                                              std::span<const uint8_t>(b, 2)};
                co_await sock->async_sendv(std::span(sbufs));
                co_await sock->async_close();
            }
            co_return;
        };

        auto server_coro = server();
        auto client_coro = client();
        ft::scheduler::start(server_coro.get_task());
        ft::scheduler::start(client_coro.get_task());

        server_coro->await_task();
        client_coro->await_task();

        auto data = get_coro_result(server_coro);
        ASSERT_EQ(data.size(), 5u);
        EXPECT_EQ(data[0], 1);
        EXPECT_EQ(data[1], 2);
        EXPECT_EQ(data[2], 3);
        EXPECT_EQ(data[3], 4);
        EXPECT_EQ(data[4], 5);

        listener->close();
    });
}

// ---------------------------------------------------------------------------
// TCP: safe_* variants expose errors through expected<>
// ---------------------------------------------------------------------------

TEST_F(NetAsyncTest, TcpSafeSendRecv) {
    run_task([&] {
        auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        uint16_t port = listener->local_address().port();

        const std::string msg = "safe payload";

        auto server = [&]() -> ft::task_coro<std::string> {
            auto conn = co_await listener->async_accept().as_expected();
            if (!conn.has_value())
                co_return std::string{};

            std::vector<uint8_t> buf(64, 0);
            auto res = co_await conn->async_recv(std::span(buf)).as_expected();
            std::string out;
            if (res.has_value() && *res > 0)
                out.assign(buf.begin(), buf.begin() + *res);

            co_await conn->async_close();
            co_return out;
        };

        auto client = [&]() -> ft::task_coro<bool> {
            auto sock = co_await tcp_socket::async_connect(address("127.0.0.1", port)).as_expected();
            if (!sock.has_value())
                co_return false;

            auto res = co_await sock->async_send(as_bytes(msg)).as_expected();
            co_await sock->async_close();
            co_return res.has_value() && *res == static_cast<int32_t>(msg.size());
        };

        auto server_coro = server();
        auto client_coro = client();
        ft::scheduler::start(server_coro.get_task());
        ft::scheduler::start(client_coro.get_task());

        server_coro->await_task();
        client_coro->await_task();

        EXPECT_TRUE(get_coro_result(client_coro));
        EXPECT_EQ(get_coro_result(server_coro), msg);

        listener->close();
    });
}

// ---------------------------------------------------------------------------
// UDP: async send / recv on loopback
// ---------------------------------------------------------------------------

TEST_F(NetAsyncTest, UdpAsyncSendRecv) {
    run_task([&] {
        auto server = udp_socket::bind(fast_task::as_expected, address("127.0.0.1", 0));
        ASSERT_TRUE(server.has_value());
        uint16_t server_port = server->local_address().port();

        auto client = udp_socket::bind(fast_task::as_expected, address("127.0.0.1", 0));
        ASSERT_TRUE(client.has_value());
        uint16_t client_port = client->local_address().port();

        const std::string msg = "async udp";

        auto recv_side = [&]() -> ft::task_coro<std::string> {
            std::array<uint8_t, 64> buf{};
            address from;
            uint32_t n = co_await server->async_recv(std::span(buf), from);
            std::string out(reinterpret_cast<char*>(buf.data()), static_cast<size_t>(n));
            EXPECT_EQ(from.port(), client_port);
            co_return out;
        };

        auto send_side = [&]() -> ft::task_coro<uint32_t> {
            co_return co_await client->async_send(as_bytes(msg), address("127.0.0.1", server_port));
        };

        auto recv_coro = recv_side();
        auto send_coro = send_side();
        ft::scheduler::start(recv_coro.get_task());
        ft::scheduler::start(send_coro.get_task());

        recv_coro->await_task();
        send_coro->await_task();

        EXPECT_EQ(get_coro_result(send_coro), static_cast<uint32_t>(msg.size()));
        EXPECT_EQ(get_coro_result(recv_coro), msg);

        client->close();
        server->close();
    });
}

// ---------------------------------------------------------------------------
// UDP peer: connected async send / recv
// ---------------------------------------------------------------------------

TEST_F(NetAsyncTest, UdpPeerAsyncSendRecv) {
    run_task([&] {
        auto server = udp_socket::bind(fast_task::as_expected, address("127.0.0.1", 0));
        ASSERT_TRUE(server.has_value());
        uint16_t server_port = server->local_address().port();

        auto peer = udp_peer::connect(fast_task::as_expected, address("127.0.0.1", server_port));
        ASSERT_TRUE(peer.has_value());

        const std::string msg = "peer ping";

        auto recv_side = [&]() -> ft::task_coro<std::string> {
            std::array<uint8_t, 64> buf{};
            address from;
            uint32_t n = co_await server->async_recv(std::span(buf), from);
            co_return std::string(reinterpret_cast<char*>(buf.data()), static_cast<size_t>(n));
        };

        auto send_side = [&]() -> ft::task_coro<uint32_t> {
            co_return co_await peer->async_send(as_bytes(msg));
        };

        auto recv_coro = recv_side();
        auto send_coro = send_side();
        ft::scheduler::start(recv_coro.get_task());
        ft::scheduler::start(send_coro.get_task());

        recv_coro->await_task();
        send_coro->await_task();

        EXPECT_EQ(get_coro_result(send_coro), static_cast<uint32_t>(msg.size()));
        EXPECT_EQ(get_coro_result(recv_coro), msg);

        peer->close();
        server->close();
    });
}

// ---------------------------------------------------------------------------
// Address resolution through the coroutine awaiter
// ---------------------------------------------------------------------------

TEST_F(NetAsyncTest, AsyncResolveLoopback) {
    auto resolver = [&]() -> ft::task_coro<bool> {
        auto addr = co_await address::async_resolve("127.0.0.1", "0");
        co_return addr.is_loopback();
    };

    auto coro = resolver();
    ft::scheduler::start(coro.get_task());
    coro->await_task();

    EXPECT_TRUE(get_coro_result(coro));
}

TEST_F(NetAsyncTest, SafeAsyncResolveLoopback) {
    auto resolver = [&]() -> ft::task_coro<bool> {
        auto res = co_await address::async_resolve("127.0.0.1", "0").as_expected();
        co_return res.has_value() && res->is_loopback();
    };

    auto coro = resolver();
    ft::scheduler::start(coro.get_task());
    coro->await_task();

    EXPECT_TRUE(get_coro_result(coro));
}

TEST_F(NetAsyncTest, TcpConcurrentEchoBurst) {
    run_task([&] {
        auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        uint16_t port = listener->local_address().port();

        constexpr int CLIENTS = 8;
        constexpr int MSGS_PER_CLIENT = 16;

        auto handle_client = [](tcp_socket sock) -> ft::task_coro<void> {
            std::array<uint8_t, 256> buf{};
            while (true) {
                int32_t n = co_await sock.async_recv(std::span(buf));
                if (n <= 0)
                    break;
                int32_t off = 0;
                while (off < n) {
                    int32_t sn = co_await sock.async_send(
                        std::span<const uint8_t>{buf.data() + off, static_cast<size_t>(n - off)}
                    );
                    if (sn <= 0)
                        break;
                    off += sn;
                }
            }
            co_await sock.async_close();
        };

        auto accept_loop = [&]() -> ft::task_coro<bool> {
            std::vector<ft::task_coro<void>> handlers;
            handlers.reserve(CLIENTS);
            for (int c = 0; c < CLIENTS; ++c) {
                auto conn = co_await listener->async_accept().as_expected();
                if (!conn.has_value())
                    co_return false;
                auto h = handle_client(std::move(*conn));
                ft::scheduler::start(h.get_task());
                handlers.push_back(std::move(h));
            }
            for (auto& h : handlers)
                co_await h;
            co_return true;
        };

        auto srv_coro = accept_loop();
        ft::scheduler::start(srv_coro.get_task());

        auto run_client = [&](int c) -> ft::task_coro<bool> {
            auto sock = co_await tcp_socket::async_connect(address("127.0.0.1", port)).as_expected();
            if (!sock.has_value())
                co_return false;
            for (int m = 0; m < MSGS_PER_CLIENT; ++m) {
                const std::string msg = "c" + std::to_string(c) + "_m" + std::to_string(m);
                int32_t sent = 0;
                while (sent < static_cast<int32_t>(msg.size())) {
                    int32_t n = co_await sock->async_send(
                        std::span<const uint8_t>{
                            reinterpret_cast<const uint8_t*>(msg.data() + sent),
                            msg.size() - static_cast<size_t>(sent)
                        }
                    );
                    if (n <= 0)
                        co_return false;
                    sent += n;
                }
                std::string reply(msg.size(), '\0');
                int32_t recvd = 0;
                while (recvd < static_cast<int32_t>(msg.size())) {
                    int32_t n = co_await sock->async_recv(
                        std::span<uint8_t>{
                            reinterpret_cast<uint8_t*>(reply.data() + recvd),
                            reply.size() - static_cast<size_t>(recvd)
                        }
                    );
                    if (n <= 0)
                        co_return false;
                    recvd += n;
                }
                if (reply != msg)
                    co_return false;
            }
            co_await sock->async_close();
            co_return true;
        };

        std::vector<ft::task_coro<bool>> client_coros;
        client_coros.reserve(CLIENTS);
        for (int c = 0; c < CLIENTS; ++c) {
            auto cli = run_client(c);
            ft::scheduler::start(cli.get_task());
            client_coros.push_back(std::move(cli));
        }

        for (auto& cli : client_coros) {
            cli->await_task();
            EXPECT_TRUE(get_coro_result(cli));
        }
        srv_coro->await_task();
        EXPECT_TRUE(get_coro_result(srv_coro));
        listener->close();
    });
}

TEST_F(NetAsyncTest, TcpConcurrentRecvAndSendSameSocket) {
    constexpr size_t TOTAL_BYTES = 64 * 1024;
    constexpr size_t CHUNK_SIZE = 1024;

    std::vector<uint8_t> c2s_data(TOTAL_BYTES);
    std::vector<uint8_t> s2c_data(TOTAL_BYTES);
    for (size_t i = 0; i < TOTAL_BYTES; ++i) {
        c2s_data[i] = static_cast<uint8_t>((i + 17) & 0xFF);
        s2c_data[i] = static_cast<uint8_t>((i * 3 + 91) & 0xFF);
    }

    run_task([&] {
        auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        uint16_t port = listener->local_address().port();

        std::optional<tcp_socket> server_sock;
        auto accept_fn = [&]() -> ft::task_coro<void> {
            server_sock = co_await listener->async_accept();
        };
        auto acceptor = accept_fn();
        ft::scheduler::start(acceptor.get_task());

        auto client_sock = tcp_socket::connect(fast_task::as_expected, address("127.0.0.1", port));
        ASSERT_TRUE(client_sock.has_value());
        acceptor->await_task();
        ASSERT_TRUE(server_sock.has_value());
        listener->close();

        auto make_reader = [&](tcp_socket& sock) -> ft::task_coro<std::vector<uint8_t>> {
            std::vector<uint8_t> out;
            out.reserve(TOTAL_BYTES);
            std::array<uint8_t, 4096> buf{};
            while (out.size() < TOTAL_BYTES) {
                const size_t want = std::min(buf.size(), TOTAL_BYTES - out.size());
                int32_t n = co_await sock.async_recv(std::span<uint8_t>{buf.data(), want});
                if (n <= 0)
                    break;
                out.insert(out.end(), buf.begin(), buf.begin() + n);
            }
            co_return out;
        };

        auto make_writer = [&](tcp_socket& sock, const std::vector<uint8_t>& src) -> ft::task_coro<bool> {
            size_t sent = 0;
            while (sent < src.size()) {
                const size_t step = std::min(CHUNK_SIZE, src.size() - sent);
                int32_t n = co_await sock.async_send(std::span<const uint8_t>{src.data() + sent, step});
                if (n <= 0)
                    co_return false;
                sent += static_cast<size_t>(n);
            }
            co_return true;
        };

        auto srv_reader = make_reader(*server_sock);
        auto cli_reader = make_reader(*client_sock);
        auto srv_writer = make_writer(*server_sock, s2c_data);
        auto cli_writer = make_writer(*client_sock, c2s_data);

        ft::scheduler::start(srv_reader.get_task());
        ft::scheduler::start(cli_reader.get_task());
        ft::scheduler::start(srv_writer.get_task());
        ft::scheduler::start(cli_writer.get_task());

        srv_writer->await_task();
        cli_writer->await_task();
        srv_reader->await_task();
        cli_reader->await_task();

        EXPECT_TRUE(get_coro_result(srv_writer));
        EXPECT_TRUE(get_coro_result(cli_writer));
        EXPECT_EQ(get_coro_result(srv_reader), c2s_data);
        EXPECT_EQ(get_coro_result(cli_reader), s2c_data);

        client_sock->close();
        server_sock->close();
    });
}

TEST_F(NetAsyncTest, EnterResolveCancelStateDoesNotHangOrUaf) {
    run_task([] {
        for (int i = 0; i < 4; ++i) {
            address res;
            opaque_network_state st;
            auto waiter_task = ft::task::create([] {});
            (void)address::enter_resolve(waiter_task, st, res, "example.invalid", "80");
            // Destroying opaque_network_state cancels any active c-ares poll handles synchronously.
        }
    });
}

TEST_F(NetAsyncTest, CancelledAsyncRecvAndAcceptDrainCleanlyAcrossMultipleIterations) {
    run_task([&] {
        auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        uint16_t port = listener->local_address().port();

        for (int iter = 0; iter < 8; ++iter) {
            auto c_res = tcp_socket::connect(fast_task::as_expected, address("127.0.0.1", port));
            ASSERT_TRUE(c_res.has_value());
            auto client = std::move(*c_res);
            auto s_res = listener->accept(fast_task::as_expected);
            ASSERT_TRUE(s_res.has_value());
            auto server = std::move(*s_res);

            std::array<uint8_t, 64> buf{};
            auto recv_coro = [](tcp_socket* s, std::span<uint8_t> b) -> ft::task_coro<int32_t> {
                co_return co_await s->async_recv(b);
            }(&client, buf);
            ft::scheduler::start(recv_coro.get_task());
            ft::this_task::sleep_for(std::chrono::milliseconds(2));
            server.close();
            client.close();
            ASSERT_TRUE(recv_coro->await_task_until(ft::deadline_after(std::chrono::seconds(5))));
        }
    });
}

TEST_F(NetAsyncTest, OsThreadTcpPingPongIsResponsive) {
    auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
    ASSERT_TRUE(listener.has_value());
    const uint16_t port = listener->local_address().port();

    constexpr int kRounds = 100;
    constexpr size_t kSize = 1024;
    std::atomic<bool> ok{true};

    std::thread server_thread([&] {
        auto srv = listener->accept(fast_task::as_expected);
        if (!srv.has_value()) {
            std::cerr << "server accept failed\n";
            ok.store(false, std::memory_order_relaxed);
            return;
        }
        std::vector<uint8_t> buf(kSize);
        for (int r = 0; r < kRounds; ++r) {
            size_t got = 0;
            while (got < kSize) {
                int32_t n = srv->recv(std::span<uint8_t>{buf.data() + got, kSize - got});
                if (n <= 0) {
                    std::cerr << "server recv failed at round " << r << " got=" << got << " n=" << n << "\n";
                    ok.store(false, std::memory_order_relaxed);
                    return;
                }
                got += static_cast<size_t>(n);
            }
            size_t sent = 0;
            while (sent < kSize) {
                int32_t n = srv->send(std::span<const uint8_t>{buf.data() + sent, kSize - sent});
                if (n <= 0) {
                    std::cerr << "server send failed at round " << r << " sent=" << sent << " n=" << n << "\n";
                    ok.store(false, std::memory_order_relaxed);
                    return;
                }
                sent += static_cast<size_t>(n);
            }
        }
        srv->close();
    });

    auto cli = tcp_socket::connect(fast_task::as_expected, address("127.0.0.1", port));
    ASSERT_TRUE(cli.has_value());
    std::vector<uint8_t> tx(kSize, 0xAB);
    std::vector<uint8_t> rx(kSize, 0);

    bool cli_ok = true;
    const auto start = std::chrono::steady_clock::now();
    for (int r = 0; r < kRounds && cli_ok; ++r) {
        size_t sent = 0;
        while (sent < kSize) {
            int32_t n = cli->send(std::span<const uint8_t>{tx.data() + sent, kSize - sent});
            if (n <= 0) {
                std::cerr << "client send failed at round " << r << " sent=" << sent << " n=" << n << "\n";
                cli_ok = false;
                break;
            }
            sent += static_cast<size_t>(n);
        }
        size_t got = 0;
        while (got < kSize && cli_ok) {
            int32_t n = cli->recv(std::span<uint8_t>{rx.data() + got, kSize - got});
            if (n <= 0) {
                std::cerr << "client recv failed at round " << r << " got=" << got << " n=" << n << "\n";
                cli_ok = false;
                break;
            }
            got += static_cast<size_t>(n);
        }
    }
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start
    ).count();

    cli->close();
    server_thread.join();
    listener->close();
    EXPECT_TRUE(cli_ok);
    EXPECT_TRUE(ok.load());
    EXPECT_LT(elapsed_ms, 500) << "OS-thread TCP ping-pong stalled: " << elapsed_ms << " ms for " << kRounds << " rounds";
}

TEST_F(NetAsyncTest, CrossWorkerTaskCancellationOnWorkerUring) {
    ft::scheduler::worker_pool_options opts;
    opts.min_workers = 1;
    opts.max_workers = 1;
    opts.initial_workers = 1;
    opts.fixed_workers = true;
    opts.start_with_worker_per_core = false;

    ft::scheduler::worker_pool pool_a(opts);
    ft::scheduler::worker_pool pool_b(opts);

    auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
    ASSERT_TRUE(listener.has_value());
    const uint16_t port = listener->local_address().port();

    std::optional<tcp_socket> cli;
    std::optional<tcp_socket> srv;
    run_task([&] {
        auto ct = ft::task::create([&] { cli = tcp_socket::connect(address("127.0.0.1", port)); });
        ft::scheduler::start(ct);
        srv = listener->accept();
        ct.await_task();
    });
    ASSERT_TRUE(cli.has_value());
    ASSERT_TRUE(srv.has_value());

    for (int iter = 0; iter < 16; ++iter) {
        opaque_network_state st;
        int32_t bytes_read = 0;
        std::array<uint8_t, 64> buf{};
        std::atomic<bool> armed{false};
        auto dummy = ft::task::create([] {});

        auto post_on_a = ft::task::create([&] {
            ASSERT_FALSE(srv->enter_recv(dummy, st, bytes_read, std::span(buf)));
            armed.store(true, std::memory_order_release);
        });
        pool_a.post(post_on_a);
        post_on_a.await_task();
        ASSERT_TRUE(armed.load(std::memory_order_acquire));

        auto cancel_on_b = ft::task::create([&] {
            st.release();
        });
        pool_b.post(cancel_on_b);
        cancel_on_b.await_task();
    }

    cli->close();
    srv->close();
    listener->close();
}

TEST_F(NetAsyncTest, DestroyWorkerPoolWithInFlightAcceptAndRecvMigratesToGlobal) {
    auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
    ASSERT_TRUE(listener.has_value());
    const uint16_t port = listener->local_address().port();

    auto peer_listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
    ASSERT_TRUE(peer_listener.has_value());
    const uint16_t peer_port = peer_listener->local_address().port();

    std::optional<tcp_socket> cli_for_recv;
    std::optional<tcp_socket> srv_for_recv;
    run_task([&] {
        auto ct = ft::task::create([&] { cli_for_recv = tcp_socket::connect(address("127.0.0.1", peer_port)); });
        ft::scheduler::start(ct);
        srv_for_recv = peer_listener->accept();
        ct.await_task();
    });
    ASSERT_TRUE(cli_for_recv.has_value());
    ASSERT_TRUE(srv_for_recv.has_value());

    std::atomic<bool> accept_started{false};
    std::atomic<bool> recv_started{false};
    std::atomic<bool> accept_ok{false};
    std::atomic<bool> recv_ok{false};
    std::string recv_payload;

    auto accept_task = ft::task::create([&] {
        accept_started.store(true, std::memory_order_release);
        auto conn = listener->accept(fast_task::as_expected);
        if (conn.has_value()) {
            accept_ok.store(true, std::memory_order_release);
            conn->close();
        }
    });
    auto recv_task = ft::task::create([&] {
        recv_started.store(true, std::memory_order_release);
        std::array<uint8_t, 64> buf{};
        const int32_t n = srv_for_recv->recv(std::span(buf));
        if (n > 0) {
            recv_payload.assign(reinterpret_cast<const char*>(buf.data()), static_cast<size_t>(n));
            recv_ok.store(true, std::memory_order_release);
        }
    });

    {
        ft::scheduler::worker_pool_options opts;
        opts.min_workers = 1;
        opts.max_workers = 1;
        opts.initial_workers = 1;
        opts.fixed_workers = true;
        opts.start_with_worker_per_core = false;
        ft::scheduler::worker_pool temp_pool(opts);

        temp_pool.post(accept_task);
        temp_pool.post(recv_task);
        while (!accept_started.load(std::memory_order_acquire) || !recv_started.load(std::memory_order_acquire))
            std::this_thread::yield();
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
        // Destroying temp_pool forces worker thread exit & migration of in-flight ops to Tier 2.
    }

    run_task([&] {
        auto c = tcp_socket::connect(fast_task::as_expected, address("127.0.0.1", port));
        ASSERT_TRUE(c.has_value());
        c->close();
        const std::string msg = "migrated_ok";
        EXPECT_EQ(cli_for_recv->send(as_bytes(msg)), static_cast<int32_t>(msg.size()));
    });

    accept_task.await_task();
    recv_task.await_task();
    EXPECT_TRUE(accept_ok.load(std::memory_order_acquire));
    EXPECT_TRUE(recv_ok.load(std::memory_order_acquire));
    EXPECT_EQ(recv_payload, "migrated_ok");

    cli_for_recv->close();
    srv_for_recv->close();
    peer_listener->close();
    listener->close();
}

TEST_F(NetAsyncTest, ManualWorkerContextPollAndOsThreadFallbackToTier2) {
    ft::scheduler::worker_pool_options opts;
    opts.min_workers = 0;
    opts.max_workers = 0;
    opts.start_with_worker_per_core = false;
    ft::scheduler::worker_pool host_pool(opts);

    auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
    ASSERT_TRUE(listener.has_value());
    const uint16_t port = listener->local_address().port();

    std::atomic<bool> done{false};
    std::string received;

    auto echo_task = ft::task::create([&] {
        auto conn = listener->accept(fast_task::as_expected);
        if (conn.has_value()) {
            std::array<uint8_t, 64> buf{};
            const int32_t n = conn->recv(std::span(buf));
            if (n > 0)
                received.assign(reinterpret_cast<const char*>(buf.data()), static_cast<size_t>(n));
            conn->close();
        }
        done.store(true, std::memory_order_release);
    });
    host_pool.post(echo_task);

    std::thread client_thread([port] {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        auto cli = tcp_socket::connect(fast_task::as_expected, address("127.0.0.1", port));
        ASSERT_TRUE(cli.has_value());
        const std::string msg = "tier2_poll_ok";
        EXPECT_EQ(cli->send(as_bytes(msg)), static_cast<int32_t>(msg.size()));
        cli->close();
    });

    std::thread host_thread([&] {
        ft::scheduler::worker_context ctx;
        host_pool.join_pool(ctx);
        while (!done.load(std::memory_order_acquire)) {
            if (ctx.poll(1) == 0)
                std::this_thread::yield();
        }
        host_pool.leave_pool(ctx);
    });

    host_thread.join();
    client_thread.join();
    echo_task.await_task();
    listener->close();
    EXPECT_EQ(received, "tier2_poll_ok");
}

namespace fast_task::io::testing {
    FT_API void reset_backend() noexcept;
}

TEST_F(NetAsyncTest, IoConfigAlreadyInUseAndDedicatedPollingModes) {
    namespace sio = ft::scheduler::io;
    fast_task::io::testing::reset_backend();
    struct restore_guard {
        ~restore_guard() noexcept {
            fast_task::io::testing::reset_backend();
        }
    } guard;

    auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
    ASSERT_TRUE(listener.has_value());
    const uint16_t port = listener->local_address().port();

    // Verify already_in_use while an async recv is in-flight.
    std::optional<tcp_socket> cli;
    std::optional<tcp_socket> srv;
    run_task([&] {
        auto ct = ft::task::create([&] { cli = tcp_socket::connect(address("127.0.0.1", port)); });
        ft::scheduler::start(ct);
        srv = listener->accept();
        ct.await_task();
    });
    ASSERT_TRUE(cli.has_value());
    ASSERT_TRUE(srv.has_value());

    {
        opaque_network_state st;
        int32_t bytes_read = 0;
        std::array<uint8_t, 64> buf{};
        auto dummy = ft::task::create([] {});
        ASSERT_FALSE(srv->enter_recv(dummy, st, bytes_read, std::span(buf)));
        EXPECT_EQ(sio::configure(sio::backend::disabled{}), sio::configure_result::already_in_use);
#if defined(PLATFORM_LINUX)
        EXPECT_EQ(sio::configure(sio::backend::epoll{}), sio::configure_result::already_in_use);
#elif defined(PLATFORM_APPLE) || defined(PLATFORM_FREEBSD)
        EXPECT_EQ(sio::configure(sio::backend::kqueue{}), sio::configure_result::already_in_use);
#else
        EXPECT_EQ(sio::configure(sio::backend::iocp{}), sio::configure_result::already_in_use);
#endif
        st.release();
    }

    cli->close();
    srv->close();
    listener->close();

    // Configure-before-first-I/O also rejects reconfiguration after I/O has initialized the reactor.
    EXPECT_EQ(sio::configure(sio::backend::disabled{}), sio::configure_result::already_in_use);

    auto run_echo_check = [] {
        auto l = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
        ASSERT_TRUE(l.has_value());
        const uint16_t p = l->local_address().port();
        const std::string msg = "dedicated_echo";
        std::string got;
        run_task([&] {
            auto server = ft::task::create([&] {
                auto conn = l->accept(fast_task::as_expected);
                ASSERT_TRUE(conn.has_value());
                std::array<uint8_t, 64> buf{};
                const int32_t n = conn->recv(std::span(buf));
                if (n > 0)
                    got.assign(reinterpret_cast<const char*>(buf.data()), static_cast<size_t>(n));
                conn->close();
            });
            ft::scheduler::start(server);
            auto c = tcp_socket::connect(fast_task::as_expected, address("127.0.0.1", p));
            ASSERT_TRUE(c.has_value());
            EXPECT_EQ(c->send(as_bytes(msg)), static_cast<int32_t>(msg.size()));
            c->close();
            server.await_task();
        });
        l->close();
        EXPECT_EQ(got, msg);
    };

#if defined(PLATFORM_LINUX)
    {
        fast_task::io::testing::reset_backend();
        sio::backend::epoll cfg;
        cfg.polling = sio::polling_mode::dedicated_threads;
        cfg.poller_threads = 1;
        ASSERT_EQ(sio::configure(cfg), sio::configure_result::ok);
        run_echo_check();
    }
    {
        fast_task::io::testing::reset_backend();
        sio::backend::io_uring cfg;
        cfg.mode = sio::backend::uring_mode::shared_only;
        cfg.polling = sio::polling_mode::dedicated_threads;
        const auto rc = sio::configure(cfg);
        EXPECT_TRUE(rc == sio::configure_result::ok || rc == sio::configure_result::unsupported_backend);
        run_echo_check();
    }
#elif defined(PLATFORM_APPLE) || defined(PLATFORM_FREEBSD)
    {
        fast_task::io::testing::reset_backend();
        sio::backend::kqueue cfg;
        cfg.polling = sio::polling_mode::dedicated_threads;
        cfg.poller_threads = 1;
        ASSERT_EQ(sio::configure(cfg), sio::configure_result::ok);
        run_echo_check();
    }
#else
    {
        fast_task::io::testing::reset_backend();
        sio::backend::iocp cfg;
        cfg.polling = sio::polling_mode::dedicated_threads;
        cfg.poller_threads = 1;
        ASSERT_EQ(sio::configure(cfg), sio::configure_result::ok);
        run_echo_check();
    }
#endif
}

TEST_F(NetAsyncTest, TcpConfigDefaultsAndRecvTimeout) {
    tcp_configuration def{};
    EXPECT_EQ(def.recv_timeout_ms, 0u);
    EXPECT_EQ(def.send_timeout_ms, 0u);
    EXPECT_EQ(def.buffer_size, 0u);
    EXPECT_EQ(def.connection_timeout_ms, 2000u);
    EXPECT_TRUE(def.use_fast_open);

    run_task([] {
        auto listener = tcp_listener::bind(fast_task::as_expected, address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        const uint16_t port = listener->local_address().port();

        auto server = [&]() -> ft::task_coro<bool> {
            auto accepted = co_await listener->async_accept().as_expected();
            if (!accepted.has_value())
                co_return false;
            // Hold open without sending so client recv hits timing-wheel deadline.
            co_await ft::this_task::async_sleep_for(std::chrono::milliseconds(300));
            auto closed = co_await accepted->async_close().as_expected();
            co_return closed.has_value();
        };

        auto client = [&]() -> ft::task_coro<bool> {
            tcp_configuration cfg{};
            cfg.recv_timeout_ms = 60;
            auto sock = co_await tcp_socket::async_connect(address("127.0.0.1", port), cfg).as_expected();
            if (!sock.has_value())
                co_return false;
            std::array<uint8_t, 32> buf{};
            auto res = co_await sock->async_recv(std::span(buf)).as_expected();
            (void)co_await sock->async_close().as_expected();
            if (res.has_value())
                co_return false;
#ifdef _WIN32
            co_return res.error().value() == WSAETIMEDOUT;
#else
            co_return res.error().value() == ETIMEDOUT;
#endif
        };

        auto srv = server();
        auto cli = client();
        ft::scheduler::start(srv.get_task());
        ft::scheduler::start(cli.get_task());
        srv->await_task();
        cli->await_task();

        EXPECT_TRUE(get_coro_result(srv));
        EXPECT_TRUE(get_coro_result(cli));
        listener->close();
    });
}

TEST_F(NetAsyncTest, ResolveTempStringLifetimeAndErrorReporting) {
    auto coro = []() -> ft::task_coro<bool> {
        // Temporary std::string destroyed before suspension (G-03)
        auto aw = address::async_resolve(std::string("127.0.0.1"), std::string("8080")).as_expected();
        auto ok = co_await aw;
        if (!ok.has_value() || !ok->is_loopback() || ok->port() != 8080u)
            co_return false;

        // Invalid family filter for IPv4 literal must fail with error code, not silent empty address (C-07)
        auto mismatch = co_await address::async_resolve(
            "127.0.0.1", "8080", address::family::ipv6
        ).as_expected();
        if (mismatch.has_value() || !mismatch.error())
            co_return false;

        bool threw = false;
        try {
            (void)co_await address::async_resolve("127.0.0.1", "8080", address::family::ipv6);
        } catch (const std::system_error& ex) {
            threw = static_cast<bool>(ex.code());
        }
        co_return threw;
    };

    auto c = coro();
    ft::scheduler::start(c.get_task());
    c->await_task();
    EXPECT_TRUE(get_coro_result(c));
}

TEST_F(NetAsyncTest, AwaiterWithTimeoutAndAsExpectedModifiers) {
    using namespace std::chrono_literals;
    run_task([] {
        tcp_configuration cfg{};
        cfg.disable_delay = true;

        auto listener = tcp_listener::bind(address("127.0.0.1", 0), cfg);
        const uint16_t port = listener.local_address().port();

        auto server = [](tcp_listener& l) -> ft::task_coro<bool> {
            auto conn = co_await l.async_accept();
            // Sleep longer than client recv .with_timeout(40ms), then close cleanly.
            co_await ft::this_task::async_sleep_for(120ms);
            co_await conn.async_close();
            co_return true;
        }(listener);

        auto client = [](uint16_t p, tcp_configuration c) -> ft::task_coro<bool> {
            auto sock = co_await tcp_socket::async_connect(address("127.0.0.1", p), c);
            std::array<uint8_t, 16> buf{};

            // Awaiter-level .with_timeout() must return std::nullopt on expiry without throwing.
            auto timed = co_await sock.async_recv(std::span(buf)).with_timeout(40ms);
            if (timed.has_value())
                co_return false;

            // Combining .with_timeout().as_expected() also preserves expected<optional<T>, error_code>.
            auto timed_exp = co_await sock.async_recv(std::span(buf)).with_deadline(fast_task::clock::now() - 1ms).as_expected();
            if (!timed_exp.has_value() || timed_exp->has_value())
                co_return false;

            co_await sock.async_close();
            co_return true;
        }(port, cfg);

        ft::scheduler::start(server.get_task());
        ft::scheduler::start(client.get_task());
        EXPECT_TRUE(server.sync_get());
        EXPECT_TRUE(client.sync_get());
        listener.close();
    });
}

TEST_F(NetAsyncTest, ExplicitDeadlineResetsAfterEarlyErrorAndSupportsResolveTimeout) {
    using namespace std::chrono_literals;
    run_task([] {
        // 1. Failed async_resolve with an already-expired deadline returns std::nullopt
        //    and does not leak any pending deadline into subsequent socket ops.
        auto early = []() -> ft::task_coro<bool> {
            auto r = co_await address::async_resolve("localhost", "80")
                         .with_deadline(fast_task::clock::now() - 1ms);
            co_return !r.has_value();
        }();
        ft::scheduler::start(early.get_task());
        EXPECT_TRUE(early.sync_get());

        // 2. Subsequent loopback TCP connect/recv/close works normally with no leaked deadline.
        tcp_configuration cfg{};
        cfg.disable_delay = true;
        auto listener = tcp_listener::bind(address("127.0.0.1", 0), cfg);
        const uint16_t port = listener.local_address().port();
        auto srv = [](tcp_listener& l) -> ft::task_coro<bool> {
            auto conn = co_await l.async_accept();
            const uint8_t b = 0x5A;
            int32_t n = co_await conn.async_send(std::span<const uint8_t>(&b, 1));
            co_await conn.async_close();
            co_return n == 1;
        }(listener);
        auto cli = [](uint16_t p, tcp_configuration c) -> ft::task_coro<bool> {
            auto s = co_await tcp_socket::async_connect(address("127.0.0.1", p), c);
            uint8_t b = 0;
            int32_t n = co_await s.async_recv(std::span<uint8_t>(&b, 1));
            co_await s.async_close();
            co_return n == 1 && b == 0x5A;
        }(port, cfg);
        ft::scheduler::start(srv.get_task());
        ft::scheduler::start(cli.get_task());
        EXPECT_TRUE(srv.sync_get());
        EXPECT_TRUE(cli.sync_get());
        listener.close();
    });
}
