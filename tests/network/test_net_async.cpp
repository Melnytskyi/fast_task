// Copyright Danyil Melnytskyi 2025-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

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
        auto listener = tcp_listener::bind(address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        uint16_t port = listener->local_address().port();

        const std::string msg = "hello async tcp";

        auto server = [&]() -> ft::task_coro<std::string> {
            auto conn = co_await listener->async_accept();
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
            auto sock = co_await tcp_socket::async_connect(address("127.0.0.1", port));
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
        auto listener = tcp_listener::bind(address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        uint16_t port = listener->local_address().port();

        auto server = [&]() -> ft::task_coro<std::vector<uint8_t>> {
            auto conn = co_await listener->async_accept();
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
            auto sock = co_await tcp_socket::async_connect(address("127.0.0.1", port));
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
        auto listener = tcp_listener::bind(address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        uint16_t port = listener->local_address().port();

        const std::string msg = "safe payload";

        auto server = [&]() -> ft::task_coro<std::string> {
            auto conn = co_await listener->async_accept();
            if (!conn.has_value())
                co_return std::string{};

            std::vector<uint8_t> buf(64, 0);
            auto res = co_await conn->safe_async_recv(std::span(buf));
            std::string out;
            if (res.has_value() && *res > 0)
                out.assign(buf.begin(), buf.begin() + *res);

            co_await conn->async_close();
            co_return out;
        };

        auto client = [&]() -> ft::task_coro<bool> {
            auto sock = co_await tcp_socket::async_connect(address("127.0.0.1", port));
            if (!sock.has_value())
                co_return false;

            auto res = co_await sock->safe_async_send(as_bytes(msg));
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
        auto server = udp_socket::bind(address("127.0.0.1", 0));
        ASSERT_TRUE(server.has_value());
        uint16_t server_port = server->local_address().port();

        auto client = udp_socket::bind(address("127.0.0.1", 0));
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
        auto server = udp_socket::bind(address("127.0.0.1", 0));
        ASSERT_TRUE(server.has_value());
        uint16_t server_port = server->local_address().port();

        auto peer = udp_peer::connect(address("127.0.0.1", server_port));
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
        auto res = co_await address::safe_async_resolve("127.0.0.1", "0");
        co_return res.has_value() && res->is_loopback();
    };

    auto coro = resolver();
    ft::scheduler::start(coro.get_task());
    coro->await_task();

    EXPECT_TRUE(get_coro_result(coro));
}

TEST_F(NetAsyncTest, TcpConcurrentEchoBurst) {
    run_task([&] {
        auto listener = tcp_listener::bind(address("127.0.0.1", 0));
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
                auto conn = co_await listener->async_accept();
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
            auto sock = co_await tcp_socket::async_connect(address("127.0.0.1", port));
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
        auto listener = tcp_listener::bind(address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        uint16_t port = listener->local_address().port();

        std::optional<tcp_socket> server_sock;
        auto accept_fn = [&]() -> ft::task_coro<void> {
            server_sock = co_await listener->async_accept();
        };
        auto acceptor = accept_fn();
        ft::scheduler::start(acceptor.get_task());

        auto client_sock = tcp_socket::connect(address("127.0.0.1", port));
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
        auto listener = tcp_listener::bind(address("127.0.0.1", 0));
        ASSERT_TRUE(listener.has_value());
        uint16_t port = listener->local_address().port();

        for (int iter = 0; iter < 8; ++iter) {
            auto c_res = tcp_socket::connect(address("127.0.0.1", port));
            ASSERT_TRUE(c_res.has_value());
            auto client = std::move(*c_res);
            auto s_res = listener->accept();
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
