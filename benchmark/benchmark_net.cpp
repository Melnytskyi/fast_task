// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include "benchmark_helpers.hpp"
#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <fast_task/coroutine.hpp>
#include <fast_task/file.hpp>
#include <fast_task/net.hpp>
#include <fast_task/task.hpp>
#include <filesystem>
#include <optional>
#include <span>
#include <thread>
#include <vector>

#if defined(__linux__)
    #include <arpa/inet.h>
    #include <errno.h>
    #include <fcntl.h>
    #include <netinet/in.h>
    #include <netinet/tcp.h>
    #include <sys/epoll.h>
    #include <sys/socket.h>
    #include <unistd.h>
    #if defined(FT_BENCH_HAS_LIBURING) && FT_BENCH_HAS_LIBURING
        #include <liburing.h>
        #undef BLOCK_SIZE
    #endif
#endif

namespace ft = fast_task;
namespace fn = fast_task::net;
namespace ff = fast_task::file;
namespace fs = std::filesystem;

namespace {
    const scale_point net_conn_scales[] = {
        {"100", 100},
        {"500", 500},
        {"1K", 1'000},
    };

    const scale_point net_pp_scales[] = {
        {"1K", 1'000},
        {"5K", 5'000},
        {"10K", 10'000},
    };

    const scale_point net_conc_scales[] = {
        {"100", 100},
        {"500", 500},
    };

    const scale_point net_sf_scales[] = {
        {"100", 100},
        {"500", 500},
        {"1K", 1'000},
    };

    fn::address loopback_addr(uint16_t port = 0) {
        return fn::address("127.0.0.1", port);
    }

    struct net_enter_send_aw {
        fn::tcp_socket& sock;
        fn::opaque_network_state& st;
        std::span<const uint8_t> data;
        int32_t bytes = 0;
        bool await_ready() const noexcept { return false; }
        template <class P>
        bool await_suspend(std::coroutine_handle<P> h) {
            return !sock.enter_send(h.promise().task_object, st, bytes, data);
        }
        int32_t await_resume() const noexcept { return bytes; }
    };

    struct net_enter_recv_aw {
        fn::tcp_socket& sock;
        fn::opaque_network_state& st;
        std::span<uint8_t> data;
        int32_t bytes = 0;
        bool await_ready() const noexcept { return false; }
        template <class P>
        bool await_suspend(std::coroutine_handle<P> h) {
            return !sock.enter_recv(h.promise().task_object, st, bytes, data);
        }
        int32_t await_resume() const noexcept { return bytes; }
    };

    void recv_exact_sync(fn::tcp_socket& sock, uint8_t* buf, size_t n) {
        size_t got = 0;
        while (got < n) {
            const int32_t r = sock.recv(std::span<uint8_t>(buf + got, n - got));
            if (r <= 0)
                return;
            got += static_cast<size_t>(r);
        }
    }

    void send_exact_sync(fn::tcp_socket& sock, const uint8_t* buf, size_t n) {
        size_t sent = 0;
        while (sent < n) {
            const int32_t s = sock.send(std::span<const uint8_t>(buf + sent, n - sent));
            if (s <= 0)
                return;
            sent += static_cast<size_t>(s);
        }
    }

    ft::task_coro<void> recv_exact_coro(fn::tcp_socket& sock, uint8_t* buf, size_t n) {
        size_t got = 0;
        while (got < n) {
            const int32_t r = co_await sock.async_recv(std::span<uint8_t>(buf + got, n - got));
            if (r <= 0)
                co_return;
            got += static_cast<size_t>(r);
        }
    }

    ft::task_coro<void> send_exact_coro(fn::tcp_socket& sock, const uint8_t* buf, size_t n) {
        size_t sent = 0;
        while (sent < n) {
            const int32_t s = co_await sock.async_send(std::span<const uint8_t>(buf + sent, n - sent));
            if (s <= 0)
                co_return;
            sent += static_cast<size_t>(s);
        }
    }

    fs::path prepare_sendfile_fixture() {
        static fs::path dir = fs::temp_directory_path() / ("fast_task_net_bench_" + std::to_string(rand()));
        fs::create_directories(dir);
        fs::path p = dir / "sf_64k.bin";
        if (!fs::exists(p)) {
            auto fh = ff::file_handle::open(p, ff::open_mode::write, ff::on_open_action::always_new);
            std::vector<uint8_t> chunk(65536, 0x3C);
            fh.write(chunk.data(), static_cast<uint32_t>(chunk.size()));
            fh.close();
        }
        return p;
    }

    struct tcp_echo_pair {
        std::optional<fn::tcp_listener> listener;
        std::optional<fn::tcp_socket> client;
        std::optional<fn::tcp_socket> server;
        fn::address addr;

        explicit tcp_echo_pair(size_t) : listener(fn::tcp_listener::bind(loopback_addr(0))) {
            addr = listener->local_address();
            auto accept_task = ft::task::create([&] {
                if (auto r = listener->accept(ft::as_expected))
                    server = std::move(*r);
            });
            ft::scheduler::start(accept_task);
            if (auto r = fn::tcp_socket::connect(ft::as_expected, addr))
                client = std::move(*r);
            accept_task.await_task();
        }

        ~tcp_echo_pair() {
            if (client)
                client->close();
            if (server)
                server->close();
            if (listener)
                listener->close();
        }
    };
}

// ---- TCP Benchmarks ----
BENCHMARK_CPU(net_tcp_connect_accept_close, net_conn_scales) {
    auto listener = fn::tcp_listener::bind(ft::as_expected, loopback_addr(0));
    if (!listener)
        return;
    const auto addr = listener->local_address();

    auto srv = ft::task::create([&] {
        for (uint64_t i = 0; i < scale; ++i) {
            auto s = listener->accept(ft::as_expected);
            if (s)
                s->close();
        }
    });
    ft::scheduler::start(srv);

    auto cli = ft::task::create([&] {
        for (uint64_t i = 0; i < scale; ++i) {
            auto c = fn::tcp_socket::connect(ft::as_expected, addr);
            if (c)
                c->close();
        }
    });
    ft::scheduler::start(cli);
    cli.await_task();
    srv.await_task();
    listener->close();
}

BENCHMARK_CUSTOM(net_tcp_sync_ping_pong_64b, net_pp_scales, tcp_echo_pair) {
    static constexpr size_t msg_size = 64;
    auto srv = ft::task::create([&] {
        std::array<uint8_t, msg_size> buf{};
        for (uint64_t i = 0; i < scale; ++i) {
            recv_exact_sync(*item.server, buf.data(), msg_size);
            send_exact_sync(*item.server, buf.data(), msg_size);
        }
    });
    auto cli = ft::task::create([&] {
        std::array<uint8_t, msg_size> tx{};
        std::array<uint8_t, msg_size> rx{};
        tx.fill(0x2A);
        volatile uint64_t sum = 0;
        for (uint64_t i = 0; i < scale; ++i) {
            send_exact_sync(*item.client, tx.data(), msg_size);
            recv_exact_sync(*item.client, rx.data(), msg_size);
            sum += rx[0];
        }
        (void)sum;
    });
    ft::scheduler::start(srv);
    ft::scheduler::start(cli);
    cli.await_task();
    srv.await_task();
}

BENCHMARK_CUSTOM(net_tcp_sync_ping_pong_4k, net_pp_scales, tcp_echo_pair) {
    static constexpr size_t msg_size = 4096;
    auto srv = ft::task::create([&] {
        std::vector<uint8_t> buf(msg_size);
        for (uint64_t i = 0; i < scale; ++i) {
            recv_exact_sync(*item.server, buf.data(), msg_size);
            send_exact_sync(*item.server, buf.data(), msg_size);
        }
    });
    auto cli = ft::task::create([&] {
        std::vector<uint8_t> tx(msg_size, 0x2B);
        std::vector<uint8_t> rx(msg_size);
        volatile uint64_t sum = 0;
        for (uint64_t i = 0; i < scale; ++i) {
            send_exact_sync(*item.client, tx.data(), msg_size);
            recv_exact_sync(*item.client, rx.data(), msg_size);
            sum += rx[0];
        }
        (void)sum;
    });
    ft::scheduler::start(srv);
    ft::scheduler::start(cli);
    cli.await_task();
    srv.await_task();
}

BENCHMARK_CUSTOM(net_tcp_sync_ping_pong_os_thread, net_pp_scales, tcp_echo_pair) {
    static constexpr size_t msg_size = 64;
    auto srv = ft::task::create([&] {
        std::array<uint8_t, msg_size> buf{};
        for (uint64_t i = 0; i < scale; ++i) {
            recv_exact_sync(*item.server, buf.data(), msg_size);
            send_exact_sync(*item.server, buf.data(), msg_size);
        }
    });
    ft::scheduler::start(srv);
    std::array<uint8_t, msg_size> tx{};
    std::array<uint8_t, msg_size> rx{};
    tx.fill(0x2C);
    volatile uint64_t sum = 0;
    for (uint64_t i = 0; i < scale; ++i) {
        send_exact_sync(*item.client, tx.data(), msg_size);
        recv_exact_sync(*item.client, rx.data(), msg_size);
        sum += rx[0];
    }
    (void)sum;
    srv.await_task();
}

BENCHMARK_CUSTOM(net_tcp_coro_ping_pong_64b, net_pp_scales, tcp_echo_pair) {
    static constexpr size_t msg_size = 64;
    auto srv_coro = [&]() -> ft::task_coro<void> {
        std::array<uint8_t, msg_size> buf{};
        for (uint64_t i = 0; i < scale; ++i) {
            size_t got = 0;
            while (got < msg_size) {
                const int32_t r = co_await item.server->async_recv(std::span<uint8_t>(buf.data() + got, msg_size - got));
                if (r <= 0)
                    co_return;
                got += static_cast<size_t>(r);
            }
            size_t sent = 0;
            while (sent < msg_size) {
                const int32_t s = co_await item.server->async_send(std::span<const uint8_t>(buf.data() + sent, msg_size - sent));
                if (s <= 0)
                    co_return;
                sent += static_cast<size_t>(s);
            }
        }
    };
    auto cli_coro = [&]() -> ft::task_coro<void> {
        std::array<uint8_t, msg_size> tx{};
        std::array<uint8_t, msg_size> rx{};
        tx.fill(0x31);
        volatile uint64_t sum = 0;
        for (uint64_t i = 0; i < scale; ++i) {
            size_t sent = 0;
            while (sent < msg_size) {
                const int32_t s = co_await item.client->async_send(std::span<const uint8_t>(tx.data() + sent, msg_size - sent));
                if (s <= 0)
                    co_return;
                sent += static_cast<size_t>(s);
            }
            size_t got = 0;
            while (got < msg_size) {
                const int32_t r = co_await item.client->async_recv(std::span<uint8_t>(rx.data() + got, msg_size - got));
                if (r <= 0)
                    co_return;
                got += static_cast<size_t>(r);
            }
            sum += rx[0];
        }
        (void)sum;
    };
    auto s = srv_coro();
    auto c = cli_coro();
    ft::scheduler::start(s.get_task());
    ft::scheduler::start(c.get_task());
    c->await_task();
    s->await_task();
}

BENCHMARK_CUSTOM(net_tcp_coro_ping_pong_4k, net_pp_scales, tcp_echo_pair) {
    static constexpr size_t msg_size = 4096;
    auto srv_coro = [&]() -> ft::task_coro<void> {
        std::vector<uint8_t> buf(msg_size);
        for (uint64_t i = 0; i < scale; ++i) {
            size_t got = 0;
            while (got < msg_size) {
                const int32_t r = co_await item.server->async_recv(std::span<uint8_t>(buf.data() + got, msg_size - got));
                if (r <= 0)
                    co_return;
                got += static_cast<size_t>(r);
            }
            size_t sent = 0;
            while (sent < msg_size) {
                const int32_t s = co_await item.server->async_send(std::span<const uint8_t>(buf.data() + sent, msg_size - sent));
                if (s <= 0)
                    co_return;
                sent += static_cast<size_t>(s);
            }
        }
    };
    auto cli_coro = [&]() -> ft::task_coro<void> {
        std::vector<uint8_t> tx(msg_size, 0x32);
        std::vector<uint8_t> rx(msg_size);
        volatile uint64_t sum = 0;
        for (uint64_t i = 0; i < scale; ++i) {
            size_t sent = 0;
            while (sent < msg_size) {
                const int32_t s = co_await item.client->async_send(std::span<const uint8_t>(tx.data() + sent, msg_size - sent));
                if (s <= 0)
                    co_return;
                sent += static_cast<size_t>(s);
            }
            size_t got = 0;
            while (got < msg_size) {
                const int32_t r = co_await item.client->async_recv(std::span<uint8_t>(rx.data() + got, msg_size - got));
                if (r <= 0)
                    co_return;
                got += static_cast<size_t>(r);
            }
            sum += rx[0];
        }
        (void)sum;
    };
    auto s = srv_coro();
    auto c = cli_coro();
    ft::scheduler::start(s.get_task());
    ft::scheduler::start(c.get_task());
    c->await_task();
    s->await_task();
}

BENCHMARK_CUSTOM(net_tcp_enter_ping_pong_4k, net_pp_scales, tcp_echo_pair) {
    static constexpr size_t msg_size = 4096;
    auto srv_coro = [&]() -> ft::task_coro<void> {
        std::vector<uint8_t> buf(msg_size);
        fn::opaque_network_state st{};
        for (uint64_t i = 0; i < scale; ++i) {
            size_t got = 0;
            while (got < msg_size) {
                const int32_t r = co_await net_enter_recv_aw{*item.server, st, std::span<uint8_t>(buf.data() + got, msg_size - got)};
                if (r <= 0)
                    co_return;
                got += static_cast<size_t>(r);
            }
            size_t sent = 0;
            while (sent < msg_size) {
                const int32_t s = co_await net_enter_send_aw{*item.server, st, std::span<const uint8_t>(buf.data() + sent, msg_size - sent)};
                if (s <= 0)
                    co_return;
                sent += static_cast<size_t>(s);
            }
        }
    };
    auto cli_coro = [&]() -> ft::task_coro<void> {
        std::vector<uint8_t> tx(msg_size, 0x33);
        std::vector<uint8_t> rx(msg_size);
        fn::opaque_network_state st{};
        volatile uint64_t sum = 0;
        for (uint64_t i = 0; i < scale; ++i) {
            size_t sent = 0;
            while (sent < msg_size) {
                const int32_t s = co_await net_enter_send_aw{*item.client, st, std::span<const uint8_t>(tx.data() + sent, msg_size - sent)};
                if (s <= 0)
                    co_return;
                sent += static_cast<size_t>(s);
            }
            size_t got = 0;
            while (got < msg_size) {
                const int32_t r = co_await net_enter_recv_aw{*item.client, st, std::span<uint8_t>(rx.data() + got, msg_size - got)};
                if (r <= 0)
                    co_return;
                got += static_cast<size_t>(r);
            }
            sum += rx[0];
        }
        (void)sum;
    };
    auto s = srv_coro();
    auto c = cli_coro();
    ft::scheduler::start(s.get_task());
    ft::scheduler::start(c.get_task());
    c->await_task();
    s->await_task();
}

BENCHMARK_CUSTOM(net_tcp_vectored_sendv_recvv, net_pp_scales, tcp_echo_pair) {
    static constexpr size_t chunk = 1024;
    static constexpr size_t count = 4;
    static constexpr size_t total = chunk * count;
    auto srv_coro = [&]() -> ft::task_coro<void> {
        std::array<std::vector<uint8_t>, count> bufs;
        for (auto& b : bufs)
            b.resize(chunk);
        for (uint64_t i = 0; i < scale; ++i) {
            std::array<std::span<uint8_t>, count> rx_spans;
            for (size_t k = 0; k < count; ++k)
                rx_spans[k] = bufs[k];
            int32_t r = co_await item.server->async_recvv(rx_spans);
            if (r < static_cast<int32_t>(total)) {
                size_t got = (r > 0) ? static_cast<size_t>(r) : 0;
                while (got < total) {
                    const size_t idx = got / chunk;
                    const size_t off = got % chunk;
                    const int32_t more = co_await item.server->async_recv(std::span<uint8_t>(bufs[idx].data() + off, chunk - off));
                    if (more <= 0)
                        co_return;
                    got += static_cast<size_t>(more);
                }
            }
            std::array<std::span<const uint8_t>, count> tx_spans;
            for (size_t k = 0; k < count; ++k)
                tx_spans[k] = bufs[k];
            int32_t s = co_await item.server->async_sendv(tx_spans);
            if (s < static_cast<int32_t>(total)) {
                size_t sent = (s > 0) ? static_cast<size_t>(s) : 0;
                while (sent < total) {
                    const size_t idx = sent / chunk;
                    const size_t off = sent % chunk;
                    const int32_t more = co_await item.server->async_send(std::span<const uint8_t>(bufs[idx].data() + off, chunk - off));
                    if (more <= 0)
                        co_return;
                    sent += static_cast<size_t>(more);
                }
            }
        }
    };
    auto cli_coro = [&]() -> ft::task_coro<void> {
        std::array<std::vector<uint8_t>, count> tx;
        std::array<std::vector<uint8_t>, count> rx;
        for (size_t k = 0; k < count; ++k) {
            tx[k].assign(chunk, static_cast<uint8_t>(0x40 + k));
            rx[k].resize(chunk);
        }
        volatile uint64_t sum = 0;
        for (uint64_t i = 0; i < scale; ++i) {
            std::array<std::span<const uint8_t>, count> tx_spans;
            std::array<std::span<uint8_t>, count> rx_spans;
            for (size_t k = 0; k < count; ++k) {
                tx_spans[k] = tx[k];
                rx_spans[k] = rx[k];
            }
            int32_t s = co_await item.client->async_sendv(tx_spans);
            if (s < static_cast<int32_t>(total)) {
                size_t sent = (s > 0) ? static_cast<size_t>(s) : 0;
                while (sent < total) {
                    const size_t idx = sent / chunk;
                    const size_t off = sent % chunk;
                    const int32_t more = co_await item.client->async_send(std::span<const uint8_t>(tx[idx].data() + off, chunk - off));
                    if (more <= 0)
                        co_return;
                    sent += static_cast<size_t>(more);
                }
            }
            int32_t r = co_await item.client->async_recvv(rx_spans);
            if (r < static_cast<int32_t>(total)) {
                size_t got = (r > 0) ? static_cast<size_t>(r) : 0;
                while (got < total) {
                    const size_t idx = got / chunk;
                    const size_t off = got % chunk;
                    const int32_t more = co_await item.client->async_recv(std::span<uint8_t>(rx[idx].data() + off, chunk - off));
                    if (more <= 0)
                        co_return;
                    got += static_cast<size_t>(more);
                }
            }
            sum += rx[0][0];
        }
        (void)sum;
    };
    auto s = srv_coro();
    auto c = cli_coro();
    ft::scheduler::start(s.get_task());
    ft::scheduler::start(c.get_task());
    c->await_task();
    s->await_task();
}

BENCHMARK_IO(net_tcp_send_file_64k, net_sf_scales, prepare_sendfile_fixture) {
    static constexpr uint32_t sf_size = 65536;
    auto listener = fn::tcp_listener::bind(ft::as_expected, loopback_addr(0));
    if (!listener)
        return;
    const auto addr = listener->local_address();

    std::optional<fn::tcp_socket> server;
    auto acc = ft::task::create([&] {
        if (auto r = listener->accept(ft::as_expected))
            server = std::move(*r);
    });
    ft::scheduler::start(acc);
    auto client = fn::tcp_socket::connect(ft::as_expected, addr);
    acc.await_task();

    auto fh = ff::file_handle::open(path, ff::open_mode::read, ff::on_open_action::open_exists);
    auto srv_coro = [&]() -> ft::task_coro<void> {
        std::vector<uint8_t> buf(sf_size);
        for (uint64_t i = 0; i < scale; ++i)
            co_await recv_exact_coro(*server, buf.data(), sf_size);
    };
    auto cli_coro = [&]() -> ft::task_coro<void> {
        volatile uint64_t total = 0;
        for (uint64_t i = 0; i < scale; ++i) {
            const int32_t sent = co_await client->async_send_file(fh, sf_size, 0, sf_size);
            if (sent <= 0)
                co_return;
            total += static_cast<uint64_t>(sent);
        }
        (void)total;
    };
    auto s = srv_coro();
    auto c = cli_coro();
    ft::scheduler::start(s.get_task());
    ft::scheduler::start(c.get_task());
    c->await_task();
    s->await_task();
    fh.close();
    client->close();
    server->close();
    listener->close();
}

namespace {
    const scale_point net_multi_scales[] = {
        {"8K", 8'192},
        {"32K", 32'768},
        {"64K", 65'536},
    };

    ft::task_coro<void> tcp_echo_server_owned_coro(fn::tcp_socket sock, uint64_t iters, size_t msg_size) {
        std::vector<uint8_t> buf(msg_size);
        for (uint64_t i = 0; i < iters; ++i) {
            size_t got = 0;
            while (got < msg_size) {
                const int32_t r = co_await sock.async_recv(std::span<uint8_t>(buf.data() + got, msg_size - got));
                if (r <= 0)
                    co_return;
                got += static_cast<size_t>(r);
            }
            size_t sent = 0;
            while (sent < msg_size) {
                const int32_t w = co_await sock.async_send(std::span<const uint8_t>(buf.data() + sent, msg_size - sent));
                if (w <= 0)
                    co_return;
                sent += static_cast<size_t>(w);
            }
        }
        co_await sock.async_close();
    }

    ft::task_coro<void> tcp_echo_client_connect_coro(
        fn::address addr,
        uint64_t iters,
        size_t msg_size,
        std::atomic<uint64_t>& total
    ) {
        auto sock = co_await fn::tcp_socket::async_connect(addr).as_expected();
        if (!sock)
            co_return;
        std::vector<uint8_t> tx(msg_size, 0x5A);
        std::vector<uint8_t> rx(msg_size);
        uint64_t local = 0;
        for (uint64_t i = 0; i < iters; ++i) {
            size_t sent = 0;
            while (sent < msg_size) {
                const int32_t w = co_await sock->async_send(std::span<const uint8_t>(tx.data() + sent, msg_size - sent));
                if (w <= 0)
                    co_return;
                sent += static_cast<size_t>(w);
            }
            size_t got = 0;
            while (got < msg_size) {
                const int32_t r = co_await sock->async_recv(std::span<uint8_t>(rx.data() + got, msg_size - got));
                if (r <= 0)
                    co_return;
                got += static_cast<size_t>(r);
            }
            local += rx[0];
        }
        co_await sock->async_close();
        total.fetch_add(local, std::memory_order_relaxed);
    }

    ft::task_coro<void> tcp_pair_server_coro(fn::tcp_socket& sock, uint64_t iters, size_t msg_size) {
        std::vector<uint8_t> buf(msg_size);
        fn::opaque_network_state st{};
        for (uint64_t i = 0; i < iters; ++i) {
            size_t got = 0;
            while (got < msg_size) {
                const int32_t r = co_await net_enter_recv_aw{sock, st, std::span<uint8_t>(buf.data() + got, msg_size - got)};
                if (r <= 0)
                    co_return;
                got += static_cast<size_t>(r);
            }
            size_t sent = 0;
            while (sent < msg_size) {
                const int32_t w = co_await net_enter_send_aw{sock, st, std::span<const uint8_t>(buf.data() + sent, msg_size - sent)};
                if (w <= 0)
                    co_return;
                sent += static_cast<size_t>(w);
            }
        }
    }

    ft::task_coro<void> tcp_pair_client_coro(
        fn::tcp_socket& sock,
        uint64_t iters,
        size_t msg_size,
        std::atomic<uint64_t>& total
    ) {
        std::vector<uint8_t> tx(msg_size, 0x5B);
        std::vector<uint8_t> rx(msg_size);
        fn::opaque_network_state st{};
        uint64_t local = 0;
        for (uint64_t i = 0; i < iters; ++i) {
            size_t sent = 0;
            while (sent < msg_size) {
                const int32_t w = co_await net_enter_send_aw{sock, st, std::span<const uint8_t>(tx.data() + sent, msg_size - sent)};
                if (w <= 0)
                    co_return;
                sent += static_cast<size_t>(w);
            }
            size_t got = 0;
            while (got < msg_size) {
                const int32_t r = co_await net_enter_recv_aw{sock, st, std::span<uint8_t>(rx.data() + got, msg_size - got)};
                if (r <= 0)
                    co_return;
                got += static_cast<size_t>(r);
            }
            local += rx[0];
        }
        total.fetch_add(local, std::memory_order_relaxed);
    }

    ft::task_coro<void> tcp_pipeline_sink_coro(fn::tcp_socket& sock, uint64_t iters, size_t msg_size) {
        std::vector<uint8_t> buf(msg_size);
        fn::opaque_network_state st{};
        for (uint64_t i = 0; i < iters; ++i) {
            size_t got = 0;
            while (got < msg_size) {
                const int32_t r = co_await net_enter_recv_aw{sock, st, std::span<uint8_t>(buf.data() + got, msg_size - got)};
                if (r <= 0)
                    co_return;
                got += static_cast<size_t>(r);
            }
        }
    }

    ft::task_coro<void> tcp_pipeline_src_coro(
        fn::tcp_socket& sock,
        uint64_t iters,
        size_t msg_size,
        std::atomic<uint64_t>& total
    ) {
        std::vector<uint8_t> tx(msg_size, 0x5C);
        fn::opaque_network_state st{};
        uint64_t local = 0;
        for (uint64_t i = 0; i < iters; ++i) {
            size_t sent = 0;
            while (sent < msg_size) {
                const int32_t w = co_await net_enter_send_aw{sock, st, std::span<const uint8_t>(tx.data() + sent, msg_size - sent)};
                if (w <= 0)
                    co_return;
                sent += static_cast<size_t>(w);
            }
            local += msg_size;
        }
        total.fetch_add(local, std::memory_order_relaxed);
    }

    template <size_t FixedPairs = 0>
    struct tcp_multi_echo_pairs_impl {
        std::optional<fn::tcp_listener> listener;
        std::vector<fn::tcp_socket> clients;
        std::vector<fn::tcp_socket> servers;

        explicit tcp_multi_echo_pairs_impl(size_t) : listener(fn::tcp_listener::bind(loopback_addr(0))) {
            const size_t pair_count = (FixedPairs > 0)
                                          ? FixedPairs
                                          : std::max<size_t>(2, std::min<size_t>(8, std::thread::hardware_concurrency()));
            const auto addr = listener->local_address();
            clients.reserve(pair_count);
            servers.reserve(pair_count);
            auto accept_task = ft::task::create([&] {
                for (size_t i = 0; i < pair_count; ++i) {
                    if (auto s = listener->accept(ft::as_expected))
                        servers.push_back(std::move(*s));
                }
            });
            ft::scheduler::start(accept_task);
            for (size_t i = 0; i < pair_count; ++i) {
                if (auto c = fn::tcp_socket::connect(ft::as_expected, addr))
                    clients.push_back(std::move(*c));
            }
            accept_task.await_task();
        }

        ~tcp_multi_echo_pairs_impl() {
            for (auto& s : clients)
                s.close();
            for (auto& s : servers)
                s.close();
            if (listener)
                listener->close();
        }
    };

    using tcp_multi_echo_pairs = tcp_multi_echo_pairs_impl<0>;
    using tcp_multi_echo_pairs_64 = tcp_multi_echo_pairs_impl<64>;
}

BENCHMARK_CPU(net_tcp_concurrent_echo, net_multi_scales) {
    static constexpr size_t num_clients = 32;
    static constexpr size_t msg_size = 64;
    auto listener = fn::tcp_listener::bind(ft::as_expected, loopback_addr(0));
    if (!listener)
        return;
    const auto addr = listener->local_address();

    const uint64_t base = scale / num_clients;
    const uint64_t rem = scale % num_clients;
    // Every accepted server must match its client's iteration count.
    // Round up per client when scale is not divisible so both ends match cleanly,
    // or use a shared exact count for the active clients.
    const uint64_t iters_per_pair = std::max<uint64_t>(1, base + (rem ? 1 : 0));
    const size_t active_clients = std::min<size_t>(num_clients, static_cast<size_t>(scale));

    std::vector<ft::task> srv_tasks;
    srv_tasks.reserve(active_clients);
    auto acceptor = ft::task::create([&] {
        for (size_t k = 0; k < active_clients; ++k) {
            auto s = listener->accept(ft::as_expected);
            if (!s)
                break;
            auto c = tcp_echo_server_owned_coro(std::move(*s), iters_per_pair, msg_size);
            srv_tasks.push_back(c.get_task());
            ft::scheduler::start(srv_tasks.back());
        }
    });
    ft::scheduler::start(acceptor);

    std::vector<ft::task> cli_tasks;
    cli_tasks.reserve(active_clients);
    std::atomic<uint64_t> total{0};
    for (size_t k = 0; k < active_clients; ++k) {
        auto c = tcp_echo_client_connect_coro(addr, iters_per_pair, msg_size, total);
        cli_tasks.push_back(c.get_task());
        ft::scheduler::start(cli_tasks.back());
    }
    ft::task::await_multiple(cli_tasks, false);
    acceptor.await_task();
    ft::task::await_multiple(srv_tasks, false);
    listener->close();
    volatile uint64_t sink = total.load(std::memory_order_relaxed);
    (void)sink;
}

BENCHMARK_CUSTOM(net_tcp_multiworker_echo_64b, net_multi_scales, tcp_multi_echo_pairs) {
    static constexpr size_t msg_size = 64;
    const size_t n = std::min(item.clients.size(), item.servers.size());
    if (n == 0)
        return;
    std::vector<ft::task> tasks;
    tasks.reserve(n * 2);
    std::atomic<uint64_t> total{0};
    const uint64_t base = scale / n;
    const uint64_t rem = scale % n;
    for (size_t i = 0; i < n; ++i) {
        const uint64_t iters = base + (i < rem ? 1 : 0);
        if (iters == 0)
            continue;
        auto s = tcp_pair_server_coro(item.servers[i], iters, msg_size);
        auto c = tcp_pair_client_coro(item.clients[i], iters, msg_size, total);
        tasks.push_back(s.get_task());
        tasks.push_back(c.get_task());
        ft::scheduler::start(tasks[tasks.size() - 2]);
        ft::scheduler::start(tasks[tasks.size() - 1]);
    }
    ft::task::await_multiple(tasks, false);
    volatile uint64_t sink = total.load(std::memory_order_relaxed);
    (void)sink;
}

BENCHMARK_CUSTOM(net_tcp_multiworker_echo_64b_64pairs, net_multi_scales, tcp_multi_echo_pairs_64) {
    static constexpr size_t msg_size = 64;
    const size_t n = std::min(item.clients.size(), item.servers.size());
    if (n == 0)
        return;
    std::vector<ft::task> tasks;
    tasks.reserve(n * 2);
    std::atomic<uint64_t> total{0};
    const uint64_t base = scale / n;
    const uint64_t rem = scale % n;
    for (size_t i = 0; i < n; ++i) {
        const uint64_t iters = base + (i < rem ? 1 : 0);
        if (iters == 0)
            continue;
        auto s = tcp_pair_server_coro(item.servers[i], iters, msg_size);
        auto c = tcp_pair_client_coro(item.clients[i], iters, msg_size, total);
        tasks.push_back(s.get_task());
        tasks.push_back(c.get_task());
        ft::scheduler::start(tasks[tasks.size() - 2]);
        ft::scheduler::start(tasks[tasks.size() - 1]);
    }
    ft::task::await_multiple(tasks, false);
    volatile uint64_t sink = total.load(std::memory_order_relaxed);
    (void)sink;
}

#if defined(__linux__)
namespace {
    inline bool make_raw_tcp_pair(int& cli_fd, int& srv_fd, bool nonblock) {
        int lfd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP);
        if (lfd < 0)
            return false;
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (::bind(lfd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
            ::listen(lfd, 16) != 0) {
            ::close(lfd);
            return false;
        }
        socklen_t len = sizeof(addr);
        if (::getsockname(lfd, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
            ::close(lfd);
            return false;
        }
        cli_fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP);
        if (cli_fd < 0 || ::connect(cli_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
            if (cli_fd >= 0)
                ::close(cli_fd);
            ::close(lfd);
            return false;
        }
        srv_fd = ::accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
        ::close(lfd);
        if (srv_fd < 0) {
            ::close(cli_fd);
            return false;
        }
        int one = 1;
        ::setsockopt(cli_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        ::setsockopt(srv_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        if (nonblock) {
            ::fcntl(cli_fd, F_SETFL, ::fcntl(cli_fd, F_GETFL, 0) | O_NONBLOCK);
            ::fcntl(srv_fd, F_SETFL, ::fcntl(srv_fd, F_GETFL, 0) | O_NONBLOCK);
        }
        return true;
    }

    inline bool raw_send_all(int fd, const uint8_t* p, size_t n) {
        size_t sent = 0;
        while (sent < n) {
            const ssize_t w = ::send(fd, p + sent, n - sent, MSG_NOSIGNAL);
            if (w > 0)
                sent += static_cast<size_t>(w);
            else if (w < 0 && errno == EINTR)
                continue;
            else
                return false;
        }
        return true;
    }

    inline bool raw_recv_all(int fd, uint8_t* p, size_t n) {
        size_t got = 0;
        while (got < n) {
            const ssize_t r = ::recv(fd, p + got, n - got, 0);
            if (r > 0)
                got += static_cast<size_t>(r);
            else if (r < 0 && errno == EINTR)
                continue;
            else
                return false;
        }
        return true;
    }

    inline bool epoll_recv_all(int fd, int epfd, uint8_t* p, size_t n) {
        size_t got = 0;
        while (got < n) {
            const ssize_t r = ::recv(fd, p + got, n - got, MSG_DONTWAIT);
            if (r > 0) {
                got += static_cast<size_t>(r);
            } else if (r == 0) {
                return false;
            } else if (errno == EINTR) {
                continue;
            } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                epoll_event ev{};
                if (::epoll_wait(epfd, &ev, 1, -1) < 0 && errno != EINTR)
                    return false;
            } else {
                return false;
            }
        }
        return true;
    }

    inline bool epoll_send_all(int fd, int epfd, const uint8_t* p, size_t n) {
        size_t sent = 0;
        while (sent < n) {
            const ssize_t w = ::send(fd, p + sent, n - sent, MSG_NOSIGNAL | MSG_DONTWAIT);
            if (w > 0) {
                sent += static_cast<size_t>(w);
            } else if (w < 0 && errno == EINTR) {
                continue;
            } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                epoll_event ev{};
                if (::epoll_wait(epfd, &ev, 1, -1) < 0 && errno != EINTR)
                    return false;
            } else {
                return false;
            }
        }
        return true;
    }
}

BENCHMARK_CPU(net_native_raw_tcp_ping_pong_64b, net_pp_scales) {
    static constexpr size_t msg_size = 64;
    int cli_fd = -1, srv_fd = -1;
    if (!make_raw_tcp_pair(cli_fd, srv_fd, false))
        return;
    std::thread srv([&] {
        std::array<uint8_t, msg_size> buf{};
        for (uint64_t i = 0; i < scale; ++i) {
            if (!raw_recv_all(srv_fd, buf.data(), msg_size) ||
                !raw_send_all(srv_fd, buf.data(), msg_size))
                break;
        }
    });
    std::array<uint8_t, msg_size> tx{};
    std::array<uint8_t, msg_size> rx{};
    tx.fill(0x33);
    volatile uint64_t sum = 0;
    for (uint64_t i = 0; i < scale; ++i) {
        if (!raw_send_all(cli_fd, tx.data(), msg_size) ||
            !raw_recv_all(cli_fd, rx.data(), msg_size))
            break;
        sum += rx[0];
    }
    srv.join();
    ::close(cli_fd);
    ::close(srv_fd);
    (void)sum;
}

BENCHMARK_CPU(net_native_raw_epoll_ping_pong_64b, net_pp_scales) {
    static constexpr size_t msg_size = 64;
    int cli_fd = -1, srv_fd = -1;
    if (!make_raw_tcp_pair(cli_fd, srv_fd, true))
        return;
    int cli_ep = ::epoll_create1(EPOLL_CLOEXEC);
    int srv_ep = ::epoll_create1(EPOLL_CLOEXEC);
    if (cli_ep < 0 || srv_ep < 0) {
        if (cli_ep >= 0) ::close(cli_ep);
        if (srv_ep >= 0) ::close(srv_ep);
        ::close(cli_fd);
        ::close(srv_fd);
        return;
    }
    epoll_event ev{};
    ev.events = EPOLLIN | EPOLLET;
    ev.data.fd = srv_fd;
    ::epoll_ctl(srv_ep, EPOLL_CTL_ADD, srv_fd, &ev);
    ev.data.fd = cli_fd;
    ::epoll_ctl(cli_ep, EPOLL_CTL_ADD, cli_fd, &ev);

    std::thread srv([&] {
        std::array<uint8_t, msg_size> buf{};
        for (uint64_t i = 0; i < scale; ++i) {
            if (!epoll_recv_all(srv_fd, srv_ep, buf.data(), msg_size) ||
                !epoll_send_all(srv_fd, srv_ep, buf.data(), msg_size))
                break;
        }
    });
    std::array<uint8_t, msg_size> tx{};
    std::array<uint8_t, msg_size> rx{};
    tx.fill(0x34);
    volatile uint64_t sum = 0;
    for (uint64_t i = 0; i < scale; ++i) {
        if (!epoll_send_all(cli_fd, cli_ep, tx.data(), msg_size) ||
            !epoll_recv_all(cli_fd, cli_ep, rx.data(), msg_size))
            break;
        sum += rx[0];
    }
    srv.join();
    ::close(cli_ep);
    ::close(srv_ep);
    ::close(cli_fd);
    ::close(srv_fd);
    (void)sum;
}

    #if defined(FT_BENCH_HAS_LIBURING) && FT_BENCH_HAS_LIBURING
BENCHMARK_CPU(net_native_raw_uring_ping_pong_64b, net_pp_scales) {
    static constexpr size_t msg_size = 64;
    int cli_fd = -1, srv_fd = -1;
    if (!make_raw_tcp_pair(cli_fd, srv_fd, true))
        return;
    auto init_ring = [](io_uring& ring) -> bool {
        io_uring_params p{};
        #if defined(IORING_SETUP_SINGLE_ISSUER) && defined(IORING_SETUP_DEFER_TASKRUN)
        p.flags = IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN;
        #endif
        if (io_uring_queue_init_params(16, &ring, &p) == 0)
            return true;
        std::memset(&p, 0, sizeof(p));
        return io_uring_queue_init_params(16, &ring, &p) == 0;
    };
    io_uring cli_ring{};
    if (!init_ring(cli_ring)) {
        ::close(cli_fd);
        ::close(srv_fd);
        return;
    }
    std::thread srv([&] {
        io_uring srv_ring{};
        if (!init_ring(srv_ring))
            return;
        std::array<uint8_t, msg_size> buf{};
        for (uint64_t i = 0; i < scale; ++i) {
            size_t got = 0;
            while (got < msg_size) {
                io_uring_sqe* sqe = io_uring_get_sqe(&srv_ring);
                io_uring_prep_recv(sqe, srv_fd, buf.data() + got, msg_size - got, 0);
                io_uring_cqe* cqe = nullptr;
                io_uring_submit_and_wait(&srv_ring, 1);
                if (io_uring_peek_cqe(&srv_ring, &cqe) != 0 || cqe->res <= 0) {
                    if (cqe)
                        io_uring_cqe_seen(&srv_ring, cqe);
                    io_uring_queue_exit(&srv_ring);
                    return;
                }
                got += static_cast<size_t>(cqe->res);
                io_uring_cqe_seen(&srv_ring, cqe);
            }
            if (!raw_send_all(srv_fd, buf.data(), msg_size)) {
                io_uring_queue_exit(&srv_ring);
                return;
            }
        }
        io_uring_queue_exit(&srv_ring);
    });
    std::array<uint8_t, msg_size> tx{};
    std::array<uint8_t, msg_size> rx{};
    tx.fill(0x35);
    volatile uint64_t sum = 0;
    for (uint64_t i = 0; i < scale; ++i) {
        if (!raw_send_all(cli_fd, tx.data(), msg_size))
            break;
        size_t got = 0;
        while (got < msg_size) {
            io_uring_sqe* sqe = io_uring_get_sqe(&cli_ring);
            io_uring_prep_recv(sqe, cli_fd, rx.data() + got, msg_size - got, 0);
            io_uring_cqe* cqe = nullptr;
            io_uring_submit_and_wait(&cli_ring, 1);
            if (io_uring_peek_cqe(&cli_ring, &cqe) != 0 || cqe->res <= 0) {
                if (cqe)
                    io_uring_cqe_seen(&cli_ring, cqe);
                break;
            }
            got += static_cast<size_t>(cqe->res);
            io_uring_cqe_seen(&cli_ring, cqe);
        }
        sum += rx[0];
    }
    srv.join();
    io_uring_queue_exit(&cli_ring);
    ::close(cli_fd);
    ::close(srv_fd);
    (void)sum;
}
    #endif
#endif

BENCHMARK_CUSTOM(net_tcp_multiworker_echo_4k, net_multi_scales, tcp_multi_echo_pairs) {
    static constexpr size_t msg_size = 4096;
    const size_t n = std::min(item.clients.size(), item.servers.size());
    if (n == 0)
        return;
    std::vector<ft::task> tasks;
    tasks.reserve(n * 2);
    std::atomic<uint64_t> total{0};
    const uint64_t base = scale / n;
    const uint64_t rem = scale % n;
    for (size_t i = 0; i < n; ++i) {
        const uint64_t iters = base + (i < rem ? 1 : 0);
        if (iters == 0)
            continue;
        auto s = tcp_pair_server_coro(item.servers[i], iters, msg_size);
        auto c = tcp_pair_client_coro(item.clients[i], iters, msg_size, total);
        tasks.push_back(s.get_task());
        tasks.push_back(c.get_task());
        ft::scheduler::start(tasks[tasks.size() - 2]);
        ft::scheduler::start(tasks[tasks.size() - 1]);
    }
    ft::task::await_multiple(tasks, false);
    volatile uint64_t sink = total.load(std::memory_order_relaxed);
    (void)sink;
}

BENCHMARK_CUSTOM(net_tcp_multiworker_pipeline_4k, net_multi_scales, tcp_multi_echo_pairs) {
    static constexpr size_t msg_size = 4096;
    const size_t n = std::min(item.clients.size(), item.servers.size());
    if (n == 0)
        return;
    std::vector<ft::task> tasks;
    tasks.reserve(n * 2);
    std::atomic<uint64_t> total{0};
    const uint64_t base = scale / n;
    const uint64_t rem = scale % n;
    for (size_t i = 0; i < n; ++i) {
        const uint64_t iters = base + (i < rem ? 1 : 0);
        if (iters == 0)
            continue;
        auto s = tcp_pipeline_sink_coro(item.servers[i], iters, msg_size);
        auto c = tcp_pipeline_src_coro(item.clients[i], iters, msg_size, total);
        tasks.push_back(s.get_task());
        tasks.push_back(c.get_task());
        ft::scheduler::start(tasks[tasks.size() - 2]);
        ft::scheduler::start(tasks[tasks.size() - 1]);
    }
    ft::task::await_multiple(tasks, false);
    volatile uint64_t sink = total.load(std::memory_order_relaxed);
    (void)sink;
}

// ---- UDP Benchmarks ----
BENCHMARK_CPU(net_udp_sync_ping_pong_64b, net_pp_scales) {
    static constexpr size_t msg_size = 64;
    auto srv_sock = fn::udp_socket::bind(ft::as_expected, loopback_addr(0));
    auto cli_sock = fn::udp_socket::bind(ft::as_expected, loopback_addr(0));
    if (!srv_sock || !cli_sock)
        return;
    const auto srv_addr = srv_sock->local_address();

    auto srv = ft::task::create([&] {
        std::array<uint8_t, msg_size> buf{};
        fn::address sender;
        for (uint64_t i = 0; i < scale; ++i) {
            const uint32_t r = srv_sock->recv(buf, sender);
            if (r > 0)
                srv_sock->send(std::span<const uint8_t>(buf.data(), r), sender);
        }
    });
    auto cli = ft::task::create([&] {
        std::array<uint8_t, msg_size> tx{};
        std::array<uint8_t, msg_size> rx{};
        tx.fill(0x61);
        fn::address sender;
        volatile uint64_t sum = 0;
        for (uint64_t i = 0; i < scale; ++i) {
            cli_sock->send(tx, srv_addr);
            sum += cli_sock->recv(rx, sender);
        }
        (void)sum;
    });
    ft::scheduler::start(srv);
    ft::scheduler::start(cli);
    cli.await_task();
    srv.await_task();
    cli_sock->close();
    srv_sock->close();
}

BENCHMARK_CPU(net_udp_coro_ping_pong_64b, net_pp_scales) {
    static constexpr size_t msg_size = 64;
    auto srv_sock = fn::udp_socket::bind(ft::as_expected, loopback_addr(0));
    auto cli_sock = fn::udp_socket::bind(ft::as_expected, loopback_addr(0));
    if (!srv_sock || !cli_sock)
        return;
    const auto srv_addr = srv_sock->local_address();

    auto srv_coro = [&]() -> ft::task_coro<void> {
        std::array<uint8_t, msg_size> buf{};
        fn::address sender;
        for (uint64_t i = 0; i < scale; ++i) {
            const uint32_t r = co_await srv_sock->async_recv(buf, sender);
            if (r > 0)
                co_await srv_sock->async_send(std::span<const uint8_t>(buf.data(), r), sender);
        }
    };
    auto cli_coro = [&]() -> ft::task_coro<void> {
        std::array<uint8_t, msg_size> tx{};
        std::array<uint8_t, msg_size> rx{};
        tx.fill(0x62);
        fn::address sender;
        volatile uint64_t sum = 0;
        for (uint64_t i = 0; i < scale; ++i) {
            co_await cli_sock->async_send(tx, srv_addr);
            sum += co_await cli_sock->async_recv(rx, sender);
        }
        (void)sum;
    };
    auto s = srv_coro();
    auto c = cli_coro();
    ft::scheduler::start(s.get_task());
    ft::scheduler::start(c.get_task());
    c->await_task();
    s->await_task();
    cli_sock->close();
    srv_sock->close();
}

BENCHMARK_CPU(net_udp_vectored_sendv_recvv, net_pp_scales) {
    static constexpr size_t chunk = 256;
    static constexpr size_t count = 4;
    auto srv_sock = fn::udp_socket::bind(ft::as_expected, loopback_addr(0));
    auto cli_sock = fn::udp_socket::bind(ft::as_expected, loopback_addr(0));
    if (!srv_sock || !cli_sock)
        return;
    const auto srv_addr = srv_sock->local_address();

    auto srv_coro = [&]() -> ft::task_coro<void> {
        std::array<std::array<uint8_t, chunk>, count> bufs{};
        std::array<std::span<uint8_t>, count> rx_spans;
        std::array<std::span<const uint8_t>, count> tx_spans;
        for (size_t k = 0; k < count; ++k) {
            rx_spans[k] = bufs[k];
            tx_spans[k] = bufs[k];
        }
        fn::address sender;
        for (uint64_t i = 0; i < scale; ++i) {
            co_await srv_sock->async_recvv(rx_spans, sender);
            co_await srv_sock->async_sendv(tx_spans, sender);
        }
    };
    auto cli_coro = [&]() -> ft::task_coro<void> {
        std::array<std::array<uint8_t, chunk>, count> tx{};
        std::array<std::array<uint8_t, chunk>, count> rx{};
        std::array<std::span<const uint8_t>, count> tx_spans;
        std::array<std::span<uint8_t>, count> rx_spans;
        for (size_t k = 0; k < count; ++k) {
            tx[k].fill(static_cast<uint8_t>(0x70 + k));
            tx_spans[k] = tx[k];
            rx_spans[k] = rx[k];
        }
        fn::address sender;
        volatile uint64_t sum = 0;
        for (uint64_t i = 0; i < scale; ++i) {
            co_await cli_sock->async_sendv(tx_spans, srv_addr);
            sum += co_await cli_sock->async_recvv(rx_spans, sender);
        }
        (void)sum;
    };
    auto s = srv_coro();
    auto c = cli_coro();
    ft::scheduler::start(s.get_task());
    ft::scheduler::start(c.get_task());
    c->await_task();
    s->await_task();
    cli_sock->close();
    srv_sock->close();
}
