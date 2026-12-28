// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

/*
 * Example: Ergonomic File I/O, Streaming & TCP/UDP Networking (C++20)
 * ===================================================================
 *
 * Demonstrates clean everyday File and Net usage:
 *   - Throwing defaults with non-throwing `.as_expected()` and `as_expected` overloads
 *   - Lazy zero-allocation `async_*` awaiters and `.with_timeout()` modifiers
 *   - Directly `co_await`-able movable `make_*` operations (`io_operation<T>`)
 *   - `async_iofstream(const char*)` default read/write open mode
 *   - `address::resolve(host, port)`, `tcp_listener`, `tcp_socket`, `udp_socket`, `udp_peer`
 */

#include <fast_task.hpp>
#include <fast_task/file.hpp>
#include <fast_task/net.hpp>

#include <array>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <system_error>
#include <vector>

#define FT_CHECK(cond)                                                                             \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::fprintf(stderr, "CHECK FAILED (%s:%d): %s\n", __FILE__, __LINE__, #cond);         \
            std::abort();                                                                          \
        }                                                                                          \
    } while (0)

#if defined(FT_TEST_ENABLE_IO)

namespace ff = fast_task::file;
namespace fn = fast_task::net;

static fast_task::task_coro<void> file_example_coro(const std::filesystem::path& path) {
    using namespace std::chrono_literals;

    /* 1) Open file: default throws on failure; pass fast_task::as_expected to inspect errors. */
    auto missing = ff::file_handle::open(
        fast_task::as_expected,
        path.string() + ".missing",
        ff::open_mode::read,
        ff::on_open_action::open_exists
    );
    FT_CHECK(!missing.has_value());

    auto fh = ff::file_handle::open(path, ff::open_mode::read_write, ff::on_open_action::always_new);

    /* 2) Strict zero-alloc lazy async write & read */
    const std::string text = "Hello fast_task File & Net!";
    co_await fh.async_write_at(0, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(text.data()), text.size()));

    std::vector<uint8_t> buf(text.size());
    auto got = co_await fh.async_read_at(0, std::span<uint8_t>(buf)).with_timeout(500ms);
    FT_CHECK(got.has_value() && *got == text.size());
    FT_CHECK(std::string(buf.begin(), buf.end()) == text);

    /* 3) Movable eager make_* operations can be overlapped and directly co_awaited */
    const std::string extra = " + overlapped";
    auto wop = fh.make_write_at(text.size(), std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(extra.data()), extra.size()));
    co_await wop;

    auto rop = fh.make_read_at(0, static_cast<uint32_t>(text.size() + extra.size()));
    auto full = co_await rop.with_timeout(500ms).as_expected();
    FT_CHECK(full.has_value() && full->has_value());
    FT_CHECK(std::string((*full)->begin(), (*full)->end()) == text + extra);

    fh.close();

    /* 4) C++ iostream wrapper works seamlessly inside tasks */
    const std::string stream_path = path.string() + ".stream";
    {
        ff::async_iofstream stream(stream_path.c_str());
        FT_CHECK(stream.is_open());
        stream << "stream_line";
        stream.flush();
        stream.seekg(0);
        std::string read_back;
        stream >> read_back;
        FT_CHECK(read_back == "stream_line");
    }
    std::filesystem::remove(stream_path);
}

static fast_task::task_coro<void> net_example_coro() {
    using namespace std::chrono_literals;

    /* 1) Address resolution with host + numeric port */
    fn::address resolved = co_await fn::address::async_resolve("127.0.0.1", 0);
    FT_CHECK(resolved.is_loopback());

    /* 2) TCP echo with disable_delay and composable modifiers */
    fn::tcp_configuration cfg{};
    cfg.disable_delay = true;

    auto listener = fn::tcp_listener::bind(resolved, cfg);
    const uint16_t port = listener.local_address().port();

    auto server = [](fn::tcp_listener& l) -> fast_task::task_coro<void> {
        auto conn = co_await l.async_accept();
        std::array<uint8_t, 64> rx{};
        int32_t n = co_await conn.async_recv(rx);
        FT_CHECK(n > 0);
        co_await conn.async_send(std::span<const uint8_t>(rx.data(), static_cast<size_t>(n)));
        co_await conn.async_close();
    }(listener);

    auto client = [](uint16_t p, fn::tcp_configuration c) -> fast_task::task_coro<void> {
        auto sock = co_await fn::tcp_socket::async_connect(fn::address("127.0.0.1", p), c);
        const std::string msg = "ping_tcp";
        co_await sock.async_send(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(msg.data()), msg.size()));

        std::array<uint8_t, 64> rx{};
        auto n = co_await sock.async_recv(rx).with_timeout(500ms);
        FT_CHECK(n.has_value() && *n == static_cast<int32_t>(msg.size()));
        FT_CHECK(std::string(reinterpret_cast<const char*>(rx.data()), static_cast<size_t>(*n)) == msg);
        co_await sock.async_close();
    }(port, cfg);

    fast_task::scheduler::start(server.get_task());
    fast_task::scheduler::start(client.get_task());
    co_await server;
    co_await client;
    co_await listener.async_close();

    /* 3) Connected UDP peer roundtrip */
    auto udp_srv = fn::udp_socket::bind(fn::address("127.0.0.1", 0));
    auto udp_cli = fn::udp_peer::connect(fn::address("127.0.0.1", udp_srv.local_address().port()));
    const std::string dgram = "udp_hello";
    co_await udp_cli.async_send(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(dgram.data()), dgram.size()));

    std::array<uint8_t, 32> dbuf{};
    fn::address from;
    auto dn = co_await udp_srv.async_recv(dbuf, from);
    FT_CHECK(dn == dgram.size());
    FT_CHECK(std::string(reinterpret_cast<const char*>(dbuf.data()), dn) == dgram);
    co_await udp_cli.async_close();
    co_await udp_srv.async_close();
}

#endif /* FT_TEST_ENABLE_IO */

int main() {
#if defined(FT_TEST_ENABLE_IO)
    FT_CHECK(fn::init_networking() == 0);
    const auto tmp = std::filesystem::temp_directory_path() / "fast_task_api_use_file_and_net.bin";
    std::filesystem::remove(tmp);

    auto fcoro = file_example_coro(tmp);
    fast_task::scheduler::start(fcoro.get_task());
    fcoro.sync_get();
    std::filesystem::remove(tmp);

    auto ncoro = net_example_coro();
    fast_task::scheduler::start(ncoro.get_task());
    ncoro.sync_get();

    fn::deinit_networking();
    fast_task::scheduler::shut_down();
#endif
    return 0;
}
