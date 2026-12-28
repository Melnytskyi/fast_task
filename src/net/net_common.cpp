// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include "net_shared_helpers.hpp"

#include <fast_task/file.hpp>
#include <fast_task/net.hpp>

namespace fast_task::net {
    using detail::wait_sync_net_op_shared;

    namespace {
        void throw_if_net_error(const opaque_network_state& state) {
            if (auto ec = state.get_error_code())
                throw std::system_error(ec);
        }

        polyfill::expected<tcp_socket, std::error_code> take_socket_result(std::optional<tcp_socket>& res, const opaque_network_state& state) {
            if (auto ec = state.get_error_code())
                return polyfill::unexpected(ec);
            if (!res)
                return polyfill::unexpected(std::make_error_code(std::errc::io_error));
            return std::move(*res);
        }
    }

    // --- tcp_socket ---
    tcp_socket tcp_socket::connect(const address& ip_port, const tcp_configuration& config) {
        auto res = connect(as_expected, ip_port, config);
        if (!res)
            throw std::system_error(res.error());
        return std::move(*res);
    }

    tcp_socket tcp_socket::connect(const address& ip_port, uint8_t* data, int32_t& size, const tcp_configuration& config) {
        auto res = connect(as_expected, ip_port, data, size, config);
        if (!res)
            throw std::system_error(res.error());
        return std::move(*res);
    }

#if __cplusplus >= 202002
    polyfill::expected<tcp_socket, std::error_code> tcp_socket::connect(as_expected_t, const address& ip_port, const tcp_configuration& config) {
        std::optional<tcp_socket> res;
        opaque_network_state state;
        wait_sync_net_op_shared([&](const task& t) {
            return tcp_socket::enter_connect(t, state, res, ip_port, config);
        });
        return take_socket_result(res, state);
    }

    polyfill::expected<tcp_socket, std::error_code> tcp_socket::connect(as_expected_t, const address& ip_port, uint8_t* data, int32_t& size, const tcp_configuration& config) {
        std::optional<tcp_socket> res;
        opaque_network_state state;
        wait_sync_net_op_shared([&](const task& t) {
            return tcp_socket::enter_connect(t, state, res, ip_port, data, size, config);
        });
        return take_socket_result(res, state);
    }
#endif

    int32_t tcp_socket::recv(std::span<uint8_t> data) {
        opaque_network_state state;
        int32_t bytes_read = 0;
        wait_sync_net_op_shared([&](const task& t) {
            return tcp_socket::enter_recv(t, state, bytes_read, data);
        });
        throw_if_net_error(state);
        return bytes_read;
    }

    int32_t tcp_socket::recvv(std::span<std::span<uint8_t>> data) {
        opaque_network_state state;
        int32_t bytes_read = 0;
        wait_sync_net_op_shared([&](const task& t) {
            return tcp_socket::enter_recvv(t, state, bytes_read, data);
        });
        throw_if_net_error(state);
        return bytes_read;
    }

    int32_t tcp_socket::send(std::span<const uint8_t> data) {
        opaque_network_state state;
        int32_t res = 0;
        wait_sync_net_op_shared([&](const task& t) {
            return tcp_socket::enter_send(t, state, res, data);
        });
        throw_if_net_error(state);
        return res;
    }

    int32_t tcp_socket::sendv(std::span<const std::span<const uint8_t>> data) {
        opaque_network_state state;
        int32_t res = 0;
        wait_sync_net_op_shared([&](const task& t) {
            return tcp_socket::enter_sendv(t, state, res, data);
        });
        throw_if_net_error(state);
        return res;
    }

    void tcp_socket::shutdown(shutdown_mode mode) {
        opaque_network_state state;
        wait_sync_net_op_shared([&](const task& t) {
            return tcp_socket::enter_shutdown(t, state, mode);
        });
        throw_if_net_error(state);
    }

    void tcp_socket::reset() {
        opaque_network_state state;
        wait_sync_net_op_shared([&](const task& t) {
            return tcp_socket::enter_reset(t, state);
        });
        throw_if_net_error(state);
    }

    int32_t tcp_socket::send_file(const char* file_path, size_t file_path_len, uint32_t data_len, uint64_t offset, uint32_t chunks_size) {
        opaque_network_state state;
        int32_t res = 0;
        wait_sync_net_op_shared([&](const task& t) {
            return tcp_socket::enter_send_file(t, state, res, file_path, file_path_len, data_len, offset, chunks_size);
        });
        throw_if_net_error(state);
        return res;
    }

    int32_t tcp_socket::send_file(class fast_task::file::file_handle& file, uint32_t data_len, uint64_t offset, uint32_t chunks_size) {
        opaque_network_state state;
        int32_t res = 0;
        wait_sync_net_op_shared([&](const task& t) {
            return tcp_socket::enter_send_file(t, state, res, file, data_len, offset, chunks_size);
        });
        throw_if_net_error(state);
        return res;
    }

    int32_t tcp_socket::sendv_file(const std::span<const uint8_t> prefix, const std::span<const uint8_t> postfix, const char* file_path, size_t file_path_len, uint32_t data_len, uint64_t offset, uint32_t chunks_size) {
        opaque_network_state state;
        int32_t res = 0;
        wait_sync_net_op_shared([&](const task& t) {
            return tcp_socket::enter_sendv_file(t, state, res, prefix, postfix, file_path, file_path_len, data_len, offset, chunks_size);
        });
        throw_if_net_error(state);
        return res;
    }

    int32_t tcp_socket::sendv_file(const std::span<const uint8_t> prefix, const std::span<const uint8_t> postfix, class fast_task::file::file_handle& file, uint32_t data_len, uint64_t offset, uint32_t chunks_size) {
        opaque_network_state state;
        int32_t res = 0;
        wait_sync_net_op_shared([&](const task& t) {
            return tcp_socket::enter_sendv_file(t, state, res, prefix, postfix, file, data_len, offset, chunks_size);
        });
        throw_if_net_error(state);
        return res;
    }

    // --- tcp_listener ---
    tcp_socket tcp_listener::accept() {
        auto res = accept(as_expected);
        if (!res)
            throw std::system_error(res.error());
        return std::move(*res);
    }

#if __cplusplus >= 202002
    polyfill::expected<tcp_socket, std::error_code> tcp_listener::accept(as_expected_t) {
        std::optional<tcp_socket> res;
        opaque_network_state state;
        wait_sync_net_op_shared([&](const task& t) {
            return enter_accept(t, state, res);
        });
        return take_socket_result(res, state);
    }
#endif

    void tcp_listener::close() {
        opaque_network_state state;
        wait_sync_net_op_shared([&](const task& t) {
            return enter_close(t, state);
        });
    }

    // --- udp_socket ---
    uint32_t udp_socket::recv(std::span<uint8_t> data, address& sender) {
        uint32_t bytes_read = 0;
        opaque_network_state state;
        wait_sync_net_op_shared([&](const task& t) {
            return enter_recv(t, state, bytes_read, data, sender);
        });
        throw_if_net_error(state);
        return bytes_read;
    }

    uint32_t udp_socket::send(std::span<const uint8_t> data, const address& to) {
        uint32_t bytes_sent = 0;
        opaque_network_state state;
        wait_sync_net_op_shared([&](const task& t) {
            return enter_send(t, state, bytes_sent, data, to);
        });
        throw_if_net_error(state);
        return bytes_sent;
    }

    int32_t udp_socket::recvv(std::span<const std::span<uint8_t>> buffers, address& sender) {
        uint32_t bytes_read = 0;
        opaque_network_state state;
        std::span<std::span<uint8_t>> mbufs{const_cast<std::span<uint8_t>*>(buffers.data()), buffers.size()};
        wait_sync_net_op_shared([&](const task& t) {
            return enter_recvv(t, state, bytes_read, mbufs, sender);
        });
        throw_if_net_error(state);
        return static_cast<int32_t>(bytes_read);
    }

    int32_t udp_socket::sendv(std::span<const std::span<const uint8_t>> data, const address& to) {
        uint32_t bytes_sent = 0;
        opaque_network_state state;
        wait_sync_net_op_shared([&](const task& t) {
            return enter_sendv(t, state, bytes_sent, data, to);
        });
        throw_if_net_error(state);
        return static_cast<int32_t>(bytes_sent);
    }

    // --- udp_peer ---
    uint32_t udp_peer::recv(std::span<uint8_t> data) {
        uint32_t bytes_read = 0;
        opaque_network_state state;
        wait_sync_net_op_shared([&](const task& t) {
            return enter_recv(t, state, bytes_read, data);
        });
        throw_if_net_error(state);
        return bytes_read;
    }

    uint32_t udp_peer::send(std::span<const uint8_t> data) {
        uint32_t bytes_sent = 0;
        opaque_network_state state;
        wait_sync_net_op_shared([&](const task& t) {
            return enter_send(t, state, bytes_sent, data);
        });
        throw_if_net_error(state);
        return bytes_sent;
    }

    int32_t udp_peer::recvv(std::span<const std::span<uint8_t>> buffers) {
        uint32_t bytes_read = 0;
        opaque_network_state state;
        std::span<std::span<uint8_t>> mbufs{const_cast<std::span<uint8_t>*>(buffers.data()), buffers.size()};
        wait_sync_net_op_shared([&](const task& t) {
            return enter_recvv(t, state, bytes_read, mbufs);
        });
        throw_if_net_error(state);
        return static_cast<int32_t>(bytes_read);
    }

    int32_t udp_peer::sendv(std::span<const std::span<const uint8_t>> data) {
        uint32_t bytes_sent = 0;
        opaque_network_state state;
        wait_sync_net_op_shared([&](const task& t) {
            return enter_sendv(t, state, bytes_sent, data);
        });
        throw_if_net_error(state);
        return static_cast<int32_t>(bytes_sent);
    }
}
