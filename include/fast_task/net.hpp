// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_NET
#define FAST_TASK_NET
#include "shared.hpp"
#include "task/enter_state.hpp"
#include "task/task.hpp"
#include <filesystem>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#if FT_HAS_CXX20
    #include "coroutine/core.hpp"
    #include "polyfill/expected.hpp"
#endif

namespace fast_task::file {
    class file_handle;
}

namespace fast_task::net {
    struct FT_API tcp_configuration {
        uint32_t recv_timeout_ms = 0; // 0 = no per-op recv deadline (zero timer overhead on hot path)
        uint32_t send_timeout_ms = 0; // 0 = no per-op send deadline (zero timer overhead on hot path)
        uint32_t buffer_size = 0;     // 0 = OS TCP window autotuning; >0 applies SO_RCVBUF/SO_SNDBUF

        uint32_t connection_timeout_ms = 2000; // 0 = OS default connect timeout; >0 enforces timing-wheel deadline

        bool use_fast_open : 1 = true;     // best-effort TCP_FASTOPEN / TCP_FASTOPEN_CONNECT
        bool allow_ip4 : 1 = true;
        bool disable_delay : 1 = true;     // TCP_NODELAY (true disables Nagle buffering)
        bool enable_timestamps : 1 = true; // TCP_TIMESTAMP
        bool enable_keep_alive : 1 = true;

        struct {
            uint32_t idle_ms = 5000;
            uint32_t interval_ms = 3000;
            uint8_t retry_count = 3; // 255 is max, 0 replaced by 3
            uint32_t user_timeout_ms = idle_ms + interval_ms * retry_count;
        } keep_alive_settings{};
    };

    enum class tcp_error : uint8_t {
        none = 0,
        remote_close = 1,
        local_close = 2,
        local_reset = 3,
        read_queue_overflow = 4,
        invalid_state = 5,
        undefined_error = 0xFF
    };

    enum class shutdown_mode : uint8_t {
        read,
        write,
        read_write
    };

    struct alignas(std::max_align_t) FT_API opaque_network_state {
        std::byte data[248]{};
        void (*destruct)(void*) = nullptr;

        template <class T, class... Args>
        T* use(Args&&... args) {
            static_assert(sizeof(opaque_network_state::data) >= sizeof(T), "opaque_network_state inline storage too small for this type");
            static_assert(alignof(opaque_network_state) >= alignof(T), "opaque_network_state alignment too small for this type");
            release();
            T* ptr = new (data) T(std::forward<Args>(args)...);
            destruct = [](void* self) { std::launder(reinterpret_cast<T*>(self))->~T(); };
            return ptr;
        }

        void release() noexcept {
            if (destruct) {
                auto fn = destruct;
                destruct = nullptr;
                fn(data);
            }
        }

        opaque_network_state() = default;
        opaque_network_state(const opaque_network_state&) = delete;
        opaque_network_state& operator=(const opaque_network_state&) = delete;
        opaque_network_state(opaque_network_state&&) = delete;
        opaque_network_state& operator=(opaque_network_state&&) = delete;

        ~opaque_network_state() {
            release();
        }

        tcp_error get_error() const noexcept;
        std::error_code get_error_code() const noexcept;
    };
}

#if FT_HAS_CXX20
    #include "net/detail/awaiters.hpp"
#endif

namespace fast_task::net {
    class FT_API address {
        char data[128]{0};

        friend address to_address(void* addr);
        address(void* ip);

    public:
        static address any();
        static address any(uint16_t port);
        address();
        address(std::string_view ip_port);
        address(std::string_view ip, uint16_t port);
        address(const address& ip);
        address(address&& ip) noexcept;
        ~address();

        address& operator=(const address& ip);
        address& operator=(address&& ip) noexcept;

        enum class family : uint8_t {
            none,
            ipv4,
            ipv6,
            other
        };

        static address resolve(std::string_view host, std::string_view service, address::family preferred_family = address::family::none);
        static address resolve(std::string_view host, std::string_view service, uint16_t port, address::family preferred_family = address::family::none);
        static address resolve(std::string_view host, uint16_t port, address::family preferred_family = address::family::none);
        static std::vector<address> resolve_multiple(std::string_view host, std::string_view service, address::family preferred_family = address::family::none);
        static std::vector<address> resolve_multiple(std::string_view host, std::string_view service, uint16_t port, address::family preferred_family = address::family::none);
        static std::vector<address> resolve_multiple(std::string_view host, uint16_t port, address::family preferred_family = address::family::none);

        family get_family() const noexcept;
        uint16_t port() const noexcept;

        std::string to_string() const;

        bool operator==(const address& other) const noexcept;
        bool operator!=(const address& other) const noexcept;

        void* get_data() const noexcept {
            return (void*)data;
        }

        bool is_loopback() const noexcept;
        static size_t data_size() noexcept;

        static bool enter_resolve(const task& t, opaque_network_state& state, address& res, std::string_view host, std::string_view service, address::family preferred_family = address::family::none, fast_task::time_point deadline = (fast_task::time_point::max)());
        static bool enter_resolve(const task& t, opaque_network_state& state, address& res, std::string_view host, std::string_view service, uint16_t port, address::family preferred_family = address::family::none, fast_task::time_point deadline = (fast_task::time_point::max)());
        static bool enter_resolve_multiple(const task& t, opaque_network_state& state, std::vector<address>& res, std::string_view host, std::string_view service, address::family preferred_family = address::family::none, fast_task::time_point deadline = (fast_task::time_point::max)());
        static bool enter_resolve_multiple(const task& t, opaque_network_state& state, std::vector<address>& res, std::string_view host, std::string_view service, uint16_t port, address::family preferred_family = address::family::none, fast_task::time_point deadline = (fast_task::time_point::max)());

#if FT_HAS_CXX20
        static auto async_resolve(std::string_view host, std::string_view service, address::family preferred_family = address::family::none) {
            return detail::make_net_value<address, true>(
                [host_s = std::string(host), service_s = std::string(service), preferred_family](const task& t, opaque_network_state& st, address& r, fast_task::time_point dl) {
                    return address::enter_resolve(t, st, r, host_s, service_s, preferred_family, dl);
                }
            );
        }

        static auto async_resolve(std::string_view host, std::string_view service, uint16_t port, address::family preferred_family = address::family::none) {
            return detail::make_net_value<address, true>(
                [host_s = std::string(host), service_s = std::string(service), port, preferred_family](const task& t, opaque_network_state& st, address& r, fast_task::time_point dl) {
                    return address::enter_resolve(t, st, r, host_s, service_s, port, preferred_family, dl);
                }
            );
        }

        static auto async_resolve(std::string_view host, uint16_t port, address::family preferred_family = address::family::none) {
            return async_resolve(host, std::string_view{}, port, preferred_family);
        }

        static auto async_resolve_multiple(std::string_view host, std::string_view service, address::family preferred_family = address::family::none) {
            return detail::make_net_value<std::vector<address>, true>(
                [host_s = std::string(host), service_s = std::string(service), preferred_family](const task& t, opaque_network_state& st, std::vector<address>& r, fast_task::time_point dl) {
                    return address::enter_resolve_multiple(t, st, r, host_s, service_s, preferred_family, dl);
                }
            );
        }

        static auto async_resolve_multiple(std::string_view host, std::string_view service, uint16_t port, address::family preferred_family = address::family::none) {
            return detail::make_net_value<std::vector<address>, true>(
                [host_s = std::string(host), service_s = std::string(service), port, preferred_family](const task& t, opaque_network_state& st, std::vector<address>& r, fast_task::time_point dl) {
                    return address::enter_resolve_multiple(t, st, r, host_s, service_s, port, preferred_family, dl);
                }
            );
        }

        static auto async_resolve_multiple(std::string_view host, uint16_t port, address::family preferred_family = address::family::none) {
            return async_resolve_multiple(host, std::string_view{}, port, preferred_family);
        }
#endif
    };

    class FT_API tcp_socket {
        class manager;
        std::unique_ptr<manager> handle;
        friend class tcp_listener;

    public:
        tcp_socket();
        tcp_socket(tcp_socket&&);
        tcp_socket& operator=(tcp_socket&&);
        ~tcp_socket();

        static tcp_socket connect(const address& ip_port, const tcp_configuration& config = {});
        static tcp_socket connect(const address& ip_port, uint8_t* data, int32_t& size, const tcp_configuration& config = {});
#if FT_HAS_CXX20
        static polyfill::expected<tcp_socket, std::error_code> connect(as_expected_t, const address& ip_port, const tcp_configuration& config = {});
        static polyfill::expected<tcp_socket, std::error_code> connect(as_expected_t, const address& ip_port, uint8_t* data, int32_t& size, const tcp_configuration& config = {});
#endif

        int32_t recv(std::span<uint8_t> data);
        int32_t send(std::span<const uint8_t> data);
        int32_t recvv(std::span<std::span<uint8_t>> data);
        int32_t sendv(std::span<const std::span<const uint8_t>> data);
        int32_t send_file(const char* file_path, size_t file_path_len, uint32_t data_len, uint64_t offset, uint32_t chunks_size);
        int32_t send_file(class fast_task::file::file_handle& file_path, uint32_t data_len, uint64_t offset, uint32_t chunks_size);

        int32_t sendv_file(const std::span<const uint8_t> prefix, const std::span<const uint8_t> postfix, const char* file_path, size_t file_path_len, uint32_t data_len, uint64_t offset, uint32_t chunks_size);
        int32_t sendv_file(const std::span<const uint8_t> prefix, const std::span<const uint8_t> postfix, class fast_task::file::file_handle& file_path, uint32_t data_len, uint64_t offset, uint32_t chunks_size);

        void shutdown(shutdown_mode mode);
        void reset(); // TCP RST
        void close(); // shutdown + reset

        void set_configuration(const tcp_configuration& config);
        uint32_t available_bytes() const noexcept;
        bool is_open() const noexcept;
        address local_address() const noexcept;
        address remote_address() const noexcept;

        static bool enter_connect(const task& t, opaque_network_state& state, std::optional<tcp_socket>& res, const address& ip_port, const tcp_configuration& config = {}, fast_task::time_point deadline = (fast_task::time_point::max)());
        static bool enter_connect(const task& t, opaque_network_state& state, std::optional<tcp_socket>& res, const address& ip_port, uint8_t* data, int32_t& size, const tcp_configuration& config = {}, fast_task::time_point deadline = (fast_task::time_point::max)());

        bool enter_recv(const task& t, opaque_network_state& state, int32_t& bytes_read, std::span<uint8_t> data, fast_task::time_point deadline = (fast_task::time_point::max)());
        bool enter_recvv(const task& t, opaque_network_state& state, int32_t& bytes_read, std::span<std::span<uint8_t>> data, fast_task::time_point deadline = (fast_task::time_point::max)());
        bool enter_send(const task& t, opaque_network_state& state, int32_t& bytes_sent, std::span<const uint8_t> data, fast_task::time_point deadline = (fast_task::time_point::max)());
        bool enter_sendv(const task& t, opaque_network_state& state, int32_t& bytes_sent, std::span<const std::span<const uint8_t>> data, fast_task::time_point deadline = (fast_task::time_point::max)());
        bool enter_send_file(const task& t, opaque_network_state& state, int32_t& bytes_sent, const char* file_path, size_t file_path_len, uint32_t data_len, uint64_t offset, uint32_t chunks_size, fast_task::time_point deadline = (fast_task::time_point::max)());
        bool enter_send_file(const task& t, opaque_network_state& state, int32_t& bytes_sent, class fast_task::file::file_handle& file_path, uint32_t data_len, uint64_t offset, uint32_t chunks_size, fast_task::time_point deadline = (fast_task::time_point::max)());

        bool enter_sendv_file(const task& t, opaque_network_state& state, int32_t& bytes_sent, const std::span<const uint8_t> prefix, const std::span<const uint8_t> postfix, const char* file_path, size_t file_path_len, uint32_t data_len, uint64_t offset, uint32_t chunks_size, fast_task::time_point deadline = (fast_task::time_point::max)());
        bool enter_sendv_file(const task& t, opaque_network_state& state, int32_t& bytes_sent, const std::span<const uint8_t> prefix, const std::span<const uint8_t> postfix, class fast_task::file::file_handle& file_path, uint32_t data_len, uint64_t offset, uint32_t chunks_size, fast_task::time_point deadline = (fast_task::time_point::max)());

        bool enter_shutdown(const task& t, opaque_network_state& state, shutdown_mode mode);
        bool enter_reset(const task& t, opaque_network_state& state, fast_task::time_point deadline = (fast_task::time_point::max)());
        bool enter_close(const task& t, opaque_network_state& state, fast_task::time_point deadline = (fast_task::time_point::max)());

#if FT_HAS_CXX20
        static auto async_connect(const address& ip_port, const tcp_configuration& config = {}) {
            return detail::make_net_optional<tcp_socket>(
                [ip_port, config](const task& t, opaque_network_state& st, std::optional<tcp_socket>& r, fast_task::time_point dl) {
                    return tcp_socket::enter_connect(t, st, r, ip_port, config, dl);
                }
            );
        }

        static auto async_connect(const address& ip_port, uint8_t* data, int32_t& size, const tcp_configuration& config = {}) {
            return detail::make_net_optional<tcp_socket>(
                [ip_port, data, &size, config](const task& t, opaque_network_state& st, std::optional<tcp_socket>& r, fast_task::time_point dl) {
                    return tcp_socket::enter_connect(t, st, r, ip_port, data, size, config, dl);
                }
            );
        }

        inline auto async_recv(std::span<uint8_t> data) {
            return detail::make_net_value<int32_t>(
                [this, data](const task& t, opaque_network_state& st, int32_t& r, fast_task::time_point dl) {
                    return enter_recv(t, st, r, data, dl);
                }
            );
        }

        inline auto async_recvv(std::span<std::span<uint8_t>> data) {
            return detail::make_net_value<int32_t>(
                [this, data](const task& t, opaque_network_state& st, int32_t& r, fast_task::time_point dl) {
                    return enter_recvv(t, st, r, data, dl);
                }
            );
        }

        inline auto async_send(std::span<const uint8_t> data) {
            return detail::make_net_value<int32_t>(
                [this, data](const task& t, opaque_network_state& st, int32_t& r, fast_task::time_point dl) {
                    return enter_send(t, st, r, data, dl);
                }
            );
        }

        inline auto async_sendv(std::span<const std::span<const uint8_t>> data) {
            return detail::make_net_value<int32_t>(
                [this, data](const task& t, opaque_network_state& st, int32_t& r, fast_task::time_point dl) {
                    return enter_sendv(t, st, r, data, dl);
                }
            );
        }

        inline auto async_send_file(const char* file_path, size_t file_path_len, uint32_t data_len, uint64_t offset, uint32_t chunks_size) {
            return detail::make_net_value<int32_t>(
                [this, path = (file_path ? std::string(file_path, file_path_len) : std::string{}), data_len, offset, chunks_size](const task& t, opaque_network_state& st, int32_t& r, fast_task::time_point dl) {
                    return enter_send_file(t, st, r, path.data(), path.size(), data_len, offset, chunks_size, dl);
                }
            );
        }

        inline auto async_send_file(std::string_view file_path, uint32_t data_len, uint64_t offset, uint32_t chunks_size) {
            return async_send_file(file_path.data(), file_path.size(), data_len, offset, chunks_size);
        }

        inline auto async_send_file(const std::filesystem::path& file_path, uint32_t data_len, uint64_t offset, uint32_t chunks_size) {
            return detail::make_net_value<int32_t>(
                [this, path = file_path.string(), data_len, offset, chunks_size](const task& t, opaque_network_state& st, int32_t& r, fast_task::time_point dl) {
                    return enter_send_file(t, st, r, path.data(), path.size(), data_len, offset, chunks_size, dl);
                }
            );
        }

        inline auto async_send_file(file::file_handle& file, uint32_t data_len, uint64_t offset, uint32_t chunks_size) {
            return detail::make_net_value<int32_t>(
                [this, &file, data_len, offset, chunks_size](const task& t, opaque_network_state& st, int32_t& r, fast_task::time_point dl) {
                    return enter_send_file(t, st, r, file, data_len, offset, chunks_size, dl);
                }
            );
        }

        inline auto async_sendv_file(std::span<const uint8_t> prefix, std::span<const uint8_t> postfix, const char* file_path, size_t file_path_len, uint32_t data_len, uint64_t offset, uint32_t chunks_size) {
            return detail::make_net_value<int32_t>(
                [this, prefix, postfix, path = (file_path ? std::string(file_path, file_path_len) : std::string{}), data_len, offset, chunks_size](const task& t, opaque_network_state& st, int32_t& r, fast_task::time_point dl) {
                    return enter_sendv_file(t, st, r, prefix, postfix, path.data(), path.size(), data_len, offset, chunks_size, dl);
                }
            );
        }

        inline auto async_sendv_file(std::span<const uint8_t> prefix, std::span<const uint8_t> postfix, std::string_view file_path, uint32_t data_len, uint64_t offset, uint32_t chunks_size) {
            return async_sendv_file(prefix, postfix, file_path.data(), file_path.size(), data_len, offset, chunks_size);
        }

        inline auto async_sendv_file(std::span<const uint8_t> prefix, std::span<const uint8_t> postfix, const std::filesystem::path& file_path, uint32_t data_len, uint64_t offset, uint32_t chunks_size) {
            return detail::make_net_value<int32_t>(
                [this, prefix, postfix, path = file_path.string(), data_len, offset, chunks_size](const task& t, opaque_network_state& st, int32_t& r, fast_task::time_point dl) {
                    return enter_sendv_file(t, st, r, prefix, postfix, path.data(), path.size(), data_len, offset, chunks_size, dl);
                }
            );
        }

        inline auto async_sendv_file(std::span<const uint8_t> prefix, std::span<const uint8_t> postfix, file::file_handle& file, uint32_t data_len, uint64_t offset, uint32_t chunks_size) {
            return detail::make_net_value<int32_t>(
                [this, prefix, postfix, &file, data_len, offset, chunks_size](const task& t, opaque_network_state& st, int32_t& r, fast_task::time_point dl) {
                    return enter_sendv_file(t, st, r, prefix, postfix, file, data_len, offset, chunks_size, dl);
                }
            );
        }

        inline auto async_shutdown(shutdown_mode mode) {
            return detail::make_net_void(
                [this, mode](const task& t, opaque_network_state& st, fast_task::time_point) {
                    return enter_shutdown(t, st, mode);
                }
            );
        }

        inline auto async_reset() {
            return detail::make_net_void(
                [this](const task& t, opaque_network_state& st, fast_task::time_point dl) {
                    return enter_reset(t, st, dl);
                }
            );
        }

        inline auto async_close() {
            return detail::make_net_void(
                [this](const task& t, opaque_network_state& st, fast_task::time_point dl) {
                    return enter_close(t, st, dl);
                }
            );
        }
#endif
    };

    class FT_API tcp_listener {
        class manager;
        std::unique_ptr<manager> handle;

    public:
        tcp_listener();
        tcp_listener(tcp_listener&&);
        tcp_listener& operator=(tcp_listener&&);
        ~tcp_listener();

        static tcp_listener bind(const address& ip_port, const tcp_configuration& config = {});
        tcp_socket accept();
#if FT_HAS_CXX20
        static polyfill::expected<tcp_listener, std::error_code> bind(as_expected_t, const address& ip_port, const tcp_configuration& config = {});
        polyfill::expected<tcp_socket, std::error_code> accept(as_expected_t);
#endif

        void close();
        bool is_open() const noexcept;
        address local_address() const noexcept;

        bool enter_accept(const task& t, opaque_network_state& state, std::optional<tcp_socket>& res, fast_task::time_point deadline = (fast_task::time_point::max)());
        bool enter_close(const task& t, opaque_network_state& state, fast_task::time_point deadline = (fast_task::time_point::max)());

#if FT_HAS_CXX20
        inline auto async_accept() {
            return detail::make_net_optional<tcp_socket>(
                [this](const task& t, opaque_network_state& st, std::optional<tcp_socket>& r, fast_task::time_point dl) {
                    return enter_accept(t, st, r, dl);
                }
            );
        }

        inline auto async_close() {
            return detail::make_net_void(
                [this](const task& t, opaque_network_state& st, fast_task::time_point dl) {
                    return enter_close(t, st, dl);
                }
            );
        }
#endif
    };

    struct FT_API udp_configuration {
        uint32_t recv_timeout_ms = 2000;
        uint32_t send_timeout_ms = 2000;

        uint32_t recv_buffer_size = 0; // 0 - OS default.
        uint32_t send_buffer_size = 0; // 0 - OS default.

        bool allow_ip4 : 1 = true;
        bool enable_broadcast : 1 = false; // SO_BROADCAST
        bool reuse_address : 1 = false;    // SO_REUSEADDR
        bool reuse_port : 1 = false;       // SO_REUSEPORT

        bool dont_fragment : 1 = false;     // IP_DONTFRAGMENT / IP_MTU_DISCOVER
        bool multicast_loopback : 1 = true; // IP_MULTICAST_LOOP
        uint8_t multicast_ttl = 1;          // IP_MULTICAST_TTL (1 is restricted to local subnet)
    };

    class FT_API udp_socket {
        std::unique_ptr<class udp_handle> handle;

    public:
        udp_socket();
        udp_socket(udp_socket&&);
        udp_socket& operator=(udp_socket&&);
        ~udp_socket();

        static udp_socket bind(const address& ip_port, const udp_configuration& config = {});
#if FT_HAS_CXX20
        static polyfill::expected<udp_socket, std::error_code> bind(as_expected_t, const address& ip_port, const udp_configuration& config = {});
#endif

        bool join_multicast_group(const address& multicast_group);
        bool leave_multicast_group(const address& multicast_group);

        uint32_t recv(std::span<uint8_t> data, address& sender);
        uint32_t send(std::span<const uint8_t> data, const address& to);

        int32_t sendv(std::span<const std::span<const uint8_t>> data, const address& to);
        int32_t recvv(std::span<const std::span<uint8_t>> buffers, address& sender);

        address local_address();
        void close();

        bool enter_recv(const task& t, opaque_network_state& state, uint32_t& bytes_read, std::span<uint8_t> data, address& sender, fast_task::time_point deadline = (fast_task::time_point::max)());
        bool enter_send(const task& t, opaque_network_state& state, uint32_t& bytes_sent, std::span<const uint8_t> data, const address& to, fast_task::time_point deadline = (fast_task::time_point::max)());
        bool enter_recvv(const task& t, opaque_network_state& state, uint32_t& bytes_read, std::span<std::span<uint8_t>> buffers, address& sender, fast_task::time_point deadline = (fast_task::time_point::max)());
        bool enter_sendv(const task& t, opaque_network_state& state, uint32_t& bytes_sent, std::span<const std::span<const uint8_t>> data, const address& to, fast_task::time_point deadline = (fast_task::time_point::max)());
        bool enter_close(const task& t, opaque_network_state& state, fast_task::time_point deadline = (fast_task::time_point::max)());

#if FT_HAS_CXX20
        inline auto async_recv(std::span<uint8_t> data, address& sender) {
            return detail::make_net_value<uint32_t>(
                [this, data, &sender](const task& t, opaque_network_state& st, uint32_t& r, fast_task::time_point dl) {
                    return enter_recv(t, st, r, data, sender, dl);
                }
            );
        }

        inline auto async_send(std::span<const uint8_t> data, const address& to) {
            return detail::make_net_value<uint32_t>(
                [this, data, to](const task& t, opaque_network_state& st, uint32_t& r, fast_task::time_point dl) {
                    return enter_send(t, st, r, data, to, dl);
                }
            );
        }

        inline auto async_recvv(std::span<std::span<uint8_t>> buffers, address& sender) {
            return detail::make_net_value<uint32_t>(
                [this, buffers, &sender](const task& t, opaque_network_state& st, uint32_t& r, fast_task::time_point dl) {
                    return enter_recvv(t, st, r, buffers, sender, dl);
                }
            );
        }

        inline auto async_sendv(std::span<const std::span<const uint8_t>> data, const address& to) {
            return detail::make_net_value<uint32_t>(
                [this, data, to](const task& t, opaque_network_state& st, uint32_t& r, fast_task::time_point dl) {
                    return enter_sendv(t, st, r, data, to, dl);
                }
            );
        }

        inline auto async_close() {
            return detail::make_net_void(
                [this](const task& t, opaque_network_state& st, fast_task::time_point dl) {
                    return enter_close(t, st, dl);
                }
            );
        }
#endif
    };

    // Slightly faster than regular udp_socket for connected UDP communication,
    // bound/connected to a fixed remote address.
    class FT_API udp_peer {
        std::unique_ptr<class udp_handle> handle;

    public:
        udp_peer();
        udp_peer(udp_peer&&);
        udp_peer& operator=(udp_peer&&);
        ~udp_peer();

        static udp_peer connect(const address& ip_port, const udp_configuration& config = {});
#if FT_HAS_CXX20
        static polyfill::expected<udp_peer, std::error_code> connect(as_expected_t, const address& ip_port, const udp_configuration& config = {});
#endif

        uint32_t recv(std::span<uint8_t> data);
        uint32_t send(std::span<const uint8_t> data);

        int32_t sendv(std::span<const std::span<const uint8_t>> data);
        int32_t recvv(std::span<const std::span<uint8_t>> buffers);

        address local_address();
        address remote_address();
        void close();

        bool enter_recv(const task& t, opaque_network_state& state, uint32_t& bytes_read, std::span<uint8_t> data, fast_task::time_point deadline = (fast_task::time_point::max)());
        bool enter_send(const task& t, opaque_network_state& state, uint32_t& bytes_sent, std::span<const uint8_t> data, fast_task::time_point deadline = (fast_task::time_point::max)());
        bool enter_recvv(const task& t, opaque_network_state& state, uint32_t& bytes_read, std::span<std::span<uint8_t>> buffers, fast_task::time_point deadline = (fast_task::time_point::max)());
        bool enter_sendv(const task& t, opaque_network_state& state, uint32_t& bytes_sent, std::span<const std::span<const uint8_t>> data, fast_task::time_point deadline = (fast_task::time_point::max)());
        bool enter_close(const task& t, opaque_network_state& state, fast_task::time_point deadline = (fast_task::time_point::max)());

#if FT_HAS_CXX20
        inline auto async_recv(std::span<uint8_t> data) {
            return detail::make_net_value<uint32_t>(
                [this, data](const task& t, opaque_network_state& st, uint32_t& r, fast_task::time_point dl) {
                    return enter_recv(t, st, r, data, dl);
                }
            );
        }

        inline auto async_send(std::span<const uint8_t> data) {
            return detail::make_net_value<uint32_t>(
                [this, data](const task& t, opaque_network_state& st, uint32_t& r, fast_task::time_point dl) {
                    return enter_send(t, st, r, data, dl);
                }
            );
        }

        inline auto async_recvv(std::span<std::span<uint8_t>> buffers) {
            return detail::make_net_value<uint32_t>(
                [this, buffers](const task& t, opaque_network_state& st, uint32_t& r, fast_task::time_point dl) {
                    return enter_recvv(t, st, r, buffers, dl);
                }
            );
        }

        inline auto async_sendv(std::span<const std::span<const uint8_t>> data) {
            return detail::make_net_value<uint32_t>(
                [this, data](const task& t, opaque_network_state& st, uint32_t& r, fast_task::time_point dl) {
                    return enter_sendv(t, st, r, data, dl);
                }
            );
        }

        inline auto async_close() {
            return detail::make_net_void(
                [this](const task& t, opaque_network_state& st, fast_task::time_point dl) {
                    return enter_close(t, st, dl);
                }
            );
        }
#endif
    };

    // Optional explicit network subsystem initialization (also called lazily on first
    // network operation). Initializes WinSock (WSAStartup) on Windows or c-ares on Linux.
    // Returns 0 on success; on Windows, non-zero maps WSA errors:
    //   1 = WSASYSNOTREADY, 2 = WSAVERNOTSUPPORTED, 4 = WSAEPROCLIM, 5 = WSAEFAULT, 0xFF = other.
    // Always returns 0 on Linux. Call deinit_networking() at shutdown if cleanup is needed.
    uint8_t FT_API init_networking();
    void FT_API deinit_networking();
    bool FT_API ipv6_supported();
}

namespace std {
    template <>
    struct FT_API hash<fast_task::net::address> {
        size_t operator()(const fast_task::net::address& addr) const {
            std::string_view data{(char*)addr.get_data(), addr.data_size()};
            return std::hash<std::string_view>()(data);
        }
    };
}
#endif
