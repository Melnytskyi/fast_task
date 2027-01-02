// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <c_api/c_api_internal.hpp>

using namespace fast_task::c_api_detail;

static_assert(static_cast<int>(FT_IO_ERR_NONE) == static_cast<int>(fast_task::io_error::none));
static_assert(static_cast<int>(FT_IO_ERR_EOF) == static_cast<int>(fast_task::io_error::eof));
static_assert(static_cast<int>(FT_IO_ERR_CANCELED) == static_cast<int>(fast_task::io_error::canceled));
static_assert(static_cast<int>(FT_IO_ERR_HOST_NOT_FOUND) == static_cast<int>(fast_task::io_error::host_not_found));
static_assert(static_cast<int>(FT_IO_ERR_UNKNOWN) == static_cast<int>(fast_task::io_error::unknown));

extern "C" {

/* File I/O */
void ft_file_share_mode_init(ft_file_share_mode_t* share) {
    if (share) { share->read = true; share->write = true; share->del = false; }
}
void ft_file_flags_init(ft_file_flags_t* flags) {
    if (flags) std::memset(flags, 0, sizeof(*flags));
}
ft_file_t* ft_file_open(
    const char* path,
    ft_file_open_mode_t mode,
    ft_file_open_action_t action,
    const ft_file_flags_t* flags,
    const ft_file_share_mode_t* share,
    ft_file_pointer_mode_t ptr_mode,
    ft_status_t* out_status
) {
    const int raw_mode = static_cast<int>(mode);
    const int raw_action = static_cast<int>(action);
    const int raw_pmode = static_cast<int>(ptr_mode);
    if (!path ||
        raw_mode < static_cast<int>(FT_FILE_READ) || raw_mode > static_cast<int>(FT_FILE_APPEND) ||
        raw_action < static_cast<int>(FT_FILE_ACTION_OPEN) || raw_action > static_cast<int>(FT_FILE_ACTION_TRUNCATE_EXISTS) ||
        raw_pmode < static_cast<int>(FT_FILE_PTR_MODE_SEPARATED) || raw_pmode > static_cast<int>(FT_FILE_PTR_MODE_COMBINED)) {
        set_last_error("Invalid argument to ft_file_open");
        if (out_status) *out_status = FT_STATUS_INVALID_ARGUMENT;
        return nullptr;
    }
    try {
        fast_task::file::file_flags ff{};
        if (flags) {
            ff.delete_on_close = flags->delete_on_close;
            ff.posix_semantics = flags->posix_semantics;
            ff.random_access = flags->random_access;
            ff.sequential_scan = flags->sequential_scan;
            ff.no_buffering = flags->no_buffering;
            ff.write_through = flags->write_through;
            ff.at_end = flags->at_end;
        }
        fast_task::file::share_mode sm{};
        if (share)
            sm = fast_task::file::share_mode(share->read, share->write, share->del);
        auto fh = fast_task::file::file_handle::open(
            fast_task::as_expected,
            path,
            static_cast<fast_task::file::open_mode>(raw_mode),
            static_cast<fast_task::file::on_open_action>(raw_action),
            ff,
            sm,
            static_cast<fast_task::file::pointer_mode>(raw_pmode)
        );
        if (!fh.has_value()) {
            set_last_error("Failed to open file");
            if (out_status) *out_status = FT_STATUS_IO_ERROR;
            return nullptr;
        }
        if (out_status) *out_status = FT_STATUS_OK;
        return new ft_file{std::move(*fh)};
    } catch (...) {
        ft_status_t st = translate_exception();
        if (out_status) *out_status = st;
        return nullptr;
    }
}
ft_file_t* ft_file_open_read(const char* path, ft_status_t* out_status) {
    return ft_file_open(path, FT_FILE_READ, FT_FILE_ACTION_OPEN_EXISTS, nullptr, nullptr, FT_FILE_PTR_MODE_COMBINED, out_status);
}
ft_file_t* ft_file_open_write(const char* path, ft_file_open_action_t action, ft_status_t* out_status) {
    return ft_file_open(path, FT_FILE_WRITE, action, nullptr, nullptr, FT_FILE_PTR_MODE_COMBINED, out_status);
}
void ft_file_close(ft_file_t* file) { if (file) file->value.close(); }
void ft_file_destroy(ft_file_t* file) { delete file; }
bool ft_file_is_open(const ft_file_t* file) { return file && file->value.is_open(); }
ft_status_t ft_file_read(ft_file_t* file, uint8_t* data, uint32_t size, uint32_t* out_read) {
    if (!file || (!data && size > 0)) return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(uint32_t r = file->value.read(data, size); if (out_read) *out_read = r);
}
ft_status_t ft_file_read_at(ft_file_t* file, uint64_t offset, uint8_t* data, uint32_t size, uint32_t* out_read) {
    if (!file || (!data && size > 0)) return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(uint32_t r = file->value.read_at(offset, data, size); if (out_read) *out_read = r);
}
ft_status_t ft_file_read_fixed(ft_file_t* file, uint8_t* data, uint32_t size, uint32_t* out_read) {
    if (!file || (!data && size > 0)) return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(uint32_t r = file->value.read_fixed(data, size); if (out_read) *out_read = r);
}
ft_status_t ft_file_read_fixed_at(ft_file_t* file, uint64_t offset, uint8_t* data, uint32_t size, uint32_t* out_read) {
    if (!file || (!data && size > 0)) return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(uint32_t r = file->value.read_fixed_at(offset, data, size); if (out_read) *out_read = r);
}
ft_status_t ft_file_write(ft_file_t* file, const uint8_t* data, uint32_t size) {
    if (!file || (!data && size > 0)) return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(file->value.write(data, size));
}
ft_status_t ft_file_write_at(ft_file_t* file, uint64_t offset, const uint8_t* data, uint32_t size) {
    if (!file || (!data && size > 0)) return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(file->value.write_at(offset, data, size));
}
ft_status_t ft_file_append(ft_file_t* file, const uint8_t* data, uint32_t size) {
    if (!file || (!data && size > 0)) return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(file->value.append(data, size));
}
const char* ft_io_error_string(ft_io_error_t err) {
    return fast_task::to_string(static_cast<fast_task::io_error>(err));
}

bool ft_file_seek_pos(ft_file_t* file, int64_t offset, ft_file_pointer_offset_t whence, ft_file_pointer_t ptr) {
    const int raw_whence = static_cast<int>(whence);
    const int raw_ptr = static_cast<int>(ptr);
    if (!file ||
        raw_whence < static_cast<int>(FT_FILE_OFFSET_BEGIN) || raw_whence > static_cast<int>(FT_FILE_OFFSET_END) ||
        raw_ptr < static_cast<int>(FT_FILE_PTR_READ) || raw_ptr > static_cast<int>(FT_FILE_PTR_WRITE))
        return false;
    try {
        return file->value.seek_pos(offset, static_cast<fast_task::file::pointer_offset>(raw_whence), static_cast<fast_task::file::pointer>(raw_ptr));
    } catch (...) {
        (void)translate_exception();
        return false;
    }
}
int64_t ft_file_tell_pos(ft_file_t* file, ft_file_pointer_t ptr) {
    const int raw_ptr = static_cast<int>(ptr);
    if (!file || raw_ptr < static_cast<int>(FT_FILE_PTR_READ) || raw_ptr > static_cast<int>(FT_FILE_PTR_WRITE))
        return -1;
    try {
        return file->value.tell_pos(static_cast<fast_task::file::pointer>(raw_ptr));
    } catch (...) {
        (void)translate_exception();
        return -1;
    }
}
bool ft_file_flush(ft_file_t* file) {
    if (!file) return false;
    try {
        return file->value.flush();
    } catch (...) {
        (void)translate_exception();
        return false;
    }
}
int64_t ft_file_size(ft_file_t* file) {
    if (!file) return -1;
    try {
        return file->value.size();
    } catch (...) {
        (void)translate_exception();
        return -1;
    }
}
size_t ft_file_get_path(const ft_file_t* file, char* buf, size_t buf_size) {
    if (!file) return 0;
    try {
        std::string s = file->value.get_path();
        if (buf && buf_size > 0) {
            const size_t n = s.size() < buf_size - 1 ? s.size() : buf_size - 1;
            std::memcpy(buf, s.data(), n);
            buf[n] = '\0';
        }
        return s.size();
    } catch (...) { return 0; }
}

ft_file_io_op_t* ft_file_make_read(ft_file_t* file, uint32_t size, bool is_fixed, bool has_offset, uint64_t offset, ft_status_t* out_status) {
    if (!file) { if (out_status) *out_status = FT_STATUS_INVALID_ARGUMENT; return nullptr; }
    try {
        auto* op = new ft_file_io_op{};
        op->is_read = true;
        if (is_fixed) {
            op->read_op.emplace(has_offset ? file->value.make_read_fixed_at(offset, size) : file->value.make_read_fixed(size));
        } else {
            op->read_op.emplace(has_offset ? file->value.make_read_at(offset, size) : file->value.make_read(size));
        }
        if (out_status) *out_status = FT_STATUS_OK;
        return op;
    } catch (...) {
        ft_status_t st = translate_exception();
        if (out_status) *out_status = st;
        return nullptr;
    }
}
ft_file_io_op_t* ft_file_make_write(ft_file_t* file, const uint8_t* data, uint32_t size, bool is_append, bool has_offset, uint64_t offset, ft_status_t* out_status) {
    if (!file || (!data && size > 0)) { if (out_status) *out_status = FT_STATUS_INVALID_ARGUMENT; return nullptr; }
    try {
        auto* op = new ft_file_io_op{};
        op->is_read = false;
        if (is_append) op->write_op.emplace(file->value.make_append(data, size));
        else if (has_offset) op->write_op.emplace(file->value.make_write_at(offset, data, size));
        else op->write_op.emplace(file->value.make_write(data, size));
        if (out_status) *out_status = FT_STATUS_OK;
        return op;
    } catch (...) {
        ft_status_t st = translate_exception();
        if (out_status) *out_status = st;
        return nullptr;
    }
}
void ft_file_io_op_destroy(ft_file_io_op_t* op) { delete op; }
bool ft_file_io_op_is_done(const ft_file_io_op_t* op) {
    if (!op) return true;
    return op->is_read ? op->read_op->is_done() : op->write_op->is_done();
}
bool ft_file_io_op_get_error(ft_file_io_op_t* op, ft_io_error_t* out_err) {
    if (!op) return false;
    auto err = op->is_read ? op->read_op->get_error() : op->write_op->get_error();
    if (!err.has_value()) return false;
    if (out_err) *out_err = static_cast<ft_io_error_t>(*err);
    return true;
}
ft_status_t ft_file_io_op_get_read(ft_file_io_op_t* op, uint8_t* dst, size_t dst_cap, size_t* out_len) {
    if (!op || !op->is_read || (!dst && dst_cap > 0)) return FT_STATUS_INVALID_ARGUMENT;
    ft_status_t ret = FT_STATUS_OK;
    ft_status_t st = ft_try_status([&]() {
        // Peek before consuming so BUFFER_TOO_SMALL / dst==NULL queries allow retrying.
        if (op->read_op->is_done()) {
            if (auto peek = op->read_op->try_get(); peek.has_value()) {
                if (out_len) *out_len = peek->size();
                if (!dst || dst_cap < peek->size()) {
                    set_last_error("Destination buffer smaller than read result");
                    ret = FT_STATUS_BUFFER_TOO_SMALL;
                    return;
                }
            }
        }
        auto data = op->read_op->get();
        if (out_len) *out_len = data.size();
        if (dst && dst_cap > 0) {
            const size_t n = data.size() < dst_cap ? data.size() : dst_cap;
            std::memcpy(dst, data.data(), n);
            if (dst_cap < data.size()) {
                set_last_error("Destination buffer smaller than read result");
                ret = FT_STATUS_BUFFER_TOO_SMALL;
            }
        } else if (data.size() > 0 && dst_cap == 0 && dst) {
            set_last_error("Destination buffer smaller than read result");
            ret = FT_STATUS_BUFFER_TOO_SMALL;
        }
    });
    return st != FT_STATUS_OK ? st : ret;
}
ft_status_t ft_file_io_op_get_write(ft_file_io_op_t* op) {
    if (!op || op->is_read) return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(op->write_op->get());
}
ft_status_t ft_file_io_op_enter_wait(ft_file_io_op_t* op, const ft_task_t* task, ft_enter_state_t* state, bool* out_ready) {
    if (!op || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        bool r = op->is_read ? op->read_op->enter_wait(task->value, *as_cpp_enter(state))
                             : op->write_op->enter_wait(task->value, *as_cpp_enter(state));
        if (out_ready) *out_ready = r;
    });
}
ft_status_t ft_file_io_op_enter_wait_until(ft_file_io_op_t* op, const ft_task_t* task, ft_enter_state_t* state, ft_enter_state_t* timer_state, ft_time_point_ns deadline, bool* out_ready) {
    if (!op || !task || !state || !timer_state) return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        bool r = op->is_read ? op->read_op->enter_wait_until(task->value, *as_cpp_enter(state), *as_cpp_enter(timer_state), ns_to_tp(deadline))
                             : op->write_op->enter_wait_until(task->value, *as_cpp_enter(state), *as_cpp_enter(timer_state), ns_to_tp(deadline));
        if (out_ready) *out_ready = r;
    });
}
ft_status_t ft_file_io_op_enter_cancel(ft_file_io_op_t* op, const ft_task_t* task, ft_enter_state_t* state, bool* out_ready) {
    if (!op || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        bool r = op->is_read ? op->read_op->enter_cancel(task->value, *as_cpp_enter(state))
                             : op->write_op->enter_cancel(task->value, *as_cpp_enter(state));
        if (out_ready) *out_ready = r;
    });
}

/* Networking */
uint8_t ft_init_networking(void) { return fast_task::net::init_networking(); }
void ft_deinit_networking(void) { fast_task::net::deinit_networking(); }
bool ft_ipv6_supported(void) { return fast_task::net::ipv6_supported(); }

void ft_tcp_configuration_init(ft_tcp_configuration_t* cfg) {
    if (!cfg) return;
    fast_task::net::tcp_configuration def{};
#define FT_INIT_TCP(field) cfg->field = def.field;
    FT_TCP_CONFIG_SCALAR_FIELDS(FT_INIT_TCP)
#undef FT_INIT_TCP
    cfg->keep_alive_idle_ms = def.keep_alive_settings.idle_ms;
    cfg->keep_alive_interval_ms = def.keep_alive_settings.interval_ms;
    cfg->keep_alive_retry_count = def.keep_alive_settings.retry_count;
    cfg->keep_alive_user_timeout_ms = def.keep_alive_settings.user_timeout_ms;
}
void ft_udp_configuration_init(ft_udp_configuration_t* cfg) {
    if (!cfg) return;
    fast_task::net::udp_configuration def{};
#define FT_INIT_UDP(field) cfg->field = def.field;
    FT_UDP_CONFIG_FIELDS(FT_INIT_UDP)
#undef FT_INIT_UDP
}
ft_tcp_error_t ft_net_state_get_error(const ft_net_state_t* state) {
    return state ? static_cast<ft_tcp_error_t>(as_cpp_net(state)->get_error()) : FT_TCP_ERR_NONE;
}
ft_io_error_t ft_net_state_get_error_code(const ft_net_state_t* state) {
    return state ? static_cast<ft_io_error_t>(as_cpp_net(state)->get_io_error()) : FT_IO_ERR_NONE;
}

ft_net_address_t* ft_net_address_any(uint16_t port) {
    try { return new ft_net_address{fast_task::net::address::any(port)}; } catch (...) { (void)translate_exception(); return nullptr; }
}
ft_net_address_t* ft_net_address_from_string(const char* ip_port, ft_status_t* out_status) {
    if (!ip_port) { if (out_status) *out_status = FT_STATUS_INVALID_ARGUMENT; return nullptr; }
    try {
        auto* a = new ft_net_address{fast_task::net::address(ip_port)};
        if (out_status) *out_status = FT_STATUS_OK;
        return a;
    } catch (...) {
        ft_status_t st = translate_exception();
        if (out_status) *out_status = st;
        return nullptr;
    }
}
ft_net_address_t* ft_net_address_from_ip_port(const char* ip, uint16_t port, ft_status_t* out_status) {
    if (!ip) { if (out_status) *out_status = FT_STATUS_INVALID_ARGUMENT; return nullptr; }
    try {
        auto* a = new ft_net_address{fast_task::net::address(ip, port)};
        if (out_status) *out_status = FT_STATUS_OK;
        return a;
    } catch (...) {
        ft_status_t st = translate_exception();
        if (out_status) *out_status = st;
        return nullptr;
    }
}
ft_net_address_t* ft_net_address_resolve(const char* host, const char* service, uint16_t port_override, bool has_port_override, ft_address_family_t preferred_family, ft_status_t* out_status) {
    const int raw_fam = static_cast<int>(preferred_family);
    if (!host || (!service && !has_port_override) || raw_fam < static_cast<int>(FT_AF_NONE) || raw_fam > static_cast<int>(FT_AF_OTHER)) {
        set_last_error("Invalid argument to ft_net_address_resolve");
        if (out_status) *out_status = FT_STATUS_INVALID_ARGUMENT;
        return nullptr;
    }
    try {
        const char* svc = service ? service : "";
        auto fam = static_cast<fast_task::net::address::family>(raw_fam);
        auto addr = has_port_override
            ? fast_task::net::address::resolve(host, svc, port_override, fam)
            : fast_task::net::address::resolve(host, svc, fam);
        if (out_status) *out_status = FT_STATUS_OK;
        return new ft_net_address{std::move(addr)};
    } catch (...) {
        ft_status_t st = translate_exception();
        if (out_status) *out_status = st;
        return nullptr;
    }
}
ft_status_t ft_net_address_enter_resolve(const ft_task_t* task, ft_net_state_t* state, ft_net_address_t** out_addr, const char* host, const char* service, uint16_t port_override, bool has_port_override, ft_address_family_t preferred_family, bool* out_ready) {
    const int raw_fam = static_cast<int>(preferred_family);
    if (!task || !state || !out_addr || !host || (!service && !has_port_override) ||
        raw_fam < static_cast<int>(FT_AF_NONE) || raw_fam > static_cast<int>(FT_AF_OTHER))
        return FT_STATUS_INVALID_ARGUMENT;
    *out_addr = nullptr;
    return ft_try_status([&]() {
        const char* svc = service ? service : "";
        auto created = std::make_unique<ft_net_address>();
        auto fam = static_cast<fast_task::net::address::family>(raw_fam);
        bool r = has_port_override
            ? fast_task::net::address::enter_resolve(task->value, *as_cpp_net(state), created->value, host, svc, port_override, fam)
            : fast_task::net::address::enter_resolve(task->value, *as_cpp_net(state), created->value, host, svc, fam);
        *out_addr = created.release();
        if (out_ready) *out_ready = r;
    });
}
void ft_net_address_destroy(ft_net_address_t* addr) { delete addr; }
ft_address_family_t ft_net_address_family(const ft_net_address_t* addr) {
    return addr ? static_cast<ft_address_family_t>(addr->value.get_family()) : FT_AF_NONE;
}
uint16_t ft_net_address_port(const ft_net_address_t* addr) { return addr ? addr->value.port() : 0; }
bool ft_net_address_is_loopback(const ft_net_address_t* addr) { return addr && addr->value.is_loopback(); }
bool ft_net_address_equals(const ft_net_address_t* a, const ft_net_address_t* b) {
    return a && b && (a->value == b->value);
}
size_t ft_net_address_to_string(const ft_net_address_t* addr, char* buf, size_t buf_size) {
    if (!addr) return 0;
    try {
        std::string s = addr->value.to_string();
        if (buf && buf_size > 0) {
            const size_t n = s.size() < buf_size - 1 ? s.size() : buf_size - 1;
            std::memcpy(buf, s.data(), n);
            buf[n] = '\0';
        }
        return s.size();
    } catch (...) { return 0; }
}

ft_tcp_socket_t* ft_tcp_socket_create_empty(void) {
    try { return new ft_tcp_socket{}; } catch (...) { (void)translate_exception(); return nullptr; }
}
bool ft_tcp_socket_has_value(const ft_tcp_socket_t* sock) {
    return sock && sock->value.has_value();
}
ft_tcp_socket_t* ft_tcp_socket_connect(const ft_net_address_t* addr, const ft_tcp_configuration_t* config, ft_status_t* out_status) {
    if (!addr) { set_last_error("Invalid argument to ft_tcp_socket_connect"); if (out_status) *out_status = FT_STATUS_INVALID_ARGUMENT; return nullptr; }
    return ft_try_create(out_status, [&]() -> ft_tcp_socket_t* {
        auto sock = fast_task::net::tcp_socket::connect(fast_task::as_expected, addr->value, to_cpp_tcp_cfg(config));
        if (!sock.has_value()) {
            set_last_error(fast_task::to_string(sock.error()));
            return nullptr;
        }
        return new ft_tcp_socket{std::move(*sock)};
    });
}
ft_tcp_socket_t* ft_tcp_socket_connect_fast(const ft_net_address_t* addr, uint8_t* data, int32_t* in_out_size, const ft_tcp_configuration_t* config, ft_status_t* out_status) {
    if (!addr || !in_out_size || *in_out_size < 0 || (!data && *in_out_size > 0)) { set_last_error("Invalid argument to ft_tcp_socket_connect_fast"); if (out_status) *out_status = FT_STATUS_INVALID_ARGUMENT; return nullptr; }
    return ft_try_create(out_status, [&]() -> ft_tcp_socket_t* {
        auto sock = fast_task::net::tcp_socket::connect(fast_task::as_expected, addr->value, data, *in_out_size, to_cpp_tcp_cfg(config));
        if (!sock.has_value()) {
            set_last_error(fast_task::to_string(sock.error()));
            return nullptr;
        }
        return new ft_tcp_socket{std::move(*sock)};
    });
}
void ft_tcp_socket_destroy(ft_tcp_socket_t* sock) { delete sock; }
ft_status_t ft_tcp_socket_recv(ft_tcp_socket_t* sock, uint8_t* buf, size_t len, int32_t* out_bytes) {
    if (!sock || !sock->value.has_value() || (!buf && len > 0)) return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        int32_t n = sock->value->recv(std::span<uint8_t>(buf, len));
        if (out_bytes) *out_bytes = n;
    });
}
ft_status_t ft_tcp_socket_send(ft_tcp_socket_t* sock, const uint8_t* buf, size_t len, int32_t* out_bytes) {
    if (!sock || !sock->value.has_value() || (!buf && len > 0)) return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        int32_t n = sock->value->send(std::span<const uint8_t>(buf, len));
        if (out_bytes) *out_bytes = n;
    });
}
ft_status_t ft_tcp_socket_recvv(ft_tcp_socket_t* sock, const ft_iovec_t* vecs, size_t vec_count, int32_t* out_bytes) {
    if (!sock || !sock->value.has_value() || (!vecs && vec_count > 0)) return FT_STATUS_INVALID_ARGUMENT;
    for (size_t i = 0; i < vec_count; ++i)
        if (!vecs[i].data && vecs[i].size > 0) return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        constexpr size_t k_inline = 16;
        if (vec_count <= k_inline) {
            std::span<uint8_t> stack_spans[k_inline];
            for (size_t i = 0; i < vec_count; ++i)
                stack_spans[i] = std::span<uint8_t>(vecs[i].data, vecs[i].size);
            int32_t n = sock->value->recvv(std::span<std::span<uint8_t>>(stack_spans, vec_count));
            if (out_bytes) *out_bytes = n;
            return;
        }
        std::vector<std::span<uint8_t>> spans;
        spans.reserve(vec_count);
        for (size_t i = 0; i < vec_count; ++i) spans.emplace_back(vecs[i].data, vecs[i].size);
        int32_t n = sock->value->recvv(std::span<std::span<uint8_t>>(spans.data(), spans.size()));
        if (out_bytes) *out_bytes = n;
    });
}
ft_status_t ft_tcp_socket_sendv(ft_tcp_socket_t* sock, const ft_ciovec_t* vecs, size_t vec_count, int32_t* out_bytes) {
    if (!sock || !sock->value.has_value() || (!vecs && vec_count > 0)) return FT_STATUS_INVALID_ARGUMENT;
    for (size_t i = 0; i < vec_count; ++i)
        if (!vecs[i].data && vecs[i].size > 0) return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        constexpr size_t k_inline = 16;
        if (vec_count <= k_inline) {
            std::span<const uint8_t> stack_spans[k_inline];
            for (size_t i = 0; i < vec_count; ++i)
                stack_spans[i] = std::span<const uint8_t>(vecs[i].data, vecs[i].size);
            int32_t n = sock->value->sendv(std::span<const std::span<const uint8_t>>(stack_spans, vec_count));
            if (out_bytes) *out_bytes = n;
            return;
        }
        std::vector<std::span<const uint8_t>> spans;
        spans.reserve(vec_count);
        for (size_t i = 0; i < vec_count; ++i) spans.emplace_back(vecs[i].data, vecs[i].size);
        int32_t n = sock->value->sendv(std::span<const std::span<const uint8_t>>(spans.data(), spans.size()));
        if (out_bytes) *out_bytes = n;
    });
}
ft_status_t ft_tcp_socket_send_file(ft_tcp_socket_t* sock, ft_file_t* file, uint32_t data_len, uint64_t offset, uint32_t chunk_size, int32_t* out_bytes) {
    if (!sock || !sock->value.has_value() || !file) return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        int32_t n = sock->value->send_file(file->value, data_len, offset, chunk_size);
        if (out_bytes) *out_bytes = n;
    });
}
ft_status_t ft_tcp_socket_shutdown(ft_tcp_socket_t* sock, ft_net_shutdown_mode_t mode) {
    const int raw_mode = static_cast<int>(mode);
    if (!sock || !sock->value.has_value() ||
        raw_mode < static_cast<int>(FT_SHUTDOWN_READ) || raw_mode > static_cast<int>(FT_SHUTDOWN_READ_WRITE))
        return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(sock->value->shutdown(static_cast<fast_task::net::shutdown_mode>(raw_mode)));
}
ft_status_t ft_tcp_socket_reset(ft_tcp_socket_t* sock) {
    if (!sock || !sock->value.has_value()) return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(sock->value->reset());
}
ft_status_t ft_tcp_socket_close(ft_tcp_socket_t* sock) {
    if (!sock || !sock->value.has_value()) return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(sock->value->close());
}
ft_status_t ft_tcp_socket_set_configuration(ft_tcp_socket_t* sock, const ft_tcp_configuration_t* config) {
    if (!sock || !sock->value.has_value()) return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(sock->value->set_configuration(to_cpp_tcp_cfg(config)));
}
uint32_t ft_tcp_socket_available_bytes(const ft_tcp_socket_t* sock) { return (sock && sock->value.has_value()) ? sock->value->available_bytes() : 0; }
bool ft_tcp_socket_is_open(const ft_tcp_socket_t* sock) { return sock && sock->value.has_value() && sock->value->is_open(); }
ft_net_address_t* ft_tcp_socket_local_address(const ft_tcp_socket_t* sock) {
    if (!sock || !sock->value.has_value()) return nullptr;
    try { return new ft_net_address{sock->value->local_address()}; } catch (...) { return nullptr; }
}
ft_net_address_t* ft_tcp_socket_remote_address(const ft_tcp_socket_t* sock) {
    if (!sock || !sock->value.has_value()) return nullptr;
    try { return new ft_net_address{sock->value->remote_address()}; } catch (...) { return nullptr; }
}
ft_status_t ft_tcp_socket_enter_connect(const ft_task_t* task, ft_net_state_t* state, ft_tcp_socket_t* out_sock, const ft_net_address_t* addr, const ft_tcp_configuration_t* config, bool* out_ready) {
    if (!task || !state || !out_sock || !addr) return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        out_sock->value.reset();
        bool r = fast_task::net::tcp_socket::enter_connect(task->value, *as_cpp_net(state), out_sock->value, addr->value, to_cpp_tcp_cfg(config));
        if (out_ready) *out_ready = r;
    });
}
ft_status_t ft_tcp_socket_enter_recv(ft_tcp_socket_t* sock, const ft_task_t* task, ft_net_state_t* state, int32_t* out_bytes, uint8_t* buf, size_t len, bool* out_ready) {
    if (!sock || !sock->value.has_value() || !task || !state || !out_bytes || (!buf && len > 0)) return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        bool r = sock->value->enter_recv(task->value, *as_cpp_net(state), *out_bytes, std::span<uint8_t>(buf, len));
        if (out_ready) *out_ready = r;
    });
}
ft_status_t ft_tcp_socket_enter_send(ft_tcp_socket_t* sock, const ft_task_t* task, ft_net_state_t* state, int32_t* out_bytes, const uint8_t* buf, size_t len, bool* out_ready) {
    if (!sock || !sock->value.has_value() || !task || !state || !out_bytes || (!buf && len > 0)) return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        bool r = sock->value->enter_send(task->value, *as_cpp_net(state), *out_bytes, std::span<const uint8_t>(buf, len));
        if (out_ready) *out_ready = r;
    });
}
ft_status_t ft_tcp_socket_enter_close(ft_tcp_socket_t* sock, const ft_task_t* task, ft_net_state_t* state, bool* out_ready) {
    if (!sock || !sock->value.has_value() || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        bool r = sock->value->enter_close(task->value, *as_cpp_net(state));
        if (out_ready) *out_ready = r;
    });
}

ft_tcp_listener_t* ft_tcp_listener_bind(const ft_net_address_t* addr, const ft_tcp_configuration_t* config, ft_status_t* out_status) {
    if (!addr) { set_last_error("Invalid argument to ft_tcp_listener_bind"); if (out_status) *out_status = FT_STATUS_INVALID_ARGUMENT; return nullptr; }
    return ft_try_create(out_status, [&]() -> ft_tcp_listener_t* {
        auto l = fast_task::net::tcp_listener::bind(fast_task::as_expected, addr->value, to_cpp_tcp_cfg(config));
        if (!l.has_value()) {
            set_last_error(fast_task::to_string(l.error()));
            return nullptr;
        }
        return new ft_tcp_listener{std::move(*l)};
    });
}
void ft_tcp_listener_destroy(ft_tcp_listener_t* listener) { delete listener; }
ft_tcp_socket_t* ft_tcp_listener_accept(ft_tcp_listener_t* listener, ft_status_t* out_status) {
    if (!listener) { set_last_error("Invalid argument to ft_tcp_listener_accept"); if (out_status) *out_status = FT_STATUS_INVALID_ARGUMENT; return nullptr; }
    return ft_try_create(out_status, [&]() -> ft_tcp_socket_t* {
        auto s = listener->value.accept(fast_task::as_expected);
        if (!s.has_value()) {
            set_last_error(fast_task::to_string(s.error()));
            return nullptr;
        }
        return new ft_tcp_socket{std::move(*s)};
    });
}
ft_status_t ft_tcp_listener_close(ft_tcp_listener_t* listener) {
    if (!listener) return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(listener->value.close());
}
bool ft_tcp_listener_is_open(const ft_tcp_listener_t* listener) { return listener && listener->value.is_open(); }
ft_net_address_t* ft_tcp_listener_local_address(const ft_tcp_listener_t* listener) {
    if (!listener) return nullptr;
    try { return new ft_net_address{listener->value.local_address()}; } catch (...) { return nullptr; }
}
ft_status_t ft_tcp_listener_enter_accept(ft_tcp_listener_t* listener, const ft_task_t* task, ft_net_state_t* state, ft_tcp_socket_t* out_sock, bool* out_ready) {
    if (!listener || !task || !state || !out_sock) return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        out_sock->value.reset();
        bool r = listener->value.enter_accept(task->value, *as_cpp_net(state), out_sock->value);
        if (out_ready) *out_ready = r;
    });
}
ft_status_t ft_tcp_listener_enter_close(ft_tcp_listener_t* listener, const ft_task_t* task, ft_net_state_t* state, bool* out_ready) {
    if (!listener || !task || !state) return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        bool r = listener->value.enter_close(task->value, *as_cpp_net(state));
        if (out_ready) *out_ready = r;
    });
}

ft_udp_socket_t* ft_udp_socket_bind(const ft_net_address_t* addr, const ft_udp_configuration_t* config, ft_status_t* out_status) {
    if (!addr) { set_last_error("Invalid argument to ft_udp_socket_bind"); if (out_status) *out_status = FT_STATUS_INVALID_ARGUMENT; return nullptr; }
    return ft_try_create(out_status, [&]() -> ft_udp_socket_t* {
        auto u = fast_task::net::udp_socket::bind(fast_task::as_expected, addr->value, to_cpp_udp_cfg(config));
        if (!u.has_value()) {
            set_last_error(fast_task::to_string(u.error()));
            return nullptr;
        }
        return new ft_udp_socket{std::move(*u)};
    });
}
void ft_udp_socket_destroy(ft_udp_socket_t* sock) { delete sock; }
bool ft_udp_socket_join_multicast_group(ft_udp_socket_t* sock, const ft_net_address_t* group) {
    return sock && group && sock->value.join_multicast_group(group->value);
}
bool ft_udp_socket_leave_multicast_group(ft_udp_socket_t* sock, const ft_net_address_t* group) {
    return sock && group && sock->value.leave_multicast_group(group->value);
}
ft_status_t ft_udp_socket_recv(ft_udp_socket_t* sock, uint8_t* buf, size_t len, ft_net_address_t** out_sender, uint32_t* out_bytes) {
    if (!sock || (!buf && len > 0)) return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        fast_task::net::address sender;
        uint32_t n = sock->value.recv(std::span<uint8_t>(buf, len), sender);
        if (out_sender) *out_sender = new ft_net_address{std::move(sender)};
        if (out_bytes) *out_bytes = n;
    });
}
ft_status_t ft_udp_socket_send(ft_udp_socket_t* sock, const uint8_t* buf, size_t len, const ft_net_address_t* to, uint32_t* out_bytes) {
    if (!sock || !to || (!buf && len > 0)) return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        uint32_t n = sock->value.send(std::span<const uint8_t>(buf, len), to->value);
        if (out_bytes) *out_bytes = n;
    });
}
ft_status_t ft_udp_socket_close(ft_udp_socket_t* sock) {
    if (!sock) return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(sock->value.close());
}
ft_net_address_t* ft_udp_socket_local_address(ft_udp_socket_t* sock) {
    if (!sock) return nullptr;
    try { return new ft_net_address{sock->value.local_address()}; } catch (...) { return nullptr; }
}
ft_status_t ft_udp_socket_enter_recv(ft_udp_socket_t* sock, const ft_task_t* task, ft_net_state_t* state, uint32_t* out_bytes, uint8_t* buf, size_t len, ft_net_address_t* sender_out, bool* out_ready) {
    if (!sock || !task || !state || !out_bytes || !sender_out || (!buf && len > 0)) return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        bool r = sock->value.enter_recv(task->value, *as_cpp_net(state), *out_bytes, std::span<uint8_t>(buf, len), sender_out->value);
        if (out_ready) *out_ready = r;
    });
}
ft_status_t ft_udp_socket_enter_send(ft_udp_socket_t* sock, const ft_task_t* task, ft_net_state_t* state, uint32_t* out_bytes, const uint8_t* buf, size_t len, const ft_net_address_t* to, bool* out_ready) {
    if (!sock || !task || !state || !out_bytes || !to || (!buf && len > 0)) return FT_STATUS_INVALID_ARGUMENT;
    return ft_try_status([&]() {
        bool r = sock->value.enter_send(task->value, *as_cpp_net(state), *out_bytes, std::span<const uint8_t>(buf, len), to->value);
        if (out_ready) *out_ready = r;
    });
}

ft_udp_peer_t* ft_udp_peer_connect(const ft_net_address_t* addr, const ft_udp_configuration_t* config, ft_status_t* out_status) {
    if (!addr) { set_last_error("Invalid argument to ft_udp_peer_connect"); if (out_status) *out_status = FT_STATUS_INVALID_ARGUMENT; return nullptr; }
    return ft_try_create(out_status, [&]() -> ft_udp_peer_t* {
        auto u = fast_task::net::udp_peer::connect(fast_task::as_expected, addr->value, to_cpp_udp_cfg(config));
        if (!u.has_value()) {
            set_last_error(fast_task::to_string(u.error()));
            return nullptr;
        }
        return new ft_udp_peer{std::move(*u)};
    });
}
void ft_udp_peer_destroy(ft_udp_peer_t* peer) { delete peer; }
ft_status_t ft_udp_peer_recv(ft_udp_peer_t* peer, uint8_t* buf, size_t len, uint32_t* out_bytes) {
    if (!peer || (!buf && len > 0)) return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(uint32_t n = peer->value.recv(std::span<uint8_t>(buf, len)); if (out_bytes) *out_bytes = n);
}
ft_status_t ft_udp_peer_send(ft_udp_peer_t* peer, const uint8_t* buf, size_t len, uint32_t* out_bytes) {
    if (!peer || (!buf && len > 0)) return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(uint32_t n = peer->value.send(std::span<const uint8_t>(buf, len)); if (out_bytes) *out_bytes = n);
}
ft_status_t ft_udp_peer_close(ft_udp_peer_t* peer) {
    if (!peer) return FT_STATUS_INVALID_ARGUMENT;
    FT_TRY_STATUS(peer->value.close());
}
ft_net_address_t* ft_udp_peer_local_address(ft_udp_peer_t* peer) {
    if (!peer) return nullptr;
    try { return new ft_net_address{peer->value.local_address()}; } catch (...) { return nullptr; }
}
ft_net_address_t* ft_udp_peer_remote_address(ft_udp_peer_t* peer) {
    if (!peer) return nullptr;
    try { return new ft_net_address{peer->value.remote_address()}; } catch (...) { return nullptr; }
}


} // extern "C"
