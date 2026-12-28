// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifdef _WIN32

#include "net_win_common.hpp"

#include <string>

#include <fast_task/file.hpp>

namespace fast_task::net {
    namespace {
        HANDLE open_sendfile_utf8(const char* file_path, size_t file_path_len, int& out_err) noexcept {
            if (!file_path || file_path_len == 0) {
                out_err = ERROR_INVALID_PARAMETER;
                return INVALID_HANDLE_VALUE;
            }
            const int needed = ::MultiByteToWideChar(
                CP_UTF8, 0, file_path, static_cast<int>(file_path_len), nullptr, 0
            );
            if (needed <= 0) {
                out_err = static_cast<int>(::GetLastError());
                return INVALID_HANDLE_VALUE;
            }
            std::wstring wide_path(static_cast<size_t>(needed), L'\0');
            if (::MultiByteToWideChar(
                    CP_UTF8, 0, file_path, static_cast<int>(file_path_len), wide_path.data(), needed
                ) <= 0) {
                out_err = static_cast<int>(::GetLastError());
                return INVALID_HANDLE_VALUE;
            }
            HANDLE h = ::CreateFileW(
                wide_path.c_str(),
                GENERIC_READ,
                FILE_SHARE_READ,
                NULL,
                OPEN_EXISTING,
                FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OVERLAPPED,
                NULL
            );
            if (h == INVALID_HANDLE_VALUE)
                out_err = static_cast<int>(::GetLastError());
            return h;
        }
    } // namespace

    struct FT_API_LOCAL transmit_file_state : public native_state {
        HANDLE file_handle = INVALID_HANDLE_VALUE;
        bool close_file_on_complete = false;

        void close_owned_file() noexcept {
            if (close_file_on_complete && file_handle != INVALID_HANDLE_VALUE) {
                ::CloseHandle(file_handle);
                file_handle = INVALID_HANDLE_VALUE;
                close_file_on_complete = false;
            }
        }

        explicit transmit_file_state(io::io_callback cb) : native_state(cb) {
            on_complete = [](void* base) {
                static_cast<transmit_file_state*>(base)->close_owned_file();
            };
        }

        ~transmit_file_state() {
            cancel_and_wait();
            close_owned_file();
        }
    };

    struct FT_API_LOCAL transmit_filev_state : public transmit_file_state {
        TRANSMIT_FILE_BUFFERS tfb{};

        explicit transmit_filev_state(io::io_callback cb) : transmit_file_state(cb) {}
    };

    bool tcp_socket::enter_send_file(const task& t, opaque_network_state& state, int32_t& bytes_sent, const char* file_path, size_t file_path_len, uint32_t data_len, uint64_t offset, uint32_t chunks_size) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_sent = -1;
            state.use<native_state>(nullptr)->error = WSAENOTSOCK;
            return true;
        }
        if (!handle->ensure_registered()) {
            bytes_sent = -1;
            state.use<native_state>(nullptr)->error = WSAEOPNOTSUPP;
            return true;
        }

        auto& ns = *state.use<transmit_file_state>(&net_iocp_callback);
        ns.io_sock = handle->get_socket();
        ns.awaiting_task = t;
        ns.out_processed_bytes = &bytes_sent;

        int open_err = 0;
        ns.file_handle = open_sendfile_utf8(file_path, file_path_len, open_err);
        if (ns.file_handle == INVALID_HANDLE_VALUE) {
            bytes_sent = -1;
            ns.error = open_err;
            return true;
        }
        ns.close_file_on_complete = true;

        const SOCKET op_sock = handle->get_socket_for_ops();
        if (op_sock == INVALID_SOCKET) {
            ns.close_owned_file();
            bytes_sent = -1;
            ns.error = WSAENOTSOCK;
            return true;
        }

        if (!arm_win_net_deadline(ns, 0)) {
            ns.close_owned_file();
            bytes_sent = -1;
            return true;
        }
        ns.overlapped.Offset = static_cast<DWORD>(offset & 0xFFFFFFFF);
        ns.overlapped.OffsetHigh = static_cast<DWORD>((offset >> 32) & 0xFFFFFFFF);
        ns.error = WSA_IO_PENDING;
        ns.arm_cancel(reinterpret_cast<HANDLE>(op_sock));
        io::on_win_op_started();

        BOOL res = _TransmitFile(op_sock, ns.file_handle, data_len, chunks_size, &ns.overlapped, NULL, 0);

        if (res == TRUE) {
            if (!handle->skips_iocp_on_success())
                return false;
            ns.disarm_cancel();
            fast_task::io_deadline_node::disarm(ns.deadline);
            io::on_win_op_finished();
            ns.error = 0;
            if (data_len == 0) {
                LARGE_INTEGER fsz{};
                if (::GetFileSizeEx(ns.file_handle, &fsz) && static_cast<uint64_t>(fsz.QuadPart) > offset)
                    bytes_sent = static_cast<int32_t>(static_cast<uint64_t>(fsz.QuadPart) - offset);
                else
                    bytes_sent = 0;
            } else {
                bytes_sent = static_cast<int32_t>(data_len);
            }
            ns.close_owned_file();
            return true;
        }
        int err = ::WSAGetLastError();
        if (err == ERROR_IO_PENDING || err == WSA_IO_PENDING) {
            return false;
        }

        ns.disarm_cancel();
        fast_task::io_deadline_node::disarm(ns.deadline);
        io::on_win_op_finished();
        ns.close_owned_file();
        bytes_sent = -1;
        ns.error = err;
        return true;
    }

    bool tcp_socket::enter_send_file(const task& t, opaque_network_state& state, int32_t& bytes_sent, class fast_task::file::file_handle& file_path, uint32_t data_len, uint64_t offset, uint32_t chunks_size) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_sent = -1;
            state.use<native_state>(nullptr)->error = WSAENOTSOCK;
            return true;
        }
        if (!handle->ensure_registered()) {
            bytes_sent = -1;
            state.use<native_state>(nullptr)->error = WSAEOPNOTSUPP;
            return true;
        }

        auto& ns = *state.use<transmit_file_state>(&net_iocp_callback);
        ns.io_sock = handle->get_socket();
        ns.awaiting_task = t;
        ns.out_processed_bytes = &bytes_sent;

        ns.file_handle = static_cast<HANDLE>(file_path.internal_get_handle());
        ns.close_file_on_complete = false;
        if (ns.file_handle == INVALID_HANDLE_VALUE || ns.file_handle == nullptr) {
            bytes_sent = -1;
            ns.error = WSAEBADF;
            return true;
        }

        const SOCKET op_sock = handle->get_socket_for_ops();
        if (op_sock == INVALID_SOCKET) {
            bytes_sent = -1;
            ns.error = WSAENOTSOCK;
            return true;
        }

        if (!arm_win_net_deadline(ns, 0)) {
            bytes_sent = -1;
            return true;
        }
        ns.overlapped.Offset = static_cast<DWORD>(offset & 0xFFFFFFFF);
        ns.overlapped.OffsetHigh = static_cast<DWORD>((offset >> 32) & 0xFFFFFFFF);
        ns.error = WSA_IO_PENDING;
        ns.arm_cancel(reinterpret_cast<HANDLE>(op_sock));
        io::on_win_op_started();

        BOOL res = _TransmitFile(op_sock, ns.file_handle, data_len, chunks_size, &ns.overlapped, NULL, 0);

        if (res == TRUE) {
            if (!handle->skips_iocp_on_success())
                return false;
            ns.disarm_cancel();
            fast_task::io_deadline_node::disarm(ns.deadline);
            io::on_win_op_finished();
            ns.error = 0;
            if (data_len == 0) {
                LARGE_INTEGER fsz{};
                if (::GetFileSizeEx(ns.file_handle, &fsz) && static_cast<uint64_t>(fsz.QuadPart) > offset)
                    bytes_sent = static_cast<int32_t>(static_cast<uint64_t>(fsz.QuadPart) - offset);
                else
                    bytes_sent = 0;
            } else {
                bytes_sent = static_cast<int32_t>(data_len);
            }
            return true;
        }
        int err = ::WSAGetLastError();
        if (err == ERROR_IO_PENDING || err == WSA_IO_PENDING) {
            return false;
        }

        ns.disarm_cancel();
        fast_task::io_deadline_node::disarm(ns.deadline);
        io::on_win_op_finished();
        bytes_sent = -1;
        ns.error = err;
        return true;
    }

    bool tcp_socket::enter_sendv_file(const task& t, opaque_network_state& state, int32_t& bytes_sent, const std::span<const uint8_t> prefix, const std::span<const uint8_t> postfix, const char* file_path, size_t file_path_len, uint32_t data_len, uint64_t offset, uint32_t chunks_size) {
        if (prefix.size() > 0xFFFFFFFF || postfix.size() > 0xFFFFFFFF)
            throw std::invalid_argument("Prefix or postfix too large for TransmitFile");

        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_sent = -1;
            state.use<native_state>(nullptr)->error = WSAENOTSOCK;
            return true;
        }
        if (!handle->ensure_registered()) {
            bytes_sent = -1;
            state.use<native_state>(nullptr)->error = WSAEOPNOTSUPP;
            return true;
        }

        auto& ns = *state.use<transmit_filev_state>(&net_iocp_callback);
        ns.io_sock = handle->get_socket();
        ns.awaiting_task = t;
        ns.out_processed_bytes = &bytes_sent;

        int open_err = 0;
        ns.file_handle = open_sendfile_utf8(file_path, file_path_len, open_err);
        if (ns.file_handle == INVALID_HANDLE_VALUE) {
            bytes_sent = -1;
            ns.error = open_err;
            return true;
        }
        ns.close_file_on_complete = true;

        const SOCKET op_sock = handle->get_socket_for_ops();
        if (op_sock == INVALID_SOCKET) {
            ns.close_owned_file();
            bytes_sent = -1;
            ns.error = WSAENOTSOCK;
            return true;
        }

        if (!prefix.empty()) {
            ns.tfb.Head = const_cast<uint8_t*>(prefix.data());
            ns.tfb.HeadLength = static_cast<DWORD>(prefix.size());
        }
        if (!postfix.empty()) {
            ns.tfb.Tail = const_cast<uint8_t*>(postfix.data());
            ns.tfb.TailLength = static_cast<DWORD>(postfix.size());
        }

        if (!arm_win_net_deadline(ns, 0)) {
            ns.close_owned_file();
            bytes_sent = -1;
            return true;
        }
        ns.overlapped.Offset = static_cast<DWORD>(offset & 0xFFFFFFFF);
        ns.overlapped.OffsetHigh = static_cast<DWORD>((offset >> 32) & 0xFFFFFFFF);
        ns.error = WSA_IO_PENDING;
        ns.arm_cancel(reinterpret_cast<HANDLE>(op_sock));
        io::on_win_op_started();

        BOOL res = _TransmitFile(op_sock, ns.file_handle, data_len, chunks_size, &ns.overlapped, (ns.tfb.HeadLength || ns.tfb.TailLength) ? &ns.tfb : NULL, 0);

        if (res == TRUE) {
            if (!handle->skips_iocp_on_success())
                return false;
            ns.disarm_cancel();
            fast_task::io_deadline_node::disarm(ns.deadline);
            io::on_win_op_finished();
            ns.error = 0;
            uint64_t file_bytes = data_len;
            if (data_len == 0) {
                LARGE_INTEGER fsz{};
                if (::GetFileSizeEx(ns.file_handle, &fsz) && static_cast<uint64_t>(fsz.QuadPart) > offset)
                    file_bytes = static_cast<uint64_t>(fsz.QuadPart) - offset;
            }
            bytes_sent = static_cast<int32_t>(file_bytes + prefix.size() + postfix.size());
            ns.close_owned_file();
            return true;
        }
        int err = ::WSAGetLastError();
        if (err == ERROR_IO_PENDING || err == WSA_IO_PENDING) {
            return false;
        }

        ns.disarm_cancel();
        fast_task::io_deadline_node::disarm(ns.deadline);
        io::on_win_op_finished();
        ns.close_owned_file();
        bytes_sent = -1;
        ns.error = err;
        return true;
    }

    bool tcp_socket::enter_sendv_file(const task& t, opaque_network_state& state, int32_t& bytes_sent, const std::span<const uint8_t> prefix, const std::span<const uint8_t> postfix, class fast_task::file::file_handle& file_path, uint32_t data_len, uint64_t offset, uint32_t chunks_size) {
        if (prefix.size() > 0xFFFFFFFF || postfix.size() > 0xFFFFFFFF)
            throw std::invalid_argument("Prefix or postfix too large for TransmitFile");

        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_sent = -1;
            state.use<native_state>(nullptr)->error = WSAENOTSOCK;
            return true;
        }
        if (!handle->ensure_registered()) {
            bytes_sent = -1;
            state.use<native_state>(nullptr)->error = WSAEOPNOTSUPP;
            return true;
        }

        auto& ns = *state.use<transmit_filev_state>(&net_iocp_callback);
        ns.io_sock = handle->get_socket();
        ns.awaiting_task = t;
        ns.out_processed_bytes = &bytes_sent;

        ns.file_handle = static_cast<HANDLE>(file_path.internal_get_handle());
        ns.close_file_on_complete = false;
        if (ns.file_handle == INVALID_HANDLE_VALUE || ns.file_handle == nullptr) {
            bytes_sent = -1;
            ns.error = WSAEBADF;
            return true;
        }

        const SOCKET op_sock = handle->get_socket_for_ops();
        if (op_sock == INVALID_SOCKET) {
            bytes_sent = -1;
            ns.error = WSAENOTSOCK;
            return true;
        }

        if (!prefix.empty()) {
            ns.tfb.Head = const_cast<uint8_t*>(prefix.data());
            ns.tfb.HeadLength = static_cast<DWORD>(prefix.size());
        }
        if (!postfix.empty()) {
            ns.tfb.Tail = const_cast<uint8_t*>(postfix.data());
            ns.tfb.TailLength = static_cast<DWORD>(postfix.size());
        }

        if (!arm_win_net_deadline(ns, 0)) {
            bytes_sent = -1;
            return true;
        }
        ns.overlapped.Offset = static_cast<DWORD>(offset & 0xFFFFFFFF);
        ns.overlapped.OffsetHigh = static_cast<DWORD>((offset >> 32) & 0xFFFFFFFF);
        ns.error = WSA_IO_PENDING;
        ns.arm_cancel(reinterpret_cast<HANDLE>(op_sock));
        io::on_win_op_started();

        BOOL res = _TransmitFile(op_sock, ns.file_handle, data_len, chunks_size, &ns.overlapped, (ns.tfb.HeadLength || ns.tfb.TailLength) ? &ns.tfb : NULL, 0);

        if (res == TRUE) {
            if (!handle->skips_iocp_on_success())
                return false;
            ns.disarm_cancel();
            fast_task::io_deadline_node::disarm(ns.deadline);
            io::on_win_op_finished();
            ns.error = 0;
            uint64_t file_bytes = data_len;
            if (data_len == 0) {
                LARGE_INTEGER fsz{};
                if (::GetFileSizeEx(ns.file_handle, &fsz) && static_cast<uint64_t>(fsz.QuadPart) > offset)
                    file_bytes = static_cast<uint64_t>(fsz.QuadPart) - offset;
            }
            bytes_sent = static_cast<int32_t>(file_bytes + prefix.size() + postfix.size());
            return true;
        }
        int err = ::WSAGetLastError();
        if (err == ERROR_IO_PENDING || err == WSA_IO_PENDING) {
            return false;
        }

        ns.disarm_cancel();
        fast_task::io_deadline_node::disarm(ns.deadline);
        io::on_win_op_finished();
        bytes_sent = -1;
        ns.error = err;
        return true;
    }
}

#endif /* _WIN32 */
