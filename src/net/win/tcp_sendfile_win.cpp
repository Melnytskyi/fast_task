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
    struct FT_API_LOCAL transmit_file_state : public native_state {
        HANDLE file_handle = INVALID_HANDLE_VALUE;
        bool close_file_on_complete = false;

        explicit transmit_file_state(io::io_callback cb) : native_state(cb) {
            on_complete = [](void* base) {
                auto* s = static_cast<transmit_file_state*>(base);
                if (s->close_file_on_complete && s->file_handle != INVALID_HANDLE_VALUE) {
                    ::CloseHandle(s->file_handle);
                    s->file_handle = INVALID_HANDLE_VALUE;
                    s->close_file_on_complete = false;
                }
            };
        }

        ~transmit_file_state() {
            cancel_and_wait();
            if (close_file_on_complete && file_handle != INVALID_HANDLE_VALUE) {
                ::CloseHandle(file_handle);
                file_handle = INVALID_HANDLE_VALUE;
                close_file_on_complete = false;
            }
        }
    };

    struct FT_API_LOCAL transmit_filev_state : public transmit_file_state {
        TRANSMIT_FILE_BUFFERS tfb{};

        explicit transmit_filev_state(io::io_callback cb) : transmit_file_state(cb) {}
    };

    int32_t tcp_socket::send_file(const char* file_path, size_t file_path_len, uint32_t data_len, uint64_t offset, uint32_t chunks_size) {
        opaque_network_state state;
        int32_t res = 0;
        wait_sync_net_op([&](const task& t) {
            return tcp_socket::enter_send_file(t, state, res, file_path, file_path_len, data_len, offset, chunks_size);
        });
        return res;
    }

    int32_t tcp_socket::send_file(class fast_task::file::file_handle& file, uint32_t data_len, uint64_t offset, uint32_t chunks_size) {
        opaque_network_state state;
        int32_t res = 0;
        wait_sync_net_op([&](const task& t) {
            return tcp_socket::enter_send_file(t, state, res, file, data_len, offset, chunks_size);
        });
        return res;
    }

    int32_t tcp_socket::sendv_file(const std::span<const uint8_t> prefix, const std::span<const uint8_t> postfix, const char* file_path, size_t file_path_len, uint32_t data_len, uint64_t offset, uint32_t chunks_size) {
        opaque_network_state state;
        int32_t res = 0;
        wait_sync_net_op([&](const task& t) {
            return tcp_socket::enter_sendv_file(t, state, res, prefix, postfix, file_path, file_path_len, data_len, offset, chunks_size);
        });
        return res;
    }

    int32_t tcp_socket::sendv_file(const std::span<const uint8_t> prefix, const std::span<const uint8_t> postfix, class fast_task::file::file_handle& file, uint32_t data_len, uint64_t offset, uint32_t chunks_size) {
        opaque_network_state state;
        int32_t res = 0;
        wait_sync_net_op([&](const task& t) {
            return tcp_socket::enter_sendv_file(t, state, res, prefix, postfix, file, data_len, offset, chunks_size);
        });
        return res;
    }

    bool tcp_socket::enter_send_file(const task& t, opaque_network_state& state, int32_t& bytes_sent, const char* file_path, size_t file_path_len, uint32_t data_len, uint64_t offset, uint32_t chunks_size) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_sent = -1;
            state.use<native_state>(nullptr)->error = WSAENOTSOCK;
            return true;
        }

        auto& ns = *state.use<transmit_file_state>(&net_iocp_callback);
        ns.io_sock = handle->get_socket();
        ns.awaiting_task = t;
        ns.out_processed_bytes = &bytes_sent;

        if (!file_path) {
            bytes_sent = -1;
            ns.error = ERROR_INVALID_PARAMETER;
            return true;
        }
        std::string path_str(file_path, file_path_len);
        ns.file_handle = ::CreateFileA(path_str.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
        if (ns.file_handle == INVALID_HANDLE_VALUE) {
            bytes_sent = -1;
            ns.error = ::GetLastError();
            return true;
        }
        ns.close_file_on_complete = true;

        ns.overlapped.Offset = static_cast<DWORD>(offset & 0xFFFFFFFF);
        ns.overlapped.OffsetHigh = static_cast<DWORD>((offset >> 32) & 0xFFFFFFFF);
        ns.error = WSA_IO_PENDING;
        ns.arm_cancel(reinterpret_cast<HANDLE>(handle->get_socket()));
        io::on_win_op_started();

        BOOL res = _TransmitFile(handle->get_socket_for_ops(), ns.file_handle, data_len, chunks_size, &ns.overlapped, NULL, 0);

        if (res == TRUE) {
            if (!handle->skips_iocp_on_success())
                return false;
            ns.disarm_cancel();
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
        io::on_win_op_finished();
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

        auto& ns = *state.use<transmit_file_state>(&net_iocp_callback);
        ns.io_sock = handle->get_socket();
        ns.awaiting_task = t;
        ns.out_processed_bytes = &bytes_sent;

        ns.file_handle = static_cast<HANDLE>(file_path.internal_get_handle());
        ns.close_file_on_complete = false;

        ns.overlapped.Offset = static_cast<DWORD>(offset & 0xFFFFFFFF);
        ns.overlapped.OffsetHigh = static_cast<DWORD>((offset >> 32) & 0xFFFFFFFF);
        ns.error = WSA_IO_PENDING;
        ns.arm_cancel(reinterpret_cast<HANDLE>(handle->get_socket()));
        io::on_win_op_started();

        BOOL res = _TransmitFile(handle->get_socket_for_ops(), ns.file_handle, data_len, chunks_size, &ns.overlapped, NULL, 0);

        if (res == TRUE) {
            if (!handle->skips_iocp_on_success())
                return false;
            ns.disarm_cancel();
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

        auto& ns = *state.use<transmit_filev_state>(&net_iocp_callback);
        ns.io_sock = handle->get_socket();
        ns.awaiting_task = t;
        ns.out_processed_bytes = &bytes_sent;

        if (!file_path) {
            bytes_sent = -1;
            ns.error = ERROR_INVALID_PARAMETER;
            return true;
        }
        std::string path_str(file_path, file_path_len);
        ns.file_handle = ::CreateFileA(path_str.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
        if (ns.file_handle == INVALID_HANDLE_VALUE) {
            bytes_sent = -1;
            ns.error = ::GetLastError();
            return true;
        }
        ns.close_file_on_complete = true;

        if (!prefix.empty()) {
            ns.tfb.Head = const_cast<uint8_t*>(prefix.data());
            ns.tfb.HeadLength = static_cast<DWORD>(prefix.size());
        }
        if (!postfix.empty()) {
            ns.tfb.Tail = const_cast<uint8_t*>(postfix.data());
            ns.tfb.TailLength = static_cast<DWORD>(postfix.size());
        }

        ns.overlapped.Offset = static_cast<DWORD>(offset & 0xFFFFFFFF);
        ns.overlapped.OffsetHigh = static_cast<DWORD>((offset >> 32) & 0xFFFFFFFF);
        ns.error = WSA_IO_PENDING;
        ns.arm_cancel(reinterpret_cast<HANDLE>(handle->get_socket()));
        io::on_win_op_started();

        BOOL res = _TransmitFile(handle->get_socket(), ns.file_handle, data_len, chunks_size, &ns.overlapped, (ns.tfb.HeadLength || ns.tfb.TailLength) ? &ns.tfb : NULL, 0);

        if (res == TRUE) {
            if (!handle->skips_iocp_on_success())
                return false;
            ns.disarm_cancel();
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
        io::on_win_op_finished();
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

        auto& ns = *state.use<transmit_filev_state>(&net_iocp_callback);
        ns.io_sock = handle->get_socket();
        ns.awaiting_task = t;
        ns.out_processed_bytes = &bytes_sent;

        ns.file_handle = static_cast<HANDLE>(file_path.internal_get_handle());
        ns.close_file_on_complete = false;

        if (!prefix.empty()) {
            ns.tfb.Head = const_cast<uint8_t*>(prefix.data());
            ns.tfb.HeadLength = static_cast<DWORD>(prefix.size());
        }
        if (!postfix.empty()) {
            ns.tfb.Tail = const_cast<uint8_t*>(postfix.data());
            ns.tfb.TailLength = static_cast<DWORD>(postfix.size());
        }

        ns.overlapped.Offset = static_cast<DWORD>(offset & 0xFFFFFFFF);
        ns.overlapped.OffsetHigh = static_cast<DWORD>((offset >> 32) & 0xFFFFFFFF);
        ns.error = WSA_IO_PENDING;
        ns.arm_cancel(reinterpret_cast<HANDLE>(handle->get_socket()));
        io::on_win_op_started();

        BOOL res = _TransmitFile(handle->get_socket(), ns.file_handle, data_len, chunks_size, &ns.overlapped, (ns.tfb.HeadLength || ns.tfb.TailLength) ? &ns.tfb : NULL, 0);

        if (res == TRUE) {
            if (!handle->skips_iocp_on_success())
                return false;
            ns.disarm_cancel();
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
        io::on_win_op_finished();
        bytes_sent = -1;
        ns.error = err;
        return true;
    }
}

#endif /* _WIN32 */
