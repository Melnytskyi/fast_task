// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifdef _WIN32

#include "net_win_common.hpp"

#include <string>

#include <fast_task/file.hpp>

namespace fast_task::file::internal {
    bool file_pin_for_sendfile_win(const file_handle& fh, void*& out_state, void*& out_handle) noexcept;
    void file_unpin_for_sendfile_win(void* state) noexcept;
}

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
        void* pinned_file_state = nullptr;
        bool close_file_on_complete = false;

        void close_owned_file() noexcept {
            if (close_file_on_complete && file_handle != INVALID_HANDLE_VALUE) {
                ::CloseHandle(file_handle);
                file_handle = INVALID_HANDLE_VALUE;
                close_file_on_complete = false;
            }
            if (pinned_file_state) {
                void* ps = pinned_file_state;
                pinned_file_state = nullptr;
                file_handle = INVALID_HANDLE_VALUE;
                fast_task::file::internal::file_unpin_for_sendfile_win(ps);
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

    template <class StateT, class ManagerT, class InitSourceFn>
    static bool enter_transmit_file_impl(
        ManagerT* handle,
        const task& t,
        opaque_network_state& state,
        int32_t& bytes_sent,
        const std::span<const uint8_t> prefix,
        const std::span<const uint8_t> postfix,
        uint32_t data_len,
        uint64_t offset,
        uint32_t chunks_size,
        fast_task::time_point dl,
        InitSourceFn&& init_source
    ) {
        if constexpr (std::is_same_v<StateT, transmit_filev_state>) {
            if (prefix.size() > 0xFFFFFFFF || postfix.size() > 0xFFFFFFFF)
                throw std::invalid_argument("Prefix or postfix too large for TransmitFile");
        }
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

        auto& ns = *state.use<StateT>(&net_iocp_callback);
        ns.io_sock = handle->get_socket();
        ns.awaiting_task = t;
        ns.out_processed_bytes = &bytes_sent;

        int src_err = 0;
        if (!init_source(ns, src_err)) {
            bytes_sent = -1;
            ns.error = src_err;
            return true;
        }

        const SOCKET op_sock = handle->get_socket_for_ops();
        if (op_sock == INVALID_SOCKET) {
            ns.close_owned_file();
            bytes_sent = -1;
            ns.error = WSAENOTSOCK;
            return true;
        }

        LPTRANSMIT_FILE_BUFFERS tfb_ptr = nullptr;
        if constexpr (std::is_same_v<StateT, transmit_filev_state>) {
            if (!prefix.empty()) {
                ns.tfb.Head = const_cast<uint8_t*>(prefix.data());
                ns.tfb.HeadLength = static_cast<DWORD>(prefix.size());
            }
            if (!postfix.empty()) {
                ns.tfb.Tail = const_cast<uint8_t*>(postfix.data());
                ns.tfb.TailLength = static_cast<DWORD>(postfix.size());
            }
            tfb_ptr = (ns.tfb.HeadLength || ns.tfb.TailLength) ? &ns.tfb : nullptr;
        }

        if (!arm_win_net_deadline(ns, dl, 0)) {
            ns.close_owned_file();
            bytes_sent = -1;
            return true;
        }
        ns.overlapped.Offset = static_cast<DWORD>(offset & 0xFFFFFFFF);
        ns.overlapped.OffsetHigh = static_cast<DWORD>((offset >> 32) & 0xFFFFFFFF);
        ns.error = WSA_IO_PENDING;
        ns.arm_cancel(reinterpret_cast<HANDLE>(op_sock));
        io::on_win_op_started();

        BOOL res = _TransmitFile(op_sock, ns.file_handle, data_len, chunks_size, &ns.overlapped, tfb_ptr, 0);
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
            if constexpr (std::is_same_v<StateT, transmit_filev_state>)
                bytes_sent = static_cast<int32_t>(file_bytes + prefix.size() + postfix.size());
            else
                bytes_sent = static_cast<int32_t>(file_bytes);
            ns.close_owned_file();
            return true;
        }
        int err = ::WSAGetLastError();
        if (err == ERROR_IO_PENDING || err == WSA_IO_PENDING)
            return false;

        ns.disarm_cancel();
        fast_task::io_deadline_node::disarm(ns.deadline);
        io::on_win_op_finished();
        ns.close_owned_file();
        bytes_sent = -1;
        ns.error = err;
        return true;
    }

    static bool init_path_source(transmit_file_state& ns, const char* file_path, size_t file_path_len, int& err) noexcept {
        ns.file_handle = open_sendfile_utf8(file_path, file_path_len, err);
        if (ns.file_handle == INVALID_HANDLE_VALUE)
            return false;
        ns.close_file_on_complete = true;
        return true;
    }

    static bool init_handle_source(transmit_file_state& ns, fast_task::file::file_handle& fh, int& err) noexcept {
        ns.close_file_on_complete = false;
        void* raw_h = nullptr;
        if (!fast_task::file::internal::file_pin_for_sendfile_win(fh, ns.pinned_file_state, raw_h)) {
            err = WSAEBADF;
            return false;
        }
        ns.file_handle = static_cast<HANDLE>(raw_h);
        return true;
    }

    bool tcp_socket::enter_send_file(const task& t, opaque_network_state& state, int32_t& bytes_sent, const char* file_path, size_t file_path_len, uint32_t data_len, uint64_t offset, uint32_t chunks_size, fast_task::time_point deadline) {
        return enter_transmit_file_impl<transmit_file_state>(handle.get(), t, state, bytes_sent, {}, {}, data_len, offset, chunks_size, deadline,
            [&](transmit_file_state& ns, int& err) { return init_path_source(ns, file_path, file_path_len, err); });
    }

    bool tcp_socket::enter_send_file(const task& t, opaque_network_state& state, int32_t& bytes_sent, class fast_task::file::file_handle& file_path, uint32_t data_len, uint64_t offset, uint32_t chunks_size, fast_task::time_point deadline) {
        return enter_transmit_file_impl<transmit_file_state>(handle.get(), t, state, bytes_sent, {}, {}, data_len, offset, chunks_size, deadline,
            [&](transmit_file_state& ns, int& err) { return init_handle_source(ns, file_path, err); });
    }

    bool tcp_socket::enter_sendv_file(const task& t, opaque_network_state& state, int32_t& bytes_sent, const std::span<const uint8_t> prefix, const std::span<const uint8_t> postfix, const char* file_path, size_t file_path_len, uint32_t data_len, uint64_t offset, uint32_t chunks_size, fast_task::time_point deadline) {
        return enter_transmit_file_impl<transmit_filev_state>(handle.get(), t, state, bytes_sent, prefix, postfix, data_len, offset, chunks_size, deadline,
            [&](transmit_filev_state& ns, int& err) { return init_path_source(ns, file_path, file_path_len, err); });
    }

    bool tcp_socket::enter_sendv_file(const task& t, opaque_network_state& state, int32_t& bytes_sent, const std::span<const uint8_t> prefix, const std::span<const uint8_t> postfix, class fast_task::file::file_handle& file_path, uint32_t data_len, uint64_t offset, uint32_t chunks_size, fast_task::time_point deadline) {
        return enter_transmit_file_impl<transmit_filev_state>(handle.get(), t, state, bytes_sent, prefix, postfix, data_len, offset, chunks_size, deadline,
            [&](transmit_filev_state& ns, int& err) { return init_handle_source(ns, file_path, err); });
    }
}

#endif /* _WIN32 */
