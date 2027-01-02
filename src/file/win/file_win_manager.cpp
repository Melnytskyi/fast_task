// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifdef _WIN32

#include <chrono>
#include <stdexcept>
#include <thread>

#include "../file_manager.hpp"

namespace fast_task::file {
    int64_t file_manager::_file_size() {
        FILE_STANDARD_INFO finfo = {};
        if (GetFileInformationByHandleEx(_handle, FileStandardInfo, &finfo, sizeof(finfo))) {
            if (finfo.EndOfFile.QuadPart >= 0)
                return finfo.EndOfFile.QuadPart;
        }
        return -1;
    }

    file_manager* file_manager::open(const std::filesystem::path& path, open_mode open, on_open_action action, share_mode share, file_flags flags, pointer_mode pmode, std::string* err_out, io_error* err_code_out) {
        auto set_err = [&](std::string msg, io_error code) -> file_manager* {
            if (err_out)
                *err_out = std::move(msg);
            if (err_code_out)
                *err_code_out = code;
            return nullptr;
        };
        std::unique_ptr<file_manager> ptr(new file_manager{});
        ptr->pmode = pmode;
        auto wpath = path.wstring();
        DWORD wshare_mode = 0;
        if (share.read)
            wshare_mode |= FILE_SHARE_READ;
        if (share.write)
            wshare_mode |= FILE_SHARE_WRITE;
        if (share._delete)
            wshare_mode |= FILE_SHARE_DELETE;

        DWORD wflags = FILE_FLAG_OVERLAPPED;
        if (flags.delete_on_close)
            wflags |= FILE_FLAG_DELETE_ON_CLOSE;
        if (flags.no_buffering)
            wflags |= FILE_FLAG_NO_BUFFERING;
        if (flags.posix_semantics)
            wflags |= FILE_FLAG_POSIX_SEMANTICS;
        if (flags.random_access)
            wflags |= FILE_FLAG_RANDOM_ACCESS;
        if (flags.sequential_scan)
            wflags |= FILE_FLAG_SEQUENTIAL_SCAN;
        if (flags.write_through)
            wflags |= FILE_FLAG_WRITE_THROUGH;

        DWORD wopen = 0;
        switch (open) {
        case open_mode::read:
            wopen = GENERIC_READ;
            break;
        case open_mode::write:
            wopen = GENERIC_WRITE;
            break;
        case open_mode::append:
            wopen = FILE_APPEND_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE;
            ptr->make_append = true;
            break;
        case open_mode::read_write:
            wopen = GENERIC_READ | GENERIC_WRITE;
            break;
        default:
            return set_err("Invalid open mode, expected read, write, read_write or append, but got " + std::to_string(static_cast<int>(open)), io_error::invalid_argument);
        }
        DWORD creation_mode = 0;
        switch (action) {
        case on_open_action::open:
            creation_mode = OPEN_ALWAYS;
            break;
        case on_open_action::always_new:
            creation_mode = CREATE_ALWAYS;
            break;
        case on_open_action::create_new:
            creation_mode = CREATE_NEW;
            break;
        case on_open_action::open_exists:
            creation_mode = OPEN_EXISTING;
            break;
        case on_open_action::truncate_exists:
            creation_mode = TRUNCATE_EXISTING;
            break;
        default:
            return set_err("Invalid open action, expected open, always_new, create_new, open_exists or truncate_exists, but got " + std::to_string(static_cast<int>(action)), io_error::invalid_argument);
        }
        ptr->_handle = CreateFileW(wpath.c_str(), wopen, wshare_mode, NULL, creation_mode, wflags, NULL);
        if (ptr->_handle == INVALID_HANDLE_VALUE) {
            const DWORD last = GetLastError();
            ptr->_handle = nullptr;
            const io_error code = fast_task::detail::io_error_from_win32(last);
            switch (last) {
            case ERROR_FILE_NOT_FOUND:
                return set_err("FileException, File not found", code);
            case ERROR_ACCESS_DENIED:
                return set_err("FileException, Access denied", code);
            case ERROR_FILE_EXISTS:
            case ERROR_ALREADY_EXISTS:
                return set_err("FileException, File exists", code);
            case ERROR_FILE_INVALID:
                return set_err("FileException, File invalid", code);
            case ERROR_FILE_TOO_LARGE:
                return set_err("FileException, File is too large", code);
            case ERROR_INVALID_PARAMETER:
                return set_err("FileException, Invalid parameter", code);
            case ERROR_SHARING_VIOLATION:
                return set_err("FileException, Sharing violation", code);
            default:
                return set_err("FileException, Unknown error", code);
            }
        }
        (void)io::ensure_handle_registered(ptr->_handle, ptr.get(), ptr->iocp_epoch);
        if (io::iocp_skip_completion_on_sync_success())
            ptr->skip_iocp_on_success = (::SetFileCompletionNotificationModes(ptr->_handle, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS | FILE_SKIP_SET_EVENT_ON_HANDLE) != FALSE);
        ptr->file_pending_state::handle.store(ptr->_handle, std::memory_order_release);
        if (flags.at_end || open == open_mode::append)
            ptr->seek_pos(0, pointer_offset::end);
        return ptr.release();
    }

    void file_manager::close_and_release() noexcept {
        if (_handle != nullptr) {
            if (pending_count() > 0) {
                CancelIoEx(_handle, nullptr);
                auto* loc = get_loc();
                const bool in_stackless_coro = loc && loc->is_task_thread && loc->curr_task &&
                                               get_data(loc->curr_task).get_is_on_scheduler();
                if (in_stackless_coro) {
                    io::detail::pump_cancel_drain_win(
                        [this] { return pending_count() == 0; },
                        nullptr,
                        [] { std::this_thread::yield(); }
                    );
                } else {
                    while (pending_count() > 0) {
                        io::detail::pump_cancel_drain_win(
                            [this] { return pending_count() == 0; },
                            nullptr,
                            [this] {
                                pending_wait.wait_until(
                                    [this] {
                                        return pending_count() == 0 ||
                                               io::io_reactor::is_stopped();
                                    },
                                    fast_task::clock::now() + std::chrono::milliseconds(50)
                                );
                            }
                        );
                        if (io::io_reactor::is_stopped())
                            break;
                    }
                }
            }
            request_close();
            _handle = nullptr;
        }
        release_ref();
    }

    bool file_manager::flush() {
        return static_cast<bool>(FlushFileBuffers(_handle));
    }

    std::string file_manager::get_path() const {
        DWORD size = GetFinalPathNameByHandleW(_handle, nullptr, 0, FILE_NAME_NORMALIZED);
        if (size == 0)
            throw std::runtime_error("FileException, GetFinalPathNameByHandleW failed");
        std::wstring wpath(size, L'\0');
        DWORD len = GetFinalPathNameByHandleW(_handle, wpath.data(), size, FILE_NAME_NORMALIZED);
        if (len == 0 || len >= size)
            throw std::runtime_error("FileException, GetFinalPathNameByHandleW failed");
        if (len > 4 && wpath.compare(0, 4, L"\\\\?\\") == 0)
            return std::filesystem::path(wpath.data() + 4, wpath.data() + len).string();
        return std::filesystem::path(wpath.data(), wpath.data() + len).string();
    }

    void file_pending_state::release_ref() noexcept {
        if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1)
            delete static_cast<file_manager*>(this);
    }

    void* file_handle::internal_get_handle() const noexcept {
        return handle ? handle->get_handle() : nullptr;
    }

    namespace detail {
        struct file_handle_access {
            static bool pin_for_sendfile(const file_handle& fh, void*& out_state, void*& out_handle) noexcept {
                out_state = nullptr;
                out_handle = nullptr;
                if (!fh.handle)
                    return false;
                file_pending_state* ps = fh.handle;
                ps->add_ref();
                if (!ps->begin_op()) {
                    ps->release_ref();
                    return false;
                }
                void* h = ps->handle.load(std::memory_order_acquire);
                if (!h || h == INVALID_HANDLE_VALUE) {
                    ps->end_op();
                    ps->release_ref();
                    return false;
                }
                out_state = ps;
                out_handle = h;
                return true;
            }

            static void unpin_for_sendfile(void* state) noexcept {
                if (!state)
                    return;
                auto* ps = static_cast<file_pending_state*>(state);
                ps->end_op();
                ps->release_ref();
            }
        };
    }

    namespace internal {
        bool file_pin_for_sendfile_win(const file_handle& fh, void*& out_state, void*& out_handle) noexcept {
            return detail::file_handle_access::pin_for_sendfile(fh, out_state, out_handle);
        }

        void file_unpin_for_sendfile_win(void* state) noexcept {
            detail::file_handle_access::unpin_for_sendfile(state);
        }
    }
}

#endif /* _WIN32 */
