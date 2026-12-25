// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifdef _WIN32

#include <chrono>
#include <stdexcept>
#include <thread>

#include "file_win_state.hpp"

namespace fast_task::file {
    class FT_API_LOCAL file_manager final : public file_pending_state {
        void* _handle = nullptr;
        uint64_t write_pointer = 0;
        uint64_t read_pointer = 0;
        pointer_mode _pointer_mode = pointer_mode::combined;
        bool make_append = false;

        int64_t _file_size() {
            FILE_STANDARD_INFO finfo = {};
            if (GetFileInformationByHandleEx(_handle, FileStandardInfo, &finfo, sizeof(finfo))) {
                if (finfo.EndOfFile.QuadPart >= 0)
                    return finfo.EndOfFile.QuadPart;
            }
            return -1;
        }

        void advance_read(uint64_t delta) noexcept {
            switch (_pointer_mode) {
            case pointer_mode::separated:
                read_pointer += delta;
                break;
            case pointer_mode::combined:
                write_pointer = read_pointer = read_pointer + delta;
                break;
            }
        }

        void advance_write(uint64_t delta) noexcept {
            switch (_pointer_mode) {
            case pointer_mode::separated:
                write_pointer += delta;
                break;
            case pointer_mode::combined:
                write_pointer = read_pointer = write_pointer + delta;
                break;
            }
        }

        file_manager() = default;

    public:
        std::optional<mutex> mimic_non_async;

        static file_manager* open(const std::filesystem::path& path, open_mode open, on_open_action action, share_mode share, file_flags flags, file::pointer_mode pmode, std::string* err_out = nullptr) {
            auto set_err = [&](std::string msg) -> file_manager* {
                if (err_out)
                    *err_out = std::move(msg);
                return nullptr;
            };
            std::unique_ptr<file_manager> ptr;
            ptr.reset(new file_manager{});
            ptr->_pointer_mode = pmode;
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
                wopen = GENERIC_WRITE;
                ptr->make_append = true;
                break;
            case open_mode::read_write:
                wopen = GENERIC_READ | GENERIC_WRITE;
                break;
            default:
                return set_err("Invalid open mode, excepted read, write, read_write or append, but got " + std::to_string(static_cast<int>(open)));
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
                return set_err("Invalid open action, excepted open, always_new, create_new, open_exists or truncate_exists, but got " + std::to_string(static_cast<int>(open)));
            }
            ptr->_handle = CreateFileW(wpath.c_str(), wopen, wshare_mode, NULL, creation_mode, wflags, NULL);
            if (ptr->_handle == INVALID_HANDLE_VALUE) {
                ptr->_handle = nullptr;
                switch (GetLastError()) {
                case ERROR_FILE_NOT_FOUND:
                    return set_err("FileException, File not found");
                case ERROR_ACCESS_DENIED:
                    return set_err("FileException, Access denied");
                case ERROR_FILE_EXISTS:
                case ERROR_ALREADY_EXISTS:
                    return set_err("FileException, File exists");
                case ERROR_FILE_INVALID:
                    return set_err("FileException, File invalid");
                case ERROR_FILE_TOO_LARGE:
                    return set_err("FileException, File is too large");
                case ERROR_INVALID_PARAMETER:
                    return set_err("FileException, Invalid parameter");
                case ERROR_SHARING_VIOLATION:
                    return set_err("FileException, Sharing violation");
                default:
                    return set_err("FileException, Unknown error");
                }
            }
            io::register_handle(ptr->_handle, ptr.get());
            if (io::iocp_skip_completion_on_sync_success())
                ptr->skip_iocp_on_success = (::SetFileCompletionNotificationModes(ptr->_handle, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS | FILE_SKIP_SET_EVENT_ON_HANDLE) != FALSE);
            ptr->file_pending_state::handle.store(ptr->_handle, std::memory_order_release);
            if (flags.at_end)
                ptr->seek_pos(0, pointer_offset::end);
            return ptr.release();
        }

        void close_and_release() noexcept {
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

        uint32_t read(uint8_t* data, uint32_t size, bool require_all) {
            sync_file_op op(this, _handle, reinterpret_cast<char*>(data), size, read_pointer, true, require_all);
            const uint32_t bytes = op.run();
            advance_read(bytes);
            return bytes;
        }

        uint32_t read_at(uint64_t offset, uint8_t* data, uint32_t size, bool require_all) {
            sync_file_op op(this, _handle, reinterpret_cast<char*>(data), size, offset, true, require_all);
            return op.run();
        }

        void write_inline(const uint8_t* data, uint32_t size) {
            if (make_append) {
                append_inline(data, size);
                return;
            }
            const uint64_t off = write_pointer;
            advance_write(size);
            sync_file_op op(this, _handle, const_cast<char*>(reinterpret_cast<const char*>(data)), size, off, false, true);
            (void)op.run();
        }

        void write_inline_at(uint64_t offset, const uint8_t* data, uint32_t size) {
            if (make_append) {
                append_inline(data, size);
                return;
            }
            sync_file_op op(this, _handle, const_cast<char*>(reinterpret_cast<const char*>(data)), size, offset, false, true);
            (void)op.run();
        }

        void append_inline(const uint8_t* data, uint32_t size) {
            sync_file_op op(this, _handle, const_cast<char*>(reinterpret_cast<const char*>(data)), size, UINT64_MAX, false, true);
            (void)op.run();
        }

        File_* fmake_read(uint32_t size, bool require_all) {
            File_* file = File_::command_read_owned(this, _handle, size, read_pointer, require_all);
            advance_read(size);
            try {
                file->start();
            } catch (...) {
                file->release_ref();
                throw;
            }
            return file;
        }

        File_* fmake_read_at(uint64_t offset, uint32_t size, bool require_all) {
            File_* file = File_::command_read_owned(this, _handle, size, offset, require_all);
            try {
                file->start();
            } catch (...) {
                file->release_ref();
                throw;
            }
            return file;
        }

        File_* fmake_read_borrowed(uint8_t* data, uint32_t size, bool require_all) {
            File_* file = File_::command_read_borrowed(this, _handle, data, size, read_pointer, require_all);
            advance_read(size);
            try {
                file->start();
            } catch (...) {
                file->release_ref();
                throw;
            }
            return file;
        }

        File_* fmake_read_at_borrowed(uint64_t offset, uint8_t* data, uint32_t size, bool require_all) {
            File_* file = File_::command_read_borrowed(this, _handle, data, size, offset, require_all);
            try {
                file->start();
            } catch (...) {
                file->release_ref();
                throw;
            }
            return file;
        }

        File_* fmake_write(const uint8_t* data, uint32_t size) {
            if (make_append)
                return fmake_append(data, size);
            File_* file = File_::command_write_borrowed(this, _handle, data, size, write_pointer);
            advance_write(size);
            try {
                file->start();
            } catch (...) {
                file->release_ref();
                throw;
            }
            return file;
        }

        File_* fmake_write_at(uint64_t offset, const uint8_t* data, uint32_t size) {
            if (make_append)
                return fmake_append(data, size);
            File_* file = File_::command_write_borrowed(this, _handle, data, size, offset);
            try {
                file->start();
            } catch (...) {
                file->release_ref();
                throw;
            }
            return file;
        }

        File_* fmake_append(const uint8_t* data, uint32_t size) {
            File_* file = File_::command_write_borrowed(this, _handle, data, size, UINT64_MAX);
            try {
                file->start();
            } catch (...) {
                file->release_ref();
                throw;
            }
            return file;
        }

        future_ptr<std::vector<uint8_t>> fut_read(uint32_t size, bool require_all) {
            File_* file = File_::command_read_owned(this, _handle, size, read_pointer, require_all);
            advance_read(size);
            return internal::start_file_future_vec(file);
        }

        future_ptr<std::vector<uint8_t>> fut_read_at(uint64_t offset, uint32_t size, bool require_all) {
            File_* file = File_::command_read_owned(this, _handle, size, offset, require_all);
            return internal::start_file_future_vec(file);
        }

        future_ptr<uint32_t> fut_read_borrowed(uint8_t* data, uint32_t size, bool require_all) {
            File_* file = File_::command_read_borrowed(this, _handle, data, size, read_pointer, require_all);
            advance_read(size);
            return internal::start_file_future_u32(file);
        }

        future_ptr<uint32_t> fut_read_at_borrowed(uint64_t offset, uint8_t* data, uint32_t size, bool require_all) {
            File_* file = File_::command_read_borrowed(this, _handle, data, size, offset, require_all);
            return internal::start_file_future_u32(file);
        }

        future_ptr<void> fut_write(const uint8_t* data, uint32_t size) {
            if (make_append)
                return fut_append(data, size);
            File_* file = File_::command_write_borrowed(this, _handle, data, size, write_pointer);
            advance_write(size);
            return internal::start_file_future_void(file);
        }

        future_ptr<void> fut_write_at(uint64_t offset, const uint8_t* data, uint32_t size) {
            if (make_append)
                return fut_append(data, size);
            File_* file = File_::command_write_borrowed(this, _handle, data, size, offset);
            return internal::start_file_future_void(file);
        }

        future_ptr<void> fut_append(const uint8_t* data, uint32_t size) {
            File_* file = File_::command_write_borrowed(this, _handle, data, size, UINT64_MAX);
            return internal::start_file_future_void(file);
        }

        bool enter_read(const task& t, opaque_file_state& state, uint8_t* data, uint32_t size, bool require_all, uint32_t& out_bytes) {
            auto* st = state.use<file_enter_state>(this, _handle, reinterpret_cast<char*>(data), size, read_pointer, true, require_all, &out_bytes);
            advance_read(size);
            return st->start(t);
        }

        bool enter_read_at(const task& t, opaque_file_state& state, uint64_t offset, uint8_t* data, uint32_t size, bool require_all, uint32_t& out_bytes) {
            auto* st = state.use<file_enter_state>(this, _handle, reinterpret_cast<char*>(data), size, offset, true, require_all, &out_bytes);
            return st->start(t);
        }

        bool enter_write(const task& t, opaque_file_state& state, const uint8_t* data, uint32_t size) {
            if (make_append)
                return enter_append(t, state, data, size);
            auto* st = state.use<file_enter_state>(this, _handle, const_cast<char*>(reinterpret_cast<const char*>(data)), size, write_pointer, false, true, nullptr);
            advance_write(size);
            return st->start(t);
        }

        bool enter_write_at(const task& t, opaque_file_state& state, uint64_t offset, const uint8_t* data, uint32_t size) {
            if (make_append)
                return enter_append(t, state, data, size);
            auto* st = state.use<file_enter_state>(this, _handle, const_cast<char*>(reinterpret_cast<const char*>(data)), size, offset, false, true, nullptr);
            return st->start(t);
        }

        bool enter_append(const task& t, opaque_file_state& state, const uint8_t* data, uint32_t size) {
            auto* st = state.use<file_enter_state>(this, _handle, const_cast<char*>(reinterpret_cast<const char*>(data)), size, UINT64_MAX, false, true, nullptr);
            return st->start(t);
        }

        bool seek_pos(int64_t offset, pointer_offset off_mode, pointer ptr) {
            return internal::seek_pos_common(read_pointer, write_pointer, _pointer_mode, offset, off_mode, ptr, [this] { return _file_size(); });
        }

        bool seek_pos(int64_t offset, pointer_offset off_mode) {
            return internal::seek_pos_both_common(read_pointer, write_pointer, offset, off_mode, [this] { return _file_size(); });
        }

        int64_t tell_pos(pointer pointer) {
            switch (pointer) {
            case pointer::read:
                return static_cast<int64_t>(read_pointer);
            case pointer::write:
                return static_cast<int64_t>(write_pointer);
            default:
                throw std::runtime_error("Invalid pointer type");
            }
        }

        bool flush() {
            return (bool)FlushFileBuffers(_handle);
        }

        int64_t file_size() {
            auto res = _file_size();
            return res == -1 ? 0 : res;
        }

        void* get_handle() const {
            return _handle;
        }

        std::string get_path() const {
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
    };

    void file_pending_state::release_ref() noexcept {
        if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1)
            delete static_cast<file_manager*>(this);
    }

    void* file_handle::internal_get_handle() const noexcept {
        return handle ? handle->get_handle() : nullptr;
    }

    namespace internal {
#include "../file_manager_bridge.inc"
    }
}

#endif /* _WIN32 */
