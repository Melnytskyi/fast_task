// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>

#include "file_linux_state.hpp"

namespace fast_task::file {
    namespace user_flags {
        enum _ : uint16_t {
            FILE_FLAG_DELETE_ON_CLOSE = 1,
            FILE_FLAG_NO_BUFFERING = 2
        };
    }

    class FT_API_LOCAL file_manager final : public file_pending_state {
        int _handle = -1;
        uint64_t write_pointer = 0;
        uint64_t read_pointer = 0;
        pointer_mode _pointer_mode = pointer_mode::combined;
        std::atomic<uint8_t> write_eagain_streak{0};
        uint16_t uflags = 0;

        int64_t _file_size() {
            int64_t size = 0;
            struct stat st;
            if (fstat(_handle, &st) == 0)
                size = st.st_size;
            return size;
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

        void finish_direct_read(uint64_t offset, char* buf, uint32_t size, bool required_full, uint32_t& out_bytes, io_errors& out_err) const noexcept {
            file_pending_state::finish_direct_read(_handle, offset, buf, size, required_full, out_bytes, out_err);
        }

        void finish_direct_write(uint64_t offset, const char* buf, uint32_t size, uint32_t& out_bytes, io_errors& out_err) const noexcept {
            file_pending_state::finish_direct_write(_handle, offset, buf, size, out_bytes, out_err);
        }

        bool try_nowait_read(uint64_t offset, char* buf, uint32_t size, bool required_full, uint32_t& out_bytes, io_errors& out_err) noexcept {
            out_bytes = 0;
            out_err = io_errors::no_error;
            const uint8_t mode = fast_io_mode.load(std::memory_order_relaxed);
            if (mode == mode_async_only)
                return false;
            if (mode == mode_memfs_direct) {
                finish_direct_read(offset, buf, size, required_full, out_bytes, out_err);
                return true;
            }
            while (out_bytes < size) {
                struct iovec iov{buf + out_bytes, size - out_bytes};
                const off_t p_off = (offset == UINT64_MAX) ? -1 : static_cast<off_t>(offset + out_bytes);
                ssize_t n;
                do {
                    n = ::preadv2(_handle, &iov, 1, p_off, RWF_NOWAIT);
                } while (n < 0 && errno == EINTR);
                if (n > 0) {
                    out_bytes += static_cast<uint32_t>(n);
                    if (mode == mode_unknown)
                        fast_io_mode.store(mode_rwf_nowait, std::memory_order_relaxed);
                } else if (n == 0) {
                    if (mode == mode_unknown)
                        fast_io_mode.store(mode_rwf_nowait, std::memory_order_relaxed);
                    out_err = (!required_full) ? io_errors::no_error : io_errors::eof;
                    return true;
                } else {
                    const int err = errno;
                    if (err == EAGAIN || err == EWOULDBLOCK)
                        return false;
                    if (err == EOPNOTSUPP || err == ENOTSUP || err == ENOSYS) {
                        if (is_memfs_fd(_handle)) {
                            fast_io_mode.store(mode_memfs_direct, std::memory_order_relaxed);
                            finish_direct_read(offset, buf, size, required_full, out_bytes, out_err);
                            return true;
                        }
                        fast_io_mode.store(mode_async_only, std::memory_order_relaxed);
                        return false;
                    }
                    if (err == EINVAL)
                        return false;
                    out_err = errno_to_io_error(err);
                    return true;
                }
            }
            return true;
        }

        bool try_nowait_write(uint64_t offset, const char* buf, uint32_t size, uint32_t& out_bytes, io_errors& out_err) noexcept {
            out_bytes = 0;
            out_err = io_errors::no_error;
            const uint8_t mode = fast_io_mode.load(std::memory_order_relaxed);
            if (mode == mode_async_only)
                return false;
            if (mode == mode_memfs_direct) {
                finish_direct_write(offset, buf, size, out_bytes, out_err);
                return true;
            }
            if (mode == mode_rwf_nowait && write_eagain_streak.load(std::memory_order_relaxed) >= 2)
                return false;
            const int rw_flags = RWF_NOWAIT | (offset == UINT64_MAX ? RWF_APPEND : 0);
            while (out_bytes < size) {
                struct iovec iov{const_cast<char*>(buf + out_bytes), size - out_bytes};
                const off_t p_off = (offset == UINT64_MAX) ? -1 : static_cast<off_t>(offset + out_bytes);
                ssize_t n;
                do {
                    n = ::pwritev2(_handle, &iov, 1, p_off, rw_flags);
                } while (n < 0 && errno == EINTR);
                if (n > 0) {
                    out_bytes += static_cast<uint32_t>(n);
                    if (mode == mode_unknown)
                        fast_io_mode.store(mode_rwf_nowait, std::memory_order_relaxed);
                    if (write_eagain_streak.load(std::memory_order_relaxed) != 0)
                        write_eagain_streak.store(0, std::memory_order_relaxed);
                } else if (n == 0) {
                    out_err = io_errors::eof;
                    return true;
                } else {
                    const int err = errno;
                    if (err == EAGAIN || err == EWOULDBLOCK) {
                        if (const uint8_t s = write_eagain_streak.load(std::memory_order_relaxed); s < 2)
                            write_eagain_streak.store(static_cast<uint8_t>(s + 1), std::memory_order_relaxed);
                        return false;
                    }
                    if (err == EOPNOTSUPP || err == ENOTSUP || err == ENOSYS) {
                        if (is_memfs_fd(_handle)) {
                            fast_io_mode.store(mode_memfs_direct, std::memory_order_relaxed);
                            finish_direct_write(offset, buf, size, out_bytes, out_err);
                            return true;
                        }
                        fast_io_mode.store(mode_async_only, std::memory_order_relaxed);
                        return false;
                    }
                    if (err == EINVAL)
                        return false;
                    out_err = errno_to_io_error(err);
                    return true;
                }
            }
            return true;
        }

        uint32_t run_sync_read(uint64_t offset, uint8_t* data, uint32_t size, bool require_all) {
            if (size == 0)
                return 0;
            if (!begin_op())
                internal::io_error_to_exception(io_errors::operation_canceled);
            auto* loc = get_loc();
            const bool can_swap_ctx = loc && loc->is_task_thread && loc->curr_task &&
                                      !get_data(loc->curr_task).get_is_on_scheduler();
            uint32_t done = 0;
            io_errors err = io_errors::no_error;
            if (!can_swap_ctx) {
                finish_direct_read(offset, reinterpret_cast<char*>(data), size, require_all, done, err);
                end_op();
                if (err != io_errors::no_error && err != io_errors::eof)
                    internal::io_error_to_exception(err);
                if (require_all && err == io_errors::eof)
                    internal::io_error_to_exception(err);
                return done;
            }
            if (try_nowait_read(offset, reinterpret_cast<char*>(data), size, require_all, done, err)) {
                end_op();
                if (err != io_errors::no_error && err != io_errors::eof)
                    internal::io_error_to_exception(err);
                if (require_all && err == io_errors::eof)
                    internal::io_error_to_exception(err);
                return done;
            }
            sync_file_op op(this, _handle, reinterpret_cast<char*>(data), size, offset, true, require_all);
            op.set_initial_state(done, true);
            return op.run_async(loc->curr_task);
        }

        void run_sync_write(uint64_t offset, const uint8_t* data, uint32_t size) {
            if (size == 0)
                return;
            if (!begin_op())
                internal::io_error_to_exception(io_errors::operation_canceled);
            auto* loc = get_loc();
            const bool can_swap_ctx = loc && loc->is_task_thread && loc->curr_task &&
                                      !get_data(loc->curr_task).get_is_on_scheduler();
            uint32_t done = 0;
            io_errors err = io_errors::no_error;
            if (!can_swap_ctx) {
                finish_direct_write(offset, reinterpret_cast<const char*>(data), size, done, err);
                end_op();
                if (err != io_errors::no_error && err != io_errors::eof)
                    internal::io_error_to_exception(err);
                return;
            }
            if (try_nowait_write(offset, reinterpret_cast<const char*>(data), size, done, err)) {
                end_op();
                if (err != io_errors::no_error && err != io_errors::eof)
                    internal::io_error_to_exception(err);
                return;
            }
            sync_file_op op(this, _handle, const_cast<char*>(reinterpret_cast<const char*>(data)), size, offset, false, true);
            op.set_initial_state(done, true);
            (void)op.run_async(loc->curr_task);
        }

    public:
        std::optional<mutex> mimic_non_async;

        static file_manager* open(const std::filesystem::path& path, open_mode open, on_open_action action, [[maybe_unused]] share_mode share, file_flags flags, pointer_mode pmode, std::string* err_out = nullptr) {
            auto set_err = [&](const char* msg) -> file_manager* {
                if (err_out)
                    *err_out = msg;
                return nullptr;
            };
            int mode = O_CLOEXEC;
            if (flags.no_buffering)
                mode |= O_DIRECT;

            switch (open) {
            case open_mode::read:
                mode |= O_RDONLY;
                break;
            case open_mode::write:
                mode |= O_WRONLY;
                break;
            case open_mode::append:
                mode |= O_WRONLY | O_APPEND;
                break;
            case open_mode::read_write:
                mode |= O_RDWR;
                break;
            default:
                return set_err("Invalid open mode, excepted read, write, read_write or append");
            }
            switch (action) {
            case on_open_action::open:
                mode |= O_CREAT;
                break;
            case on_open_action::always_new:
                mode |= O_CREAT | O_TRUNC;
                break;
            case on_open_action::create_new:
                mode |= O_CREAT | O_EXCL;
                break;
            case on_open_action::open_exists:
                break;
            case on_open_action::truncate_exists:
                mode |= O_TRUNC;
                break;
            default:
                return set_err("Invalid open action, excepted open, always_new, create_new, open_exists or truncate_exists");
            }

            const int fd = open64(path.c_str(), mode, 0644);
            if (fd == -1) {
                switch (errno) {
                case ENOENT:
                    return set_err("FileException, File not found");
                case EACCES:
                case EPERM:
                    return set_err("FileException, Access denied");
                case EEXIST:
                    return set_err("FileException, File exists");
                case EISDIR:
                    return set_err("FileException, File invalid");
                case EFBIG:
                    return set_err("FileException, File too large");
                case E2BIG:
                case EINVAL:
                    return set_err("FileException, Invalid parameter");
                default:
                    return set_err("FileException, Unknown error");
                }
            }

            file_manager* ptr = nullptr;
            try {
                ptr = pool_new_small<file_manager>();
                if (flags.delete_on_close) {
                    ptr->uflags |= user_flags::FILE_FLAG_DELETE_ON_CLOSE;
                    ptr->delete_path = std::make_unique<std::string>(path.native());
                    ptr->delete_on_close = true;
                }
            } catch (...) {
                if (ptr)
                    pool_delete_small(ptr);
                ::close(fd);
                throw;
            }
            ptr->_handle = fd;
            ptr->_pointer_mode = pmode;
            ptr->fast_io_mode.store(flags.no_buffering ? mode_async_only : mode_unknown, std::memory_order_relaxed);
            if (flags.at_end)
                ptr->seek_pos(0, pointer_offset::end);
            ptr->file_pending_state::handle.store(fd, std::memory_order_release);
            return ptr;
        }

        void close_and_release() noexcept {
            if (_handle != -1) {
                if (pending_count() > 0) {
                    io::cleanup_fd(_handle);
                    state.fetch_or(close_waiter_bit, std::memory_order_acq_rel);
                    auto* loc = get_loc();
                    const bool in_stackless_coro = loc && loc->is_task_thread && loc->curr_task &&
                                                   get_data(loc->curr_task).get_is_on_scheduler();
                    auto pump_for_drain = [&]() {
                        if (io::worker_io::has_local_active_io(get_loc()))
                            (void)io::worker_io::reap_local_io(get_loc());
                        if (io::io_reactor::is_stopped()) {
                            if (io::io_reactor::wait_for_shutdown_drain() ||
                                io::io_reactor::is_shutdown_drained())
                                return true;
                            (void)io::io_reactor::drive_step(/*for_cancel=*/true);
                            return io::io_reactor::is_shutdown_drained();
                        }
                        if (!io::io_reactor::drive_step(/*for_cancel=*/false))
                            std::this_thread::yield();
                        return false;
                    };
                    if (in_stackless_coro) {
                        while (pending_count() > 0) {
                            if (pump_for_drain())
                                break;
                        }
                    } else {
                        while (pending_count() > 0) {
                            if (pump_for_drain())
                                break;
                            if (!io::io_reactor::is_stopped()) {
                                pending_wait.wait_until(
                                    [this] {
                                        return pending_count() == 0 ||
                                               io::io_reactor::is_stopped();
                                    },
                                    fast_task::clock::now() + std::chrono::milliseconds(50)
                                );
                            }
                        }
                    }
                }
                request_close();
                _handle = -1;
            }
            release_manager_ref();
        }

        uint32_t read(uint8_t* data, uint32_t size, bool require_all) {
            const uint32_t bytes = run_sync_read(read_pointer, data, size, require_all);
            advance_read(bytes);
            return bytes;
        }

        uint32_t read_at(uint64_t offset, uint8_t* data, uint32_t size, bool require_all) {
            return run_sync_read(offset, data, size, require_all);
        }

        void write_inline(const uint8_t* data, uint32_t size) {
            const uint64_t off = write_pointer;
            advance_write(size);
            run_sync_write(off, data, size);
        }

        void write_inline_at(uint64_t offset, const uint8_t* data, uint32_t size) {
            run_sync_write(offset, data, size);
        }

        void append_inline(const uint8_t* data, uint32_t size) {
            run_sync_write(UINT64_MAX, data, size);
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
            const uint64_t off = read_pointer;
            advance_read(size);
            return fut_read_at(off, size, require_all);
        }

        future_ptr<std::vector<uint8_t>> fut_read_at(uint64_t offset, uint32_t size, bool require_all) {
            if (size == 0)
                return fast_task::detail::future_access::make_ready_value<std::vector<uint8_t>>(std::vector<uint8_t>{});
            File_* file = File_::command_read_owned(this, _handle, size, offset, require_all);
            return internal::start_file_future_vec(file);
        }

        future_ptr<uint32_t> fut_read_borrowed(uint8_t* data, uint32_t size, bool require_all) {
            const uint64_t off = read_pointer;
            advance_read(size);
            return fut_read_at_borrowed(off, data, size, require_all);
        }

        future_ptr<uint32_t> fut_read_at_borrowed(uint64_t offset, uint8_t* data, uint32_t size, bool require_all) {
            if (size == 0)
                return fast_task::detail::future_access::make_ready_value<uint32_t>(0u);
            if (!begin_op()) {
                try {
                    internal::io_error_to_exception(io_errors::operation_canceled);
                } catch (...) {
                    return fast_task::detail::future_access::make_ready_exception<uint32_t>(std::current_exception());
                }
            }
            uint32_t done = 0;
            io_errors err = io_errors::no_error;
            if (try_nowait_read(offset, reinterpret_cast<char*>(data), size, require_all, done, err)) {
                end_op();
                if (err != io_errors::no_error && err != io_errors::eof) {
                    try {
                        internal::io_error_to_exception(err);
                    } catch (...) {
                        return fast_task::detail::future_access::make_ready_exception<uint32_t>(std::current_exception());
                    }
                }
                return fast_task::detail::future_access::make_ready_value<uint32_t>(done);
            }
            File_* file = File_::command_read_borrowed(this, _handle, data, size, offset, require_all);
            file->set_partial_progress(done);
            try {
                return internal::start_file_future_u32(file, /*already_begun=*/true);
            } catch (...) {
                end_op();
                throw;
            }
        }

        future_ptr<void> fut_write(const uint8_t* data, uint32_t size) {
            const uint64_t off = write_pointer;
            advance_write(size);
            return fut_write_at(off, data, size);
        }

        future_ptr<void> fut_write_at(uint64_t offset, const uint8_t* data, uint32_t size) {
            if (size == 0)
                return fast_task::detail::future_access::make_ready_void();
            if (!begin_op()) {
                try {
                    internal::io_error_to_exception(io_errors::operation_canceled);
                } catch (...) {
                    return fast_task::detail::future_access::make_ready_exception<void>(std::current_exception());
                }
            }
            uint32_t done = 0;
            io_errors err = io_errors::no_error;
            if (try_nowait_write(offset, reinterpret_cast<const char*>(data), size, done, err)) {
                end_op();
                if (err != io_errors::no_error) {
                    try {
                        internal::io_error_to_exception(err);
                    } catch (...) {
                        return fast_task::detail::future_access::make_ready_exception<void>(std::current_exception());
                    }
                }
                return fast_task::detail::future_access::make_ready_void();
            }
            File_* file = File_::command_write_borrowed(this, _handle, data, size, offset);
            file->set_partial_progress(done);
            try {
                return internal::start_file_future_void(file, /*already_begun=*/true);
            } catch (...) {
                end_op();
                throw;
            }
        }

        future_ptr<void> fut_append(const uint8_t* data, uint32_t size) {
            return fut_write_at(UINT64_MAX, data, size);
        }

        bool enter_read(const task& t, opaque_file_state& state, uint8_t* data, uint32_t size, bool require_all, uint32_t& out_bytes) {
            const uint64_t off = read_pointer;
            advance_read(size);
            return enter_read_at(t, state, off, data, size, require_all, out_bytes);
        }

        bool enter_read_at(const task& t, opaque_file_state& state, uint64_t offset, uint8_t* data, uint32_t size, bool require_all, uint32_t& out_bytes) {
            if (size == 0) {
                out_bytes = 0;
                store_sync_file_enter_result(state, io_errors::no_error, 0);
                return true;
            }
            if (!begin_op()) {
                out_bytes = 0;
                store_sync_file_enter_result(state, io_errors::operation_canceled, 0);
                return true;
            }
            uint32_t done = 0;
            io_errors err = io_errors::no_error;
            if (try_nowait_read(offset, reinterpret_cast<char*>(data), size, require_all, done, err)) {
                end_op();
                out_bytes = done;
                store_sync_file_enter_result(state, err, done);
                return true;
            }
            auto* st = state.use<file_enter_state>(this, _handle, reinterpret_cast<char*>(data), size, offset, true, require_all, &out_bytes);
            return st->start_after_begin(t, done, true);
        }

        bool enter_write(const task& t, opaque_file_state& state, const uint8_t* data, uint32_t size) {
            const uint64_t off = write_pointer;
            advance_write(size);
            return enter_write_at(t, state, off, data, size);
        }

        bool enter_write_at(const task& t, opaque_file_state& state, uint64_t offset, const uint8_t* data, uint32_t size) {
            if (size == 0) {
                store_sync_file_enter_result(state, io_errors::no_error, 0);
                return true;
            }
            if (!begin_op()) {
                store_sync_file_enter_result(state, io_errors::operation_canceled, 0);
                return true;
            }
            uint32_t done = 0;
            io_errors err = io_errors::no_error;
            if (try_nowait_write(offset, reinterpret_cast<const char*>(data), size, done, err)) {
                end_op();
                store_sync_file_enter_result(state, err, done);
                return true;
            }
            auto* st = state.use<file_enter_state>(this, _handle, const_cast<char*>(reinterpret_cast<const char*>(data)), size, offset, false, true, nullptr);
            return st->start_after_begin(t, done, true);
        }

        bool enter_append(const task& t, opaque_file_state& state, const uint8_t* data, uint32_t size) {
            return enter_write_at(t, state, UINT64_MAX, data, size);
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
                return 0;
            }
        }

        bool flush() {
            auto* loc = get_loc();
            const bool can_swap_ctx = loc && loc->is_task_thread && loc->curr_task &&
                                      !get_data(loc->curr_task).get_is_on_scheduler();
            if (!can_swap_ctx)
                return ::fsync(_handle) == 0;

            struct sync_fsync_op final : io::io_request {
                task awaiting_task;
                file_pending_state* ps = nullptr;
                int32_t result = -1;
                std::atomic<bool> cancelled_by_dtor{false};

                static void cb(io::io_request* ov, int32_t res, uint32_t) noexcept {
                    auto* self = static_cast<sync_fsync_op*>(ov);
                    if (self->cancelled_by_dtor.load(std::memory_order_acquire)) {
                        if (self->ps)
                            self->ps->end_op();
                        self->mark_completed();
                        return;
                    }
                    self->result = res;
                    file_pending_state* p = self->ps;
                    self->ps = nullptr;
                    task to_wake = std::move(self->awaiting_task);
                    if (p)
                        p->end_op();
                    self->mark_completed();
                    if (to_wake) {
                        try {
                            transfer_task(std::move(to_wake));
                        } catch (...) {
                        }
                    }
                }

                explicit sync_fsync_op(file_pending_state* s) noexcept : io::io_request(&cb), ps(s) {}

                ~sync_fsync_op() noexcept {
                    if (is_in_flight()) {
                        cancelled_by_dtor.store(true, std::memory_order_release);
                        io::detail::cancel_and_drain_linux(this);
                    }
                }
            };

            if (!begin_op())
                return false;
            sync_fsync_op op(this);
            op.awaiting_task = loc->curr_task;
            try {
                io::post_fsync(&op, _handle, false);
            } catch (...) {
                op.awaiting_task = nullptr;
                op.ps = nullptr;
                end_op();
                throw;
            }
            swapCtx();
            return op.result == 0;
        }

        int64_t file_size() {
            auto res = _file_size();
            return res == -1 ? 0 : res;
        }

        std::string get_path() const {
            struct stat st;
            if (fstat(_handle, &st) == 0) {
                if (st.st_nlink == 0)
                    return "";
            }
            char path[PATH_MAX];
            ssize_t len = readlink(("/proc/self/fd/" + std::to_string(_handle)).c_str(), path, PATH_MAX);
            if (len == -1)
                return "";
            return std::string(path, len);
        }

        int get_handle() const {
            return _handle;
        }
    };

    void file_pending_state::release_ref(int8_t shard_idx) noexcept {
        if (shard_idx >= 0) {
            op_shard* s = shards.load(std::memory_order_acquire);
            const uint64_t prev = s[shard_idx].ref_delta.fetch_sub(1, std::memory_order_acq_rel);
            if ((prev & shard_closed_bit) == 0)
                return;
        }
        const uint64_t rprev = refs.fetch_sub(ref_inc, std::memory_order_acq_rel);
        if (rprev == (ref_inc | ref_draining_bit))
            pool_delete_small(static_cast<file_manager*>(this));
    }

    void file_pending_state::release_manager_ref() noexcept {
        int64_t folded = 0;
        if (op_shard* s = shards.load(std::memory_order_acquire)) {
            for (uint32_t i = 0; i < op_shard_count; ++i) {
                const uint64_t prev = s[i].ref_delta.fetch_or(shard_closed_bit, std::memory_order_acq_rel);
                folded += static_cast<int64_t>((prev & ~shard_closed_bit) - ref_delta_bias);
            }
        }
        const uint64_t delta_raw = static_cast<uint64_t>(folded - 1) << 2;
        uint64_t cur = refs.load(std::memory_order_acquire);
        for (;;) {
            const uint64_t next = (cur + delta_raw) | ref_draining_bit;
            if (refs.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                if (next == ref_draining_bit)
                    pool_delete_small(static_cast<file_manager*>(this));
                return;
            }
        }
    }

    int file_handle::internal_get_handle() const noexcept {
        return handle ? handle->get_handle() : -1;
    }

    namespace internal {
#include "../file_manager_bridge.inc"
    }
}

#endif /* !_WIN32 */
