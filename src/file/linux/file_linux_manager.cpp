// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>

#include <tasks/util/macro.hpp>
#if defined(PLATFORM_FREEBSD)
    #include <sys/types.h>
    #include <sys/user.h>
    #include <fcntl.h>
#endif

#include "../file_manager.hpp"

namespace fast_task::file {
    int64_t file_manager::_file_size() {
        struct stat st{};
        if (fstat(_handle, &st) == 0)
            return st.st_size;
        return -1;
    }

    bool file_manager::try_nowait_read(uint64_t offset, char* buf, uint32_t size, bool required_full, uint32_t& out_bytes, io_error& out_err) noexcept {
        out_bytes = 0;
        out_err = io_error::none;
        const uint8_t mode = fast_io_mode.load(std::memory_order_relaxed);
        if (mode == mode_async_only)
            return false;
        if (mode == mode_memfs_direct) {
            if (size > MEMFS_DIRECT_MAX_BYTES)
                return false;
            finish_direct_read(_handle, offset, buf, size, required_full, out_bytes, out_err);
            return true;
        }
        if (io::worker_io::prefer_batched_submission())
            return false;
#ifdef __linux__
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
                out_err = (!required_full) ? io_error::none : io_error::eof;
                return true;
            } else {
                const int err = errno;
                if (err == EAGAIN || err == EWOULDBLOCK)
                    return false;
                if (err == EOPNOTSUPP || err == ENOTSUP || err == ENOSYS) {
                    if (is_memfs_fd(_handle)) {
                        fast_io_mode.store(mode_memfs_direct, std::memory_order_relaxed);
                        if (size > MEMFS_DIRECT_MAX_BYTES)
                            return false;
                        finish_direct_read(_handle, offset, buf, size, required_full, out_bytes, out_err);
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
#else
        (void)offset;
        (void)buf;
        (void)size;
        (void)required_full;
        fast_io_mode.store(mode_async_only, std::memory_order_relaxed);
        return false;
#endif
    }

    bool file_manager::try_nowait_write(uint64_t offset, const char* buf, uint32_t size, uint32_t& out_bytes, io_error& out_err) noexcept {
        out_bytes = 0;
        out_err = io_error::none;
        const uint8_t mode = fast_io_mode.load(std::memory_order_relaxed);
        if (mode == mode_async_only)
            return false;
        if (mode == mode_memfs_direct) {
            if (size > MEMFS_DIRECT_MAX_BYTES)
                return false;
            finish_direct_write(_handle, offset, buf, size, out_bytes, out_err);
            return true;
        }
        if (mode == mode_rwf_nowait && write_eagain_streak.load(std::memory_order_relaxed) >= 2)
            return false;
        if (io::worker_io::prefer_batched_submission())
            return false;
#ifdef __linux__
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
                out_err = io_error::eof;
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
                        if (size > MEMFS_DIRECT_MAX_BYTES)
                            return false;
                        finish_direct_write(_handle, offset, buf, size, out_bytes, out_err);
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
#else
        (void)offset;
        (void)buf;
        (void)size;
        fast_io_mode.store(mode_async_only, std::memory_order_relaxed);
        return false;
#endif
    }

    uint32_t file_manager::run_blocking_native_read(uint64_t offset, uint8_t* data, uint32_t size, bool require_all) {
        if (!begin_op())
            internal::io_error_to_exception(io_error::canceled);
        uint32_t done = 0;
        io_error err = io_error::none;
        finish_direct_read(_handle, offset, reinterpret_cast<char*>(data), size, require_all, done, err);
        end_op();
        if (err != io_error::none)
            internal::io_error_to_exception(err);
        return done;
    }

    uint32_t file_manager::run_blocking_native_write(uint64_t offset, const uint8_t* data, uint32_t size) {
        if (!begin_op())
            internal::io_error_to_exception(io_error::canceled);
        uint32_t done = 0;
        io_error err = io_error::none;
        finish_direct_write(_handle, offset, reinterpret_cast<const char*>(data), size, done, err);
        end_op();
        if (err != io_error::none)
            internal::io_error_to_exception(err);
        return done;
    }

    file_manager* file_manager::open(const std::filesystem::path& path, open_mode open, on_open_action action, [[maybe_unused]] share_mode share, file_flags flags, pointer_mode pmode, std::string* err_out, io_error* err_code_out) {
        auto set_err = [&](const char* msg, io_error code) -> file_manager* {
            if (err_out)
                *err_out = msg;
            if (err_code_out)
                *err_code_out = code;
            return nullptr;
        };
        int mode = O_CLOEXEC;
#ifdef O_DIRECT
        if (flags.no_buffering)
            mode |= O_DIRECT;
#endif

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
            return set_err("Invalid open mode, expected read, write, read_write or append", io_error::invalid_argument);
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
            return set_err("Invalid open action, expected open, always_new, create_new, open_exists or truncate_exists", io_error::invalid_argument);
        }

#ifdef __linux__
        const int fd = open64(path.c_str(), mode, 0644);
#else
        const int fd = ::open(path.c_str(), mode, 0644);
        if (fd >= 0 && flags.no_buffering) {
    #ifdef F_NOCACHE
            (void)::fcntl(fd, F_NOCACHE, 1);
    #endif
        }
#endif
        if (fd == -1) {
            const int saved = errno;
            const io_error code = fast_task::detail::io_error_from_errno(saved);
            switch (saved) {
            case ENOENT:
                return set_err("FileException, File not found", code);
            case EACCES:
            case EPERM:
                return set_err("FileException, Access denied", code);
            case EEXIST:
                return set_err("FileException, File exists", code);
            case EISDIR:
                return set_err("FileException, File invalid", code);
            case EFBIG:
                return set_err("FileException, File too large", code);
            case E2BIG:
            case EINVAL:
                return set_err("FileException, Invalid parameter", code);
            default:
                return set_err("FileException, Unknown error", code);
            }
        }

        file_manager* ptr = nullptr;
        try {
            ptr = pool_new_small<file_manager>();
            if (flags.delete_on_close) {
                ptr->uflags |= user_flags::delete_on_close;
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
        ptr->pmode = pmode;
        ptr->fast_io_mode.store(flags.no_buffering ? mode_async_only : mode_unknown, std::memory_order_relaxed);
        if (flags.at_end)
            ptr->seek_pos(0, pointer_offset::end);
        ptr->file_pending_state::handle.store(fd, std::memory_order_release);
        return ptr;
    }

    void file_manager::close_and_release() noexcept {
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

    bool file_manager::flush() {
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
                interrupt_unsafe_region ir;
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
            io::post_op(&op, {.op = io::io_op::fsync, .fd = _handle});
        } catch (...) {
            op.awaiting_task = nullptr;
            op.ps = nullptr;
            end_op();
            throw;
        }
        swapCtx();
        return op.result == 0;
    }

    std::string file_manager::get_path() const {
        struct stat st;
        if (fstat(_handle, &st) == 0) {
            if (st.st_nlink == 0)
                return "";
        }
        char path[PATH_MAX]{};
#if defined(PLATFORM_LINUX)
        ssize_t len = readlink(("/proc/self/fd/" + std::to_string(_handle)).c_str(), path, PATH_MAX);
        if (len == -1)
            return "";
        return std::string(path, len);
#elif defined(PLATFORM_APPLE) && defined(F_GETPATH)
        if (::fcntl(_handle, F_GETPATH, path) == -1)
            return "";
        return std::string(path);
#elif defined(PLATFORM_FREEBSD) && defined(F_KINFO)
        (void)path;
        struct kinfo_file kf{};
        kf.kf_structsize = sizeof(kf);
        if (::fcntl(_handle, F_KINFO, &kf) == -1 || kf.kf_path[0] == '\0')
            return "";
        return std::string(kf.kf_path);
#else
        (void)path;
        return "";
#endif
    }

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

    namespace detail {
        struct file_handle_access {
            static bool pin_for_sendfile(const file_handle& fh, void*& out_state, int8_t& out_shard, int& out_fd) noexcept {
                out_state = nullptr;
                out_shard = -1;
                out_fd = -1;
                if (!fh.handle)
                    return false;
                file_pending_state* ps = fh.handle;
                const int8_t shard = ps->add_ref();
                if (shard == -2)
                    return false;
                if (!ps->begin_op()) {
                    ps->release_ref(shard);
                    return false;
                }
                const int fd = ps->handle.load(std::memory_order_acquire);
                if (fd < 0) {
                    ps->end_op();
                    ps->release_ref(shard);
                    return false;
                }
                out_state = ps;
                out_shard = shard;
                out_fd = fd;
                return true;
            }

            static void unpin_for_sendfile(void* state, int8_t shard) noexcept {
                if (!state)
                    return;
                auto* ps = static_cast<file_pending_state*>(state);
                ps->end_op();
                ps->release_ref(shard);
            }
        };
    }

    namespace internal {
        bool file_pin_for_sendfile(const file_handle& fh, void*& out_state, int8_t& out_shard, int& out_fd) noexcept {
            return detail::file_handle_access::pin_for_sendfile(fh, out_state, out_shard, out_fd);
        }

        void file_unpin_for_sendfile(void* state, int8_t shard) noexcept {
            detail::file_handle_access::unpin_for_sendfile(state, shard);
        }
    }
}

#endif /* !_WIN32 */
