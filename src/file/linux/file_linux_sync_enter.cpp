// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include "file_linux_state.hpp"

namespace fast_task::file {
    void sync_file_op::cb(io::io_request* overlapped, int32_t res, uint32_t) noexcept {
        auto* self = static_cast<sync_file_op*>(overlapped);
        if (self->cancelled_by_dtor.load(std::memory_order_acquire)) {
            file_pending_state* ps = self->pending_state;
            self->pending_state = nullptr;
            self->has_pending_op = false;
            if (ps)
                ps->end_op();
            self->mark_completed();
            return;
        }
        if (res <= 0)
            self->handle_error(-res);
        else
            self->handle_progress(static_cast<uint32_t>(res));
    }

    sync_file_op::sync_file_op(file_pending_state* ps, int fd, char* buf, uint32_t size, uint64_t off, bool read_op, bool req_full) noexcept
        : io::io_request(&cb),
          pending_state(ps),
          buffer(buf),
          offset(off),
          buffer_size(size),
          handle(fd),
          is_read(read_op),
          required_full(req_full) {}

    sync_file_op::~sync_file_op() noexcept {
        if (is_in_flight()) {
            cancelled_by_dtor.store(true, std::memory_order_release);
            io::detail::cancel_and_drain_linux(this);
        }
    }

    void sync_file_op::finish(io_errors err) noexcept {
        error = err;
        file_pending_state* ps = pending_state;
        pending_state = nullptr;
        const bool dec = has_pending_op;
        has_pending_op = false;
        task to_wake = std::move(awaiting_task);
        io::detail::native_waiter* w = waiter;
        if (dec && ps)
            ps->end_op();
        mark_completed();
        if (to_wake) {
            try {
                transfer_task(std::move(to_wake));
            } catch (...) {
            }
        } else if (w) {
            w->notify();
        }
    }

    void sync_file_op::resubmit() noexcept {
        if (is_cancel_requested()) {
            finish(io_errors::operation_canceled);
            return;
        }
        const uint64_t new_offset = (offset == UINT64_MAX) ? UINT64_MAX : (offset + fullifed_bytes);
        try {
            if (is_read)
                io::post_read_resubmit(this, handle, buffer + fullifed_bytes, buffer_size - fullifed_bytes, new_offset);
            else
                io::post_write_resubmit(this, handle, buffer + fullifed_bytes, buffer_size - fullifed_bytes, new_offset);
        } catch (...) {
            finish(io_errors::unknown_error);
        }
    }

    void sync_file_op::handle_progress(uint32_t len) noexcept {
        fullifed_bytes += len;
        if (buffer_size > fullifed_bytes)
            resubmit();
        else
            finish(io_errors::no_error);
    }

    void sync_file_op::handle_error(int err) noexcept {
        if (err == 0) {
            if (is_read && !required_full)
                finish(io_errors::no_error);
            else
                finish(io_errors::eof);
            return;
        }
        if (is_retryable_errno(err)) {
            resubmit();
            return;
        }
        finish(errno_to_io_error(err));
    }

    void sync_file_op::set_initial_state(uint32_t done, bool has_op) noexcept {
        fullifed_bytes = done;
        has_pending_op = has_op;
    }

    uint32_t sync_file_op::run_direct_syscall_body() {
        while (fullifed_bytes < buffer_size) {
            const uint64_t cur_off = (offset == UINT64_MAX) ? UINT64_MAX : (offset + fullifed_bytes);
            const uint32_t rem = buffer_size - fullifed_bytes;
            ssize_t n = 0;
            if (is_read) {
                do {
                    n = (cur_off == UINT64_MAX)
                            ? ::read(handle, buffer + fullifed_bytes, rem)
                            : ::pread(handle, buffer + fullifed_bytes, rem, static_cast<off_t>(cur_off));
                } while (n < 0 && errno == EINTR);
            } else if (cur_off == UINT64_MAX) {
                struct iovec iov{buffer + fullifed_bytes, rem};
                do {
                    n = ::pwritev2(handle, &iov, 1, -1, RWF_APPEND);
                } while (n < 0 && errno == EINTR);
                if (n < 0 && (errno == ENOTSUP || errno == EOPNOTSUPP || errno == ENOSYS || errno == EINVAL)) {
                    do {
                        n = ::write(handle, buffer + fullifed_bytes, rem);
                    } while (n < 0 && errno == EINTR);
                }
            } else {
                do {
                    n = ::pwrite(handle, buffer + fullifed_bytes, rem, static_cast<off_t>(cur_off));
                } while (n < 0 && errno == EINTR);
            }
            if (n > 0) {
                fullifed_bytes += static_cast<uint32_t>(n);
            } else if (n == 0) {
                if (is_read && !required_full)
                    error = io_errors::no_error;
                else
                    error = io_errors::eof;
                break;
            } else {
                const int err = errno;
                if (is_retryable_errno(err))
                    continue;
                error = errno_to_io_error(err);
                break;
            }
        }
        if (has_pending_op && pending_state) {
            has_pending_op = false;
            pending_state->end_op();
        }
        if (error != io_errors::no_error && error != io_errors::eof)
            internal::io_error_to_exception(error);
        if (is_read && required_full && error == io_errors::eof)
            internal::io_error_to_exception(error);
        return fullifed_bytes;
    }

    uint32_t sync_file_op::run_async(const task& t) {
        awaiting_task = t;
        try {
            const uint64_t next_off = (offset == UINT64_MAX) ? UINT64_MAX : (offset + fullifed_bytes);
            if (is_read)
                io::post_read(this, handle, buffer + fullifed_bytes, buffer_size - fullifed_bytes, next_off);
            else
                io::post_write(this, handle, buffer + fullifed_bytes, buffer_size - fullifed_bytes, next_off);
        } catch (...) {
            awaiting_task = nullptr;
            if (has_pending_op && pending_state) {
                has_pending_op = false;
                pending_state->end_op();
            }
            throw;
        }
        swapCtx();

        if (error != io_errors::no_error && error != io_errors::eof)
            internal::io_error_to_exception(error);
        if (is_read && required_full && error == io_errors::eof)
            internal::io_error_to_exception(error);
        return fullifed_bytes;
    }

    uint32_t sync_file_op::run() {
        if (buffer_size == 0)
            return 0;
        if (pending_state && !pending_state->begin_op())
            internal::io_error_to_exception(io_errors::operation_canceled);
        has_pending_op = (pending_state != nullptr);

        auto* loc = get_loc();
        const bool can_swap_ctx = loc && loc->is_task_thread && loc->curr_task &&
                                  !get_data(loc->curr_task).get_is_on_scheduler();
        if (!can_swap_ctx)
            return run_direct_syscall_body();
        return run_async(loc->curr_task);
    }

    void file_enter_state::cb(io::io_request* overlapped, int32_t res, uint32_t) noexcept {
        auto* self = static_cast<file_enter_state*>(overlapped);
        if (self->cancelled_by_dtor.load(std::memory_order_acquire)) {
            file_pending_state* ps = self->pending_state;
            self->pending_state = nullptr;
            self->has_pending_op = false;
            self->awaiting_task = nullptr;
            if (ps)
                ps->end_op();
            self->mark_completed();
            return;
        }
        if (res <= 0)
            self->handle_error(-res);
        else
            self->handle_progress(static_cast<uint32_t>(res));
    }

    file_enter_state::file_enter_state(file_pending_state* ps, int fd, char* buf, uint32_t size, uint64_t off, bool read_op, bool req_full, uint32_t* out_b) noexcept
        : io::io_request(&cb),
          pending_state(ps),
          out_bytes(out_b),
          buffer(buf),
          offset(off),
          buffer_size(size),
          handle(fd),
          is_read(read_op),
          required_full(req_full) {}

    file_enter_state::~file_enter_state() noexcept {
        if (is_in_flight()) {
            cancelled_by_dtor.store(true, std::memory_order_release);
            io::detail::cancel_and_drain_linux(this);
        }
    }

    void file_enter_state::finish(io_errors err) noexcept {
        error = err;
        if (out_bytes)
            *out_bytes = fullifed_bytes;
        file_pending_state* ps = pending_state;
        pending_state = nullptr;
        const bool dec = has_pending_op;
        has_pending_op = false;
        task to_wake = std::move(awaiting_task);
        if (dec && ps)
            ps->end_op();
        mark_completed();
        if (to_wake) {
            try {
                transfer_task(std::move(to_wake));
            } catch (...) {
            }
        }
    }

    void file_enter_state::resubmit() noexcept {
        if (is_cancel_requested()) {
            finish(io_errors::operation_canceled);
            return;
        }
        const uint64_t new_offset = (offset == UINT64_MAX) ? UINT64_MAX : (offset + fullifed_bytes);
        try {
            if (is_read)
                io::post_read_resubmit(this, handle, buffer + fullifed_bytes, buffer_size - fullifed_bytes, new_offset);
            else
                io::post_write_resubmit(this, handle, buffer + fullifed_bytes, buffer_size - fullifed_bytes, new_offset);
        } catch (...) {
            finish(io_errors::unknown_error);
        }
    }

    void file_enter_state::handle_progress(uint32_t len) noexcept {
        fullifed_bytes += len;
        if (buffer_size > fullifed_bytes)
            resubmit();
        else
            finish(io_errors::no_error);
    }

    void file_enter_state::handle_error(int err) noexcept {
        if (err == 0) {
            if (is_read && !required_full)
                finish(io_errors::no_error);
            else
                finish(io_errors::eof);
            return;
        }
        if (is_retryable_errno(err)) {
            resubmit();
            return;
        }
        finish(errno_to_io_error(err));
    }

    bool file_enter_state::start_after_begin(const task& t, uint32_t initial_bytes, bool already_begun) {
        if (buffer_size == 0) {
            error = io_errors::no_error;
            if (out_bytes)
                *out_bytes = 0;
            if (already_begun && pending_state)
                pending_state->end_op();
            return true;
        }
        if (!already_begun) {
            if (pending_state && !pending_state->begin_op()) {
                error = io_errors::operation_canceled;
                if (out_bytes)
                    *out_bytes = 0;
                return true;
            }
        }
        has_pending_op = (pending_state != nullptr);
        fullifed_bytes = initial_bytes;
        awaiting_task = t;
        try {
            const uint64_t next_off = (offset == UINT64_MAX) ? UINT64_MAX : (offset + fullifed_bytes);
            if (is_read)
                io::post_read(this, handle, buffer + fullifed_bytes, buffer_size - fullifed_bytes, next_off);
            else
                io::post_write(this, handle, buffer + fullifed_bytes, buffer_size - fullifed_bytes, next_off);
        } catch (...) {
            awaiting_task = nullptr;
            if (has_pending_op && pending_state) {
                has_pending_op = false;
                pending_state->end_op();
            }
            throw;
        }
        return false;
    }

    namespace {
        struct file_enter_header {
            io_errors error = io_errors::no_error;
            uint32_t fullifed_bytes = 0;
        };

        void sync_file_enter_noop(void*) noexcept {}
    }

    void store_sync_file_enter_result(opaque_file_state& state, io_errors err, uint32_t bytes) noexcept {
        state.release();
        auto* hdr = new (state.data) file_enter_header{err, bytes};
        (void)hdr;
        state.destruct = &sync_file_enter_noop;
    }

    static_assert(sizeof(file_enter_state) <= sizeof(opaque_file_state::data), "file_enter_state exceeds opaque_file_state");
    static_assert(alignof(file_enter_state) <= alignof(opaque_file_state), "file_enter_state alignment exceeds opaque_file_state");

    io_errors opaque_file_state::get_error() const noexcept {
        if (!destruct)
            return io_errors::no_error;
        if (destruct == &sync_file_enter_noop)
            return reinterpret_cast<const file_enter_header*>(data)->error;
        return reinterpret_cast<const file_enter_state*>(this)->error;
    }

    uint32_t opaque_file_state::get_bytes() const noexcept {
        if (!destruct)
            return 0;
        if (destruct == &sync_file_enter_noop)
            return reinterpret_cast<const file_enter_header*>(data)->fullifed_bytes;
        return reinterpret_cast<const file_enter_state*>(this)->fullifed_bytes;
    }
}

#endif /* !_WIN32 */
