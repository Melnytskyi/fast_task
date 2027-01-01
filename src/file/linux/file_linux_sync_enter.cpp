// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include "file_linux_state.hpp"
#include <tasks/io/linux/linux_io_cancel.hpp>

namespace fast_task::file {
    namespace {
        void cancel_file_op_linux(void* raw) noexcept {
            io::detail::cancel_linux_io_request(raw);
        }
    }
    void file_enter_state::cb(io::io_request* overlapped, int32_t res, uint32_t) noexcept {
        interrupt_unsafe_region ir;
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

    file_enter_state::file_enter_state(file_pending_state* ps, int fd, char* buf, uint32_t size, uint64_t off, bool read_op, bool req_full, uint32_t* out_b, bool adv_cursor) noexcept
        : io::io_request(&cb),
          pending_state(ps),
          out_bytes(out_b),
          buffer(buf),
          offset(off),
          buffer_size(size),
          handle(fd),
          is_read(read_op),
          required_full(req_full),
          advance_cursor(adv_cursor) {}

    file_enter_state::~file_enter_state() noexcept {
        if (is_in_flight()) {
            cancelled_by_dtor.store(true, std::memory_order_release);
            io::detail::cancel_and_drain_linux(this);
        }
        (void)io_deadline_node::disarm(awaiter_deadline);
    }

    void file_enter_state::finish(io_errors err) noexcept {
        if (awaiter_deadline)
            awaiter_timed_out = io_deadline_node::disarm(awaiter_deadline);
        error = err;
        if (out_bytes)
            *out_bytes = fullifed_bytes;
        file_pending_state* ps = pending_state;
        pending_state = nullptr;
        if (advance_cursor && ps && fullifed_bytes > 0) {
            if (is_read)
                ps->advance_read(fullifed_bytes);
            else
                ps->advance_write(fullifed_bytes);
        }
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
            io::post_op(this, {
                .op = is_read ? io::io_op::read : io::io_op::write,
                .mode = io::post_mode::resubmit,
                .fd = handle,
                .buf = buffer + fullifed_bytes,
                .len = buffer_size - fullifed_bytes,
                .offset = new_offset,
            });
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

    bool file_enter_state::start_after_begin(const task& t, uint32_t initial_bytes, bool already_begun, fast_task::time_point dl) {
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
        if (dl != fast_task::time_point::max()) {
            awaiter_deadline = io_deadline_node::arm_at(dl, this, &cancel_file_op_linux);
            if (awaiter_deadline == io_deadline_node::already_expired_sentinel()) {
                awaiter_deadline = nullptr;
                awaiter_timed_out = true;
                error = io_errors::operation_canceled;
                if (out_bytes)
                    *out_bytes = fullifed_bytes;
                if (has_pending_op && pending_state) {
                    has_pending_op = false;
                    pending_state->end_op();
                }
                return true;
            }
        }
        awaiting_task = t;
        try {
            const uint64_t next_off = (offset == UINT64_MAX) ? UINT64_MAX : (offset + fullifed_bytes);
            io::post_op(this, {
                .op = is_read ? io::io_op::read : io::io_op::write,
                .fd = handle,
                .buf = buffer + fullifed_bytes,
                .len = buffer_size - fullifed_bytes,
                .offset = next_off,
            });
        } catch (...) {
            (void)io_deadline_node::disarm(awaiter_deadline);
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
    }

    void store_sync_file_enter_result(opaque_file_state& state, io_errors err, uint32_t bytes) noexcept {
        state.release();
        new (state.data) file_enter_header{err, bytes};
        state.destruct = &internal::sync_file_state_noop_dtor;
    }

    static_assert(sizeof(file_enter_state) <= sizeof(opaque_file_state::data), "file_enter_state exceeds opaque_file_state");
    static_assert(alignof(file_enter_state) <= alignof(opaque_file_state), "file_enter_state alignment exceeds opaque_file_state");

    io_errors opaque_file_state::get_error() const noexcept {
        if (!destruct)
            return io_errors::no_error;
        if (destruct == &internal::sync_file_state_noop_dtor)
            return std::launder(reinterpret_cast<const file_enter_header*>(data))->error;
        return std::launder(reinterpret_cast<const file_enter_state*>(data))->error;
    }

    uint32_t opaque_file_state::get_bytes() const noexcept {
        if (!destruct)
            return 0;
        if (destruct == &internal::sync_file_state_noop_dtor)
            return std::launder(reinterpret_cast<const file_enter_header*>(data))->fullifed_bytes;
        return std::launder(reinterpret_cast<const file_enter_state*>(data))->fullifed_bytes;
    }

    namespace detail {
        bool file_state_timed_out(const opaque_file_state& state) noexcept {
            if (!state.destruct || state.destruct == &internal::sync_file_state_noop_dtor)
                return false;
            return std::launder(reinterpret_cast<const file_enter_state*>(state.data))->awaiter_timed_out;
        }
    }
}

#endif /* !_WIN32 */
