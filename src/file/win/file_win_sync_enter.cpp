// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifdef _WIN32

#include "file_win_state.hpp"

namespace fast_task::file {
    namespace {
        void cancel_file_op_win(void* raw) noexcept {
            auto* st = static_cast<file_enter_state*>(raw);
            if (st && st->in_flight.load(std::memory_order_acquire) && st->handle != nullptr && st->handle != INVALID_HANDLE_VALUE)
                (void)::CancelIoEx(st->handle, &st->overlapped);
        }
    }
    void file_enter_state::cb([[maybe_unused]] void*, io::io_request* overlapped, unsigned long dwBytesTransferred) noexcept {
        auto* self = static_cast<file_enter_state*>(overlapped);
        if (self->cancelled_by_dtor.load(std::memory_order_acquire)) {
            file_pending_state* ps = self->pending_state;
            self->pending_state = nullptr;
            self->has_pending_op = false;
            self->awaiting_task = nullptr;
            self->waiter = nullptr;
            if (ps)
                ps->end_op();
            self->in_flight.store(false, std::memory_order_release);
            return;
        }
        if (self->overlapped.Internal)
            self->handle_status(static_cast<NTSTATUS>(self->overlapped.Internal), dwBytesTransferred);
        else
            self->handle_progress(dwBytesTransferred);
    }

    file_enter_state::file_enter_state(file_pending_state* ps, void* h, char* buf, uint32_t size, uint64_t off, bool read_op, bool req_full, uint32_t* out_b, bool adv_cursor, io::detail::win_native_waiter* w) noexcept
        : io::io_request(&cb),
          waiter(w),
          pending_state(ps),
          handle(h),
          out_bytes(out_b),
          buffer(buf),
          offset(off),
          buffer_size(size),
          is_read(read_op),
          required_full(req_full),
          advance_cursor(adv_cursor) {
        set_overlapped_offset(overlapped, offset);
    }

    file_enter_state::~file_enter_state() noexcept {
        if (in_flight.load(std::memory_order_acquire)) {
            cancelled_by_dtor.store(true, std::memory_order_release);
            io::detail::cancel_and_drain_win(handle, &overlapped, in_flight);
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
        io::detail::win_native_waiter* w = waiter;
        waiter = nullptr;
        if (dec && ps)
            ps->end_op();
        in_flight.store(false, std::memory_order_release);
        if (to_wake) {
            try {
                transfer_task(std::move(to_wake));
            } catch (...) {
            }
        } else if (w) {
            w->notify();
        }
    }

    void file_enter_state::resubmit() noexcept {
        const bool skip_iocp = pending_state && pending_state->skip_iocp_on_success;
        for (;;) {
            if (io::io_reactor::is_stopped()) {
                finish(io_errors::operation_canceled);
                return;
            }
            const uint64_t new_offset = (offset == UINT64_MAX) ? UINT64_MAX : (offset + fullifed_bytes);
            set_overlapped_offset(overlapped, new_offset);
            io::on_win_op_started();
            BOOL ok = is_read
                          ? ReadFile(handle, buffer + fullifed_bytes, buffer_size - fullifed_bytes, nullptr, &overlapped)
                          : WriteFile(handle, buffer + fullifed_bytes, buffer_size - fullifed_bytes, nullptr, &overlapped);
            if (ok) {
                if (!skip_iocp)
                    return;
                io::on_win_op_finished();
                const uint32_t transferred = static_cast<uint32_t>(overlapped.InternalHigh);
                fullifed_bytes += transferred;
                if (transferred == 0 && is_read) {
                    finish(required_full ? io_errors::eof : io_errors::no_error);
                    return;
                }
                if (fullifed_bytes >= buffer_size) {
                    finish(io_errors::no_error);
                    return;
                }
                continue;
            }
            const DWORD err = GetLastError();
            if (err != ERROR_IO_PENDING) {
                io::on_win_op_finished();
                handle_win_error(err, 0);
            }
            return;
        }
    }

    void file_enter_state::handle_progress(uint32_t len) noexcept {
        if (len == 0 && is_read) {
            finish(required_full ? io_errors::eof : io_errors::no_error);
            return;
        }
        fullifed_bytes += len;
        if (buffer_size > fullifed_bytes)
            resubmit();
        else
            finish(io_errors::no_error);
    }

    void file_enter_state::handle_win_error(DWORD err, uint32_t len) noexcept {
        if (err == ERROR_IO_PENDING)
            return;
        if (err == ERROR_HANDLE_EOF) {
            if (is_read && !required_full) {
                finish(io_errors::no_error);
            } else {
                fullifed_bytes += len;
                finish(io_errors::eof);
            }
            return;
        }
        finish(win_error_to_io_error(err));
    }

    void file_enter_state::handle_status(NTSTATUS st, uint32_t len) noexcept {
        if (st == STATUS_PENDING)
            return;
        if (st == static_cast<NTSTATUS>(0xC0000011L)) { // STATUS_END_OF_FILE
            if (is_read && !required_full) {
                finish(io_errors::no_error);
            } else {
                fullifed_bytes += len;
                finish(io_errors::eof);
            }
            return;
        }
        finish(ntstatus_to_io_error(st));
    }

    bool file_enter_state::start(const task& t) {
        if (buffer_size == 0) {
            clear_next_io_deadline();
            error = io_errors::no_error;
            if (out_bytes)
                *out_bytes = 0;
            return true;
        }
        if (pending_state && !pending_state->begin_op()) {
            clear_next_io_deadline();
            error = io_errors::operation_canceled;
            if (out_bytes)
                *out_bytes = 0;
            return true;
        }
        if (pending_state && !io::ensure_handle_registered(handle, pending_state, pending_state->iocp_epoch)) {
            clear_next_io_deadline();
            pending_state->end_op();
            error = io_errors::operation_canceled;
            if (out_bytes)
                *out_bytes = 0;
            return true;
        }
        const bool skip_iocp = pending_state && pending_state->skip_iocp_on_success;
        has_pending_op = (pending_state != nullptr);
        awaiting_task = t;
        in_flight.store(true, std::memory_order_release);
        const auto dl = consume_next_io_deadline();
        if (dl != fast_task::time_point::max()) {
            awaiter_deadline = io_deadline_node::arm_at(dl, this, &cancel_file_op_win);
            if (awaiter_deadline == io_deadline_node::already_expired_sentinel()) {
                awaiter_deadline = nullptr;
                awaiter_timed_out = true;
                error = io_errors::operation_canceled;
                in_flight.store(false, std::memory_order_release);
                awaiting_task = nullptr;
                if (has_pending_op && pending_state) {
                    has_pending_op = false;
                    pending_state->end_op();
                }
                if (out_bytes)
                    *out_bytes = 0;
                return true;
            }
        }
        for (;;) {
            const uint64_t new_offset = (offset == UINT64_MAX) ? UINT64_MAX : (offset + fullifed_bytes);
            set_overlapped_offset(overlapped, new_offset);
            io::on_win_op_started();
            BOOL ok = is_read
                          ? ReadFile(handle, buffer + fullifed_bytes, buffer_size - fullifed_bytes, nullptr, &overlapped)
                          : WriteFile(handle, buffer + fullifed_bytes, buffer_size - fullifed_bytes, nullptr, &overlapped);
            if (ok) {
                if (!skip_iocp)
                    return false;
                io::on_win_op_finished();
                const uint32_t transferred = static_cast<uint32_t>(overlapped.InternalHigh);
                fullifed_bytes += transferred;
                if (transferred == 0 && is_read) {
                    error = required_full ? io_errors::eof : io_errors::no_error;
                    break;
                }
                if (fullifed_bytes >= buffer_size) {
                    error = io_errors::no_error;
                    break;
                }
                if (io::io_reactor::is_stopped()) {
                    error = io_errors::operation_canceled;
                    break;
                }
                continue;
            }
            const DWORD err = GetLastError();
            if (err != ERROR_IO_PENDING) {
                io::on_win_op_finished();
                if (is_read && err == ERROR_HANDLE_EOF && !required_full)
                    error = io_errors::no_error;
                else
                    error = win_error_to_io_error(err);
                break;
            }
            return false;
        }
        in_flight.store(false, std::memory_order_release);
        if (awaiter_deadline)
            awaiter_timed_out = io_deadline_node::disarm(awaiter_deadline);
        awaiting_task = nullptr;
        if (advance_cursor && pending_state && fullifed_bytes > 0) {
            if (is_read)
                pending_state->advance_read(fullifed_bytes);
            else
                pending_state->advance_write(fullifed_bytes);
        }
        if (has_pending_op && pending_state) {
            has_pending_op = false;
            pending_state->end_op();
        }
        if (out_bytes)
            *out_bytes = fullifed_bytes;
        return true;
    }

    static_assert(sizeof(file_enter_state) <= sizeof(opaque_file_state::data), "file_enter_state exceeds opaque_file_state");
    static_assert(alignof(file_enter_state) <= alignof(opaque_file_state), "file_enter_state alignment exceeds opaque_file_state");

    io_errors opaque_file_state::get_error() const noexcept {
        if (state_kind == 0)
            return io_errors::no_error;
        return std::launder(reinterpret_cast<const file_enter_state*>(data))->error;
    }

    uint32_t opaque_file_state::get_bytes() const noexcept {
        if (state_kind == 0)
            return 0;
        return std::launder(reinterpret_cast<const file_enter_state*>(data))->fullifed_bytes;
    }

    namespace detail {
        bool file_state_timed_out(const opaque_file_state& state) noexcept {
            if (state.state_kind != 1)
                return false;
            return std::launder(reinterpret_cast<const file_enter_state*>(state.data))->awaiter_timed_out;
        }
    }
}

#endif /* _WIN32 */
