// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifdef _WIN32

#include "file_win_state.hpp"

#include <cerrno>
#include <system_error>

namespace fast_task::file {
    void File_::iocp_callback([[maybe_unused]] void*, io::io_request* overlapped, unsigned long dwBytesTransferred) noexcept {
        auto* file = static_cast<File_*>(overlapped);
        if (file->overlapped.Internal)
            file->handle_status(static_cast<NTSTATUS>(file->overlapped.Internal), dwBytesTransferred);
        else
            file->handle_progress(dwBytesTransferred);
    }

    File_::File_(file_pending_state* ps, void* h, const char* buf, uint32_t size, uint64_t off, bool read_op, bool req_full, bool own_buf, bool adv_cursor)
        : io::io_request(&iocp_callback),
          pending_state(ps),
          handle(h),
          buffer(const_cast<char*>(buf)),
          offset(off),
          buffer_size(size),
          is_read(read_op),
          required_full(req_full),
          owning_buf(own_buf),
          advance_cursor(adv_cursor) {
        set_overlapped_offset(overlapped, offset);
        // Allocate owned buffer BEFORE taking pending_state ref so OOM cannot leak ref (C-21).
        // Raw buffer avoids MSVC Debug _Container_proxy allocation in std::vector default-ctor.
        if (owning_buf && is_read && buffer_size > 0) {
            owned_ptr = new uint8_t[buffer_size];
            owned_cap = buffer_size;
            buffer = reinterpret_cast<char*>(owned_ptr);
        }
        if (pending_state)
            pending_state->add_ref();
    }

    File_::~File_() noexcept {
        if (owned_ptr) {
            delete[] owned_ptr;
            owned_ptr = nullptr;
            owned_cap = 0;
        }
        if (pending_state) {
            pending_state->release_ref();
            pending_state = nullptr;
        }
    }

    void File_::finish(io_errors err, bool had_in_flight_ref) noexcept {
        error = err;
        file_pending_state* ps = pending_state;
        if (advance_cursor && ps && fullifed_bytes > 0) {
            if (is_read)
                ps->advance_read(fullifed_bytes);
            else
                ps->advance_write(fullifed_bytes);
        }
        on_done_fn done_cb = on_done;
        void* done_ctx = on_done_ctx;
        on_done = nullptr;
        on_done_ctx = nullptr;
        in_flight.store(false, std::memory_order_release);
        fullifed.store(true, std::memory_order_release);
        if (had_in_flight_ref && ps)
            ps->end_op();
        awaiters.bump();
        if (done_cb)
            done_cb(this, done_ctx);
        if (had_in_flight_ref)
            release_ref();
    }

    void File_::resubmit() noexcept {
        const bool skip_iocp = pending_state && pending_state->skip_iocp_on_success;
        for (;;) {
            if (cancel_requested.load(std::memory_order_acquire) || io::io_reactor::is_stopped()) {
                finish(io_errors::operation_canceled, true);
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
                    finish(required_full ? io_errors::eof : io_errors::no_error, true);
                    return;
                }
                if (fullifed_bytes >= buffer_size) {
                    finish(io_errors::no_error, true);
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

    void File_::handle_progress(uint32_t len) noexcept {
        if (len == 0 && is_read) {
            finish(required_full ? io_errors::eof : io_errors::no_error, true);
            return;
        }
        fullifed_bytes += len;
        if (buffer_size > fullifed_bytes)
            resubmit();
        else
            finish(io_errors::no_error, true);
    }

    void File_::handle_win_error(DWORD err, uint32_t len) noexcept {
        if (err == ERROR_IO_PENDING)
            return;
        if (err == ERROR_HANDLE_EOF) {
            if (is_read && !required_full) {
                finish(io_errors::no_error, true);
            } else {
                fullifed_bytes += len;
                finish(io_errors::eof, true);
            }
            return;
        }
        finish(win_error_to_io_error(err), true);
    }

    void File_::handle_status(NTSTATUS st, uint32_t len) noexcept {
        if (st == STATUS_PENDING)
            return;
        if (st == static_cast<NTSTATUS>(0xC0000011L)) { // STATUS_END_OF_FILE
            if (is_read && !required_full) {
                finish(io_errors::no_error, true);
            } else {
                fullifed_bytes += len;
                finish(io_errors::eof, true);
            }
            return;
        }
        finish(ntstatus_to_io_error(st), true);
    }

    File_* File_::command_read_owned(file_pending_state* ps, void* h, uint32_t size, uint64_t off, bool req_full, bool adv_cursor) {
        return make_pooled(ps, h, nullptr, size, off, true, req_full, true, adv_cursor);
    }

    File_* File_::command_read_borrowed(file_pending_state* ps, void* h, uint8_t* buf, uint32_t size, uint64_t off, bool req_full, bool adv_cursor) {
        return make_pooled(ps, h, reinterpret_cast<const char*>(buf), size, off, true, req_full, false, adv_cursor);
    }

    File_* File_::command_write_borrowed(file_pending_state* ps, void* h, const uint8_t* buf, uint32_t size, uint64_t off, bool adv_cursor) {
        return make_pooled(ps, h, reinterpret_cast<const char*>(buf), size, off, false, true, false, adv_cursor);
    }

    void File_::add_ref() noexcept {
        refs.fetch_add(1, std::memory_order_relaxed);
    }

    void File_::release_ref() noexcept {
        if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1)
            pool_delete_medium(this);
    }

    void File_::set_on_done(on_done_fn cb, void* ctx) noexcept {
        on_done = cb;
        on_done_ctx = ctx;
    }

    void* File_::take_on_done_ctx() noexcept {
        on_done = nullptr;
        void* ctx = on_done_ctx;
        on_done_ctx = nullptr;
        return ctx;
    }

    void File_::start(bool already_begun) {
        if (buffer_size == 0) {
            if (already_begun && pending_state)
                pending_state->end_op();
            finish(io_errors::no_error, false);
            return;
        }
        if (io::io_reactor::is_disabled()) {
            if (already_begun && pending_state)
                pending_state->end_op();
            throw std::system_error(ENOSYS, std::generic_category(), "IO backend is disabled");
        }
        if (!already_begun && pending_state && !pending_state->begin_op()) {
            finish(io_errors::operation_canceled, false);
            return;
        }
        if (pending_state && !io::ensure_handle_registered(handle, pending_state, pending_state->iocp_epoch)) {
            pending_state->end_op();
            finish(io_errors::operation_canceled, false);
            return;
        }
        add_ref(); // in-flight reference held until finish()
        in_flight.store(true, std::memory_order_release);
        const bool skip_iocp = pending_state && pending_state->skip_iocp_on_success;
        io::on_win_op_started();
        BOOL ok = is_read
                      ? ReadFile(handle, buffer, buffer_size, nullptr, &overlapped)
                      : WriteFile(handle, buffer, buffer_size, nullptr, &overlapped);
        if (ok) {
            if (!skip_iocp)
                return;
            io::on_win_op_finished();
            const uint32_t transferred = static_cast<uint32_t>(overlapped.InternalHigh);
            fullifed_bytes += transferred;
            if (transferred == 0 && is_read) {
                finish(required_full ? io_errors::eof : io_errors::no_error, true);
                return;
            }
            if (fullifed_bytes >= buffer_size) {
                finish(io_errors::no_error, true);
                return;
            }
            resubmit();
            return;
        }
        const DWORD err = GetLastError();
        if (err != ERROR_IO_PENDING) {
            io::on_win_op_finished();
            if (is_read && err == ERROR_HANDLE_EOF && !required_full) {
                finish(io_errors::no_error, true);
                return;
            }
            in_flight.store(false, std::memory_order_release);
            if (pending_state)
                pending_state->end_op();
            release_ref();
            internal::io_error_to_exception(win_error_to_io_error(err));
        }
    }

    void File_::cancel() noexcept {
        cancel_requested.store(true, std::memory_order_release);
        if (!fullifed.load(std::memory_order_acquire) && in_flight.load(std::memory_order_acquire) && handle)
            (void)::CancelIoEx(handle, &overlapped);
    }

    void File_::cancel_and_drain() noexcept {
        if (fullifed.load(std::memory_order_acquire))
            return;
        cancel();
        add_ref();
        io::detail::cancel_and_drain_win(handle, &overlapped, in_flight);
        while (!fullifed.load(std::memory_order_acquire))
            std::this_thread::yield();
        release_ref();
    }

    bool File_::is_done() const noexcept {
        return fullifed.load(std::memory_order_acquire);
    }

    io_errors File_::get_error_raw() const noexcept {
        return error;
    }

    uint32_t File_::bytes_transferred() const noexcept {
        return fullifed_bytes;
    }

    std::vector<uint8_t> File_::take_buffer() {
        if (!owned_ptr || fullifed_bytes == 0)
            return {};
        return std::vector<uint8_t>(owned_ptr, owned_ptr + fullifed_bytes);
    }

    std::vector<uint8_t> File_::copy_buffer() const {
        if (!owned_ptr || fullifed_bytes == 0)
            return {};
        return std::vector<uint8_t>(owned_ptr, owned_ptr + fullifed_bytes);
    }

    void File_::await() noexcept {
        awaiters.wait([this] { return fullifed.load(std::memory_order_acquire); });
    }

    bool File_::enter_wait(const task& t, enter_state& state) noexcept {
        return awaiters.enter_wait(t, state, [this] { return fullifed.load(std::memory_order_acquire); });
    }

    bool File_::enter_wait_until(const task& t, enter_state& state, enter_state& timer_state, fast_task::time_point tp) noexcept {
        return awaiters.enter_wait_until(t, state, timer_state, tp, [this] { return fullifed.load(std::memory_order_acquire); });
    }

    bool File_::enter_cancel(const task& t, enter_state& state) noexcept {
        cancel();
        return enter_wait(t, state);
    }
}

#endif /* _WIN32 */
