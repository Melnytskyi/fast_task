// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include "file_linux_state.hpp"

namespace fast_task::file {
    void File_::iocp_callback(io::io_request* overlapped, int32_t res, uint32_t) noexcept {
        auto* file = static_cast<File_*>(overlapped);
        if (res <= 0)
            file->handle_error(-res);
        else
            file->handle_progress(static_cast<uint32_t>(res));
    }

    File_::File_(file_pending_state* ps, int fd, const char* buf, uint32_t size, uint64_t off, bool read_op, bool req_full, bool own_buf)
        : io::io_request(&iocp_callback),
          pending_state(ps),
          buffer(const_cast<char*>(buf)),
          offset(off),
          buffer_size(size),
          handle(fd),
          is_read(read_op),
          required_full(req_full),
          owning_buf(own_buf) {
        if (pending_state)
            ref_shard_idx = pending_state->add_ref();
        if (owning_buf && is_read && buffer_size > 0) {
            owned_buf.resize(buffer_size);
            buffer = reinterpret_cast<char*>(owned_buf.data());
        }
    }

    File_::~File_() noexcept {
        if (pending_state) {
            pending_state->release_ref(ref_shard_idx);
            pending_state = nullptr;
        }
    }

    void File_::finish(io_errors err, bool had_in_flight_ref) noexcept {
        error = err;
        file_pending_state* ps = pending_state;
        on_done_fn done_cb = on_done;
        void* done_ctx = on_done_ctx;
        on_done = nullptr;
        on_done_ctx = nullptr;
        fullifed.store(true, std::memory_order_release);
        mark_completed();
        if (had_in_flight_ref && ps)
            ps->end_op();
        awaiters.bump();
        if (done_cb)
            done_cb(this, done_ctx);
        if (had_in_flight_ref)
            release_ref();
    }

    void File_::resubmit() noexcept {
        if (is_cancel_requested()) {
            finish(io_errors::operation_canceled, true);
            return;
        }
        const uint64_t new_offset = (offset == UINT64_MAX) ? UINT64_MAX : (offset + fullifed_bytes);
        try {
            if (is_read)
                io::post_read_resubmit(this, handle, buffer + fullifed_bytes, buffer_size - fullifed_bytes, new_offset);
            else
                io::post_write_resubmit(this, handle, buffer + fullifed_bytes, buffer_size - fullifed_bytes, new_offset);
        } catch (...) {
            finish(io_errors::unknown_error, true);
        }
    }

    void File_::handle_progress(uint32_t len) noexcept {
        fullifed_bytes += len;
        if (buffer_size > fullifed_bytes)
            resubmit();
        else
            finish(io_errors::no_error, true);
    }

    void File_::handle_error(int err) noexcept {
        if (err == 0) {
            if (is_read && !required_full)
                finish(io_errors::no_error, true);
            else
                finish(io_errors::eof, true);
            return;
        }
        if (is_retryable_errno(err)) {
            resubmit();
            return;
        }
        finish(errno_to_io_error(err), true);
    }

    File_* File_::command_read_owned(file_pending_state* ps, int fd, uint32_t size, uint64_t off, bool req_full) {
        return make_pooled(ps, fd, nullptr, size, off, true, req_full, true);
    }

    File_* File_::command_read_borrowed(file_pending_state* ps, int fd, uint8_t* buf, uint32_t size, uint64_t off, bool req_full) {
        return make_pooled(ps, fd, reinterpret_cast<const char*>(buf), size, off, true, req_full, false);
    }

    File_* File_::command_write_borrowed(file_pending_state* ps, int fd, const uint8_t* buf, uint32_t size, uint64_t off) {
        return make_pooled(ps, fd, reinterpret_cast<const char*>(buf), size, off, false, true, false);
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

    void File_::flush_and_poll_if_pending() const noexcept {
        if (fullifed.load(std::memory_order_acquire))
            return;
        if (io::has_tl_io_batch()) {
            io::flush_tl_io_batch();
            if (!fullifed.load(std::memory_order_acquire) && glob.driver.try_claim()) {
                driver_context::lock_guard dguard(glob.driver, std::adopt_lock);
                interrupt_unsafe_region ir;
                io::io_reactor::poll_all(0);
            }
            return;
        }
        auto* loc = get_loc();
        if (io::worker_io::has_local_active_io(loc))
            (void)io::worker_io::reap_local_io(loc);
    }

    void File_::set_partial_progress(uint32_t done) noexcept {
        fullifed_bytes = done;
    }

    void File_::start(bool allow_batch, bool already_begun) {
        if (buffer_size == 0 || fullifed_bytes >= buffer_size) {
            if (already_begun && pending_state)
                pending_state->end_op();
            finish(io_errors::no_error, false);
            return;
        }
        if (!already_begun && pending_state && !pending_state->begin_op()) {
            finish(io_errors::operation_canceled, false);
            return;
        }
        if (pending_state &&
            pending_state->fast_io_mode.load(std::memory_order_relaxed) == file_pending_state::mode_memfs_direct) {
            io_errors err = io_errors::no_error;
            if (is_read)
                pending_state->finish_direct_read(handle, offset, buffer, buffer_size, required_full, fullifed_bytes, err);
            else
                pending_state->finish_direct_write(handle, offset, buffer, buffer_size, fullifed_bytes, err);
            pending_state->end_op();
            finish(err, false);
            return;
        }
        // Caller has not published this File_* yet, so refs is strictly 1 here (F-2).
        refs.store(2, std::memory_order_relaxed); // +1 in-flight reference held until finish()
        try {
            const uint64_t next_off = (offset == UINT64_MAX) ? UINT64_MAX : (offset + fullifed_bytes);
            char* next_buf = buffer + fullifed_bytes;
            const uint32_t rem = buffer_size - fullifed_bytes;
            auto* loc = get_loc();
            const bool on_worker = loc && loc->is_task_thread;
            if (allow_batch && on_worker) {
                if (is_read)
                    io::post_read_batched(this, handle, next_buf, rem, next_off);
                else
                    io::post_write_batched(this, handle, next_buf, rem, next_off);
            } else {
                if (is_read)
                    io::post_read(this, handle, next_buf, rem, next_off);
                else
                    io::post_write(this, handle, next_buf, rem, next_off);
            }
        } catch (...) {
            if (pending_state)
                pending_state->end_op();
            release_ref();
            throw;
        }
    }

    void File_::cancel() noexcept {
        if (!fullifed.load(std::memory_order_acquire)) {
            request_cancel();
            flush_and_poll_if_pending();
        }
    }

    bool File_::is_done() const noexcept {
        if (fullifed.load(std::memory_order_acquire))
            return true;
        if (io::has_tl_io_batch()) {
            io::flush_tl_io_batch();
            return fullifed.load(std::memory_order_acquire);
        }
        auto* loc = get_loc();
        if (io::worker_io::has_local_active_io(loc)) {
            (void)io::worker_io::reap_local_io(loc);
            return fullifed.load(std::memory_order_acquire);
        }
        return false;
    }

    io_errors File_::get_error_raw() const noexcept {
        return error;
    }

    uint32_t File_::bytes_transferred() const noexcept {
        return fullifed_bytes;
    }

    std::vector<uint8_t> File_::take_buffer() {
        owned_buf.resize(fullifed_bytes);
        return std::move(owned_buf);
    }

    std::vector<uint8_t> File_::copy_buffer() const {
        return std::vector<uint8_t>(owned_buf.data(), owned_buf.data() + fullifed_bytes);
    }

    void File_::await() noexcept {
        flush_and_poll_if_pending();
        awaiters.wait([this] { return fullifed.load(std::memory_order_acquire); });
    }

    bool File_::enter_wait(const task& t, enter_state& state) noexcept {
        flush_and_poll_if_pending();
        return awaiters.enter_wait(t, state, [this] { return fullifed.load(std::memory_order_acquire); });
    }

    bool File_::enter_wait_until(const task& t, enter_state& state, fast_task::time_point tp) noexcept {
        flush_and_poll_if_pending();
        return awaiters.enter_wait_until(t, state, tp, [this] { return fullifed.load(std::memory_order_acquire); });
    }

    bool File_::enter_cancel(const task& t, enter_state& state) noexcept {
        cancel();
        return enter_wait(t, state);
    }

    namespace internal {
        void file_op_add_ref(File_* f) noexcept {
            f->add_ref();
        }

        void file_op_release_ref(File_* f) noexcept {
            f->release_ref();
        }

        void file_op_cancel(File_* f) noexcept {
            f->cancel();
        }

        bool file_op_is_done(const File_* f) noexcept {
            return f->is_done();
        }

        io_errors file_op_get_error_raw(const File_* f) noexcept {
            return f->get_error_raw();
        }

        uint32_t file_op_bytes_transferred(const File_* f) noexcept {
            return f->bytes_transferred();
        }

        std::vector<uint8_t> file_op_take_buffer(File_* f) {
            return f->take_buffer();
        }

        std::vector<uint8_t> file_op_copy_buffer(const File_* f) {
            return f->copy_buffer();
        }

        bool file_op_enter_wait(File_* f, const task& t, enter_state& state) noexcept {
            return f->enter_wait(t, state);
        }

        bool file_op_enter_wait_until(File_* f, const task& t, enter_state& state, fast_task::time_point tp) noexcept {
            return f->enter_wait_until(t, state, tp);
        }

        bool file_op_enter_cancel(File_* f, const task& t, enter_state& state) noexcept {
            return f->enter_cancel(t, state);
        }

        void file_op_set_on_done(File_* f, file_done_fn cb, void* ctx) noexcept {
            f->set_on_done(cb, ctx);
        }

        void* file_op_take_on_done_ctx(File_* f) noexcept {
            return f->take_on_done_ctx();
        }

        void file_op_start(File_* f, bool allow_batch, bool already_begun) {
            f->start(allow_batch, already_begun);
        }
    }
}

#endif /* !_WIN32 */
