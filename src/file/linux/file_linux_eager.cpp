// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include "file_linux_state.hpp"

namespace fast_task::file {
    void File_::iocp_callback(io::io_request* overlapped, int32_t res, uint32_t) noexcept {
        interrupt_unsafe_region ir;
        auto* file = static_cast<File_*>(overlapped);
        if (res <= 0)
            file->handle_error(-res);
        else
            file->handle_progress(static_cast<uint32_t>(res));
    }

    File_::File_(file_pending_state* ps, int fd, const char* buf, uint32_t size, uint64_t off, bool read_op, bool req_full, bool own_buf, bool adv_cursor)
        : io::io_request(&iocp_callback),
          pending_state(ps),
          buffer(const_cast<char*>(buf)),
          offset(off),
          buffer_size(size),
          handle(fd),
          is_read(read_op),
          required_full(req_full),
          owning_buf(own_buf),
          advance_cursor(adv_cursor) {
        // Resize owned buffer BEFORE taking pending_state ref so OOM cannot leak ref (C-21).
        if (owning_buf && is_read && buffer_size > 0) {
            owned_buf.resize(buffer_size);
            buffer = reinterpret_cast<char*>(owned_buf.data());
        }
        if (pending_state)
            ref_shard_idx = pending_state->add_ref();
    }

    File_::~File_() noexcept {
        if (has_pending_op && pending_state) {
            has_pending_op = false;
            pending_state->end_op();
        }
        if (pending_state) {
            if (ref_shard_idx != -2)
                pending_state->release_ref(ref_shard_idx);
            pending_state = nullptr;
        }
    }

    void File_::finish(io_errors err, bool had_in_flight_ref) noexcept {
        error = err;
        file_pending_state* ps = pending_state;
        const bool dec_op = has_pending_op;
        has_pending_op = false;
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
        fullifed.store(true, std::memory_order_release);
        mark_completed();
        if (dec_op && ps)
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
            io::post_op(this, {
                .op = is_read ? io::io_op::read : io::io_op::write,
                .mode = io::post_mode::resubmit,
                .fd = handle,
                .buf = buffer + fullifed_bytes,
                .len = buffer_size - fullifed_bytes,
                .offset = new_offset,
            });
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

    File_* File_::command_read_owned(file_pending_state* ps, int fd, uint32_t size, uint64_t off, bool req_full, bool adv_cursor) {
        return make_pooled(ps, fd, nullptr, size, off, true, req_full, true, adv_cursor);
    }

    File_* File_::command_read_borrowed(file_pending_state* ps, int fd, uint8_t* buf, uint32_t size, uint64_t off, bool req_full, bool adv_cursor) {
        return make_pooled(ps, fd, reinterpret_cast<const char*>(buf), size, off, true, req_full, false, adv_cursor);
    }

    File_* File_::command_write_borrowed(file_pending_state* ps, int fd, const uint8_t* buf, uint32_t size, uint64_t off, bool adv_cursor) {
        return make_pooled(ps, fd, reinterpret_cast<const char*>(buf), size, off, false, true, false, adv_cursor);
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
        if (already_begun)
            has_pending_op = true;
        if (ref_shard_idx == -2) {
            finish(io_errors::operation_canceled, false);
            return;
        }
        if (buffer_size == 0 || fullifed_bytes >= buffer_size) {
            finish(io_errors::no_error, false);
            return;
        }
        if (!has_pending_op && pending_state) {
            if (!pending_state->begin_op()) {
                finish(io_errors::operation_canceled, false);
                return;
            }
            has_pending_op = true;
        }
        if (pending_state &&
            buffer_size <= MEMFS_DIRECT_MAX_BYTES &&
            pending_state->fast_io_mode.load(std::memory_order_relaxed) == file_pending_state::mode_memfs_direct) {
            io_errors err = io_errors::no_error;
            if (is_read)
                pending_state->finish_direct_read(handle, offset, buffer, buffer_size, required_full, fullifed_bytes, err);
            else
                pending_state->finish_direct_write(handle, offset, buffer, buffer_size, fullifed_bytes, err);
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
            io::post_op(this, {
                .op = is_read ? io::io_op::read : io::io_op::write,
                .mode = (allow_batch && on_worker) ? io::post_mode::batched : io::post_mode::normal,
                .fd = handle,
                .buf = next_buf,
                .len = rem,
                .offset = next_off,
            });
        } catch (...) {
            if (has_pending_op && pending_state) {
                has_pending_op = false;
                pending_state->end_op();
            }
            release_ref();
            throw;
        }
    }

    namespace {
        struct FT_API_LOCAL file_async_cancel_req final : io::io_request {
            static void cb(io::io_request* ov, int32_t, uint32_t) noexcept {
                auto* self = static_cast<file_async_cancel_req*>(ov);
                self->mark_completed();
                pool_delete_small(self);
            }

            file_async_cancel_req() noexcept : io::io_request(&cb) {}
        };
    }

    void File_::cancel() noexcept {
        if (fullifed.load(std::memory_order_acquire))
            return;
        request_cancel();
        flush_and_poll_if_pending();
        if (fullifed.load(std::memory_order_acquire) || !is_in_flight())
            return;
        // Post a real kernel async cancel so blocked ops abort promptly (C-10).
        file_async_cancel_req* creq = nullptr;
        try {
            creq = pool_new_small<file_async_cancel_req>();
            bool posted = false;
#if FT_ENABLE_IO_URING
            if (auto* owner = owner_engine(); io::detail::linux_io_access::is_worker_engine_ptr(owner)) {
                bool submitted_local = false;
                if (io::detail::worker_uring_try_submit_cancel(owner, this, creq, submitted_local))
                    posted = true;
            }
#endif
            if (!posted) {
                if (fullifed.load(std::memory_order_acquire) || !is_in_flight()) {
                    pool_delete_small(creq);
                    return;
                }
                auto* loc = get_loc();
                io::post_cancel_handle(creq, this, loc && loc->is_task_thread);
            }
        } catch (...) {
            if (creq)
                pool_delete_small(creq);
        }
    }

    void File_::cancel_and_drain() noexcept {
        if (fullifed.load(std::memory_order_acquire))
            return;
        request_cancel();
        flush_and_poll_if_pending();
        if (fullifed.load(std::memory_order_acquire))
            return;
        // Keep `this` alive across cancel_and_drain_linux even if finish() drops the in-flight ref.
        add_ref();
        if (is_in_flight())
            io::detail::cancel_and_drain_linux(this);
        while (!fullifed.load(std::memory_order_acquire))
            std::this_thread::yield();
        release_ref();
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

        void file_op_cancel_and_drain(File_* f) noexcept {
            f->cancel_and_drain();
        }

        bool file_op_owns_buffer(const File_* f) noexcept {
            return f->owns_buffer();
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
