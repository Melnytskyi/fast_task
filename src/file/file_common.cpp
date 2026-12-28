// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include "file_internal.hpp"
#include "file_manager.hpp"
#include <tasks/core/notify/io_deadline.hpp>

#include <exception>
#include <stdexcept>
#include <utility>

#include <tasks/core/runtime/allocators.hpp>

namespace fast_task::file {
    namespace internal {
        [[noreturn]] void io_error_to_exception(io_errors error) {
            switch (error) {
            case io_errors::eof:
                throw std::runtime_error("FileException EOF");
            case io_errors::no_enough_memory:
                throw std::runtime_error("FileException No enough memory");
            case io_errors::invalid_user_buffer:
                throw std::runtime_error("FileException Invalid user buffer");
            case io_errors::no_enough_quota:
                throw std::runtime_error("FileException No enough quota");
            case io_errors::operation_canceled:
                throw std::runtime_error("FileException Operation canceled");
            case io_errors::unknown_error:
            default:
                throw std::runtime_error("FileException Unknown error");
            }
        }

        template <typename T>
        file_future_slot<T>* file_future_slot<T>::create(future_ptr<T> f) {
            static_assert(sizeof(file_future_slot) <= small_64_allocator::block_size - sizeof(uint16_t),
                          "file_future_slot exceeds small_64_allocator payload");
            void* raw = alloc_pool_64();
            try {
                return ::new (raw) file_future_slot{std::move(f)};
            } catch (...) {
                free_pool_64(raw);
                throw;
            }
        }

        template <typename T>
        void file_future_slot<T>::destroy(file_future_slot* s) noexcept {
            s->~file_future_slot();
            free_pool_64(s);
        }

        void complete_file_future_vec(File_* f, void* ctx) noexcept {
            auto* slot = static_cast<file_future_slot<std::vector<uint8_t>>*>(ctx);
            const auto err = file_op_get_error_raw(f);
            if (err != io_errors::no_error) {
                try {
                    io_error_to_exception(err);
                } catch (...) {
                    fast_task::detail::future_access::resolve_exception(slot->fut, std::current_exception());
                }
            } else {
                try {
                    fast_task::detail::future_access::resolve_value(slot->fut, file_op_take_buffer(f));
                } catch (...) {
                    fast_task::detail::future_access::resolve_exception(slot->fut, std::current_exception());
                }
            }
            file_future_slot<std::vector<uint8_t>>::destroy(slot);
        }

        void complete_file_future_u32(File_* f, void* ctx) noexcept {
            auto* slot = static_cast<file_future_slot<uint32_t>*>(ctx);
            const auto err = file_op_get_error_raw(f);
            if (err != io_errors::no_error) {
                try {
                    io_error_to_exception(err);
                } catch (...) {
                    fast_task::detail::future_access::resolve_exception(slot->fut, std::current_exception());
                }
            } else {
                fast_task::detail::future_access::resolve_value(slot->fut, file_op_bytes_transferred(f));
            }
            file_future_slot<uint32_t>::destroy(slot);
        }

        void complete_file_future_void(File_* f, void* ctx) noexcept {
            auto* slot = static_cast<file_future_slot<void>*>(ctx);
            const auto err = file_op_get_error_raw(f);
            if (err != io_errors::no_error) {
                try {
                    io_error_to_exception(err);
                } catch (...) {
                    fast_task::detail::future_access::resolve_exception(slot->fut, std::current_exception());
                }
            } else {
                fast_task::detail::future_access::resolve_void(slot->fut);
            }
            file_future_slot<void>::destroy(slot);
        }

        template <typename T>
        static future_ptr<T> start_file_future_impl(File_* file, file_done_fn cb, bool already_begun) {
            future_ptr<T> fut;
            file_future_slot<T>* slot = nullptr;
            try {
                fut = fast_task::detail::future_access::make_manual<T>();
                slot = file_future_slot<T>::create(fut);
            } catch (...) {
                file_op_release_ref(file);
                throw;
            }
            file_op_set_on_done(file, cb, slot);
            try {
                file_op_start(file, /*allow_batch=*/false, already_begun);
            } catch (...) {
                if (auto* pending_slot = static_cast<file_future_slot<T>*>(file_op_take_on_done_ctx(file)))
                    file_future_slot<T>::destroy(pending_slot);
                file_op_release_ref(file);
                throw;
            }
            file_op_release_ref(file);
            return fut;
        }

        future_ptr<std::vector<uint8_t>> start_file_future_vec(File_* file, bool already_begun) {
            return start_file_future_impl<std::vector<uint8_t>>(file, &complete_file_future_vec, already_begun);
        }

        future_ptr<uint32_t> start_file_future_u32(File_* file, bool already_begun) {
            return start_file_future_impl<uint32_t>(file, &complete_file_future_u32, already_begun);
        }

        future_ptr<void> start_file_future_void(File_* file, bool already_begun) {
            return start_file_future_impl<void>(file, &complete_file_future_void, already_begun);
        }

        template struct file_future_slot<std::vector<uint8_t>>;
        template struct file_future_slot<uint32_t>;
        template struct file_future_slot<void>;
    }

    namespace detail {
        void throw_io_error(io_errors error) {
            internal::io_error_to_exception(error);
        }

        void io_operation_release(void* slot) noexcept {
            if (slot) {
                auto* f = static_cast<File_*>(slot);
                if (!internal::file_op_owns_buffer(f) && !internal::file_op_is_done(f))
                    internal::file_op_cancel_and_drain(f);
                internal::file_op_release_ref(f);
            }
        }

        void io_operation_cancel(void* slot) noexcept {
            if (slot)
                internal::file_op_cancel(static_cast<File_*>(slot));
        }
    }

    // --- io_operation<std::vector<uint8_t>> ---
    template <>
    bool io_operation<std::vector<uint8_t>>::is_done() const noexcept {
        return !slot_ || internal::file_op_is_done(static_cast<const File_*>(slot_));
    }

    template <>
    std::optional<io_errors> io_operation<std::vector<uint8_t>>::get_error() {
        if (!slot_)
            return std::nullopt;
        auto* f = static_cast<File_*>(slot_);
        if (!internal::file_op_is_done(f))
            return std::nullopt;
        const auto err = internal::file_op_get_error_raw(f);
        return err != io_errors::no_error ? std::optional<io_errors>(err) : std::nullopt;
    }

    template <>
    std::optional<std::vector<uint8_t>> io_operation<std::vector<uint8_t>>::try_get() {
        if (!slot_)
            return std::nullopt;
        auto* f = static_cast<File_*>(slot_);
        if (!internal::file_op_is_done(f))
            return std::nullopt;
        const auto err = internal::file_op_get_error_raw(f);
        if (err == io_errors::no_error)
            return internal::file_op_copy_buffer(f);
        return std::nullopt;
    }

    template <>
    std::vector<uint8_t> io_operation<std::vector<uint8_t>>::get() {
        if (!slot_ || !internal::file_op_is_done(static_cast<File_*>(slot_)))
            throw std::runtime_error("The operations is not complete");
        auto* f = static_cast<File_*>(slot_);
        const auto err = internal::file_op_get_error_raw(f);
        if (err != io_errors::no_error)
            internal::io_error_to_exception(err);
        return internal::file_op_take_buffer(f);
    }

    template <>
    bool io_operation<std::vector<uint8_t>>::enter_wait(const task& t, enter_state& state) {
        return slot_ ? internal::file_op_enter_wait(static_cast<File_*>(slot_), t, state) : true;
    }

    template <>
    bool io_operation<std::vector<uint8_t>>::enter_wait_until(const task& t, enter_state& state, fast_task::time_point tp) {
        return slot_ ? internal::file_op_enter_wait_until(static_cast<File_*>(slot_), t, state, tp) : true;
    }

    template <>
    bool io_operation<std::vector<uint8_t>>::enter_cancel(const task& t, enter_state& state) {
        return slot_ ? internal::file_op_enter_cancel(static_cast<File_*>(slot_), t, state) : true;
    }

    // --- io_operation<uint32_t> ---
    template <>
    bool io_operation<uint32_t>::is_done() const noexcept {
        return !slot_ || internal::file_op_is_done(static_cast<const File_*>(slot_));
    }

    template <>
    std::optional<io_errors> io_operation<uint32_t>::get_error() {
        if (!slot_)
            return std::nullopt;
        auto* f = static_cast<File_*>(slot_);
        if (!internal::file_op_is_done(f))
            return std::nullopt;
        const auto err = internal::file_op_get_error_raw(f);
        return err != io_errors::no_error ? std::optional<io_errors>(err) : std::nullopt;
    }

    template <>
    std::optional<uint32_t> io_operation<uint32_t>::try_get() {
        if (!slot_)
            return std::nullopt;
        auto* f = static_cast<File_*>(slot_);
        if (!internal::file_op_is_done(f))
            return std::nullopt;
        const auto err = internal::file_op_get_error_raw(f);
        if (err == io_errors::no_error)
            return internal::file_op_bytes_transferred(f);
        return std::nullopt;
    }

    template <>
    uint32_t io_operation<uint32_t>::get() {
        if (!slot_ || !internal::file_op_is_done(static_cast<File_*>(slot_)))
            throw std::runtime_error("The operations is not complete");
        auto* f = static_cast<File_*>(slot_);
        const auto err = internal::file_op_get_error_raw(f);
        if (err != io_errors::no_error)
            internal::io_error_to_exception(err);
        return internal::file_op_bytes_transferred(f);
    }

    template <>
    bool io_operation<uint32_t>::enter_wait(const task& t, enter_state& state) {
        return slot_ ? internal::file_op_enter_wait(static_cast<File_*>(slot_), t, state) : true;
    }

    template <>
    bool io_operation<uint32_t>::enter_wait_until(const task& t, enter_state& state, fast_task::time_point tp) {
        return slot_ ? internal::file_op_enter_wait_until(static_cast<File_*>(slot_), t, state, tp) : true;
    }

    template <>
    bool io_operation<uint32_t>::enter_cancel(const task& t, enter_state& state) {
        return slot_ ? internal::file_op_enter_cancel(static_cast<File_*>(slot_), t, state) : true;
    }

    // --- io_operation<void> ---
    template <>
    bool io_operation<void>::is_done() const noexcept {
        return !slot_ || internal::file_op_is_done(static_cast<const File_*>(slot_));
    }

    template <>
    std::optional<io_errors> io_operation<void>::get_error() {
        if (!slot_)
            return std::nullopt;
        auto* f = static_cast<File_*>(slot_);
        if (!internal::file_op_is_done(f))
            return std::nullopt;
        const auto err = internal::file_op_get_error_raw(f);
        return err != io_errors::no_error ? std::optional<io_errors>(err) : std::nullopt;
    }

    template <>
    bool io_operation<void>::try_get() {
        return slot_ && internal::file_op_is_done(static_cast<File_*>(slot_));
    }

    template <>
    void io_operation<void>::get() {
        if (!slot_ || !internal::file_op_is_done(static_cast<File_*>(slot_)))
            throw std::runtime_error("The operations is not complete");
        auto* f = static_cast<File_*>(slot_);
        const auto err = internal::file_op_get_error_raw(f);
        if (err != io_errors::no_error)
            internal::io_error_to_exception(err);
    }

    template <>
    bool io_operation<void>::enter_wait(const task& t, enter_state& state) {
        return slot_ ? internal::file_op_enter_wait(static_cast<File_*>(slot_), t, state) : true;
    }

    template <>
    bool io_operation<void>::enter_wait_until(const task& t, enter_state& state, fast_task::time_point tp) {
        return slot_ ? internal::file_op_enter_wait_until(static_cast<File_*>(slot_), t, state, tp) : true;
    }

    template <>
    bool io_operation<void>::enter_cancel(const task& t, enter_state& state) {
        return slot_ ? internal::file_op_enter_cancel(static_cast<File_*>(slot_), t, state) : true;
    }

    // --- shared file_manager methods ---
    uint32_t file_manager::blocking_read_at(uint64_t offset, uint8_t* data, uint32_t size, bool require_all, bool adv_cursor) {
        if (size == 0)
            return 0;
        auto* loc = get_loc();
        const bool can_swap_ctx = loc && loc->is_task_thread && loc->curr_task &&
                                  !get_data(loc->curr_task).get_is_on_scheduler();
#ifndef _WIN32
        if (!can_swap_ctx) {
            const uint32_t done = run_blocking_native_read(offset, data, size, require_all);
            if (adv_cursor && done > 0)
                advance_read(done);
            return done;
        }
        opaque_file_state op_state;
        uint32_t out_bytes = 0;
        if (!enter_read_impl(loc->curr_task, op_state, offset, data, size, require_all, out_bytes, adv_cursor))
            swapCtx();
#else
        opaque_file_state op_state;
        uint32_t out_bytes = 0;
        if (can_swap_ctx) {
            if (!enter_read_impl(loc->curr_task, op_state, offset, data, size, require_all, out_bytes, adv_cursor))
                swapCtx();
        } else {
            io::detail::win_native_waiter nw;
            if (!enter_read_impl(task{}, op_state, offset, data, size, require_all, out_bytes, adv_cursor, &nw))
                io::detail::wait_native_io_win(nw);
        }
#endif
        const io_errors err = op_state.get_error();
        if (err != io_errors::no_error)
            internal::io_error_to_exception(err);
        return op_state.get_bytes();
    }

    void file_manager::blocking_write_at(uint64_t offset, const uint8_t* data, uint32_t size, bool adv_cursor) {
        if (size == 0)
            return;
        auto* loc = get_loc();
        const bool can_swap_ctx = loc && loc->is_task_thread && loc->curr_task &&
                                  !get_data(loc->curr_task).get_is_on_scheduler();
#ifndef _WIN32
        if (!can_swap_ctx) {
            const uint32_t written = run_blocking_native_write(offset, data, size);
            if (adv_cursor && written > 0)
                advance_write(written);
            return;
        }
        opaque_file_state op_state;
        if (!enter_write_impl(loc->curr_task, op_state, offset, data, size, adv_cursor))
            swapCtx();
#else
        opaque_file_state op_state;
        if (can_swap_ctx) {
            if (!enter_write_impl(loc->curr_task, op_state, offset, data, size, adv_cursor))
                swapCtx();
        } else {
            io::detail::win_native_waiter nw;
            if (!enter_write_impl(task{}, op_state, offset, data, size, adv_cursor, &nw))
                io::detail::wait_native_io_win(nw);
        }
#endif
        const io_errors err = op_state.get_error();
        if (err != io_errors::no_error)
            internal::io_error_to_exception(err);
    }

    uint32_t file_manager::read(uint8_t* data, uint32_t size, bool require_all) {
        return blocking_read_at(read_pointer.load(std::memory_order_acquire), data, size, require_all, /*adv_cursor=*/true);
    }

    uint32_t file_manager::read_at(uint64_t offset, uint8_t* data, uint32_t size, bool require_all) {
        return blocking_read_at(offset, data, size, require_all, /*adv_cursor=*/false);
    }

    void file_manager::write_inline(const uint8_t* data, uint32_t size) {
        if (is_win_append_mode()) {
            append_inline(data, size);
            return;
        }
        blocking_write_at(write_pointer.load(std::memory_order_acquire), data, size, /*adv_cursor=*/true);
    }

    void file_manager::write_inline_at(uint64_t offset, const uint8_t* data, uint32_t size) {
        if (is_win_append_mode()) {
            append_inline(data, size);
            return;
        }
        blocking_write_at(offset, data, size, /*adv_cursor=*/false);
    }

    void file_manager::append_inline(const uint8_t* data, uint32_t size) {
        blocking_write_at(UINT64_MAX, data, size, is_win_append_mode());
    }

    File_* file_manager::fmake_read(uint32_t size, bool require_all) {
        File_* file = File_::command_read_owned(this, _handle, size, read_pointer.load(std::memory_order_acquire), require_all, /*adv_cursor=*/true);
        try {
            file->start();
        } catch (...) {
            file->release_ref();
            throw;
        }
        return file;
    }

    File_* file_manager::fmake_read_at(uint64_t offset, uint32_t size, bool require_all) {
        File_* file = File_::command_read_owned(this, _handle, size, offset, require_all, /*adv_cursor=*/false);
        try {
            file->start();
        } catch (...) {
            file->release_ref();
            throw;
        }
        return file;
    }

    File_* file_manager::fmake_read_borrowed(uint8_t* data, uint32_t size, bool require_all) {
        File_* file = File_::command_read_borrowed(this, _handle, data, size, read_pointer.load(std::memory_order_acquire), require_all, /*adv_cursor=*/true);
        try {
            file->start();
        } catch (...) {
            file->release_ref();
            throw;
        }
        return file;
    }

    File_* file_manager::fmake_read_at_borrowed(uint64_t offset, uint8_t* data, uint32_t size, bool require_all) {
        File_* file = File_::command_read_borrowed(this, _handle, data, size, offset, require_all, /*adv_cursor=*/false);
        try {
            file->start();
        } catch (...) {
            file->release_ref();
            throw;
        }
        return file;
    }

    File_* file_manager::fmake_write(const uint8_t* data, uint32_t size) {
        if (is_win_append_mode())
            return fmake_append(data, size);
        File_* file = File_::command_write_borrowed(this, _handle, data, size, write_pointer.load(std::memory_order_acquire), /*adv_cursor=*/true);
        try {
            file->start();
        } catch (...) {
            file->release_ref();
            throw;
        }
        return file;
    }

    File_* file_manager::fmake_write_at(uint64_t offset, const uint8_t* data, uint32_t size) {
        if (is_win_append_mode())
            return fmake_append(data, size);
        File_* file = File_::command_write_borrowed(this, _handle, data, size, offset, /*adv_cursor=*/false);
        try {
            file->start();
        } catch (...) {
            file->release_ref();
            throw;
        }
        return file;
    }

    File_* file_manager::fmake_append(const uint8_t* data, uint32_t size) {
        File_* file = File_::command_write_borrowed(this, _handle, data, size, UINT64_MAX, /*adv_cursor=*/is_win_append_mode());
        try {
            file->start();
        } catch (...) {
            file->release_ref();
            throw;
        }
        return file;
    }

    future_ptr<std::vector<uint8_t>> file_manager::fut_read(uint32_t size, bool require_all) {
        if (size == 0)
            return fast_task::detail::future_access::make_ready_value<std::vector<uint8_t>>(std::vector<uint8_t>{});
        File_* file = File_::command_read_owned(this, _handle, size, read_pointer.load(std::memory_order_acquire), require_all, /*adv_cursor=*/true);
        return internal::start_file_future_vec(file);
    }

    future_ptr<std::vector<uint8_t>> file_manager::fut_read_at(uint64_t offset, uint32_t size, bool require_all) {
        if (size == 0)
            return fast_task::detail::future_access::make_ready_value<std::vector<uint8_t>>(std::vector<uint8_t>{});
        File_* file = File_::command_read_owned(this, _handle, size, offset, require_all, /*adv_cursor=*/false);
        return internal::start_file_future_vec(file);
    }

    future_ptr<uint32_t> file_manager::fut_read_borrowed_impl(uint64_t offset, uint8_t* data, uint32_t size, bool require_all, bool adv_cursor) {
        if (size == 0)
            return fast_task::detail::future_access::make_ready_value<uint32_t>(0u);
#ifndef _WIN32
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
            if (adv_cursor && done > 0)
                advance_read(done);
            end_op();
            if (err != io_errors::no_error) {
                try {
                    internal::io_error_to_exception(err);
                } catch (...) {
                    return fast_task::detail::future_access::make_ready_exception<uint32_t>(std::current_exception());
                }
            }
            return fast_task::detail::future_access::make_ready_value<uint32_t>(done);
        }
        File_* file = nullptr;
        try {
            file = File_::command_read_borrowed(this, _handle, data, size, offset, require_all, adv_cursor);
        } catch (...) {
            end_op();
            throw;
        }
        file->adopt_pending_op();
        file->set_partial_progress(done);
        return internal::start_file_future_u32(file, /*already_begun=*/true);
#else
        File_* file = File_::command_read_borrowed(this, _handle, data, size, offset, require_all, adv_cursor);
        return internal::start_file_future_u32(file);
#endif
    }

    future_ptr<uint32_t> file_manager::fut_read_borrowed(uint8_t* data, uint32_t size, bool require_all) {
        return fut_read_borrowed_impl(read_pointer.load(std::memory_order_acquire), data, size, require_all, /*adv_cursor=*/true);
    }

    future_ptr<uint32_t> file_manager::fut_read_at_borrowed(uint64_t offset, uint8_t* data, uint32_t size, bool require_all) {
        return fut_read_borrowed_impl(offset, data, size, require_all, /*adv_cursor=*/false);
    }

    future_ptr<void> file_manager::fut_write_impl(uint64_t offset, const uint8_t* data, uint32_t size, bool adv_cursor) {
        if (size == 0)
            return fast_task::detail::future_access::make_ready_void();
#ifndef _WIN32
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
            if (adv_cursor && done > 0)
                advance_write(done);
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
        File_* file = nullptr;
        try {
            file = File_::command_write_borrowed(this, _handle, data, size, offset, adv_cursor);
        } catch (...) {
            end_op();
            throw;
        }
        file->adopt_pending_op();
        file->set_partial_progress(done);
        return internal::start_file_future_void(file, /*already_begun=*/true);
#else
        File_* file = File_::command_write_borrowed(this, _handle, data, size, offset, adv_cursor);
        return internal::start_file_future_void(file);
#endif
    }

    future_ptr<void> file_manager::fut_write(const uint8_t* data, uint32_t size) {
        if (is_win_append_mode())
            return fut_append(data, size);
        return fut_write_impl(write_pointer.load(std::memory_order_acquire), data, size, /*adv_cursor=*/true);
    }

    future_ptr<void> file_manager::fut_write_at(uint64_t offset, const uint8_t* data, uint32_t size) {
        if (is_win_append_mode())
            return fut_append(data, size);
        return fut_write_impl(offset, data, size, /*adv_cursor=*/false);
    }

    future_ptr<void> file_manager::fut_append(const uint8_t* data, uint32_t size) {
        return fut_write_impl(UINT64_MAX, data, size, is_win_append_mode());
    }

    bool file_manager::enter_read_impl(const task& t, opaque_file_state& state, uint64_t offset, uint8_t* data, uint32_t size, bool require_all, uint32_t& out_bytes, bool adv_cursor, void* waiter) {
#ifndef _WIN32
        (void)waiter;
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
            if (adv_cursor && done > 0)
                advance_read(done);
            end_op();
            out_bytes = done;
            store_sync_file_enter_result(state, err, done);
            return true;
        }
        auto* st = state.use<file_enter_state>(this, _handle, reinterpret_cast<char*>(data), size, offset, true, require_all, &out_bytes, adv_cursor);
        return st->start_after_begin(t, done, true);
#else
        auto* st = state.use<file_enter_state>(
            this, _handle, reinterpret_cast<char*>(data), size, offset, true, require_all, &out_bytes, adv_cursor,
            static_cast<io::detail::win_native_waiter*>(waiter));
        return st->start(t);
#endif
    }

    bool file_manager::enter_read(const task& t, opaque_file_state& state, uint8_t* data, uint32_t size, bool require_all, uint32_t& out_bytes) {
        return enter_read_impl(t, state, read_pointer.load(std::memory_order_acquire), data, size, require_all, out_bytes, /*adv_cursor=*/true);
    }

    bool file_manager::enter_read_at(const task& t, opaque_file_state& state, uint64_t offset, uint8_t* data, uint32_t size, bool require_all, uint32_t& out_bytes) {
        return enter_read_impl(t, state, offset, data, size, require_all, out_bytes, /*adv_cursor=*/false);
    }

    bool file_manager::enter_write_impl(const task& t, opaque_file_state& state, uint64_t offset, const uint8_t* data, uint32_t size, bool adv_cursor, void* waiter) {
#ifndef _WIN32
        (void)waiter;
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
            if (adv_cursor && done > 0)
                advance_write(done);
            end_op();
            store_sync_file_enter_result(state, err, done);
            return true;
        }
        auto* st = state.use<file_enter_state>(this, _handle, const_cast<char*>(reinterpret_cast<const char*>(data)), size, offset, false, true, nullptr, adv_cursor);
        return st->start_after_begin(t, done, true);
#else
        auto* st = state.use<file_enter_state>(
            this, _handle, const_cast<char*>(reinterpret_cast<const char*>(data)), size, offset, false, true, nullptr, adv_cursor,
            static_cast<io::detail::win_native_waiter*>(waiter));
        return st->start(t);
#endif
    }

    bool file_manager::enter_write(const task& t, opaque_file_state& state, const uint8_t* data, uint32_t size) {
        if (is_win_append_mode())
            return enter_append(t, state, data, size);
        return enter_write_impl(t, state, write_pointer.load(std::memory_order_acquire), data, size, /*adv_cursor=*/true);
    }

    bool file_manager::enter_write_at(const task& t, opaque_file_state& state, uint64_t offset, const uint8_t* data, uint32_t size) {
        if (is_win_append_mode())
            return enter_append(t, state, data, size);
        return enter_write_impl(t, state, offset, data, size, /*adv_cursor=*/false);
    }

    bool file_manager::enter_append(const task& t, opaque_file_state& state, const uint8_t* data, uint32_t size) {
        return enter_write_impl(t, state, UINT64_MAX, data, size, is_win_append_mode());
    }

    bool file_manager::seek_pos(int64_t offset, pointer_offset off_mode, pointer ptr) {
        return internal::seek_pos_common(read_pointer, write_pointer, pmode, offset, off_mode, ptr, [this] { return _file_size(); });
    }

    bool file_manager::seek_pos(int64_t offset, pointer_offset off_mode) {
        return internal::seek_pos_both_common(read_pointer, write_pointer, offset, off_mode, [this] { return _file_size(); });
    }

    int64_t file_manager::tell_pos(pointer ptr) {
        switch (ptr) {
        case pointer::read:
            return static_cast<int64_t>(read_pointer.load(std::memory_order_acquire));
        case pointer::write:
            return static_cast<int64_t>(write_pointer.load(std::memory_order_acquire));
        default:
            throw std::runtime_error("Invalid pointer type");
        }
    }

    int64_t file_manager::file_size() {
        const int64_t res = _file_size();
        return res == -1 ? 0 : res;
    }

    // --- file_handle helpers ---
    namespace {
        template <typename Fn>
        decltype(auto) with_optional_lock(file_manager* handle, Fn&& fn) {
            if (!handle)
                throw file_closed();
            if (handle->mimic_non_async.has_value()) {
                fast_task::lock_guard lock(*handle->mimic_non_async);
                return fn(handle);
            }
            return fn(handle);
        }

        template <typename Fn>
        auto with_optional_lock_wait(file_manager* handle, Fn&& fn) {
            if (!handle)
                throw file_closed();
            if (handle->mimic_non_async.has_value()) {
                fast_task::lock_guard lock(*handle->mimic_non_async);
                auto res = fn(handle);
                res->wait();
                return res;
            }
            return fn(handle);
        }

        file_manager* require_async_handle(file_manager* handle, const char* msg) {
            if (!handle)
                throw file_closed();
            if (handle->mimic_non_async.has_value())
                throw std::runtime_error(msg);
            return handle;
        }
    }

    namespace detail {
        void set_next_file_deadline(fast_task::time_point tp) noexcept {
            fast_task::set_next_io_deadline(tp);
        }

        void clear_next_file_deadline() noexcept {
            fast_task::clear_next_io_deadline();
        }
    }

    // --- file_handle ---
    file_handle file_handle::open(const std::filesystem::path& path, open_mode open, on_open_action action, file_flags flags, share_mode share, pointer_mode pmode) {
        file_handle res;
        std::string err;
        res.handle = file_manager::open(path, open, action, share, flags, pmode, &err);
        if (!res.handle)
            throw std::runtime_error(!err.empty() ? std::move(err) : std::string("FileException, Unknown error"));
        if (flags.use_lock)
            res.handle->mimic_non_async.emplace();
        return res;
    }

    polyfill::expected<file_handle, io_errors> file_handle::open(as_expected_t, const std::filesystem::path& path, open_mode open, on_open_action action, file_flags flags, share_mode share, pointer_mode pmode) {
        file_handle res;
        res.handle = file_manager::open(path, open, action, share, flags, pmode, nullptr);
        if (!res.handle)
            return polyfill::unexpected(io_errors::unknown_error);
        if (flags.use_lock)
            res.handle->mimic_non_async.emplace();
        return res;
    }

    file_handle::file_handle() : handle(nullptr) {}

    file_handle::file_handle(file_handle&& other) : handle(other.handle) {
        other.handle = nullptr;
    }

    file_handle& file_handle::operator=(file_handle&& other) {
        if (this == &other)
            return *this;
        if (file_manager* prev = std::exchange(handle, std::exchange(other.handle, nullptr)))
            prev->close_and_release();
        return *this;
    }

    file_handle::~file_handle() {
        if (file_manager* prev = std::exchange(handle, nullptr))
            prev->close_and_release();
    }

    bool file_handle::is_open() const {
        return handle;
    }

    void file_handle::close() {
        if (file_manager* prev = std::exchange(handle, nullptr))
            prev->close_and_release();
    }

    uint32_t file_handle::read(uint8_t* data, uint32_t size) {
        return with_optional_lock(handle, [&](file_manager* h) { return h->read(data, size, false); });
    }

    uint32_t file_handle::read_at(uint64_t offset, uint8_t* data, uint32_t size) {
        return with_optional_lock(handle, [&](file_manager* h) { return h->read_at(offset, data, size, false); });
    }

    uint32_t file_handle::read_fixed(uint8_t* data, uint32_t size) {
        return with_optional_lock(handle, [&](file_manager* h) { return h->read(data, size, true); });
    }

    uint32_t file_handle::read_fixed_at(uint64_t offset, uint8_t* data, uint32_t size) {
        return with_optional_lock(handle, [&](file_manager* h) { return h->read_at(offset, data, size, true); });
    }

    void file_handle::write(const uint8_t* data, uint32_t size) {
        with_optional_lock(handle, [&](file_manager* h) { h->write_inline(data, size); });
    }

    void file_handle::write_at(uint64_t offset, const uint8_t* data, uint32_t size) {
        with_optional_lock(handle, [&](file_manager* h) { h->write_inline_at(offset, data, size); });
    }

    void file_handle::append(const uint8_t* data, uint32_t size) {
        with_optional_lock(handle, [&](file_manager* h) { h->append_inline(data, size); });
    }

    bool file_handle::seek_pos(int64_t offset, pointer_offset off_mode, pointer ptr) {
        return with_optional_lock(handle, [&](file_manager* h) { return h->seek_pos(offset, off_mode, ptr); });
    }

    bool file_handle::seek_pos(int64_t offset, pointer_offset off_mode) {
        return with_optional_lock(handle, [&](file_manager* h) { return h->seek_pos(offset, off_mode); });
    }

    int64_t file_handle::tell_pos(pointer ptr) {
        return with_optional_lock(handle, [&](file_manager* h) { return h->tell_pos(ptr); });
    }

    bool file_handle::flush() {
        return with_optional_lock(handle, [&](file_manager* h) { return h->flush(); });
    }

    int64_t file_handle::size() {
        return with_optional_lock(handle, [&](file_manager* h) { return h->file_size(); });
    }

    std::string file_handle::get_path() const {
        if (!handle)
            throw file_closed();
        return handle->get_path();
    }

    future_ptr<std::vector<uint8_t>> file_handle::fut_read(uint32_t size) {
        return with_optional_lock_wait(handle, [&](file_manager* h) { return h->fut_read(size, false); });
    }

    future_ptr<std::vector<uint8_t>> file_handle::fut_read_at(uint64_t offset, uint32_t size) {
        return with_optional_lock_wait(handle, [&](file_manager* h) { return h->fut_read_at(offset, size, false); });
    }

    future_ptr<std::vector<uint8_t>> file_handle::fut_read_fixed(uint32_t size) {
        return with_optional_lock_wait(handle, [&](file_manager* h) { return h->fut_read(size, true); });
    }

    future_ptr<std::vector<uint8_t>> file_handle::fut_read_fixed_at(uint64_t offset, uint32_t size) {
        return with_optional_lock_wait(handle, [&](file_manager* h) { return h->fut_read_at(offset, size, true); });
    }

    future_ptr<uint32_t> file_handle::fut_read(uint8_t* data, uint32_t size) {
        return with_optional_lock_wait(handle, [&](file_manager* h) { return h->fut_read_borrowed(data, size, false); });
    }

    future_ptr<uint32_t> file_handle::fut_read_at(uint64_t offset, uint8_t* data, uint32_t size) {
        return with_optional_lock_wait(handle, [&](file_manager* h) { return h->fut_read_at_borrowed(offset, data, size, false); });
    }

    future_ptr<uint32_t> file_handle::fut_read_fixed(uint8_t* data, uint32_t size) {
        return with_optional_lock_wait(handle, [&](file_manager* h) { return h->fut_read_borrowed(data, size, true); });
    }

    future_ptr<uint32_t> file_handle::fut_read_fixed_at(uint64_t offset, uint8_t* data, uint32_t size) {
        return with_optional_lock_wait(handle, [&](file_manager* h) { return h->fut_read_at_borrowed(offset, data, size, true); });
    }

    future_ptr<void> file_handle::fut_write(const uint8_t* data, uint32_t size) {
        return with_optional_lock_wait(handle, [&](file_manager* h) { return h->fut_write(data, size); });
    }

    future_ptr<void> file_handle::fut_write_at(uint64_t offset, const uint8_t* data, uint32_t size) {
        return with_optional_lock_wait(handle, [&](file_manager* h) { return h->fut_write_at(offset, data, size); });
    }

    future_ptr<void> file_handle::fut_append(const uint8_t* data, uint32_t size) {
        return with_optional_lock_wait(handle, [&](file_manager* h) { return h->fut_append(data, size); });
    }

    io_operation<std::vector<uint8_t>> file_handle::make_read(uint32_t size) {
        return io_operation<std::vector<uint8_t>>(require_async_handle(handle, "Non-async mode not supported for make_read")->fmake_read(size, false));
    }

    io_operation<std::vector<uint8_t>> file_handle::make_read_at(uint64_t offset, uint32_t size) {
        return io_operation<std::vector<uint8_t>>(require_async_handle(handle, "Non-async mode not supported for make_read_at")->fmake_read_at(offset, size, false));
    }

    io_operation<std::vector<uint8_t>> file_handle::make_read_fixed(uint32_t size) {
        return io_operation<std::vector<uint8_t>>(require_async_handle(handle, "Non-async mode not supported for make_read_fixed")->fmake_read(size, true));
    }

    io_operation<std::vector<uint8_t>> file_handle::make_read_fixed_at(uint64_t offset, uint32_t size) {
        return io_operation<std::vector<uint8_t>>(require_async_handle(handle, "Non-async mode not supported for make_read_fixed_at")->fmake_read_at(offset, size, true));
    }

    io_operation<uint32_t> file_handle::make_read(uint8_t* data, uint32_t size) {
        return io_operation<uint32_t>(require_async_handle(handle, "Non-async mode not supported for make_read")->fmake_read_borrowed(data, size, false));
    }

    io_operation<uint32_t> file_handle::make_read_at(uint64_t offset, uint8_t* data, uint32_t size) {
        return io_operation<uint32_t>(require_async_handle(handle, "Non-async mode not supported for make_read_at")->fmake_read_at_borrowed(offset, data, size, false));
    }

    io_operation<uint32_t> file_handle::make_read_fixed(uint8_t* data, uint32_t size) {
        return io_operation<uint32_t>(require_async_handle(handle, "Non-async mode not supported for make_read_fixed")->fmake_read_borrowed(data, size, true));
    }

    io_operation<uint32_t> file_handle::make_read_fixed_at(uint64_t offset, uint8_t* data, uint32_t size) {
        return io_operation<uint32_t>(require_async_handle(handle, "Non-async mode not supported for make_read_fixed_at")->fmake_read_at_borrowed(offset, data, size, true));
    }

    io_operation<void> file_handle::make_write(const uint8_t* data, uint32_t size) {
        return io_operation<void>(require_async_handle(handle, "Non-async mode not supported for make_write")->fmake_write(data, size));
    }

    io_operation<void> file_handle::make_write_at(uint64_t offset, const uint8_t* data, uint32_t size) {
        return io_operation<void>(require_async_handle(handle, "Non-async mode not supported for make_write_at")->fmake_write_at(offset, data, size));
    }

    io_operation<void> file_handle::make_append(const uint8_t* data, uint32_t size) {
        return io_operation<void>(require_async_handle(handle, "Non-async mode not supported for make_append")->fmake_append(data, size));
    }

    bool file_handle::enter_read(const task& t, opaque_file_state& state, uint8_t* data, uint32_t size, uint32_t& out_bytes) {
        return require_async_handle(handle, "Non-async mode not supported for enter_read")->enter_read(t, state, data, size, false, out_bytes);
    }

    bool file_handle::enter_read_at(const task& t, opaque_file_state& state, uint64_t offset, uint8_t* data, uint32_t size, uint32_t& out_bytes) {
        return require_async_handle(handle, "Non-async mode not supported for enter_read_at")->enter_read_at(t, state, offset, data, size, false, out_bytes);
    }

    bool file_handle::enter_read_fixed(const task& t, opaque_file_state& state, uint8_t* data, uint32_t size, uint32_t& out_bytes) {
        return require_async_handle(handle, "Non-async mode not supported for enter_read_fixed")->enter_read(t, state, data, size, true, out_bytes);
    }

    bool file_handle::enter_read_fixed_at(const task& t, opaque_file_state& state, uint64_t offset, uint8_t* data, uint32_t size, uint32_t& out_bytes) {
        return require_async_handle(handle, "Non-async mode not supported for enter_read_fixed_at")->enter_read_at(t, state, offset, data, size, true, out_bytes);
    }

    bool file_handle::enter_write(const task& t, opaque_file_state& state, const uint8_t* data, uint32_t size) {
        return require_async_handle(handle, "Non-async mode not supported for enter_write")->enter_write(t, state, data, size);
    }

    bool file_handle::enter_write_at(const task& t, opaque_file_state& state, uint64_t offset, const uint8_t* data, uint32_t size) {
        return require_async_handle(handle, "Non-async mode not supported for enter_write_at")->enter_write_at(t, state, offset, data, size);
    }

    bool file_handle::enter_append(const task& t, opaque_file_state& state, const uint8_t* data, uint32_t size) {
        return require_async_handle(handle, "Non-async mode not supported for enter_append")->enter_append(t, state, data, size);
    }
}
