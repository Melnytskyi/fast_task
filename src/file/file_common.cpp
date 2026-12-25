// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include "file_internal.hpp"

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
            if (err != io_errors::no_error && err != io_errors::eof) {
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
            if (err != io_errors::no_error && err != io_errors::eof) {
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
            if (slot)
                internal::file_op_release_ref(static_cast<File_*>(slot));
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
        if (err == io_errors::no_error || err == io_errors::eof)
            return internal::file_op_copy_buffer(f);
        return std::nullopt;
    }

    template <>
    std::vector<uint8_t> io_operation<std::vector<uint8_t>>::get() {
        if (!slot_ || !internal::file_op_is_done(static_cast<File_*>(slot_)))
            throw std::runtime_error("The operations is not complete");
        auto* f = static_cast<File_*>(slot_);
        const auto err = internal::file_op_get_error_raw(f);
        if (err != io_errors::no_error && err != io_errors::eof)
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
        if (err == io_errors::no_error || err == io_errors::eof)
            return internal::file_op_bytes_transferred(f);
        return std::nullopt;
    }

    template <>
    uint32_t io_operation<uint32_t>::get() {
        if (!slot_ || !internal::file_op_is_done(static_cast<File_*>(slot_)))
            throw std::runtime_error("The operations is not complete");
        auto* f = static_cast<File_*>(slot_);
        const auto err = internal::file_op_get_error_raw(f);
        if (err != io_errors::no_error && err != io_errors::eof)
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
            return io_errors::unknown_error;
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
        if (err != io_errors::no_error && err != io_errors::eof)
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

    // --- file_handle helpers ---
    namespace {
        template <typename Fn>
        decltype(auto) with_optional_lock(file_manager* handle, Fn&& fn) {
            if (!handle)
                throw file_closed();
            if (auto* mtx = internal::fm_mimic_mutex(handle)) {
                fast_task::lock_guard lock(*mtx);
                return fn(handle);
            }
            return fn(handle);
        }

        template <typename Fn>
        auto with_optional_lock_wait(file_manager* handle, Fn&& fn) {
            if (!handle)
                throw file_closed();
            if (auto* mtx = internal::fm_mimic_mutex(handle)) {
                fast_task::lock_guard lock(*mtx);
                auto res = fn(handle);
                res->wait();
                return res;
            }
            return fn(handle);
        }

        file_manager* require_async_handle(file_manager* handle, const char* msg) {
            if (!handle)
                throw file_closed();
            if (internal::fm_mimic_mutex(handle))
                throw std::runtime_error(msg);
            return handle;
        }
    }

    // --- file_handle ---
    file_handle file_handle::open(const std::filesystem::path& path, open_mode open, on_open_action action, file_flags flags, share_mode share, pointer_mode pmode) {
        file_handle res;
        res.handle = internal::fm_open(path, open, action, share, flags, pmode, nullptr);
        if (res.handle && flags.use_lock)
            internal::fm_enable_mimic_mutex(res.handle);
        return res;
    }

    file_handle file_handle::open_throws(const std::filesystem::path& path, open_mode open, on_open_action action, file_flags flags, share_mode share, pointer_mode pmode) {
        file_handle res;
        std::string err;
        res.handle = internal::fm_open(path, open, action, share, flags, pmode, &err);
        if (!res.handle)
            throw std::runtime_error(!err.empty() ? std::move(err) : std::string("FileException, Unknown error"));
        if (flags.use_lock)
            internal::fm_enable_mimic_mutex(res.handle);
        return res;
    }

    file_handle::file_handle() : handle(nullptr) {}

    file_handle::file_handle(file_handle&& other) : handle(other.handle) {
        other.handle = nullptr;
    }

    file_handle& file_handle::operator=(file_handle&& other) {
        if (this == &other)
            return *this;
        if (handle)
            internal::fm_close_and_release(handle);
        handle = other.handle;
        other.handle = nullptr;
        return *this;
    }

    file_handle::~file_handle() {
        if (handle)
            internal::fm_close_and_release(handle);
    }

    bool file_handle::is_open() const {
        return handle;
    }

    void file_handle::close() {
        if (handle) {
            internal::fm_close_and_release(handle);
            handle = nullptr;
        }
    }

    uint32_t file_handle::read(uint8_t* data, uint32_t size) {
        return with_optional_lock(handle, [&](file_manager* h) { return internal::fm_read(h, data, size, false); });
    }

    uint32_t file_handle::read_at(uint64_t offset, uint8_t* data, uint32_t size) {
        return with_optional_lock(handle, [&](file_manager* h) { return internal::fm_read_at(h, offset, data, size, false); });
    }

    uint32_t file_handle::read_fixed(uint8_t* data, uint32_t size) {
        return with_optional_lock(handle, [&](file_manager* h) { return internal::fm_read(h, data, size, true); });
    }

    uint32_t file_handle::read_fixed_at(uint64_t offset, uint8_t* data, uint32_t size) {
        return with_optional_lock(handle, [&](file_manager* h) { return internal::fm_read_at(h, offset, data, size, true); });
    }

    void file_handle::write(const uint8_t* data, uint32_t size) {
        with_optional_lock(handle, [&](file_manager* h) { internal::fm_write_inline(h, data, size); });
    }

    void file_handle::write_at(uint64_t offset, const uint8_t* data, uint32_t size) {
        with_optional_lock(handle, [&](file_manager* h) { internal::fm_write_inline_at(h, offset, data, size); });
    }

    void file_handle::append(const uint8_t* data, uint32_t size) {
        with_optional_lock(handle, [&](file_manager* h) { internal::fm_append_inline(h, data, size); });
    }

    bool file_handle::seek_pos(int64_t offset, pointer_offset off_mode, pointer ptr) {
        return with_optional_lock(handle, [&](file_manager* h) { return internal::fm_seek_pos(h, offset, off_mode, ptr); });
    }

    bool file_handle::seek_pos(int64_t offset, pointer_offset off_mode) {
        return with_optional_lock(handle, [&](file_manager* h) { return internal::fm_seek_pos(h, offset, off_mode); });
    }

    int64_t file_handle::tell_pos(pointer ptr) {
        return with_optional_lock(handle, [&](file_manager* h) { return internal::fm_tell_pos(h, ptr); });
    }

    bool file_handle::flush() {
        return with_optional_lock(handle, [&](file_manager* h) { return internal::fm_flush(h); });
    }

    int64_t file_handle::size() {
        return with_optional_lock(handle, [&](file_manager* h) { return internal::fm_file_size(h); });
    }

    std::string file_handle::get_path() const {
        if (!handle)
            throw file_closed();
        return internal::fm_get_path(handle);
    }

    future_ptr<std::vector<uint8_t>> file_handle::fut_read(uint32_t size) {
        return with_optional_lock_wait(handle, [&](file_manager* h) { return internal::fm_fut_read(h, size, false); });
    }

    future_ptr<std::vector<uint8_t>> file_handle::fut_read_at(uint64_t offset, uint32_t size) {
        return with_optional_lock_wait(handle, [&](file_manager* h) { return internal::fm_fut_read_at(h, offset, size, false); });
    }

    future_ptr<std::vector<uint8_t>> file_handle::fut_read_fixed(uint32_t size) {
        return with_optional_lock_wait(handle, [&](file_manager* h) { return internal::fm_fut_read(h, size, true); });
    }

    future_ptr<std::vector<uint8_t>> file_handle::fut_read_fixed_at(uint64_t offset, uint32_t size) {
        return with_optional_lock_wait(handle, [&](file_manager* h) { return internal::fm_fut_read_at(h, offset, size, true); });
    }

    future_ptr<uint32_t> file_handle::fut_read(uint8_t* data, uint32_t size) {
        return with_optional_lock_wait(handle, [&](file_manager* h) { return internal::fm_fut_read_borrowed(h, data, size, false); });
    }

    future_ptr<uint32_t> file_handle::fut_read_at(uint64_t offset, uint8_t* data, uint32_t size) {
        return with_optional_lock_wait(handle, [&](file_manager* h) { return internal::fm_fut_read_at_borrowed(h, offset, data, size, false); });
    }

    future_ptr<uint32_t> file_handle::fut_read_fixed(uint8_t* data, uint32_t size) {
        return with_optional_lock_wait(handle, [&](file_manager* h) { return internal::fm_fut_read_borrowed(h, data, size, true); });
    }

    future_ptr<uint32_t> file_handle::fut_read_fixed_at(uint64_t offset, uint8_t* data, uint32_t size) {
        return with_optional_lock_wait(handle, [&](file_manager* h) { return internal::fm_fut_read_at_borrowed(h, offset, data, size, true); });
    }

    future_ptr<void> file_handle::fut_write(const uint8_t* data, uint32_t size) {
        return with_optional_lock_wait(handle, [&](file_manager* h) { return internal::fm_fut_write(h, data, size); });
    }

    future_ptr<void> file_handle::fut_write_at(uint64_t offset, const uint8_t* data, uint32_t size) {
        return with_optional_lock_wait(handle, [&](file_manager* h) { return internal::fm_fut_write_at(h, offset, data, size); });
    }

    future_ptr<void> file_handle::fut_append(const uint8_t* data, uint32_t size) {
        return with_optional_lock_wait(handle, [&](file_manager* h) { return internal::fm_fut_append(h, data, size); });
    }

    io_operation<std::vector<uint8_t>> file_handle::make_read(uint32_t size) {
        return io_operation<std::vector<uint8_t>>(internal::fm_fmake_read(require_async_handle(handle, "Non-async mode not supported for make_read"), size, false));
    }

    io_operation<std::vector<uint8_t>> file_handle::make_read_at(uint64_t offset, uint32_t size) {
        return io_operation<std::vector<uint8_t>>(internal::fm_fmake_read_at(require_async_handle(handle, "Non-async mode not supported for make_read_at"), offset, size, false));
    }

    io_operation<std::vector<uint8_t>> file_handle::make_read_fixed(uint32_t size) {
        return io_operation<std::vector<uint8_t>>(internal::fm_fmake_read(require_async_handle(handle, "Non-async mode not supported for make_read_fixed"), size, true));
    }

    io_operation<std::vector<uint8_t>> file_handle::make_read_fixed_at(uint64_t offset, uint32_t size) {
        return io_operation<std::vector<uint8_t>>(internal::fm_fmake_read_at(require_async_handle(handle, "Non-async mode not supported for make_read_fixed_at"), offset, size, true));
    }

    io_operation<uint32_t> file_handle::make_read(uint8_t* data, uint32_t size) {
        return io_operation<uint32_t>(internal::fm_fmake_read_borrowed(require_async_handle(handle, "Non-async mode not supported for make_read"), data, size, false));
    }

    io_operation<uint32_t> file_handle::make_read_at(uint64_t offset, uint8_t* data, uint32_t size) {
        return io_operation<uint32_t>(internal::fm_fmake_read_at_borrowed(require_async_handle(handle, "Non-async mode not supported for make_read_at"), offset, data, size, false));
    }

    io_operation<uint32_t> file_handle::make_read_fixed(uint8_t* data, uint32_t size) {
        return io_operation<uint32_t>(internal::fm_fmake_read_borrowed(require_async_handle(handle, "Non-async mode not supported for make_read_fixed"), data, size, true));
    }

    io_operation<uint32_t> file_handle::make_read_fixed_at(uint64_t offset, uint8_t* data, uint32_t size) {
        return io_operation<uint32_t>(internal::fm_fmake_read_at_borrowed(require_async_handle(handle, "Non-async mode not supported for make_read_fixed_at"), offset, data, size, true));
    }

    io_operation<void> file_handle::make_write(const uint8_t* data, uint32_t size) {
        return io_operation<void>(internal::fm_fmake_write(require_async_handle(handle, "Non-async mode not supported for make_write"), data, size));
    }

    io_operation<void> file_handle::make_write_at(uint64_t offset, const uint8_t* data, uint32_t size) {
        return io_operation<void>(internal::fm_fmake_write_at(require_async_handle(handle, "Non-async mode not supported for make_write_at"), offset, data, size));
    }

    io_operation<void> file_handle::make_append(const uint8_t* data, uint32_t size) {
        return io_operation<void>(internal::fm_fmake_append(require_async_handle(handle, "Non-async mode not supported for make_append"), data, size));
    }

    bool file_handle::enter_read(const task& t, opaque_file_state& state, uint8_t* data, uint32_t size, uint32_t& out_bytes) {
        return internal::fm_enter_read(require_async_handle(handle, "Non-async mode not supported for enter_read"), t, state, data, size, false, out_bytes);
    }

    bool file_handle::enter_read_at(const task& t, opaque_file_state& state, uint64_t offset, uint8_t* data, uint32_t size, uint32_t& out_bytes) {
        return internal::fm_enter_read_at(require_async_handle(handle, "Non-async mode not supported for enter_read_at"), t, state, offset, data, size, false, out_bytes);
    }

    bool file_handle::enter_read_fixed(const task& t, opaque_file_state& state, uint8_t* data, uint32_t size, uint32_t& out_bytes) {
        return internal::fm_enter_read(require_async_handle(handle, "Non-async mode not supported for enter_read_fixed"), t, state, data, size, true, out_bytes);
    }

    bool file_handle::enter_read_fixed_at(const task& t, opaque_file_state& state, uint64_t offset, uint8_t* data, uint32_t size, uint32_t& out_bytes) {
        return internal::fm_enter_read_at(require_async_handle(handle, "Non-async mode not supported for enter_read_fixed_at"), t, state, offset, data, size, true, out_bytes);
    }

    bool file_handle::enter_write(const task& t, opaque_file_state& state, const uint8_t* data, uint32_t size) {
        return internal::fm_enter_write(require_async_handle(handle, "Non-async mode not supported for enter_write"), t, state, data, size);
    }

    bool file_handle::enter_write_at(const task& t, opaque_file_state& state, uint64_t offset, const uint8_t* data, uint32_t size) {
        return internal::fm_enter_write_at(require_async_handle(handle, "Non-async mode not supported for enter_write_at"), t, state, offset, data, size);
    }

    bool file_handle::enter_append(const task& t, opaque_file_state& state, const uint8_t* data, uint32_t size) {
        return internal::fm_enter_append(require_async_handle(handle, "Non-async mode not supported for enter_append"), t, state, data, size);
    }
}
