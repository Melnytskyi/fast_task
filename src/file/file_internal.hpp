// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_FILE_INTERNAL
#define SRC_FILE_INTERNAL

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include <fast_task/file.hpp>
#include <fast_task/task/future.hpp>

namespace fast_task::file {
    class File_;
    class file_manager;

    namespace internal {
        [[noreturn]] void io_error_to_exception(io_errors error);

        // --- File_ (pooled eager async op) platform bridge ---
        void file_op_add_ref(File_* f) noexcept;
        void file_op_release_ref(File_* f) noexcept;
        void file_op_cancel(File_* f) noexcept;
        void file_op_cancel_and_drain(File_* f) noexcept;
        bool file_op_owns_buffer(const File_* f) noexcept;
        bool file_op_is_done(const File_* f) noexcept;
        io_errors file_op_get_error_raw(const File_* f) noexcept;
        uint32_t file_op_bytes_transferred(const File_* f) noexcept;
        std::vector<uint8_t> file_op_take_buffer(File_* f);
        std::vector<uint8_t> file_op_copy_buffer(const File_* f);
        bool file_op_enter_wait(File_* f, const task& t, enter_state& state) noexcept;
        bool file_op_enter_wait_until(File_* f, const task& t, enter_state& state, fast_task::time_point tp) noexcept;
        bool file_op_enter_cancel(File_* f, const task& t, enter_state& state) noexcept;

        using file_done_fn = void (*)(File_*, void*) noexcept;
        void file_op_set_on_done(File_* f, file_done_fn cb, void* ctx) noexcept;
        void* file_op_take_on_done_ctx(File_* f) noexcept;
        void file_op_start(File_* f, bool allow_batch = true, bool already_begun = false);

        // --- Pooled direct-completion future helpers ---
        template <typename T>
        struct file_future_slot {
            future_ptr<T> fut;

            static file_future_slot* create(future_ptr<T> f);
            static void destroy(file_future_slot* s) noexcept;
        };

        void complete_file_future_vec(File_* f, void* ctx) noexcept;
        void complete_file_future_u32(File_* f, void* ctx) noexcept;
        void complete_file_future_void(File_* f, void* ctx) noexcept;

        future_ptr<std::vector<uint8_t>> start_file_future_vec(File_* file, bool already_begun = false);
        future_ptr<uint32_t> start_file_future_u32(File_* file, bool already_begun = false);
        future_ptr<void> start_file_future_void(File_* file, bool already_begun = false);

        template <class FileSizeFn>
        inline bool seek_pos_common(
            std::atomic<uint64_t>& read_pointer,
            std::atomic<uint64_t>& write_pointer,
            pointer_mode pmode,
            int64_t offset,
            pointer_offset off_mode,
            pointer ptr,
            FileSizeFn&& file_size_fn
        ) {
            auto assign = [&](uint64_t pos) {
                if (pmode == pointer_mode::separated) {
                    if (ptr == pointer::read)
                        read_pointer.store(pos, std::memory_order_release);
                    else if (ptr == pointer::write)
                        write_pointer.store(pos, std::memory_order_release);
                } else {
                    read_pointer.store(pos, std::memory_order_release);
                    write_pointer.store(pos, std::memory_order_release);
                }
            };
            switch (off_mode) {
            case pointer_offset::begin:
                assign(static_cast<uint64_t>(offset));
                return true;
            case pointer_offset::current: {
                const uint64_t delta = static_cast<uint64_t>(offset);
                if (pmode == pointer_mode::separated) {
                    if (ptr == pointer::read)
                        read_pointer.fetch_add(delta, std::memory_order_acq_rel);
                    else if (ptr == pointer::write)
                        write_pointer.fetch_add(delta, std::memory_order_acq_rel);
                } else {
                    const uint64_t next = write_pointer.fetch_add(delta, std::memory_order_acq_rel) + delta;
                    read_pointer.store(next, std::memory_order_release);
                }
                return true;
            }
            case pointer_offset::end: {
                const int64_t size = file_size_fn();
                if (size == -1)
                    return false;
                assign(static_cast<uint64_t>(size + offset));
                return true;
            }
            default:
                return true;
            }
        }

        template <class FileSizeFn>
        inline bool seek_pos_both_common(
            std::atomic<uint64_t>& read_pointer,
            std::atomic<uint64_t>& write_pointer,
            int64_t offset,
            pointer_offset off_mode,
            FileSizeFn&& file_size_fn
        ) {
            return seek_pos_common(read_pointer, write_pointer, pointer_mode::combined, offset, off_mode, pointer::read, std::forward<FileSizeFn>(file_size_fn));
        }
    }
}

#endif /* SRC_FILE_INTERNAL */
