// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_FILE_INTERNAL
#define SRC_FILE_INTERNAL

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

        // --- file_manager platform bridge ---
        file_manager* fm_open(const std::filesystem::path& path, open_mode open, on_open_action action, share_mode share, file_flags flags, pointer_mode pmode, std::string* err_out);
        void fm_close_and_release(file_manager* fm) noexcept;
        mutex* fm_mimic_mutex(file_manager* fm) noexcept;
        void fm_enable_mimic_mutex(file_manager* fm);

        uint32_t fm_read(file_manager* fm, uint8_t* data, uint32_t size, bool require_all);
        uint32_t fm_read_at(file_manager* fm, uint64_t offset, uint8_t* data, uint32_t size, bool require_all);
        void fm_write_inline(file_manager* fm, const uint8_t* data, uint32_t size);
        void fm_write_inline_at(file_manager* fm, uint64_t offset, const uint8_t* data, uint32_t size);
        void fm_append_inline(file_manager* fm, const uint8_t* data, uint32_t size);

        bool fm_seek_pos(file_manager* fm, int64_t offset, pointer_offset off_mode, pointer ptr);
        bool fm_seek_pos(file_manager* fm, int64_t offset, pointer_offset off_mode);
        int64_t fm_tell_pos(file_manager* fm, pointer ptr);
        bool fm_flush(file_manager* fm);
        int64_t fm_file_size(file_manager* fm);
        std::string fm_get_path(const file_manager* fm);

        File_* fm_fmake_read(file_manager* fm, uint32_t size, bool require_all);
        File_* fm_fmake_read_at(file_manager* fm, uint64_t offset, uint32_t size, bool require_all);
        File_* fm_fmake_read_borrowed(file_manager* fm, uint8_t* data, uint32_t size, bool require_all);
        File_* fm_fmake_read_at_borrowed(file_manager* fm, uint64_t offset, uint8_t* data, uint32_t size, bool require_all);
        File_* fm_fmake_write(file_manager* fm, const uint8_t* data, uint32_t size);
        File_* fm_fmake_write_at(file_manager* fm, uint64_t offset, const uint8_t* data, uint32_t size);
        File_* fm_fmake_append(file_manager* fm, const uint8_t* data, uint32_t size);

        future_ptr<std::vector<uint8_t>> fm_fut_read(file_manager* fm, uint32_t size, bool require_all);
        future_ptr<std::vector<uint8_t>> fm_fut_read_at(file_manager* fm, uint64_t offset, uint32_t size, bool require_all);
        future_ptr<uint32_t> fm_fut_read_borrowed(file_manager* fm, uint8_t* data, uint32_t size, bool require_all);
        future_ptr<uint32_t> fm_fut_read_at_borrowed(file_manager* fm, uint64_t offset, uint8_t* data, uint32_t size, bool require_all);
        future_ptr<void> fm_fut_write(file_manager* fm, const uint8_t* data, uint32_t size);
        future_ptr<void> fm_fut_write_at(file_manager* fm, uint64_t offset, const uint8_t* data, uint32_t size);
        future_ptr<void> fm_fut_append(file_manager* fm, const uint8_t* data, uint32_t size);

        bool fm_enter_read(file_manager* fm, const task& t, opaque_file_state& state, uint8_t* data, uint32_t size, bool require_all, uint32_t& out_bytes);
        bool fm_enter_read_at(file_manager* fm, const task& t, opaque_file_state& state, uint64_t offset, uint8_t* data, uint32_t size, bool require_all, uint32_t& out_bytes);
        bool fm_enter_write(file_manager* fm, const task& t, opaque_file_state& state, const uint8_t* data, uint32_t size);
        bool fm_enter_write_at(file_manager* fm, const task& t, opaque_file_state& state, uint64_t offset, const uint8_t* data, uint32_t size);
        bool fm_enter_append(file_manager* fm, const task& t, opaque_file_state& state, const uint8_t* data, uint32_t size);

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

        // Shared seek_pos/tell_pos logic for Linux and Windows file_manager (P-01).
        template <class FileSizeFn>
        inline bool seek_pos_common(
            uint64_t& read_pointer,
            uint64_t& write_pointer,
            pointer_mode pmode,
            int64_t offset,
            pointer_offset off_mode,
            pointer ptr,
            FileSizeFn&& file_size_fn
        ) {
            auto assign = [&](uint64_t pos) {
                if (pmode == pointer_mode::separated) {
                    if (ptr == pointer::read)
                        read_pointer = pos;
                    else if (ptr == pointer::write)
                        write_pointer = pos;
                } else {
                    read_pointer = write_pointer = pos;
                }
            };
            switch (off_mode) {
            case pointer_offset::begin:
                assign(static_cast<uint64_t>(offset));
                return true;
            case pointer_offset::current:
                if (pmode == pointer_mode::separated) {
                    if (ptr == pointer::read)
                        read_pointer += offset;
                    else if (ptr == pointer::write)
                        write_pointer += offset;
                } else {
                    read_pointer = write_pointer += offset;
                }
                return true;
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
            uint64_t& read_pointer,
            uint64_t& write_pointer,
            int64_t offset,
            pointer_offset off_mode,
            FileSizeFn&& file_size_fn
        ) {
            return seek_pos_common(read_pointer, write_pointer, pointer_mode::combined, offset, off_mode, pointer::read, std::forward<FileSizeFn>(file_size_fn));
        }
    }
}

#endif /* SRC_FILE_INTERNAL */
