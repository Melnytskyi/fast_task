// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_FILE_INTERNAL
#define SRC_FILE_INTERNAL

#include <atomic>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

#include <fast_task/file.hpp>
#include <fast_task/task/future.hpp>

namespace fast_task::file {
    class File_;
    class file_manager;

    namespace internal {
        FT_API_LOCAL void sync_file_state_noop_dtor(void*) noexcept;

        [[noreturn]] void io_error_to_exception(io_error error);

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
                if (offset < 0)
                    return false;
                assign(static_cast<uint64_t>(offset));
                return true;
            case pointer_offset::current: {
                auto add_checked = [](uint64_t base, int64_t off, uint64_t& out) noexcept -> bool {
                    if (off < 0) {
                        const uint64_t mag = static_cast<uint64_t>(-(off + 1)) + 1u;
                        if (mag > base)
                            return false;
                        out = base - mag;
                        return true;
                    }
                    out = base + static_cast<uint64_t>(off);
                    return true;
                };
                if (pmode == pointer_mode::separated) {
                    auto& target = (ptr == pointer::read) ? read_pointer : write_pointer;
                    uint64_t cur = target.load(std::memory_order_acquire);
                    for (;;) {
                        uint64_t next = 0;
                        if (!add_checked(cur, offset, next))
                            return false;
                        if (target.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire))
                            return true;
                    }
                } else {
                    uint64_t cur = write_pointer.load(std::memory_order_acquire);
                    for (;;) {
                        uint64_t next = 0;
                        if (!add_checked(cur, offset, next))
                            return false;
                        if (write_pointer.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                            read_pointer.store(next, std::memory_order_release);
                            return true;
                        }
                    }
                }
            }
            case pointer_offset::end: {
                const int64_t size = file_size_fn();
                if (size < 0)
                    return false;
                if (offset < 0) {
                    const uint64_t mag = static_cast<uint64_t>(-(offset + 1)) + 1u;
                    if (mag > static_cast<uint64_t>(size))
                        return false;
                    assign(static_cast<uint64_t>(size) - mag);
                } else {
                    assign(static_cast<uint64_t>(size) + static_cast<uint64_t>(offset));
                }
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
