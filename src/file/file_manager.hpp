// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_FILE_MANAGER
#define SRC_FILE_MANAGER

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#include "file_internal.hpp"
#ifdef _WIN32
    #include "win/file_win_state.hpp"
#else
    #include "linux/file_linux_state.hpp"
#endif

namespace fast_task::file {
#ifndef _WIN32
    namespace user_flags {
        enum _ : uint16_t {
            delete_on_close = 1,
            no_buffering = 2
        };
    }
#endif

    class FT_API_LOCAL file_manager final : public file_pending_state {
#ifdef _WIN32
        void* _handle = nullptr;
        bool make_append = false;
#else
        int _handle = -1;
        std::atomic<uint8_t> write_eagain_streak{0};
        uint16_t uflags = 0;

        bool try_nowait_read(uint64_t offset, char* buf, uint32_t size, bool required_full, uint32_t& out_bytes, io_error& out_err) noexcept;
        bool try_nowait_write(uint64_t offset, const char* buf, uint32_t size, uint32_t& out_bytes, io_error& out_err) noexcept;
        uint32_t run_blocking_native_read(uint64_t offset, uint8_t* data, uint32_t size, bool require_all);
        uint32_t run_blocking_native_write(uint64_t offset, const uint8_t* data, uint32_t size);
#endif

        int64_t _file_size();

        bool is_win_append_mode() const noexcept {
#ifdef _WIN32
            return make_append;
#else
            return false;
#endif
        }

        uint32_t blocking_read_at(uint64_t offset, uint8_t* data, uint32_t size, bool require_all, bool adv_cursor);
        void blocking_write_at(uint64_t offset, const uint8_t* data, uint32_t size, bool adv_cursor);
        future_ptr<uint32_t> fut_read_borrowed_impl(uint64_t offset, uint8_t* data, uint32_t size, bool require_all, bool adv_cursor);
        future_ptr<void> fut_write_impl(uint64_t offset, const uint8_t* data, uint32_t size, bool adv_cursor);
        bool enter_read_impl(const task& t, opaque_file_state& state, uint64_t offset, uint8_t* data, uint32_t size, bool require_all, uint32_t& out_bytes, bool adv_cursor, void* waiter = nullptr, fast_task::time_point dl = fast_task::time_point::max());
        bool enter_write_impl(const task& t, opaque_file_state& state, uint64_t offset, const uint8_t* data, uint32_t size, bool adv_cursor, void* waiter = nullptr, fast_task::time_point dl = fast_task::time_point::max());

    public:
        file_manager() = default;

        static file_manager* open(const std::filesystem::path& path, open_mode open, on_open_action action, share_mode share, file_flags flags, pointer_mode pmode, std::string* err_out = nullptr, io_error* err_code_out = nullptr);
        void close_and_release() noexcept;

        uint32_t read(uint8_t* data, uint32_t size, bool require_all);
        uint32_t read_at(uint64_t offset, uint8_t* data, uint32_t size, bool require_all);
        void write_inline(const uint8_t* data, uint32_t size);
        void write_inline_at(uint64_t offset, const uint8_t* data, uint32_t size);
        void append_inline(const uint8_t* data, uint32_t size);

        File_* fmake_read(uint32_t size, bool require_all);
        File_* fmake_read_at(uint64_t offset, uint32_t size, bool require_all);
        File_* fmake_read_borrowed(uint8_t* data, uint32_t size, bool require_all);
        File_* fmake_read_at_borrowed(uint64_t offset, uint8_t* data, uint32_t size, bool require_all);
        File_* fmake_write(const uint8_t* data, uint32_t size);
        File_* fmake_write_at(uint64_t offset, const uint8_t* data, uint32_t size);
        File_* fmake_append(const uint8_t* data, uint32_t size);

        future_ptr<std::vector<uint8_t>> fut_read(uint32_t size, bool require_all);
        future_ptr<std::vector<uint8_t>> fut_read_at(uint64_t offset, uint32_t size, bool require_all);
        future_ptr<uint32_t> fut_read_borrowed(uint8_t* data, uint32_t size, bool require_all);
        future_ptr<uint32_t> fut_read_at_borrowed(uint64_t offset, uint8_t* data, uint32_t size, bool require_all);
        future_ptr<void> fut_write(const uint8_t* data, uint32_t size);
        future_ptr<void> fut_write_at(uint64_t offset, const uint8_t* data, uint32_t size);
        future_ptr<void> fut_append(const uint8_t* data, uint32_t size);

        bool enter_read(const task& t, opaque_file_state& state, uint8_t* data, uint32_t size, bool require_all, uint32_t& out_bytes, fast_task::time_point dl = fast_task::time_point::max());
        bool enter_read_at(const task& t, opaque_file_state& state, uint64_t offset, uint8_t* data, uint32_t size, bool require_all, uint32_t& out_bytes, fast_task::time_point dl = fast_task::time_point::max());
        bool enter_write(const task& t, opaque_file_state& state, const uint8_t* data, uint32_t size, fast_task::time_point dl = fast_task::time_point::max());
        bool enter_write_at(const task& t, opaque_file_state& state, uint64_t offset, const uint8_t* data, uint32_t size, fast_task::time_point dl = fast_task::time_point::max());
        bool enter_append(const task& t, opaque_file_state& state, const uint8_t* data, uint32_t size, fast_task::time_point dl = fast_task::time_point::max());

        bool seek_pos(int64_t offset, pointer_offset off_mode, pointer ptr);
        bool seek_pos(int64_t offset, pointer_offset off_mode);
        int64_t tell_pos(pointer ptr);
        bool flush();
        int64_t file_size();
        std::string get_path() const;

#ifdef _WIN32
        void* get_handle() const noexcept { return _handle; }
#else
        int get_handle() const noexcept { return _handle; }
#endif
    };
}

#endif /* SRC_FILE_MANAGER */
