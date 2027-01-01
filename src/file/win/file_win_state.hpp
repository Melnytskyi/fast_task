// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_FILE_WIN_STATE
#define SRC_FILE_WIN_STATE

#ifdef _WIN32

#ifndef NOMINMAX
    #define NOMINMAX
#endif
#include <Windows.h>
#include <io.h>
#include <winternl.h>

#include <atomic>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "../file_internal.hpp"
#include <fast_task/interrupt.hpp>
#include <fast_task/task.hpp>
#include <tasks/core/execution/context_switch.hpp>
#include <tasks/core/execution/executors_local.hpp>
#include <tasks/core/execution/task_access.hpp>
#include <tasks/core/execution/worker.hpp>
#include <tasks/core/notify/driver.hpp>
#include <tasks/core/notify/io_deadline.hpp>
#include <tasks/core/pool/router.hpp>
#include <tasks/core/runtime/allocators.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/core/runtime/wait_word.hpp>
#include <tasks/io/io_reactor.hpp>
#include <tasks/io/win/win_io_cancel.hpp>
#include <tasks/io/win_io.hpp>

namespace fast_task::file {
    inline io_errors win_error_to_io_error(DWORD err) noexcept {
        switch (err) {
        case ERROR_HANDLE_EOF:
            return io_errors::eof;
        case ERROR_OPERATION_ABORTED:
            return io_errors::operation_canceled;
        case ERROR_NOT_ENOUGH_MEMORY:
            return io_errors::no_enough_memory;
        case ERROR_INVALID_USER_BUFFER:
            return io_errors::invalid_user_buffer;
        case ERROR_NOT_ENOUGH_QUOTA:
            return io_errors::no_enough_quota;
        default:
            return io_errors::unknown_error;
        }
    }

    inline io_errors ntstatus_to_io_error(NTSTATUS st) noexcept {
        switch (st) {
        case static_cast<NTSTATUS>(0xC0000011L): // STATUS_END_OF_FILE
            return io_errors::eof;
        case static_cast<NTSTATUS>(0xC0000120L): // STATUS_CANCELLED
            return io_errors::operation_canceled;
        case static_cast<NTSTATUS>(0xC037002BL): // STATUS_VID_INSUFFICIENT_RESOURCES_RESERVE
            return io_errors::no_enough_memory;
        case static_cast<NTSTATUS>(0x80000005L): // STATUS_BUFFER_OVERFLOW
            return io_errors::invalid_user_buffer;
        case static_cast<NTSTATUS>(0xC0000017L): // STATUS_NO_MEMORY
            return io_errors::no_enough_quota;
        default:
            return io_errors::unknown_error;
        }
    }

    inline void set_overlapped_offset(OVERLAPPED& ov, uint64_t offset) noexcept {
        ov.Offset = static_cast<DWORD>(offset & 0xFFFFFFFFULL);
        ov.OffsetHigh = static_cast<DWORD>((offset >> 32) & 0xFFFFFFFFULL);
    }

    // Embedded directly inside file_manager so file_handle::open performs a single heap allocation.
    struct FT_API_LOCAL file_pending_state {
        static constexpr uint64_t close_bit = 1u;
        static constexpr uint64_t op_inc = 2u;

        std::atomic<void*> handle{nullptr};
        std::atomic<uint64_t> state{0}; // (pending_ops << 1) | close_bit
        std::atomic<uint32_t> refs{1};
        std::atomic<uint64_t> write_pointer{0};
        std::atomic<uint64_t> read_pointer{0};
        uint64_t iocp_epoch = 0;
        pointer_mode pmode = pointer_mode::combined;
        wait_word pending_wait;
        bool skip_iocp_on_success = false;

        void advance_read(uint64_t delta) noexcept {
            if (delta == 0)
                return;
            if (pmode == pointer_mode::separated) {
                read_pointer.fetch_add(delta, std::memory_order_acq_rel);
            } else {
                const uint64_t next = read_pointer.fetch_add(delta, std::memory_order_acq_rel) + delta;
                write_pointer.store(next, std::memory_order_release);
            }
        }

        void advance_write(uint64_t delta) noexcept {
            if (delta == 0)
                return;
            if (pmode == pointer_mode::separated) {
                write_pointer.fetch_add(delta, std::memory_order_acq_rel);
            } else {
                const uint64_t next = write_pointer.fetch_add(delta, std::memory_order_acq_rel) + delta;
                read_pointer.store(next, std::memory_order_release);
            }
        }

        void add_ref() noexcept {
            refs.fetch_add(1, std::memory_order_relaxed);
        }

        void release_ref() noexcept;

        size_t pending_count() const noexcept {
            return static_cast<size_t>(state.load(std::memory_order_acquire) >> 1);
        }

        bool begin_op() noexcept {
            uint64_t cur = state.load(std::memory_order_acquire);
            for (;;) {
                if ((cur & close_bit) != 0)
                    return false;
                if (handle.load(std::memory_order_acquire) == nullptr)
                    return false;
                if (state.compare_exchange_weak(cur, cur + op_inc, std::memory_order_acq_rel, std::memory_order_acquire))
                    return true;
            }
        }

        void close_handle_once() noexcept {
            void* h = handle.exchange(nullptr, std::memory_order_acq_rel);
            if (h != nullptr) {
                io::unregister_handle(h);
                CloseHandle(h);
            }
        }

        void end_op() noexcept {
            const uint64_t prev = state.fetch_sub(op_inc, std::memory_order_acq_rel);
            if ((prev >> 1) == 1) {
                if ((prev & close_bit) != 0)
                    close_handle_once();
                pending_wait.bump();
            }
        }

        void request_close() noexcept {
            const uint64_t prev = state.fetch_or(close_bit, std::memory_order_acq_rel);
            if ((prev >> 1) == 0)
                close_handle_once();
        }

    protected:
        ~file_pending_state() noexcept {
            close_handle_once();
        }
    };

    // Pooled (medium_256_allocator) eager async file operation with zero malloc and zero task_object.
    class FT_API_LOCAL File_ final : public io::io_request {
    public:
        using on_done_fn = void (*)(File_*, void*) noexcept;

    private:
        wait_word awaiters;
        uint8_t* owned_ptr = nullptr;
        uint32_t owned_cap = 0;
        file_pending_state* pending_state = nullptr;
        on_done_fn on_done = nullptr;
        void* on_done_ctx = nullptr;
        void* handle = nullptr;
        char* buffer = nullptr;
        uint64_t offset = 0;
        uint32_t buffer_size = 0;
        uint32_t fullifed_bytes = 0;
        std::atomic<uint32_t> refs{1};
        std::atomic<bool> fullifed{false};
        std::atomic<bool> cancel_requested{false};
        std::atomic<bool> in_flight{false};
        bool is_read = false;
        bool required_full = false;
        bool owning_buf = false;
        bool advance_cursor = false;
        io_errors error = io_errors::no_error;

        static void iocp_callback([[maybe_unused]] void*, io::io_request* overlapped, unsigned long dwBytesTransferred) noexcept;
        File_(file_pending_state* ps, void* h, const char* buf, uint32_t size, uint64_t off, bool read_op, bool req_full, bool own_buf, bool adv_cursor);

        template <typename... Args>
        static File_* make_pooled(Args&&... args) {
            static_assert(sizeof(File_) <= medium_256_allocator::block_size - sizeof(uint16_t),
                          "File_ exceeds medium_256_allocator block payload");
            static_assert(alignof(File_) <= 64, "File_ alignment exceeds medium pool alignment");
            void* raw = alloc_pool_256();
            try {
                return ::new (raw) File_(std::forward<Args>(args)...);
            } catch (...) {
                free_pool_256(raw);
                throw;
            }
        }

        void finish(io_errors err, bool had_in_flight_ref) noexcept;
        void resubmit() noexcept;
        void handle_progress(uint32_t len) noexcept;
        void handle_win_error(DWORD err, uint32_t len) noexcept;
        void handle_status(NTSTATUS st, uint32_t len) noexcept;

    public:
        ~File_() noexcept;

        static File_* command_read_owned(file_pending_state* ps, void* h, uint32_t size, uint64_t off, bool req_full, bool adv_cursor = false);
        static File_* command_read_borrowed(file_pending_state* ps, void* h, uint8_t* buf, uint32_t size, uint64_t off, bool req_full, bool adv_cursor = false);
        static File_* command_write_borrowed(file_pending_state* ps, void* h, const uint8_t* buf, uint32_t size, uint64_t off, bool adv_cursor = false);

        void add_ref() noexcept;
        void release_ref() noexcept;
        bool owns_buffer() const noexcept { return owning_buf; }
        void set_on_done(on_done_fn cb, void* ctx) noexcept;
        void* take_on_done_ctx() noexcept;
        void start(bool already_begun = false);
        void cancel() noexcept;
        void cancel_and_drain() noexcept;
        bool is_done() const noexcept;
        io_errors get_error_raw() const noexcept;
        uint32_t bytes_transferred() const noexcept;
        std::vector<uint8_t> take_buffer();
        std::vector<uint8_t> copy_buffer() const;
        void await() noexcept;
        bool enter_wait(const task& t, enter_state& state) noexcept;
        bool enter_wait_until(const task& t, enter_state& state, enter_state& timer_state, fast_task::time_point tp) noexcept;
        bool enter_cancel(const task& t, enter_state& state) noexcept;
    };

    // Strict zero-alloc async state embedded directly inside opaque_file_state.
    struct FT_API_LOCAL file_enter_state final : io::io_request {
        task awaiting_task;
        io::detail::win_native_waiter* waiter = nullptr;
        file_pending_state* pending_state = nullptr;
        void* handle = nullptr;
        uint32_t* out_bytes = nullptr;
        char* buffer = nullptr;
        uint64_t offset = 0;
        uint32_t buffer_size = 0;
        uint32_t fullifed_bytes = 0;
        bool is_read = false;
        bool required_full = false;
        bool has_pending_op = false;
        bool advance_cursor = false;
        io_errors error = io_errors::no_error;
        io_deadline_node* awaiter_deadline = nullptr;
        bool awaiter_timed_out = false;
        std::atomic<bool> in_flight{false};
        std::atomic<bool> cancelled_by_dtor{false};

        static void cb([[maybe_unused]] void*, io::io_request* overlapped, unsigned long dwBytesTransferred) noexcept;
        file_enter_state(file_pending_state* ps, void* h, char* buf, uint32_t size, uint64_t off, bool read_op, bool req_full, uint32_t* out_b, bool adv_cursor = false, io::detail::win_native_waiter* w = nullptr) noexcept;
        ~file_enter_state() noexcept;

        void finish(io_errors err) noexcept;
        void resubmit() noexcept;
        void handle_progress(uint32_t len) noexcept;
        void handle_win_error(DWORD err, uint32_t len) noexcept;
        void handle_status(NTSTATUS st, uint32_t len) noexcept;
        bool start(const task& t, fast_task::time_point deadline = fast_task::time_point::max());
    };
}

#endif /* _WIN32 */

#endif /* SRC_FILE_WIN_STATE */
