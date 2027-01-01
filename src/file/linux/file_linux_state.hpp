// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_FILE_LINUX_STATE
#define SRC_FILE_LINUX_STATE

#ifndef _WIN32

#include <errno.h>
#include <fcntl.h>
#ifdef __linux__
    #include <linux/magic.h>
    #include <sys/statfs.h>
#endif
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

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
#include <tasks/io/linux/linux_io_cancel.hpp>
#include <tasks/io/linux_io.hpp>
#include <tasks/io/worker_io.hpp>

namespace fast_task::file {
    inline io_errors errno_to_io_error(int err) noexcept {
        switch (err) {
        case 0:
            return io_errors::eof;
        case ENOMEM:
            return io_errors::no_enough_memory;
        case ENOBUFS:
        case EFAULT:
            return io_errors::invalid_user_buffer;
        case EDQUOT:
        case ENOSPC:
            return io_errors::no_enough_quota;
        case ECANCELED:
            return io_errors::operation_canceled;
        default:
            return io_errors::unknown_error;
        }
    }

    inline bool is_retryable_errno(int err) noexcept {
        return err == EINTR || err == EAGAIN
    #if EWOULDBLOCK != EAGAIN
               || err == EWOULDBLOCK
    #endif
            ;
    }

    inline bool is_memfs_fd(int fd) noexcept {
#ifdef __linux__
        struct stat st{};
        if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))
            return false;
        struct statfs sfs{};
        if (::fstatfs(fd, &sfs) != 0)
            return false;
        const auto t = static_cast<unsigned long>(sfs.f_type);
        return t == TMPFS_MAGIC || t == RAMFS_MAGIC;
#else
        (void)fd;
        return false;
#endif
    }

    inline constexpr uint32_t MEMFS_DIRECT_MAX_BYTES = 65536u;

    // Embedded directly inside file_manager so file_handle::open uses exec_128_allocator (zero malloc).
    struct FT_API_LOCAL file_pending_state {
        static constexpr uint64_t close_bit = 1u;
        static constexpr uint64_t close_waiter_bit = 2u;
        static constexpr uint64_t op_inc = 4u;

        enum fast_io_mode_e : uint8_t {
            mode_unknown = 0,
            mode_rwf_nowait = 1,
            mode_memfs_direct = 2,
            mode_async_only = 3,
        };

        static constexpr uint32_t op_shard_count = 32;
        static constexpr uint64_t ref_draining_bit = 1u;
        static constexpr uint64_t ref_inc = 4u;
        static constexpr uint64_t ref_delta_bias = uint64_t{1} << 62;
        static constexpr uint64_t shard_closed_bit = uint64_t{1} << 63;

        struct alignas(64) op_shard {
            std::atomic<int64_t> delta{0};
            std::atomic<uint64_t> ref_delta{ref_delta_bias};
        };

        std::atomic<int> handle{-1};
        bool delete_on_close = false;
        pointer_mode pmode = pointer_mode::combined;
        std::atomic<uint8_t> fast_io_mode{mode_unknown};
        std::unique_ptr<std::string> delete_path;
        std::atomic<uint64_t> state{0}; // (base_ops << 2) | close_waiter_bit | close_bit
        std::atomic<uint64_t> refs{ref_inc}; // (signed base_refs << 2) | ref_draining_bit
        std::atomic<uint64_t> write_pointer{0};
        std::atomic<uint64_t> read_pointer{0};
        std::atomic<op_shard*> shards{nullptr};
        wait_word pending_wait;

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

        void finish_direct_read(int fd, uint64_t offset, char* buf, uint32_t size, bool required_full, uint32_t& out_bytes, io_errors& out_err) const noexcept {
            out_err = io_errors::no_error;
            while (out_bytes < size) {
                const uint32_t rem = size - out_bytes;
                ssize_t n;
                do {
                    n = (offset == UINT64_MAX)
                            ? ::read(fd, buf + out_bytes, rem)
                            : ::pread(fd, buf + out_bytes, rem, static_cast<off_t>(offset + out_bytes));
                } while (n < 0 && errno == EINTR);
                if (n > 0) {
                    out_bytes += static_cast<uint32_t>(n);
                } else if (n == 0) {
                    out_err = (!required_full) ? io_errors::no_error : io_errors::eof;
                    return;
                } else {
                    const int err = errno;
                    if (is_retryable_errno(err))
                        continue;
                    out_err = errno_to_io_error(err);
                    return;
                }
            }
        }

        void finish_direct_write(int fd, uint64_t offset, const char* buf, uint32_t size, uint32_t& out_bytes, io_errors& out_err) const noexcept {
            out_err = io_errors::no_error;
            while (out_bytes < size) {
                const uint32_t rem = size - out_bytes;
                ssize_t n;
                if (offset == UINT64_MAX) {
                    n = io::detail::raw_pwrite_append(fd, buf + out_bytes, rem);
                    if (n < 0) {
                        const int err = static_cast<int>(-n);
                        if (err == ENOTSUP || err == EOPNOTSUPP || err == ENOSYS || err == EINVAL) {
                            const int32_t fb = io::detail::fallback_append_write(fd, buf + out_bytes, rem);
                            if (fb < 0) {
                                errno = -fb;
                                n = -1;
                            } else {
                                n = fb;
                            }
                        } else {
                            errno = err;
                        }
                    }
                } else {
                    do {
                        n = ::pwrite(fd, buf + out_bytes, rem, static_cast<off_t>(offset + out_bytes));
                    } while (n < 0 && errno == EINTR);
                }
                if (n > 0) {
                    out_bytes += static_cast<uint32_t>(n);
                } else if (n == 0) {
                    out_err = io_errors::eof;
                    return;
                } else {
                    const int err = errno;
                    if (is_retryable_errno(err))
                        continue;
                    out_err = errno_to_io_error(err);
                    return;
                }
            }
        }

        // Returns >= 0 shard index if ref was accounted in shards[idx].ref_delta, -1 if in `refs`,
        // or -2 if manager is already at zero refs and being destroyed (C-08).
        int8_t add_ref() noexcept {
            if (op_shard* s = shards.load(std::memory_order_acquire)) {
                const uint32_t idx = current_shard_index();
                uint64_t cur = s[idx].ref_delta.load(std::memory_order_relaxed);
                while ((cur & shard_closed_bit) == 0) {
                    if (s[idx].ref_delta.compare_exchange_weak(
                            cur, cur + 1, std::memory_order_acq_rel, std::memory_order_relaxed)) {
                        return static_cast<int8_t>(idx);
                    }
                }
            }
            uint64_t cur = refs.load(std::memory_order_acquire);
            for (;;) {
                if (cur == ref_draining_bit)
                    return -2;
                if (refs.compare_exchange_weak(cur, cur + ref_inc, std::memory_order_acq_rel, std::memory_order_acquire))
                    return -1;
            }
        }

        void release_ref(int8_t shard_idx = -1) noexcept;
        void release_manager_ref() noexcept;

        static uint32_t current_shard_index() noexcept {
            static std::atomic<uint32_t> next_shard{0};
            thread_local uint32_t my_shard = next_shard.fetch_add(1, std::memory_order_relaxed) & (op_shard_count - 1u);
            return my_shard;
        }

        void ensure_shards_installed() noexcept {
            if (shards.load(std::memory_order_acquire) != nullptr)
                return;
            op_shard* fresh = new (std::nothrow) op_shard[op_shard_count];
            if (!fresh)
                return;
            op_shard* expected = nullptr;
            if (!shards.compare_exchange_strong(expected, fresh, std::memory_order_acq_rel, std::memory_order_acquire))
                delete[] fresh;
        }

        int64_t total_pending_signed() const noexcept {
            int64_t sum = static_cast<int64_t>(state.load(std::memory_order_acquire) >> 2);
            if (const op_shard* s = shards.load(std::memory_order_acquire)) {
                for (uint32_t i = 0; i < op_shard_count; ++i)
                    sum += s[i].delta.load(std::memory_order_acquire);
            }
            return sum;
        }

        size_t pending_count() const noexcept {
            const int64_t n = total_pending_signed();
            return n > 0 ? static_cast<size_t>(n) : 0u;
        }

        bool begin_op() noexcept {
            if (handle.load(std::memory_order_acquire) == -1)
                return false;
            if (const op_shard* s = shards.load(std::memory_order_acquire)) {
                const uint32_t idx = current_shard_index();
                // Single seq_cst RMW pairs with request_close() (one lock xadd on x86-64).
                const_cast<op_shard*>(s)[idx].delta.fetch_add(1, std::memory_order_seq_cst);
                if ((state.load(std::memory_order_acquire) & close_bit) != 0) {
                    const_cast<op_shard*>(s)[idx].delta.fetch_sub(1, std::memory_order_seq_cst);
                    if (total_pending_signed() == 0) {
                        close_handle_once();
                        if ((state.load(std::memory_order_acquire) & close_waiter_bit) != 0)
                            pending_wait.bump();
                    }
                    return false;
                }
                return true;
            }
            const uint64_t prev = state.fetch_add(op_inc, std::memory_order_acq_rel);
            if ((prev & close_bit) != 0) {
                end_op();
                return false;
            }
            // Lazily shard once concurrent ops are detected on a shared file_handle (F-2).
            if ((prev >> 2) >= 2 && shards.load(std::memory_order_relaxed) == nullptr)
                ensure_shards_installed();
            return true;
        }

        void close_handle_once() noexcept {
            const int fd = handle.exchange(-1, std::memory_order_acq_rel);
            if (fd != -1) {
                io::unregister_fixed_fd(fd);
                ::close(fd);
                if (delete_on_close && delete_path && !delete_path->empty())
                    ::unlink(delete_path->c_str());
            }
        }

        void end_op() noexcept {
            if (const op_shard* s = shards.load(std::memory_order_acquire)) {
                const uint32_t idx = current_shard_index();
                const_cast<op_shard*>(s)[idx].delta.fetch_sub(1, std::memory_order_acq_rel);
                // Read-mostly check: stays Shared in L1D across all cores while file is open.
                const uint64_t st = state.load(std::memory_order_acquire);
                if ((st & (close_bit | close_waiter_bit)) != 0) {
                    std::atomic_thread_fence(std::memory_order_seq_cst);
                    if (total_pending_signed() == 0) {
                        if ((st & close_bit) != 0)
                            close_handle_once();
                        if ((st & close_waiter_bit) != 0)
                            pending_wait.bump();
                    }
                }
                return;
            }
            const uint64_t prev = state.fetch_sub(op_inc, std::memory_order_acq_rel);
            if ((prev >> 2) == 1) {
                if ((prev & close_bit) != 0)
                    close_handle_once();
                if ((prev & close_waiter_bit) != 0)
                    pending_wait.bump();
            }
        }

        void request_close() noexcept {
            state.fetch_or(close_bit, std::memory_order_seq_cst);
            std::atomic_thread_fence(std::memory_order_seq_cst);
            if (total_pending_signed() == 0)
                close_handle_once();
        }

    protected:
        ~file_pending_state() noexcept {
            close_handle_once();
            delete[] shards.load(std::memory_order_relaxed);
        }
    };

    // Pooled (medium_256_allocator) eager async file operation with zero malloc and zero task_object.
    class FT_API_LOCAL File_ final : public io::io_request {
    public:
        using on_done_fn = void (*)(File_*, void*) noexcept;

    private:
        wait_word awaiters;
        std::vector<uint8_t> owned_buf;
        file_pending_state* pending_state = nullptr;
        on_done_fn on_done = nullptr;
        void* on_done_ctx = nullptr;
        char* buffer = nullptr;
        uint64_t offset = 0;
        uint32_t buffer_size = 0;
        uint32_t fullifed_bytes = 0;
        int handle = -1;
        std::atomic<uint32_t> refs{1};
        std::atomic<bool> fullifed{false};
        bool is_read = false;
        bool required_full = false;
        bool owning_buf = false;
        bool has_pending_op = false;
        bool advance_cursor = false;
        int8_t ref_shard_idx = -1;
        io_errors error = io_errors::no_error;

        static void iocp_callback(io::io_request* overlapped, int32_t res, uint32_t) noexcept;

        File_(file_pending_state* ps, int fd, const char* buf, uint32_t size, uint64_t off, bool read_op, bool req_full, bool own_buf, bool adv_cursor);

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
        void handle_error(int err) noexcept;

    public:
        ~File_() noexcept;

        static File_* command_read_owned(file_pending_state* ps, int fd, uint32_t size, uint64_t off, bool req_full, bool adv_cursor = false);
        static File_* command_read_borrowed(file_pending_state* ps, int fd, uint8_t* buf, uint32_t size, uint64_t off, bool req_full, bool adv_cursor = false);
        static File_* command_write_borrowed(file_pending_state* ps, int fd, const uint8_t* buf, uint32_t size, uint64_t off, bool adv_cursor = false);

        void add_ref() noexcept;
        void release_ref() noexcept;
        void adopt_pending_op() noexcept { has_pending_op = true; }
        bool owns_buffer() const noexcept { return owning_buf; }
        void set_on_done(on_done_fn cb, void* ctx) noexcept;
        void* take_on_done_ctx() noexcept;
        void flush_and_poll_if_pending() const noexcept;
        void set_partial_progress(uint32_t done) noexcept;
        void start(bool allow_batch = true, bool already_begun = false);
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
        file_pending_state* pending_state = nullptr;
        uint32_t* out_bytes = nullptr;
        char* buffer = nullptr;
        uint64_t offset = 0;
        uint32_t buffer_size = 0;
        uint32_t fullifed_bytes = 0;
        int handle = -1;
        bool is_read = false;
        bool required_full = false;
        bool has_pending_op = false;
        bool advance_cursor = false;
        io_errors error = io_errors::no_error;
        io_deadline_node* awaiter_deadline = nullptr;
        bool awaiter_timed_out = false;
        std::atomic<bool> cancelled_by_dtor{false};

        static void cb(io::io_request* overlapped, int32_t res, uint32_t) noexcept;
        file_enter_state(file_pending_state* ps, int fd, char* buf, uint32_t size, uint64_t off, bool read_op, bool req_full, uint32_t* out_b, bool adv_cursor = false) noexcept;
        ~file_enter_state() noexcept;

        void finish(io_errors err) noexcept;
        void resubmit() noexcept;
        void handle_progress(uint32_t len) noexcept;
        void handle_error(int err) noexcept;
        bool start_after_begin(const task& t, uint32_t initial_bytes, bool already_begun, fast_task::time_point deadline = fast_task::time_point::max());
    };

    void store_sync_file_enter_result(opaque_file_state& state, io_errors err, uint32_t bytes) noexcept;
}

#endif /* !_WIN32 */

#endif /* SRC_FILE_LINUX_STATE */
