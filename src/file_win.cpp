// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifdef _WIN32
    #ifndef NOMINMAX
        #define NOMINMAX
    #endif
    #include <Windows.h>
    #include <io.h>
    #include <winternl.h>

    #include <chrono>
    #include <condition_variable>
    #include <filesystem>
    #include <mutex>
    #include <string>
    #include <thread>
    #include <variant>
    #include <vector>

    #include <fast_task/file.hpp>
    #include <fast_task/interrupt.hpp>
    #include <fast_task/task.hpp>
    #include <fast_task/task/future.hpp>
    #include <tasks/core/execution/context_switch.hpp>
    #include <tasks/core/execution/executors_local.hpp>
    #include <tasks/core/execution/task_access.hpp>
    #include <tasks/core/execution/worker.hpp>
    #include <tasks/core/notify/driver.hpp>
    #include <tasks/core/pool/router.hpp>
    #include <tasks/core/runtime/allocators.hpp>
    #include <tasks/core/runtime/runtime.hpp>
    #include <tasks/core/runtime/wait_word.hpp>
    #include <tasks/io/io_reactor.hpp>
    #include <tasks/io/win_io.hpp>

namespace fast_task::file {
    class File_;
    class file_manager;

    [[noreturn]] static void io_error_to_exception(io_errors error) {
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

    namespace detail {
        void throw_io_error(io_errors error) {
            io_error_to_exception(error);
        }
    }

    static io_errors win_error_to_io_error(DWORD err) noexcept {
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

    static io_errors ntstatus_to_io_error(NTSTATUS st) noexcept {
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

    static void set_overlapped_offset(OVERLAPPED& ov, uint64_t offset) noexcept {
        ov.Offset = static_cast<DWORD>(offset & 0xFFFFFFFFULL);
        ov.OffsetHigh = static_cast<DWORD>((offset >> 32) & 0xFFFFFFFFULL);
    }

    struct FT_API_LOCAL win_native_waiter {
        std::mutex mtx;
        std::condition_variable cv;
        bool done = false;

        void notify() noexcept {
            std::lock_guard<std::mutex> lk(mtx);
            done = true;
            cv.notify_one();
        }

        bool is_done() noexcept {
            std::lock_guard<std::mutex> lk(mtx);
            return done;
        }

        template <class Rep, class Period>
        void wait_for(std::chrono::duration<Rep, Period> dur) {
            std::unique_lock<std::mutex> lk(mtx);
            cv.wait_for(lk, dur, [&] { return done; });
        }
    };

    static void wait_native_io_win(win_native_waiter& w) {
        while (!w.is_done()) {
            if (glob.driver.owns_driver_lock()) {
                interrupt_unsafe_region ir;
                if (!w.is_done())
                    io::io_reactor::poll_all(1);
            } else if (glob.driver.try_claim()) {
                {
                    driver_context::lock_guard dguard(glob.driver, std::adopt_lock);
                    interrupt_unsafe_region ir;
                    if (!w.is_done())
                        io::io_reactor::poll_all(1);
                }
                if (glob.driver.driver_needed())
                    glob.driver.wake_existing_driver_no_spawn();
            } else {
                w.wait_for(std::chrono::milliseconds(1));
            }
        }
    }

    static void cancel_and_drain_win(void* handle, OVERLAPPED* ov, std::atomic<bool>& in_flight) noexcept {
        if (!in_flight.load(std::memory_order_acquire))
            return;
        if (handle)
            (void)::CancelIoEx(handle, ov);
        while (in_flight.load(std::memory_order_acquire)) {
            if (io::io_reactor::is_stopped()) {
                if (io::io_reactor::wait_for_shutdown_drain() ||
                    io::io_reactor::is_shutdown_drained())
                    break;
                if (glob.driver.owns_driver_lock()) {
                    interrupt_unsafe_region ir;
                    (void)io::io_reactor::poll_for_cancel();
                } else if (glob.driver.try_claim()) {
                    driver_context::lock_guard dguard(glob.driver, std::adopt_lock);
                    interrupt_unsafe_region ir;
                    (void)io::io_reactor::poll_for_cancel();
                } else {
                    std::this_thread::yield();
                }
                continue;
            }
            if (glob.driver.owns_driver_lock()) {
                interrupt_unsafe_region ir;
                if (in_flight.load(std::memory_order_acquire))
                    io::io_reactor::poll_all(1);
            } else if (glob.driver.try_claim()) {
                {
                    driver_context::lock_guard dguard(glob.driver, std::adopt_lock);
                    interrupt_unsafe_region ir;
                    if (in_flight.load(std::memory_order_acquire))
                        io::io_reactor::poll_all(1);
                }
                if (glob.driver.driver_needed())
                    glob.driver.wake_existing_driver_no_spawn();
            } else {
                std::this_thread::yield();
            }
        }
    }

    // Embedded directly inside file_manager so file_handle::open performs a single heap allocation.
    struct FT_API_LOCAL file_pending_state {
        static constexpr uint64_t close_bit = 1u;
        static constexpr uint64_t op_inc = 2u;

        std::atomic<void*> handle{nullptr};
        std::atomic<uint64_t> state{0}; // (pending_ops << 1) | close_bit
        std::atomic<uint32_t> refs{1};
        wait_word pending_wait;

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
        std::vector<uint8_t> owned_buf;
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
        io_errors error = io_errors::no_error;

        static void iocp_callback([[maybe_unused]] void*, io::io_request* overlapped, unsigned long dwBytesTransferred) noexcept {
            auto* file = static_cast<File_*>(overlapped);
            if (file->overlapped.Internal)
                file->handle_status(static_cast<NTSTATUS>(file->overlapped.Internal), dwBytesTransferred);
            else
                file->handle_progress(dwBytesTransferred);
        }

        File_(file_pending_state* ps, void* h, const char* buf, uint32_t size, uint64_t off, bool read_op, bool req_full, bool own_buf)
            : io::io_request(&iocp_callback),
              pending_state(ps),
              handle(h),
              buffer(const_cast<char*>(buf)),
              offset(off),
              buffer_size(size),
              is_read(read_op),
              required_full(req_full),
              owning_buf(own_buf) {
            set_overlapped_offset(overlapped, offset);
            if (pending_state)
                pending_state->add_ref();
            if (owning_buf && is_read && buffer_size > 0) {
                owned_buf.resize(buffer_size);
                buffer = reinterpret_cast<char*>(owned_buf.data());
            }
        }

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

        void finish(io_errors err, bool had_in_flight_ref) noexcept {
            error = err;
            file_pending_state* ps = pending_state;
            on_done_fn done_cb = on_done;
            void* done_ctx = on_done_ctx;
            on_done = nullptr;
            on_done_ctx = nullptr;
            in_flight.store(false, std::memory_order_release);
            fullifed.store(true, std::memory_order_release);
            if (had_in_flight_ref && ps)
                ps->end_op();
            awaiters.bump();
            if (done_cb)
                done_cb(this, done_ctx);
            if (had_in_flight_ref)
                release_ref();
        }

        void resubmit() noexcept {
            if (cancel_requested.load(std::memory_order_acquire) || io::io_reactor::is_stopped()) {
                finish(io_errors::operation_canceled, true);
                return;
            }
            const uint64_t new_offset = (offset == UINT64_MAX) ? UINT64_MAX : (offset + fullifed_bytes);
            set_overlapped_offset(overlapped, new_offset);
            io::on_win_op_started();
            BOOL ok = is_read
                          ? ReadFile(handle, buffer + fullifed_bytes, buffer_size - fullifed_bytes, nullptr, &overlapped)
                          : WriteFile(handle, buffer + fullifed_bytes, buffer_size - fullifed_bytes, nullptr, &overlapped);
            if (!ok) {
                const DWORD err = GetLastError();
                if (err != ERROR_IO_PENDING) {
                    io::on_win_op_finished();
                    handle_win_error(err, 0);
                }
            }
        }

        void handle_progress(uint32_t len) noexcept {
            fullifed_bytes += len;
            if (buffer_size > fullifed_bytes)
                resubmit();
            else
                finish(io_errors::no_error, true);
        }

        void handle_win_error(DWORD err, uint32_t len) noexcept {
            if (err == ERROR_IO_PENDING)
                return;
            if (err == ERROR_HANDLE_EOF) {
                if (is_read && !required_full) {
                    finish(io_errors::no_error, true);
                } else {
                    fullifed_bytes += len;
                    finish(io_errors::eof, true);
                }
                return;
            }
            finish(win_error_to_io_error(err), true);
        }

        void handle_status(NTSTATUS st, uint32_t len) noexcept {
            if (st == STATUS_PENDING)
                return;
            if (st == static_cast<NTSTATUS>(0xC0000011L)) { // STATUS_END_OF_FILE
                if (is_read && !required_full) {
                    finish(io_errors::no_error, true);
                } else {
                    fullifed_bytes += len;
                    finish(io_errors::eof, true);
                }
                return;
            }
            finish(ntstatus_to_io_error(st), true);
        }

    public:
        ~File_() noexcept {
            if (pending_state) {
                pending_state->release_ref();
                pending_state = nullptr;
            }
        }

        static File_* command_read_owned(file_pending_state* ps, void* h, uint32_t size, uint64_t off, bool req_full) {
            return make_pooled(ps, h, nullptr, size, off, true, req_full, true);
        }

        static File_* command_read_borrowed(file_pending_state* ps, void* h, uint8_t* buf, uint32_t size, uint64_t off, bool req_full) {
            return make_pooled(ps, h, reinterpret_cast<const char*>(buf), size, off, true, req_full, false);
        }

        static File_* command_write_borrowed(file_pending_state* ps, void* h, const uint8_t* buf, uint32_t size, uint64_t off) {
            return make_pooled(ps, h, reinterpret_cast<const char*>(buf), size, off, false, true, false);
        }

        void add_ref() noexcept {
            refs.fetch_add(1, std::memory_order_relaxed);
        }

        void release_ref() noexcept {
            if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1)
                pool_delete_medium(this);
        }

        void set_on_done(on_done_fn cb, void* ctx) noexcept {
            on_done = cb;
            on_done_ctx = ctx;
        }

        void* take_on_done_ctx() noexcept {
            on_done = nullptr;
            void* ctx = on_done_ctx;
            on_done_ctx = nullptr;
            return ctx;
        }

        void start() {
            if (buffer_size == 0) {
                finish(io_errors::no_error, false);
                return;
            }
            if (pending_state && !pending_state->begin_op()) {
                finish(io_errors::operation_canceled, false);
                return;
            }
            add_ref(); // in-flight reference held until finish()
            in_flight.store(true, std::memory_order_release);
            io::on_win_op_started();
            BOOL ok = is_read
                          ? ReadFile(handle, buffer, buffer_size, nullptr, &overlapped)
                          : WriteFile(handle, buffer, buffer_size, nullptr, &overlapped);
            if (!ok) {
                const DWORD err = GetLastError();
                if (err != ERROR_IO_PENDING) {
                    io::on_win_op_finished();
                    if (is_read && err == ERROR_HANDLE_EOF && !required_full) {
                        finish(io_errors::no_error, true);
                        return;
                    }
                    in_flight.store(false, std::memory_order_release);
                    if (pending_state)
                        pending_state->end_op();
                    release_ref();
                    io_error_to_exception(win_error_to_io_error(err));
                }
            }
        }

        void cancel() noexcept {
            cancel_requested.store(true, std::memory_order_release);
            if (!fullifed.load(std::memory_order_acquire) && in_flight.load(std::memory_order_acquire) && handle)
                (void)::CancelIoEx(handle, &overlapped);
        }

        bool is_done() const noexcept {
            return fullifed.load(std::memory_order_acquire);
        }

        io_errors get_error_raw() const noexcept {
            return error;
        }

        uint32_t bytes_transferred() const noexcept {
            return fullifed_bytes;
        }

        std::vector<uint8_t> take_buffer() {
            owned_buf.resize(fullifed_bytes);
            return std::move(owned_buf);
        }

        std::vector<uint8_t> copy_buffer() const {
            return std::vector<uint8_t>(owned_buf.data(), owned_buf.data() + fullifed_bytes);
        }

        void await() noexcept {
            awaiters.wait([this] { return fullifed.load(std::memory_order_acquire); });
        }

        bool enter_wait(const task& t, enter_state& state) noexcept {
            return awaiters.enter_wait(t, state, [this] { return fullifed.load(std::memory_order_acquire); });
        }

        bool enter_wait_until(const task& t, enter_state& state, fast_task::time_point tp) noexcept {
            return awaiters.enter_wait_until(t, state, tp, [this] { return fullifed.load(std::memory_order_acquire); });
        }

        bool enter_cancel(const task& t, enter_state& state) noexcept {
            cancel();
            return enter_wait(t, state);
        }
    };

    // Pooled 16-byte shared_ptr<future<T>> slot for direct-completion I/O futures (zero helper task).
    template <typename T>
    struct file_future_slot {
        future_ptr<T> fut;

        static file_future_slot* create(future_ptr<T> f) {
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

        static void destroy(file_future_slot* s) noexcept {
            s->~file_future_slot();
            free_pool_64(s);
        }
    };

    inline void complete_file_future_vec(File_* f, void* ctx) noexcept {
        auto* slot = static_cast<file_future_slot<std::vector<uint8_t>>*>(ctx);
        const auto err = f->get_error_raw();
        if (err != io_errors::no_error && err != io_errors::eof) {
            try {
                io_error_to_exception(err);
            } catch (...) {
                fast_task::detail::future_access::resolve_exception(slot->fut, std::current_exception());
            }
        } else {
            try {
                fast_task::detail::future_access::resolve_value(slot->fut, f->take_buffer());
            } catch (...) {
                fast_task::detail::future_access::resolve_exception(slot->fut, std::current_exception());
            }
        }
        file_future_slot<std::vector<uint8_t>>::destroy(slot);
    }

    inline void complete_file_future_u32(File_* f, void* ctx) noexcept {
        auto* slot = static_cast<file_future_slot<uint32_t>*>(ctx);
        const auto err = f->get_error_raw();
        if (err != io_errors::no_error && err != io_errors::eof) {
            try {
                io_error_to_exception(err);
            } catch (...) {
                fast_task::detail::future_access::resolve_exception(slot->fut, std::current_exception());
            }
        } else {
            fast_task::detail::future_access::resolve_value(slot->fut, f->bytes_transferred());
        }
        file_future_slot<uint32_t>::destroy(slot);
    }

    inline void complete_file_future_void(File_* f, void* ctx) noexcept {
        auto* slot = static_cast<file_future_slot<void>*>(ctx);
        const auto err = f->get_error_raw();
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
    static future_ptr<T> start_file_future(File_* file, File_::on_done_fn cb) {
        future_ptr<T> fut;
        file_future_slot<T>* slot = nullptr;
        try {
            fut = fast_task::detail::future_access::make_manual<T>();
            slot = file_future_slot<T>::create(fut);
        } catch (...) {
            file->release_ref();
            throw;
        }
        file->set_on_done(cb, slot);
        try {
            file->start();
        } catch (...) {
            if (auto* pending_slot = static_cast<file_future_slot<T>*>(file->take_on_done_ctx()))
                file_future_slot<T>::destroy(pending_slot);
            file->release_ref();
            throw;
        }
        file->release_ref();
        return fut;
    }

    // Stack-allocated synchronous file operation (zero heap, zero pool, zero task_object).
    struct FT_API_LOCAL sync_file_op final : io::io_request {
        task awaiting_task;
        win_native_waiter* waiter = nullptr;
        file_pending_state* pending_state = nullptr;
        void* handle = nullptr;
        char* buffer = nullptr;
        uint64_t offset = 0;
        uint32_t buffer_size = 0;
        uint32_t fullifed_bytes = 0;
        bool is_read = false;
        bool required_full = false;
        bool has_pending_op = false;
        io_errors error = io_errors::no_error;
        std::atomic<bool> in_flight{false};
        std::atomic<bool> cancelled_by_dtor{false};

        static void cb([[maybe_unused]] void*, io::io_request* overlapped, unsigned long dwBytesTransferred) noexcept {
            auto* self = static_cast<sync_file_op*>(overlapped);
            if (self->cancelled_by_dtor.load(std::memory_order_acquire)) {
                file_pending_state* ps = self->pending_state;
                self->pending_state = nullptr;
                self->has_pending_op = false;
                if (ps)
                    ps->end_op();
                self->in_flight.store(false, std::memory_order_release);
                return;
            }
            if (self->overlapped.Internal)
                self->handle_status(static_cast<NTSTATUS>(self->overlapped.Internal), dwBytesTransferred);
            else
                self->handle_progress(dwBytesTransferred);
        }

        sync_file_op(file_pending_state* ps, void* h, char* buf, uint32_t size, uint64_t off, bool read_op, bool req_full) noexcept
            : io::io_request(&cb),
              pending_state(ps),
              handle(h),
              buffer(buf),
              offset(off),
              buffer_size(size),
              is_read(read_op),
              required_full(req_full) {
            set_overlapped_offset(overlapped, offset);
        }

        ~sync_file_op() noexcept {
            if (in_flight.load(std::memory_order_acquire)) {
                cancelled_by_dtor.store(true, std::memory_order_release);
                cancel_and_drain_win(handle, &overlapped, in_flight);
            }
        }

        void finish(io_errors err) noexcept {
            error = err;
            file_pending_state* ps = pending_state;
            pending_state = nullptr;
            const bool dec = has_pending_op;
            has_pending_op = false;
            task to_wake = std::move(awaiting_task);
            win_native_waiter* w = waiter;
            if (dec && ps)
                ps->end_op();
            in_flight.store(false, std::memory_order_release);
            if (to_wake) {
                try {
                    transfer_task(std::move(to_wake));
                } catch (...) {
                }
            } else if (w) {
                w->notify();
            }
        }

        void resubmit() noexcept {
            if (io::io_reactor::is_stopped()) {
                finish(io_errors::operation_canceled);
                return;
            }
            const uint64_t new_offset = (offset == UINT64_MAX) ? UINT64_MAX : (offset + fullifed_bytes);
            set_overlapped_offset(overlapped, new_offset);
            io::on_win_op_started();
            BOOL ok = is_read
                          ? ReadFile(handle, buffer + fullifed_bytes, buffer_size - fullifed_bytes, nullptr, &overlapped)
                          : WriteFile(handle, buffer + fullifed_bytes, buffer_size - fullifed_bytes, nullptr, &overlapped);
            if (!ok) {
                const DWORD err = GetLastError();
                if (err != ERROR_IO_PENDING) {
                    io::on_win_op_finished();
                    handle_win_error(err, 0);
                }
            }
        }

        void handle_progress(uint32_t len) noexcept {
            fullifed_bytes += len;
            if (buffer_size > fullifed_bytes)
                resubmit();
            else
                finish(io_errors::no_error);
        }

        void handle_win_error(DWORD err, uint32_t len) noexcept {
            if (err == ERROR_IO_PENDING)
                return;
            if (err == ERROR_HANDLE_EOF) {
                if (is_read && !required_full) {
                    finish(io_errors::no_error);
                } else {
                    fullifed_bytes += len;
                    finish(io_errors::eof);
                }
                return;
            }
            finish(win_error_to_io_error(err));
        }

        void handle_status(NTSTATUS st, uint32_t len) noexcept {
            if (st == STATUS_PENDING)
                return;
            if (st == static_cast<NTSTATUS>(0xC0000011L)) { // STATUS_END_OF_FILE
                if (is_read && !required_full) {
                    finish(io_errors::no_error);
                } else {
                    fullifed_bytes += len;
                    finish(io_errors::eof);
                }
                return;
            }
            finish(ntstatus_to_io_error(st));
        }

        uint32_t run() {
            if (buffer_size == 0)
                return 0;
            if (pending_state && !pending_state->begin_op())
                io_error_to_exception(io_errors::operation_canceled);
            has_pending_op = (pending_state != nullptr);

            auto submit = [&]() -> bool {
                in_flight.store(true, std::memory_order_release);
                io::on_win_op_started();
                BOOL ok = is_read
                              ? ReadFile(handle, buffer, buffer_size, nullptr, &overlapped)
                              : WriteFile(handle, buffer, buffer_size, nullptr, &overlapped);
                if (!ok) {
                    const DWORD err = GetLastError();
                    if (err != ERROR_IO_PENDING) {
                        io::on_win_op_finished();
                        in_flight.store(false, std::memory_order_release);
                        awaiting_task = nullptr;
                        waiter = nullptr;
                        if (has_pending_op && pending_state) {
                            has_pending_op = false;
                            pending_state->end_op();
                        }
                        if (is_read && err == ERROR_HANDLE_EOF && !required_full) {
                            error = io_errors::no_error;
                            return false;
                        }
                        io_error_to_exception(win_error_to_io_error(err));
                    }
                }
                return true;
            };

            auto* loc = get_loc();
            const bool can_swap_ctx = loc && loc->is_task_thread && loc->curr_task &&
                                      !get_data(loc->curr_task).get_is_on_scheduler();
            if (can_swap_ctx) {
                awaiting_task = loc->curr_task;
                if (submit())
                    swapCtx();
            } else {
                win_native_waiter nw;
                waiter = &nw;
                if (submit())
                    wait_native_io_win(nw);
                waiter = nullptr;
            }

            if (error != io_errors::no_error && error != io_errors::eof)
                io_error_to_exception(error);
            if (is_read && required_full && error == io_errors::eof)
                io_error_to_exception(error);
            return fullifed_bytes;
        }
    };

    // Strict zero-alloc async state embedded directly inside opaque_file_state.
    struct FT_API_LOCAL file_enter_state final : io::io_request {
        task awaiting_task;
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
        io_errors error = io_errors::no_error;
        std::atomic<bool> in_flight{false};
        std::atomic<bool> cancelled_by_dtor{false};

        static void cb([[maybe_unused]] void*, io::io_request* overlapped, unsigned long dwBytesTransferred) noexcept {
            auto* self = static_cast<file_enter_state*>(overlapped);
            if (self->cancelled_by_dtor.load(std::memory_order_acquire)) {
                file_pending_state* ps = self->pending_state;
                self->pending_state = nullptr;
                self->has_pending_op = false;
                self->awaiting_task = nullptr;
                if (ps)
                    ps->end_op();
                self->in_flight.store(false, std::memory_order_release);
                return;
            }
            if (self->overlapped.Internal)
                self->handle_status(static_cast<NTSTATUS>(self->overlapped.Internal), dwBytesTransferred);
            else
                self->handle_progress(dwBytesTransferred);
        }

        file_enter_state(file_pending_state* ps, void* h, char* buf, uint32_t size, uint64_t off, bool read_op, bool req_full, uint32_t* out_b) noexcept
            : io::io_request(&cb),
              pending_state(ps),
              handle(h),
              out_bytes(out_b),
              buffer(buf),
              offset(off),
              buffer_size(size),
              is_read(read_op),
              required_full(req_full) {
            set_overlapped_offset(overlapped, offset);
        }

        ~file_enter_state() noexcept {
            if (in_flight.load(std::memory_order_acquire)) {
                cancelled_by_dtor.store(true, std::memory_order_release);
                cancel_and_drain_win(handle, &overlapped, in_flight);
            }
        }

        void finish(io_errors err) noexcept {
            error = err;
            if (out_bytes)
                *out_bytes = fullifed_bytes;
            file_pending_state* ps = pending_state;
            pending_state = nullptr;
            const bool dec = has_pending_op;
            has_pending_op = false;
            task to_wake = std::move(awaiting_task);
            if (dec && ps)
                ps->end_op();
            in_flight.store(false, std::memory_order_release);
            if (to_wake) {
                try {
                    transfer_task(std::move(to_wake));
                } catch (...) {
                }
            }
        }

        void resubmit() noexcept {
            if (io::io_reactor::is_stopped()) {
                finish(io_errors::operation_canceled);
                return;
            }
            const uint64_t new_offset = (offset == UINT64_MAX) ? UINT64_MAX : (offset + fullifed_bytes);
            set_overlapped_offset(overlapped, new_offset);
            io::on_win_op_started();
            BOOL ok = is_read
                          ? ReadFile(handle, buffer + fullifed_bytes, buffer_size - fullifed_bytes, nullptr, &overlapped)
                          : WriteFile(handle, buffer + fullifed_bytes, buffer_size - fullifed_bytes, nullptr, &overlapped);
            if (!ok) {
                const DWORD err = GetLastError();
                if (err != ERROR_IO_PENDING) {
                    io::on_win_op_finished();
                    handle_win_error(err, 0);
                }
            }
        }

        void handle_progress(uint32_t len) noexcept {
            fullifed_bytes += len;
            if (buffer_size > fullifed_bytes)
                resubmit();
            else
                finish(io_errors::no_error);
        }

        void handle_win_error(DWORD err, uint32_t len) noexcept {
            if (err == ERROR_IO_PENDING)
                return;
            if (err == ERROR_HANDLE_EOF) {
                if (is_read && !required_full) {
                    finish(io_errors::no_error);
                } else {
                    fullifed_bytes += len;
                    finish(io_errors::eof);
                }
                return;
            }
            finish(win_error_to_io_error(err));
        }

        void handle_status(NTSTATUS st, uint32_t len) noexcept {
            if (st == STATUS_PENDING)
                return;
            if (st == static_cast<NTSTATUS>(0xC0000011L)) { // STATUS_END_OF_FILE
                if (is_read && !required_full) {
                    finish(io_errors::no_error);
                } else {
                    fullifed_bytes += len;
                    finish(io_errors::eof);
                }
                return;
            }
            finish(ntstatus_to_io_error(st));
        }

        bool start(const task& t) {
            if (buffer_size == 0) {
                error = io_errors::no_error;
                if (out_bytes)
                    *out_bytes = 0;
                return true;
            }
            if (pending_state && !pending_state->begin_op()) {
                error = io_errors::operation_canceled;
                if (out_bytes)
                    *out_bytes = 0;
                return true;
            }
            has_pending_op = (pending_state != nullptr);
            awaiting_task = t;
            in_flight.store(true, std::memory_order_release);
            io::on_win_op_started();
            BOOL ok = is_read
                          ? ReadFile(handle, buffer, buffer_size, nullptr, &overlapped)
                          : WriteFile(handle, buffer, buffer_size, nullptr, &overlapped);
            if (!ok) {
                const DWORD err = GetLastError();
                if (err != ERROR_IO_PENDING) {
                    io::on_win_op_finished();
                    in_flight.store(false, std::memory_order_release);
                    awaiting_task = nullptr;
                    if (has_pending_op && pending_state) {
                        has_pending_op = false;
                        pending_state->end_op();
                    }
                    if (is_read && err == ERROR_HANDLE_EOF && !required_full) {
                        error = io_errors::no_error;
                        if (out_bytes)
                            *out_bytes = 0;
                    } else {
                        error = win_error_to_io_error(err);
                    }
                    return true;
                }
            }
            return false;
        }
    };

    static_assert(sizeof(file_enter_state) <= sizeof(opaque_file_state::data), "file_enter_state exceeds opaque_file_state");
    static_assert(alignof(file_enter_state) <= alignof(opaque_file_state), "file_enter_state alignment exceeds opaque_file_state");

    io_errors opaque_file_state::get_error() const noexcept {
        if (!destruct)
            return io_errors::no_error;
        return reinterpret_cast<const file_enter_state*>(this)->error;
    }

    uint32_t opaque_file_state::get_bytes() const noexcept {
        if (!destruct)
            return 0;
        return reinterpret_cast<const file_enter_state*>(this)->fullifed_bytes;
    }

    namespace detail {
        void io_operation_release(void* slot) noexcept {
            if (slot)
                static_cast<File_*>(slot)->release_ref();
        }

        void io_operation_cancel(void* slot) noexcept {
            if (slot)
                static_cast<File_*>(slot)->cancel();
        }
    }

    class FT_API_LOCAL file_manager final : public file_pending_state {
        void* _handle = nullptr;
        uint64_t write_pointer = 0;
        uint64_t read_pointer = 0;
        pointer_mode _pointer_mode = pointer_mode::combined;
        bool make_append = false;

        int64_t _file_size() {
            FILE_STANDARD_INFO finfo = {};
            if (GetFileInformationByHandleEx(_handle, FileStandardInfo, &finfo, sizeof(finfo))) {
                if (finfo.EndOfFile.QuadPart >= 0)
                    return finfo.EndOfFile.QuadPart;
            }
            return -1;
        }

        void advance_read(uint64_t delta) noexcept {
            switch (_pointer_mode) {
            case pointer_mode::separated:
                read_pointer += delta;
                break;
            case pointer_mode::combined:
                write_pointer = read_pointer = read_pointer + delta;
                break;
            }
        }

        void advance_write(uint64_t delta) noexcept {
            switch (_pointer_mode) {
            case pointer_mode::separated:
                write_pointer += delta;
                break;
            case pointer_mode::combined:
                write_pointer = read_pointer = write_pointer + delta;
                break;
            }
        }

        file_manager() = default;

    public:
        std::optional<mutex> mimic_non_async;

        static std::variant<file_manager*, std::string> open(const std::filesystem::path& path, open_mode open, on_open_action action, share_mode share, file_flags flags, file::pointer_mode pointer_mode) {
            std::unique_ptr<file_manager> ptr;
            ptr.reset(new file_manager{});
            ptr->_pointer_mode = pointer_mode;
            auto wpath = path.wstring();
            DWORD wshare_mode = 0;
            if (share.read)
                wshare_mode |= FILE_SHARE_READ;
            if (share.write)
                wshare_mode |= FILE_SHARE_WRITE;
            if (share._delete)
                wshare_mode |= FILE_SHARE_DELETE;

            DWORD wflags = FILE_FLAG_OVERLAPPED;
            if (flags.delete_on_close)
                wflags |= FILE_FLAG_DELETE_ON_CLOSE;
            if (flags.no_buffering)
                wflags |= FILE_FLAG_NO_BUFFERING;
            if (flags.posix_semantics)
                wflags |= FILE_FLAG_POSIX_SEMANTICS;
            if (flags.random_access)
                wflags |= FILE_FLAG_RANDOM_ACCESS;
            if (flags.sequential_scan)
                wflags |= FILE_FLAG_SEQUENTIAL_SCAN;
            if (flags.write_through)
                wflags |= FILE_FLAG_WRITE_THROUGH;

            DWORD wopen = 0;
            switch (open) {
            case open_mode::read:
                wopen = GENERIC_READ;
                break;
            case open_mode::write:
                wopen = GENERIC_WRITE;
                break;
            case open_mode::append:
                wopen = GENERIC_WRITE;
                ptr->make_append = true;
                break;
            case open_mode::read_write:
                wopen = GENERIC_READ | GENERIC_WRITE;
                break;
            default:
                return "Invalid open mode, excepted read, write, read_write or append, but got " + std::to_string((int)open);
            }
            DWORD creation_mode = 0;
            switch (action) {
            case on_open_action::open:
                creation_mode = OPEN_ALWAYS;
                break;
            case on_open_action::always_new:
                creation_mode = CREATE_ALWAYS;
                break;
            case on_open_action::create_new:
                creation_mode = CREATE_NEW;
                break;
            case on_open_action::open_exists:
                creation_mode = OPEN_EXISTING;
                break;
            case on_open_action::truncate_exists:
                creation_mode = TRUNCATE_EXISTING;
                break;
            default:
                return "Invalid open action, excepted open, always_new, create_new, open_exists or truncate_exists, but got " + std::to_string((int)open);
            }
            ptr->_handle = CreateFileW(wpath.c_str(), wopen, wshare_mode, NULL, creation_mode, wflags, NULL);
            if (ptr->_handle == INVALID_HANDLE_VALUE) {
                ptr->_handle = nullptr;
                switch (GetLastError()) {
                case ERROR_FILE_NOT_FOUND:
                    return "FileException, File not found";
                case ERROR_ACCESS_DENIED:
                    return "FileException, Access denied";
                case ERROR_FILE_EXISTS:
                case ERROR_ALREADY_EXISTS:
                    return "FileException, File exists";
                case ERROR_FILE_INVALID:
                    return "FileException, File invalid";
                case ERROR_FILE_TOO_LARGE:
                    return "FileException, File is too large";
                case ERROR_INVALID_PARAMETER:
                    return "FileException, Invalid parameter";
                case ERROR_SHARING_VIOLATION:
                    return "FileException, Sharing violation";
                default:
                    return "FileException, Unknown error";
                }
            }
            io::register_handle(ptr->_handle, ptr.get());
            ptr->file_pending_state::handle.store(ptr->_handle, std::memory_order_release);
            if (flags.at_end)
                ptr->seek_pos(0, pointer_offset::end);
            return ptr.release();
        }

        void close_and_release() noexcept {
            if (_handle != nullptr) {
                if (pending_count() > 0) {
                    CancelIoEx(_handle, nullptr);
                    auto* loc = get_loc();
                    const bool in_stackless_coro = loc && loc->is_task_thread && loc->curr_task &&
                                                   get_data(loc->curr_task).get_is_on_scheduler();
                    auto pump_for_drain = [&]() {
                        if (io::io_reactor::is_stopped()) {
                            if (io::io_reactor::wait_for_shutdown_drain() ||
                                io::io_reactor::is_shutdown_drained())
                                return true;
                            if (glob.driver.owns_driver_lock()) {
                                interrupt_unsafe_region ir;
                                (void)io::io_reactor::poll_for_cancel();
                            } else if (glob.driver.try_claim()) {
                                driver_context::lock_guard dguard(glob.driver, std::adopt_lock);
                                interrupt_unsafe_region ir;
                                (void)io::io_reactor::poll_for_cancel();
                            } else {
                                std::this_thread::yield();
                            }
                            return io::io_reactor::is_shutdown_drained();
                        }
                        if (glob.driver.owns_driver_lock()) {
                            interrupt_unsafe_region ir;
                            if (pending_count() > 0)
                                io::io_reactor::poll_all(1);
                        } else if (glob.driver.try_claim()) {
                            {
                                driver_context::lock_guard dguard(glob.driver, std::adopt_lock);
                                interrupt_unsafe_region ir;
                                if (pending_count() > 0)
                                    io::io_reactor::poll_all(1);
                            }
                            if (glob.driver.driver_needed())
                                glob.driver.wake_existing_driver_no_spawn();
                        } else {
                            std::this_thread::yield();
                        }
                        return false;
                    };
                    if (in_stackless_coro) {
                        while (pending_count() > 0) {
                            if (pump_for_drain())
                                break;
                        }
                    } else {
                        while (pending_count() > 0) {
                            if (pump_for_drain())
                                break;
                            if (!io::io_reactor::is_stopped()) {
                                pending_wait.wait_until(
                                    [this] {
                                        return pending_count() == 0 ||
                                               io::io_reactor::is_stopped();
                                    },
                                    fast_task::clock::now() + std::chrono::milliseconds(50)
                                );
                            }
                        }
                    }
                }
                request_close();
                _handle = nullptr;
            }
            release_ref();
        }

        // --- Sync ops ---
        uint32_t read(uint8_t* data, uint32_t size, bool require_all) {
            sync_file_op op(this, _handle, reinterpret_cast<char*>(data), size, read_pointer, true, require_all);
            const uint32_t bytes = op.run();
            advance_read(bytes);
            return bytes;
        }

        uint32_t read_at(uint64_t offset, uint8_t* data, uint32_t size, bool require_all) {
            sync_file_op op(this, _handle, reinterpret_cast<char*>(data), size, offset, true, require_all);
            return op.run();
        }

        void write_inline(const uint8_t* data, uint32_t size) {
            if (make_append) {
                append_inline(data, size);
                return;
            }
            const uint64_t off = write_pointer;
            advance_write(size);
            sync_file_op op(this, _handle, const_cast<char*>(reinterpret_cast<const char*>(data)), size, off, false, true);
            (void)op.run();
        }

        void write_inline_at(uint64_t offset, const uint8_t* data, uint32_t size) {
            if (make_append) {
                append_inline(data, size);
                return;
            }
            sync_file_op op(this, _handle, const_cast<char*>(reinterpret_cast<const char*>(data)), size, offset, false, true);
            (void)op.run();
        }

        void append_inline(const uint8_t* data, uint32_t size) {
            sync_file_op op(this, _handle, const_cast<char*>(reinterpret_cast<const char*>(data)), size, UINT64_MAX, false, true);
            (void)op.run();
        }

        // --- Eager pooled async ops ---
        File_* fmake_read(uint32_t size, bool require_all) {
            File_* file = File_::command_read_owned(this, _handle, size, read_pointer, require_all);
            advance_read(size);
            try {
                file->start();
            } catch (...) {
                file->release_ref();
                throw;
            }
            return file;
        }

        File_* fmake_read_at(uint64_t offset, uint32_t size, bool require_all) {
            File_* file = File_::command_read_owned(this, _handle, size, offset, require_all);
            try {
                file->start();
            } catch (...) {
                file->release_ref();
                throw;
            }
            return file;
        }

        File_* fmake_read_borrowed(uint8_t* data, uint32_t size, bool require_all) {
            File_* file = File_::command_read_borrowed(this, _handle, data, size, read_pointer, require_all);
            advance_read(size);
            try {
                file->start();
            } catch (...) {
                file->release_ref();
                throw;
            }
            return file;
        }

        File_* fmake_read_at_borrowed(uint64_t offset, uint8_t* data, uint32_t size, bool require_all) {
            File_* file = File_::command_read_borrowed(this, _handle, data, size, offset, require_all);
            try {
                file->start();
            } catch (...) {
                file->release_ref();
                throw;
            }
            return file;
        }

        File_* fmake_write(const uint8_t* data, uint32_t size) {
            if (make_append)
                return fmake_append(data, size);
            File_* file = File_::command_write_borrowed(this, _handle, data, size, write_pointer);
            advance_write(size);
            try {
                file->start();
            } catch (...) {
                file->release_ref();
                throw;
            }
            return file;
        }

        File_* fmake_write_at(uint64_t offset, const uint8_t* data, uint32_t size) {
            if (make_append)
                return fmake_append(data, size);
            File_* file = File_::command_write_borrowed(this, _handle, data, size, offset);
            try {
                file->start();
            } catch (...) {
                file->release_ref();
                throw;
            }
            return file;
        }

        File_* fmake_append(const uint8_t* data, uint32_t size) {
            File_* file = File_::command_write_borrowed(this, _handle, data, size, UINT64_MAX);
            try {
                file->start();
            } catch (...) {
                file->release_ref();
                throw;
            }
            return file;
        }

        // --- Futures (direct completion on File_::finish(), zero helper task / zero stack) ---
        future_ptr<std::vector<uint8_t>> fut_read(uint32_t size, bool require_all) {
            File_* file = File_::command_read_owned(this, _handle, size, read_pointer, require_all);
            advance_read(size);
            return start_file_future<std::vector<uint8_t>>(file, &complete_file_future_vec);
        }

        future_ptr<std::vector<uint8_t>> fut_read_at(uint64_t offset, uint32_t size, bool require_all) {
            File_* file = File_::command_read_owned(this, _handle, size, offset, require_all);
            return start_file_future<std::vector<uint8_t>>(file, &complete_file_future_vec);
        }

        future_ptr<uint32_t> fut_read_borrowed(uint8_t* data, uint32_t size, bool require_all) {
            File_* file = File_::command_read_borrowed(this, _handle, data, size, read_pointer, require_all);
            advance_read(size);
            return start_file_future<uint32_t>(file, &complete_file_future_u32);
        }

        future_ptr<uint32_t> fut_read_at_borrowed(uint64_t offset, uint8_t* data, uint32_t size, bool require_all) {
            File_* file = File_::command_read_borrowed(this, _handle, data, size, offset, require_all);
            return start_file_future<uint32_t>(file, &complete_file_future_u32);
        }

        future_ptr<void> fut_write(const uint8_t* data, uint32_t size) {
            if (make_append)
                return fut_append(data, size);
            File_* file = File_::command_write_borrowed(this, _handle, data, size, write_pointer);
            advance_write(size);
            return start_file_future<void>(file, &complete_file_future_void);
        }

        future_ptr<void> fut_write_at(uint64_t offset, const uint8_t* data, uint32_t size) {
            if (make_append)
                return fut_append(data, size);
            File_* file = File_::command_write_borrowed(this, _handle, data, size, offset);
            return start_file_future<void>(file, &complete_file_future_void);
        }

        future_ptr<void> fut_append(const uint8_t* data, uint32_t size) {
            File_* file = File_::command_write_borrowed(this, _handle, data, size, UINT64_MAX);
            return start_file_future<void>(file, &complete_file_future_void);
        }

        // --- Strict zero-alloc enter_* ops ---
        bool enter_read(const task& t, opaque_file_state& state, uint8_t* data, uint32_t size, bool require_all, uint32_t& out_bytes) {
            auto* st = state.use<file_enter_state>(this, _handle, reinterpret_cast<char*>(data), size, read_pointer, true, require_all, &out_bytes);
            advance_read(size);
            return st->start(t);
        }

        bool enter_read_at(const task& t, opaque_file_state& state, uint64_t offset, uint8_t* data, uint32_t size, bool require_all, uint32_t& out_bytes) {
            auto* st = state.use<file_enter_state>(this, _handle, reinterpret_cast<char*>(data), size, offset, true, require_all, &out_bytes);
            return st->start(t);
        }

        bool enter_write(const task& t, opaque_file_state& state, const uint8_t* data, uint32_t size) {
            if (make_append)
                return enter_append(t, state, data, size);
            auto* st = state.use<file_enter_state>(this, _handle, const_cast<char*>(reinterpret_cast<const char*>(data)), size, write_pointer, false, true, nullptr);
            advance_write(size);
            return st->start(t);
        }

        bool enter_write_at(const task& t, opaque_file_state& state, uint64_t offset, const uint8_t* data, uint32_t size) {
            if (make_append)
                return enter_append(t, state, data, size);
            auto* st = state.use<file_enter_state>(this, _handle, const_cast<char*>(reinterpret_cast<const char*>(data)), size, offset, false, true, nullptr);
            return st->start(t);
        }

        bool enter_append(const task& t, opaque_file_state& state, const uint8_t* data, uint32_t size) {
            auto* st = state.use<file_enter_state>(this, _handle, const_cast<char*>(reinterpret_cast<const char*>(data)), size, UINT64_MAX, false, true, nullptr);
            return st->start(t);
        }

        bool seek_pos(int64_t offset, pointer_offset pointer_offset, pointer pointer) {
            switch (pointer_offset) {
            case pointer_offset::begin:
                switch (_pointer_mode) {
                case pointer_mode::separated:
                    switch (pointer) {
                    case pointer::read:
                        read_pointer = static_cast<uint64_t>(offset);
                        break;
                    case pointer::write:
                        write_pointer = static_cast<uint64_t>(offset);
                        break;
                    }
                    break;
                case pointer_mode::combined:
                    read_pointer = write_pointer = static_cast<uint64_t>(offset);
                    break;
                }
                break;
            case pointer_offset::current:
                switch (_pointer_mode) {
                case pointer_mode::separated:
                    switch (pointer) {
                    case pointer::read:
                        read_pointer += offset;
                        break;
                    case pointer::write:
                        write_pointer += offset;
                        break;
                    }
                    break;
                case pointer_mode::combined:
                    read_pointer = write_pointer += offset;
                    break;
                }
                break;
            case pointer_offset::end: {
                auto size = _file_size();
                if (size != -1) {
                    switch (_pointer_mode) {
                    case pointer_mode::separated:
                        switch (pointer) {
                        case pointer::read:
                            read_pointer = static_cast<uint64_t>(size + offset);
                            break;
                        case pointer::write:
                            write_pointer = static_cast<uint64_t>(size + offset);
                            break;
                        }
                        break;
                    case pointer_mode::combined:
                        read_pointer = write_pointer = static_cast<uint64_t>(size + offset);
                        break;
                    }
                } else
                    return false;
                break;
            }
            default:
                break;
            }
            return true;
        }

        bool seek_pos(int64_t offset, pointer_offset pointer_offset) {
            switch (pointer_offset) {
            case pointer_offset::begin:
                read_pointer = write_pointer = static_cast<uint64_t>(offset);
                break;
            case pointer_offset::current:
                read_pointer = write_pointer += offset;
                break;
            case pointer_offset::end: {
                auto size = _file_size();
                if (size != -1)
                    read_pointer = write_pointer = static_cast<uint64_t>(size + offset);
                else
                    return false;
                break;
            }
            default:
                break;
            }
            return true;
        }

        int64_t tell_pos(pointer pointer) {
            switch (pointer) {
            case pointer::read:
                return static_cast<int64_t>(read_pointer);
            case pointer::write:
                return static_cast<int64_t>(write_pointer);
            default:
                throw std::runtime_error("Invalid pointer type");
            }
        }

        bool flush() {
            return (bool)FlushFileBuffers(_handle);
        }

        int64_t file_size() {
            auto res = _file_size();
            return res == -1 ? 0 : res;
        }

        void* get_handle() {
            return _handle;
        }

        std::string get_path() const {
            DWORD size = GetFinalPathNameByHandleW(_handle, nullptr, 0, FILE_NAME_NORMALIZED);
            if (size == 0)
                throw std::runtime_error("FileException, GetFinalPathNameByHandleW failed");
            std::wstring wpath(size, L'\0');
            DWORD len = GetFinalPathNameByHandleW(_handle, wpath.data(), size, FILE_NAME_NORMALIZED);
            if (len == 0 || len >= size)
                throw std::runtime_error("FileException, GetFinalPathNameByHandleW failed");
            if (len > 4 && wpath.compare(0, 4, L"\\\\?\\") == 0)
                return std::filesystem::path(wpath.data() + 4, wpath.data() + len).string();
            return std::filesystem::path(wpath.data(), wpath.data() + len).string();
        }
    };

    void file_pending_state::release_ref() noexcept {
        if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1)
            delete static_cast<file_manager*>(this);
    }

    void* file_handle::internal_get_handle() const noexcept {
        return handle ? handle->get_handle() : nullptr;
    }
}

namespace fast_task::file {
    template <>
    bool io_operation<std::vector<uint8_t>>::is_done() const noexcept {
        return !slot_ || static_cast<const File_*>(slot_)->is_done();
    }

    template <>
    std::optional<io_errors> io_operation<std::vector<uint8_t>>::get_error() {
        if (!slot_)
            return std::nullopt;
        auto* f = static_cast<File_*>(slot_);
        if (!f->is_done())
            return std::nullopt;
        const auto err = f->get_error_raw();
        return err != io_errors::no_error ? std::optional<io_errors>(err) : std::nullopt;
    }

    template <>
    std::optional<std::vector<uint8_t>> io_operation<std::vector<uint8_t>>::try_get() {
        if (!slot_)
            return std::nullopt;
        auto* f = static_cast<File_*>(slot_);
        if (!f->is_done())
            return std::nullopt;
        const auto err = f->get_error_raw();
        if (err == io_errors::no_error || err == io_errors::eof)
            return f->copy_buffer();
        return std::nullopt;
    }

    template <>
    std::vector<uint8_t> io_operation<std::vector<uint8_t>>::get() {
        if (!slot_ || !static_cast<File_*>(slot_)->is_done())
            throw std::runtime_error("The operations is not complete");
        auto* f = static_cast<File_*>(slot_);
        const auto err = f->get_error_raw();
        if (err != io_errors::no_error && err != io_errors::eof)
            io_error_to_exception(err);
        return f->take_buffer();
    }

    template <>
    bool io_operation<std::vector<uint8_t>>::enter_wait(const task& t, enter_state& state) {
        return slot_ ? static_cast<File_*>(slot_)->enter_wait(t, state) : true;
    }

    template <>
    bool io_operation<std::vector<uint8_t>>::enter_wait_until(const task& t, enter_state& state, fast_task::time_point tp) {
        return slot_ ? static_cast<File_*>(slot_)->enter_wait_until(t, state, tp) : true;
    }

    template <>
    bool io_operation<std::vector<uint8_t>>::enter_cancel(const task& t, enter_state& state) {
        return slot_ ? static_cast<File_*>(slot_)->enter_cancel(t, state) : true;
    }

    template <>
    bool io_operation<uint32_t>::is_done() const noexcept {
        return !slot_ || static_cast<const File_*>(slot_)->is_done();
    }

    template <>
    std::optional<io_errors> io_operation<uint32_t>>::get_error() {
        if (!slot_)
            return std::nullopt;
        auto* f = static_cast<File_*>(slot_);
        if (!f->is_done())
            return std::nullopt;
        const auto err = f->get_error_raw();
        return err != io_errors::no_error ? std::optional<io_errors>(err) : std::nullopt;
    }

    template <>
    std::optional<uint32_t> io_operation<uint32_t>::try_get() {
        if (!slot_)
            return std::nullopt;
        auto* f = static_cast<File_*>(slot_);
        if (!f->is_done())
            return std::nullopt;
        const auto err = f->get_error_raw();
        if (err == io_errors::no_error || err == io_errors::eof)
            return f->bytes_transferred();
        return std::nullopt;
    }

    template <>
    uint32_t io_operation<uint32_t>::get() {
        if (!slot_ || !static_cast<File_*>(slot_)->is_done())
            throw std::runtime_error("The operations is not complete");
        auto* f = static_cast<File_*>(slot_);
        const auto err = f->get_error_raw();
        if (err != io_errors::no_error && err != io_errors::eof)
            io_error_to_exception(err);
        return f->bytes_transferred();
    }

    template <>
    bool io_operation<uint32_t>::enter_wait(const task& t, enter_state& state) {
        return slot_ ? static_cast<File_*>(slot_)->enter_wait(t, state) : true;
    }

    template <>
    bool io_operation<uint32_t>::enter_wait_until(const task& t, enter_state& state, fast_task::time_point tp) {
        return slot_ ? static_cast<File_*>(slot_)->enter_wait_until(t, state, tp) : true;
    }

    template <>
    bool io_operation<uint32_t>::enter_cancel(const task& t, enter_state& state) {
        return slot_ ? static_cast<File_*>(slot_)->enter_cancel(t, state) : true;
    }

    template <>
    bool io_operation<void>::is_done() const noexcept {
        return !slot_ || static_cast<const File_*>(slot_)->is_done();
    }

    template <>
    std::optional<io_errors> io_operation<void>::get_error() {
        if (!slot_)
            return io_errors::unknown_error;
        auto* f = static_cast<File_*>(slot_);
        if (!f->is_done())
            return std::nullopt;
        const auto err = f->get_error_raw();
        return err != io_errors::no_error ? std::optional<io_errors>(err) : std::nullopt;
    }

    template <>
    bool io_operation<void>::try_get() {
        return slot_ && static_cast<File_*>(slot_)->is_done();
    }

    template <>
    void io_operation<void>::get() {
        if (!slot_ || !static_cast<File_*>(slot_)->is_done())
            throw std::runtime_error("The operations is not complete");
        auto* f = static_cast<File_*>(slot_);
        const auto err = f->get_error_raw();
        if (err != io_errors::no_error && err != io_errors::eof)
            io_error_to_exception(err);
    }

    template <>
    bool io_operation<void>::enter_wait(const task& t, enter_state& state) {
        return slot_ ? static_cast<File_*>(slot_)->enter_wait(t, state) : true;
    }

    template <>
    bool io_operation<void>::enter_wait_until(const task& t, enter_state& state, fast_task::time_point tp) {
        return slot_ ? static_cast<File_*>(slot_)->enter_wait_until(t, state, tp) : true;
    }

    template <>
    bool io_operation<void>::enter_cancel(const task& t, enter_state& state) {
        return slot_ ? static_cast<File_*>(slot_)->enter_cancel(t, state) : true;
    }

    file_handle file_handle::open(const std::filesystem::path& path, open_mode open, on_open_action action, file_flags flags, share_mode share, pointer_mode pointer_mode) {
        file_handle res;
        res.handle = nullptr;
        std::visit(
            [&res, &flags]<class T>(T&& value) {
                if constexpr (std::is_same_v<file_manager*, T>) {
                    res.handle = value;
                    if (flags.use_lock)
                        res.handle->mimic_non_async.emplace();
                }
            },
            file_manager::open(path, open, action, share, flags, pointer_mode)
        );
        return res;
    }

    file_handle file_handle::open_throws(const std::filesystem::path& path, open_mode open, on_open_action action, file_flags flags, share_mode share, pointer_mode pointer_mode) {
        file_handle res;
        res.handle = nullptr;
        std::visit(
            [&res, &flags]<class T>(T&& value) {
                if constexpr (std::is_same_v<file_manager*, T>) {
                    res.handle = value;
                    if (flags.use_lock)
                        res.handle->mimic_non_async.emplace();
                } else
                    throw std::runtime_error(std::move(value));
            },
            file_manager::open(path, open, action, share, flags, pointer_mode)
        );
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
            handle->close_and_release();
        handle = other.handle;
        other.handle = nullptr;
        return *this;
    }

    file_handle::~file_handle() {
        if (handle)
            handle->close_and_release();
    }

    bool file_handle::is_open() const {
        return handle;
    }

    void file_handle::close() {
        if (handle) {
            handle->close_and_release();
            handle = nullptr;
        }
    }

    uint32_t file_handle::read(uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            return handle->read(data, size, false);
        }
        return handle->read(data, size, false);
    }

    uint32_t file_handle::read_at(uint64_t offset, uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            return handle->read_at(offset, data, size, false);
        }
        return handle->read_at(offset, data, size, false);
    }

    uint32_t file_handle::read_fixed(uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            return handle->read(data, size, true);
        }
        return handle->read(data, size, true);
    }

    uint32_t file_handle::read_fixed_at(uint64_t offset, uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            return handle->read_at(offset, data, size, true);
        }
        return handle->read_at(offset, data, size, true);
    }

    void file_handle::write(const uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            handle->write_inline(data, size);
        } else {
            handle->write_inline(data, size);
        }
    }

    void file_handle::write_at(uint64_t offset, const uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            handle->write_inline_at(offset, data, size);
        } else {
            handle->write_inline_at(offset, data, size);
        }
    }

    void file_handle::append(const uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            handle->append_inline(data, size);
        } else {
            handle->append_inline(data, size);
        }
    }

    bool file_handle::seek_pos(int64_t offset, pointer_offset pointer_offset, pointer pointer) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            return handle->seek_pos(offset, pointer_offset, pointer);
        }
        return handle->seek_pos(offset, pointer_offset, pointer);
    }

    bool file_handle::seek_pos(int64_t offset, pointer_offset pointer_offset) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            return handle->seek_pos(offset, pointer_offset);
        }
        return handle->seek_pos(offset, pointer_offset);
    }

    int64_t file_handle::tell_pos(pointer pointer) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            return handle->tell_pos(pointer);
        }
        return handle->tell_pos(pointer);
    }

    bool file_handle::flush() {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            return handle->flush();
        }
        return handle->flush();
    }

    int64_t file_handle::size() {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            return handle->file_size();
        }
        return handle->file_size();
    }

    std::string file_handle::get_path() const {
        if (!handle)
            throw file_closed();
        return handle->get_path();
    }

    future_ptr<std::vector<uint8_t>> file_handle::fut_read(uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            auto res = handle->fut_read(size, false);
            res->wait();
            return res;
        }
        return handle->fut_read(size, false);
    }

    future_ptr<std::vector<uint8_t>> file_handle::fut_read_at(uint64_t offset, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            auto res = handle->fut_read_at(offset, size, false);
            res->wait();
            return res;
        }
        return handle->fut_read_at(offset, size, false);
    }

    future_ptr<std::vector<uint8_t>> file_handle::fut_read_fixed(uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            auto res = handle->fut_read(size, true);
            res->wait();
            return res;
        }
        return handle->fut_read(size, true);
    }

    future_ptr<std::vector<uint8_t>> file_handle::fut_read_fixed_at(uint64_t offset, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            auto res = handle->fut_read_at(offset, size, true);
            res->wait();
            return res;
        }
        return handle->fut_read_at(offset, size, true);
    }

    future_ptr<uint32_t> file_handle::fut_read(uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            auto res = handle->fut_read_borrowed(data, size, false);
            res->wait();
            return res;
        }
        return handle->fut_read_borrowed(data, size, false);
    }

    future_ptr<uint32_t> file_handle::fut_read_at(uint64_t offset, uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            auto res = handle->fut_read_at_borrowed(offset, data, size, false);
            res->wait();
            return res;
        }
        return handle->fut_read_at_borrowed(offset, data, size, false);
    }

    future_ptr<uint32_t> file_handle::fut_read_fixed(uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            auto res = handle->fut_read_borrowed(data, size, true);
            res->wait();
            return res;
        }
        return handle->fut_read_borrowed(data, size, true);
    }

    future_ptr<uint32_t> file_handle::fut_read_fixed_at(uint64_t offset, uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            auto res = handle->fut_read_at_borrowed(offset, data, size, true);
            res->wait();
            return res;
        }
        return handle->fut_read_at_borrowed(offset, data, size, true);
    }

    future_ptr<void> file_handle::fut_write(const uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            auto res = handle->fut_write(data, size);
            res->wait();
            return res;
        }
        return handle->fut_write(data, size);
    }

    future_ptr<void> file_handle::fut_write_at(uint64_t offset, const uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            auto res = handle->fut_write_at(offset, data, size);
            res->wait();
            return res;
        }
        return handle->fut_write_at(offset, data, size);
    }

    future_ptr<void> file_handle::fut_append(const uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            auto res = handle->fut_append(data, size);
            res->wait();
            return res;
        }
        return handle->fut_append(data, size);
    }

    io_operation<std::vector<uint8_t>> file_handle::make_read(uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value())
            throw std::runtime_error("Non-async mode not supported for make_read");
        return io_operation<std::vector<uint8_t>>(handle->fmake_read(size, false));
    }

    io_operation<std::vector<uint8_t>> file_handle::make_read_at(uint64_t offset, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value())
            throw std::runtime_error("Non-async mode not supported for make_read_at");
        return io_operation<std::vector<uint8_t>>(handle->fmake_read_at(offset, size, false));
    }

    io_operation<std::vector<uint8_t>> file_handle::make_read_fixed(uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value())
            throw std::runtime_error("Non-async mode not supported for make_read_fixed");
        return io_operation<std::vector<uint8_t>>(handle->fmake_read(size, true));
    }

    io_operation<std::vector<uint8_t>> file_handle::make_read_fixed_at(uint64_t offset, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value())
            throw std::runtime_error("Non-async mode not supported for make_read_fixed_at");
        return io_operation<std::vector<uint8_t>>(handle->fmake_read_at(offset, size, true));
    }

    io_operation<uint32_t> file_handle::make_read(uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value())
            throw std::runtime_error("Non-async mode not supported for make_read");
        return io_operation<uint32_t>(handle->fmake_read_borrowed(data, size, false));
    }

    io_operation<uint32_t> file_handle::make_read_at(uint64_t offset, uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value())
            throw std::runtime_error("Non-async mode not supported for make_read_at");
        return io_operation<uint32_t>(handle->fmake_read_at_borrowed(offset, data, size, false));
    }

    io_operation<uint32_t> file_handle::make_read_fixed(uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value())
            throw std::runtime_error("Non-async mode not supported for make_read_fixed");
        return io_operation<uint32_t>(handle->fmake_read_borrowed(data, size, true));
    }

    io_operation<uint32_t> file_handle::make_read_fixed_at(uint64_t offset, uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value())
            throw std::runtime_error("Non-async mode not supported for make_read_fixed_at");
        return io_operation<uint32_t>(handle->fmake_read_at_borrowed(offset, data, size, true));
    }

    io_operation<void> file_handle::make_write(const uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value())
            throw std::runtime_error("Non-async mode not supported for make_write");
        return io_operation<void>(handle->fmake_write(data, size));
    }

    io_operation<void> file_handle::make_write_at(uint64_t offset, const uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value())
            throw std::runtime_error("Non-async mode not supported for make_write_at");
        return io_operation<void>(handle->fmake_write_at(offset, data, size));
    }

    io_operation<void> file_handle::make_append(const uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value())
            throw std::runtime_error("Non-async mode not supported for make_append");
        return io_operation<void>(handle->fmake_append(data, size));
    }

    bool file_handle::enter_read(const task& t, opaque_file_state& state, uint8_t* data, uint32_t size, uint32_t& out_bytes) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value())
            throw std::runtime_error("Non-async mode not supported for enter_read");
        return handle->enter_read(t, state, data, size, false, out_bytes);
    }

    bool file_handle::enter_read_at(const task& t, opaque_file_state& state, uint64_t offset, uint8_t* data, uint32_t size, uint32_t& out_bytes) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value())
            throw std::runtime_error("Non-async mode not supported for enter_read_at");
        return handle->enter_read_at(t, state, offset, data, size, false, out_bytes);
    }

    bool file_handle::enter_read_fixed(const task& t, opaque_file_state& state, uint8_t* data, uint32_t size, uint32_t& out_bytes) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value())
            throw std::runtime_error("Non-async mode not supported for enter_read_fixed");
        return handle->enter_read(t, state, data, size, true, out_bytes);
    }

    bool file_handle::enter_read_fixed_at(const task& t, opaque_file_state& state, uint64_t offset, uint8_t* data, uint32_t size, uint32_t& out_bytes) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value())
            throw std::runtime_error("Non-async mode not supported for enter_read_fixed_at");
        return handle->enter_read_at(t, state, offset, data, size, true, out_bytes);
    }

    bool file_handle::enter_write(const task& t, opaque_file_state& state, const uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value())
            throw std::runtime_error("Non-async mode not supported for enter_write");
        return handle->enter_write(t, state, data, size);
    }

    bool file_handle::enter_write_at(const task& t, opaque_file_state& state, uint64_t offset, const uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value())
            throw std::runtime_error("Non-async mode not supported for enter_write_at");
        return handle->enter_write_at(t, state, offset, data, size);
    }

    bool file_handle::enter_append(const task& t, opaque_file_state& state, const uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value())
            throw std::runtime_error("Non-async mode not supported for enter_append");
        return handle->enter_append(t, state, data, size);
    }
}

#endif
