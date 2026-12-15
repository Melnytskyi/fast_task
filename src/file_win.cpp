#ifdef _WIN32
    #ifndef NOMINMAX
        #define NOMINMAX
    #endif
    #include <Windows.h>
    #include <filesystem>
    #include <io.h>
    #include <winternl.h>

    #include <filesystem>

    #include <fast_task/file.hpp>
    #include <fast_task/interrupt.hpp>
    #include <fast_task/task.hpp>
    #include <fast_task/task/future.hpp>
    #include <string>
    #include <tasks/core/execution/executors_local.hpp>
    #include <tasks/core/execution/task_access.hpp>
    #include <tasks/core/notify/driver.hpp>
    #include <tasks/core/runtime/runtime.hpp>
    #include <tasks/io/io_reactor.hpp>
    #include <tasks/io/win_io.hpp>
    #include <variant>
    #include <vector>

namespace fast_task::file {
    class File_;
    class file_manager;

    struct FT_API_LOCAL file_pending_state {
        void* handle = nullptr;
        std::atomic<size_t> pending_ops{0};
        mutex pending_mut;
        condition_variable pending_cv;
        bool close_requested = false;

        void begin_op() noexcept {
            pending_ops.fetch_add(1, std::memory_order_acq_rel);
        }

        void close_handle_locked() noexcept {
            if (handle != nullptr) {
                io::unregister_handle(handle);
                CloseHandle(handle);
                handle = nullptr;
            }
        }

        void end_op() noexcept {
            fast_task::lock_guard lock(pending_mut);
            if (pending_ops.fetch_sub(1, std::memory_order_acq_rel) == 1) {
                if (close_requested)
                    close_handle_locked();
                pending_cv.notify_all();
            }
        }

        void request_close() noexcept {
            fast_task::lock_guard lock(pending_mut);
            close_requested = true;
            if (pending_ops.load(std::memory_order_acquire) == 0)
                close_handle_locked();
        }

        ~file_pending_state() noexcept {
            if (handle != nullptr) {
                io::unregister_handle(handle);
                CloseHandle(handle);
                handle = nullptr;
            }
        }
    };

    static std::shared_ptr<file_pending_state> file_manager_pending_state(file_manager* fm) noexcept;

    struct FT_API_LOCAL completion_struct {
        File_* handle = nullptr;
        uint32_t completed_bytes = 0;
        char* data = nullptr;
        io_errors error = io_errors::no_error;
    };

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

    class FT_API_LOCAL File_ : public io::io_request {
        condition_variable awaiters;
        mutex mut;
        std::shared_ptr<file_pending_state> pending_state;
        void* handle;
        char* buffer = nullptr;
        bool fullifed = false;
        bool in_flight = false;
        bool destroy_on_complete = false;

        static void iocp_callback([[maybe_unused]] void*, io::io_request* overlapped, unsigned long dwBytesTransferred) noexcept {
            auto file = static_cast<File_*>(overlapped);
            try {
                if (file->overlapped.Internal)
                    file->status_filter((DWORD)file->overlapped.Internal, dwBytesTransferred);
                else
                    file->operation_fullifed(dwBytesTransferred);
            } catch (...) {
                try {
                    file->exception(io_errors::no_enough_memory);
                } catch (...) {
                }
            }
        }

        File_(bool buffer_alloc, file_manager* manager, void* handle, char* buffer, uint32_t buffer_size, uint64_t offset)
            : io_request(&iocp_callback), pending_state(file_manager_pending_state(manager)), handle(handle), buffer_size(buffer_size), offset(offset), is_read(false), required_full(true), buffer_alloc(buffer_alloc) {
            overlapped.Offset = offset & 0xFFFFFFFF;
            overlapped.OffsetHigh = (offset >> 32) & 0xFFFFFFFF;
            if (buffer_alloc) {
                this->buffer = new char[buffer_size];
                if (buffer_size > 0)
                    memcpy(this->buffer, buffer, buffer_size);
            } else {
                this->buffer = buffer;
            }
        }

        File_(file_manager* manager, void* handle, uint32_t buffer_size, uint64_t offset, bool required_full)
            : io_request(&iocp_callback), pending_state(file_manager_pending_state(manager)), handle(handle), buffer_size(buffer_size), offset(offset), is_read(true), required_full(required_full), buffer_alloc(true) {
            overlapped.Offset = offset & 0xFFFFFFFF;
            overlapped.OffsetHigh = (offset >> 32) & 0xFFFFFFFF;

            this->buffer = new char[buffer_size];
        }

        File_(file_manager* manager, void* handle, char* buffer, uint32_t buffer_size, uint64_t offset, bool required_full)
            : io_request(&iocp_callback), pending_state(file_manager_pending_state(manager)), handle(handle), buffer_size(buffer_size), offset(offset), is_read(true), required_full(required_full), buffer_alloc(false) {
            overlapped.Offset = offset & 0xFFFFFFFF;
            overlapped.OffsetHigh = (offset >> 32) & 0xFFFFFFFF;

            this->buffer = buffer;
        }

    public:
        task awaiter;
        uint32_t fullifed_bytes = 0;
        const uint32_t buffer_size;
        const uint64_t offset;
        const bool is_read;
        const bool required_full;
        const bool buffer_alloc;

        static File_* command_write(file_manager* manager, void* handle, char* buffer, uint32_t buffer_size, uint64_t offset) {
            return new File_(true, manager, handle, buffer, buffer_size, offset);
        }

        static File_* command_write_inline(file_manager* manager, void* handle, char* buffer, uint32_t buffer_size, uint64_t offset) {
            return new File_(false, manager, handle, buffer, buffer_size, offset);
        }

        static File_* command_read(file_manager* manager, void* handle, uint32_t buffer_size, uint64_t offset, bool required_full = true) {
            return new File_(manager, handle, buffer_size, offset, required_full);
        }

        static File_* command_read_inline(file_manager* manager, void* handle, char* buffer, uint32_t buffer_size, uint64_t offset, bool required_full = true) {
            return new File_(manager, handle, buffer, buffer_size, offset, required_full);
        }

        ~File_() {
            if (buffer && buffer_alloc)
                delete[] buffer;
        }

        void detach_and_release() {
            bool need_delete = false;
            {
                fast_task::lock_guard lock(mut);
                awaiter = nullptr;
                if (in_flight)
                    destroy_on_complete = true;
                else
                    need_delete = true;
            }
            if (need_delete)
                delete this;
        }

        void cancel() {
            task old_awaiter;
            bool should_cancel_os = false;
            bool complete_unstarted = false;
            bool should_delete = false;
            const bool read_short = is_read && !required_full;
            {
                fast_task::unique_lock lock(mut);
                if (fullifed)
                    return;
                if (in_flight) {
                    should_cancel_os = (handle != nullptr);
                } else if (buffer && (!awaiter || !get_data(awaiter).is_ended())) {
                    complete_unstarted = true;
                    should_delete = destroy_on_complete;
                    old_awaiter = std::move(awaiter);
                    if (old_awaiter && !read_short)
                        old_awaiter.access_dummy([&](auto data) { ((completion_struct*)data)->error = io_errors::operation_canceled; });
                    fullifed = true;
                    awaiters.notify_all();
                }
            }
            if (should_cancel_os) {
                (void)CancelIoEx(handle, &overlapped);
                return;
            }
            if (complete_unstarted) {
                if (should_delete)
                    delete this;
                if (old_awaiter)
                    old_awaiter.end_dummy([](auto) {});
                old_awaiter = nullptr;
            }
        }

        void await() {
            fast_task::unique_lock lock(mut);
            while (!fullifed)
                awaiters.wait(lock);
        }

        void now_fullifed() {
            bool was_in_flight = false;
            bool should_delete = false;
            auto state = pending_state;
            char* buf_ptr = buffer;
            uint32_t bytes = fullifed_bytes;
            const bool read_op = is_read;
            task old_awaiter;
            {
                fast_task::unique_lock lock(mut);
                was_in_flight = in_flight;
                in_flight = false;
                should_delete = destroy_on_complete;
                old_awaiter = std::move(awaiter);
                if (old_awaiter) {
                    if (read_op)
                        old_awaiter.access_dummy([&](auto data) { auto tt = (completion_struct*)data; tt->completed_bytes = bytes; tt->data = buf_ptr; });
                    else
                        old_awaiter.access_dummy([&](auto data) { auto tt = (completion_struct*)data; tt->completed_bytes = bytes; });
                }
                fullifed = true;
                awaiters.notify_all();
            }
            if (should_delete)
                delete this;
            if (was_in_flight && state)
                state->end_op();
            if (old_awaiter)
                old_awaiter.end_dummy([](auto) {});
            old_awaiter = nullptr;
        }

        void exception(io_errors e) {
            bool was_in_flight = false;
            bool should_delete = false;
            auto state = pending_state;
            char* buf_ptr = buffer;
            uint32_t bytes = fullifed_bytes;
            task old_awaiter;
            {
                fast_task::unique_lock lock(mut);
                was_in_flight = in_flight;
                in_flight = false;
                should_delete = destroy_on_complete;
                old_awaiter = std::move(awaiter);
                if (old_awaiter) {
                    if (bytes) {
                        old_awaiter.access_dummy([&](auto data) { auto tt = (completion_struct*)data; tt->completed_bytes = bytes; tt->data = buf_ptr; tt->error = e; });
                    } else {
                        old_awaiter.access_dummy([&](auto data) { auto tt = (completion_struct*)data; tt->error = e; });
                    }
                }
                fullifed = true;
                awaiters.notify_all();
            }
            if (should_delete)
                delete this;
            if (was_in_flight && state)
                state->end_op();
            if (old_awaiter)
                old_awaiter.end_dummy([](auto) {});
            old_awaiter = nullptr;
        }

        void readed(uint32_t len) {
            if (is_read) {
                fullifed_bytes += len;
                if (buffer_size > fullifed_bytes) {
                    uint64_t new_offset = offset + fullifed_bytes;
                    overlapped.Offset = new_offset & 0xFFFFFFFF;
                    overlapped.OffsetHigh = (new_offset >> 32) & 0xFFFFFFFF;
                    io::on_win_op_started();
                    if (!ReadFile(handle, buffer + fullifed_bytes, buffer_size - fullifed_bytes, nullptr, &overlapped)) {
                        const DWORD err = GetLastError();
                        if (err != ERROR_IO_PENDING) {
                            io::on_win_op_finished();
                            error_filter(err, 0);
                        }
                    }
                } else
                    now_fullifed();
            }
        }

        void written(uint32_t len) {
            if (!is_read) {
                fullifed_bytes += len;
                if (buffer_size > fullifed_bytes) {
                    uint64_t new_offset = (offset == static_cast<uint64_t>(-1)) ? static_cast<uint64_t>(-1) : (offset + fullifed_bytes);
                    overlapped.Offset = new_offset & 0xFFFFFFFF;
                    overlapped.OffsetHigh = (new_offset >> 32) & 0xFFFFFFFF;
                    io::on_win_op_started();
                    if (!WriteFile(handle, buffer + fullifed_bytes, buffer_size - fullifed_bytes, nullptr, &overlapped)) {
                        const DWORD err = GetLastError();
                        if (err != ERROR_IO_PENDING) {
                            io::on_win_op_finished();
                            error_filter(err, 0);
                        }
                    }
                } else
                    now_fullifed();
            } else
                now_fullifed();
        }

        void operation_fullifed(uint32_t len) {
            if (buffer_size <= fullifed_bytes + len) {
                fullifed_bytes += len;
                now_fullifed();
                return;
            }
            if (is_read)
                readed(len);
            else
                written(len);
        }

        void ststd() {
            if (buffer_size == 0) {
                now_fullifed();
                return;
            }
            get_data(awaiter).set_status(task_object::status_e::scheduled);
            {
                fast_task::lock_guard lock(mut);
                in_flight = true;
            }
            auto state = pending_state;
            if (state)
                state->begin_op();
            auto abort_in_flight = [&]() {
                io::on_win_op_finished();
                {
                    fast_task::lock_guard lock(mut);
                    in_flight = false;
                }
                if (state)
                    state->end_op();
            };
            if (is_read) {
                io::on_win_op_started();
                if (!ReadFile(handle, buffer, buffer_size, NULL, &overlapped)) {
                    auto err = GetLastError();
                    switch (err) {
                    case ERROR_IO_PENDING:
                        return;
                    case ERROR_HANDLE_EOF:
                        if (!required_full) {
                            io::on_win_op_finished();
                            now_fullifed();
                            return;
                        }
                        abort_in_flight();
                        io_error_to_exception(io_errors::eof);
                        break;
                    case ERROR_NOT_ENOUGH_MEMORY:
                        abort_in_flight();
                        io_error_to_exception(io_errors::no_enough_memory);
                        break;
                    case ERROR_INVALID_USER_BUFFER:
                        abort_in_flight();
                        io_error_to_exception(io_errors::invalid_user_buffer);
                        break;
                    case ERROR_NOT_ENOUGH_QUOTA:
                        abort_in_flight();
                        io_error_to_exception(io_errors::no_enough_quota);
                        break;
                    default:
                        abort_in_flight();
                        io_error_to_exception(io_errors::unknown_error);
                        break;
                    }
                }
            } else {
                io::on_win_op_started();
                if (!WriteFile(handle, buffer, buffer_size, NULL, &overlapped)) {
                    auto err = GetLastError();
                    switch (err) {
                    case ERROR_IO_PENDING:
                        return;
                    case ERROR_HANDLE_EOF:
                        abort_in_flight();
                        io_error_to_exception(io_errors::eof);
                        break;
                    case ERROR_NOT_ENOUGH_MEMORY:
                        abort_in_flight();
                        io_error_to_exception(io_errors::no_enough_memory);
                        break;
                    case ERROR_INVALID_USER_BUFFER:
                        abort_in_flight();
                        io_error_to_exception(io_errors::invalid_user_buffer);
                        break;
                    case ERROR_NOT_ENOUGH_QUOTA:
                        abort_in_flight();
                        io_error_to_exception(io_errors::no_enough_quota);
                        break;
                    default:
                        abort_in_flight();
                        io_error_to_exception(io_errors::unknown_error);
                        break;
                    }
                }
            }
        }

        bool error_filter(DWORD last_error, uint32_t len) {
            switch (last_error) {
            case ERROR_IO_PENDING:
                return false;
            case ERROR_HANDLE_EOF: {
                if (is_read && !required_full) {
                    now_fullifed();
                    return false;
                } else {
                    fullifed_bytes += len;
                    exception(io_errors::eof);
                    return true;
                }
            }
            case ERROR_NOT_ENOUGH_MEMORY:
                exception(io_errors::no_enough_memory);
                return true;
            case ERROR_INVALID_USER_BUFFER:
                exception(io_errors::invalid_user_buffer);
                return true;
            case ERROR_NOT_ENOUGH_QUOTA:
                exception(io_errors::no_enough_quota);
                return true;
            default:
                exception(io_errors::unknown_error);
                return true;
            }
        }

        bool status_filter(NTSTATUS last_error, uint32_t len) {
            switch (last_error) {
            case STATUS_PENDING:
                return false;
            case ((NTSTATUS)0xC0000011L): { //STATUS_END_OF_FILE:
                if (is_read && !required_full) {
                    now_fullifed();
                    return false;
                } else {
                    fullifed_bytes += len;
                    exception(io_errors::eof);
                    return true;
                }
            }
            case ((NTSTATUS)0xC0000120L): //STATUS_CANCELLED:
                exception(io_errors::operation_canceled);
                return true;
            case ((NTSTATUS)0xC037002BL): //STATUS_VID_INSUFFICIENT_RESOURCES_RESERVE:
                exception(io_errors::no_enough_memory);
                return true;
            case ((NTSTATUS)0x80000005L): //STATUS_BUFFER_OVERFLOW:
                exception(io_errors::invalid_user_buffer);
                return true;
            case ((NTSTATUS)0xC0000017L): //STATUS_NO_MEMORY: //yea strange name
                exception(io_errors::no_enough_quota);
                return true;
            default:
                exception(io_errors::unknown_error);
                return true;
            }
        }
    };

    void file_overlapped_on_await(void* it) {
        ((completion_struct*)it)->handle->await();
    }

    void file_overlapped_on_cancel(void* it) {
        ((completion_struct*)it)->handle->cancel();
    }

    void file_overlapped_on_destruct(void* it) {
        auto* cs = static_cast<completion_struct*>(it);
        File_* f = cs->handle;
        delete cs;
        if (f)
            f->detach_and_release();
    }

    std::pair<completion_struct*, task> create_dummy_handle(File_* file) {
        auto res = new completion_struct{file};
        return {res, task::callback_dummy(res, file_overlapped_on_await, file_overlapped_on_cancel, file_overlapped_on_destruct)};
    }

    class FT_API_LOCAL file_manager {
        void* _handle = nullptr;
        uint64_t write_pointer = 0;
        uint64_t read_pointer = 0;
        pointer_mode pointer_mode;
        bool make_append = false;
        std::shared_ptr<file_pending_state> pending_state = std::make_shared<file_pending_state>();
        friend class File_;

        int64_t _file_size() {
            FILE_STANDARD_INFO finfo = {};
            if (GetFileInformationByHandleEx(_handle, FileStandardInfo, &finfo, sizeof(finfo))) {
                if (finfo.EndOfFile.QuadPart >= 0)
                    return finfo.EndOfFile.QuadPart;
            }
            return -1;
        }

        file_manager() = default;

    public:
        std::optional<mutex> mimic_non_async;

        const std::shared_ptr<file_pending_state>& get_pending_state() const noexcept {
            return pending_state;
        }

        static std::variant<file_manager*, std::string> open(const std::filesystem::path& path, open_mode open, on_open_action action, share_mode share, file_flags flags, file::pointer_mode pointer_mode) {
            std::unique_ptr<file_manager> ptr;
            ptr.reset(new file_manager{});
            ptr->pointer_mode = pointer_mode;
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
            ptr->pending_state->handle = ptr->_handle;
            if (flags.at_end)
                ptr->seek_pos(0, pointer_offset::end);
            return ptr.release();
        }

        ~file_manager() {
            if (_handle != nullptr) {
                if (pending_state->pending_ops.load(std::memory_order_acquire) > 0) {
                    CancelIoEx(_handle, nullptr);
                    auto* loc = get_loc();
                    const bool in_stackless_coro = loc && loc->is_task_thread && loc->curr_task &&
                                                   get_data(loc->curr_task).get_is_on_scheduler();
                    if (in_stackless_coro) {
                        while (pending_state->pending_ops.load(std::memory_order_acquire) > 0) {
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
                                if (pending_state->pending_ops.load(std::memory_order_acquire) > 0)
                                    io::io_reactor::poll_all(1);
                            } else if (glob.driver.try_claim()) {
                                {
                                    driver_context::lock_guard dguard(glob.driver, std::adopt_lock);
                                    interrupt_unsafe_region ir;
                                    if (pending_state->pending_ops.load(std::memory_order_acquire) > 0)
                                        io::io_reactor::poll_all(1);
                                }
                                if (glob.driver.driver_needed())
                                    glob.driver.wake_existing_driver_no_spawn();
                            } else {
                                std::this_thread::yield();
                            }
                        }
                    } else {
                        fast_task::unique_lock lock(pending_state->pending_mut);
                        while (pending_state->pending_ops.load(std::memory_order_acquire) > 0) {
                            if (io::io_reactor::is_stopped()) {
                                lock.unlock();
                                const bool drained = io::io_reactor::wait_for_shutdown_drain() ||
                                                     io::io_reactor::is_shutdown_drained();
                                if (!drained) {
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
                                }
                                lock.lock();
                                if (drained || io::io_reactor::is_shutdown_drained())
                                    break;
                                continue;
                            }
                            pending_state->pending_cv.wait(lock);
                        }
                    }
                }
                pending_state->request_close();
                _handle = nullptr;
            }
        }

        future_ptr<std::vector<uint8_t>> fut_read(uint32_t size, bool require_all) {
            File_* file = File_::command_read(this, _handle, size, read_pointer, require_all);
            switch (pointer_mode) {
            case pointer_mode::separated:
                read_pointer += size;
                break;
            case pointer_mode::combined:
                write_pointer = read_pointer = read_pointer + size;
                break;
            }
            auto [data, task_] = create_dummy_handle(file);
            try {
                file->awaiter = task_;
                file->ststd();
            } catch (...) {
                file->awaiter = nullptr;
                throw;
            }
            return future<std::vector<uint8_t>>::start([file, data, task_]() -> std::vector<uint8_t> {
                task::await_task(task_);
                file->awaiter = nullptr;
                if (data->error != io_errors::no_error && data->error != io_errors::eof)
                    io_error_to_exception(data->error);
                else
                    return std::vector<uint8_t>((uint8_t*)data->data, (uint8_t*)data->data + data->completed_bytes);
            });
        }

        future_ptr<std::vector<uint8_t>> fut_read_at(uint64_t offset, uint32_t size, bool require_all) {
            File_* file = File_::command_read(this, _handle, size, offset, require_all);
            auto [data, task_] = create_dummy_handle(file);
            try {
                file->awaiter = task_;
                file->ststd();
            } catch (...) {
                file->awaiter = nullptr;
                throw;
            }
            return future<std::vector<uint8_t>>::start([file, data, task_]() -> std::vector<uint8_t> {
                task::await_task(task_);
                file->awaiter = nullptr;
                if (data->error != io_errors::no_error && data->error != io_errors::eof)
                    io_error_to_exception(data->error);
                else
                    return std::vector<uint8_t>((uint8_t*)data->data, (uint8_t*)data->data + data->completed_bytes);
            });
        }

        task fmake_read(uint32_t size, bool require_all) {
            File_* file = File_::command_read(this, _handle, size, read_pointer, require_all);
            switch (pointer_mode) {
            case pointer_mode::separated:
                read_pointer += size;
                break;
            case pointer_mode::combined:
                write_pointer = read_pointer = read_pointer + size;
                break;
            }
            auto [data, task_] = create_dummy_handle(file);
            try {
                file->awaiter = task_;
                file->ststd();
            } catch (...) {
                file->awaiter = nullptr;
                throw;
            }
            return task_;
        }

        task fmake_read_at(uint64_t offset, uint32_t size, bool require_all) {
            File_* file = File_::command_read(this, _handle, size, offset, require_all);
            auto [data, task_] = create_dummy_handle(file);
            try {
                file->awaiter = task_;
                file->ststd();
            } catch (...) {
                file->awaiter = nullptr;
                throw;
            }
            return task_;
        }

        uint32_t read(uint8_t* data_, uint32_t size, bool require_all) {
            File_* file = File_::command_read_inline(this, _handle, (char*)data_, size, read_pointer, require_all);
            auto [data, task_] = create_dummy_handle(file);
            try {
                file->awaiter = task_;
                file->ststd();
            } catch (...) {
                file->awaiter = nullptr;
                throw;
            }
            task::await_task(task_);

            if (data->error != io_errors::no_error && data->error != io_errors::eof)
                io_error_to_exception(data->error);
            switch (pointer_mode) {
            case pointer_mode::separated:
                read_pointer += data->completed_bytes;
                break;
            case pointer_mode::combined:
                write_pointer = read_pointer = read_pointer + data->completed_bytes;
                break;
            }
            return data->completed_bytes;
        }

        uint32_t read_at(uint64_t offset, uint8_t* data_, uint32_t size, bool require_all) {
            File_* file = File_::command_read_inline(this, _handle, (char*)data_, size, offset, require_all);
            auto [data, task_] = create_dummy_handle(file);
            try {
                file->awaiter = task_;
                file->ststd();
            } catch (...) {
                file->awaiter = nullptr;
                throw;
            }
            task::await_task(task_);
            file->awaiter = nullptr;

            if (data->error != io_errors::no_error && data->error != io_errors::eof)
                io_error_to_exception(data->error);
            else
                return data->completed_bytes;
        }

        future_ptr<void> fut_write(const uint8_t* data_, uint32_t size) {
            if (make_append)
                return fut_append(data_, size);

            File_* file = File_::command_write(this, _handle, (char*)data_, size, write_pointer);
            switch (pointer_mode) {
            case pointer_mode::separated:
                write_pointer += size;
                break;
            case pointer_mode::combined:
                write_pointer = read_pointer = write_pointer + size;
                break;
            }
            auto [data, task_] = create_dummy_handle(file);
            try {
                file->awaiter = task_;
                file->ststd();
            } catch (...) {
                file->awaiter = nullptr;
                throw;
            }
            return future<void>::start([file, data, task_]() {
                task::await_task(task_);
                file->awaiter = nullptr;
                if (data->error != io_errors::no_error) {
                    io_error_to_exception(data->error);
                }
            });
        }

        future_ptr<void> fut_write_at(uint64_t offset, const uint8_t* data_, uint32_t size) {
            if (make_append)
                return fut_append(data_, size);

            File_* file = File_::command_write(this, _handle, (char*)data_, size, offset);
            auto [data, task_] = create_dummy_handle(file);
            try {
                file->awaiter = task_;
                file->ststd();
            } catch (...) {
                file->awaiter = nullptr;
                throw;
            }
            return future<void>::start([file, data, task_]() {
                task::await_task(task_);
                file->awaiter = nullptr;
                if (data->error != io_errors::no_error) {
                    io_error_to_exception(data->error);
                }
            });
        }

        task fmake_write(const uint8_t* data_, uint32_t size) {
            if (make_append)
                return fmake_append(data_, size);

            File_* file = File_::command_write(this, _handle, (char*)data_, size, write_pointer);
            switch (pointer_mode) {
            case pointer_mode::separated:
                write_pointer += size;
                break;
            case pointer_mode::combined:
                write_pointer = read_pointer = write_pointer + size;
                break;
            }
            auto [data, task_] = create_dummy_handle(file);
            try {
                file->awaiter = task_;
                file->ststd();
            } catch (...) {
                file->awaiter = nullptr;
                throw;
            }
            return task_;
        }

        task fmake_write_at(uint64_t offset, const uint8_t* data_, uint32_t size) {
            if (make_append)
                return fmake_append(data_, size);

            File_* file = File_::command_write(this, _handle, (char*)data_, size, offset);
            auto [data, task_] = create_dummy_handle(file);
            try {
                file->awaiter = task_;
                file->ststd();
            } catch (...) {
                file->awaiter = nullptr;
                throw;
            }
            return task_;
        }

        void write_inline(const uint8_t* data_, uint32_t size) {
            if (make_append)
                return append_inline(data_, size);
            File_* file = File_::command_write_inline(this, _handle, (char*)data_, size, write_pointer);
            switch (pointer_mode) {
            case pointer_mode::separated:
                write_pointer += size;
                break;
            case pointer_mode::combined:
                write_pointer = read_pointer = write_pointer + size;
                break;
            }
            auto [data, task_] = create_dummy_handle(file);
            try {
                file->awaiter = task_;
                file->ststd();
            } catch (...) {
                file->awaiter = nullptr;
                throw;
            }
            task::await_task(task_);
            if (data->error != io_errors::no_error)
                io_error_to_exception(data->error);
        }

        void write_inline_at(uint64_t offset, const uint8_t* data_, uint32_t size) {
            if (make_append)
                return append_inline(data_, size);
            File_* file = File_::command_write_inline(this, _handle, (char*)data_, size, offset);
            auto [data, task_] = create_dummy_handle(file);
            try {
                file->awaiter = task_;
                file->ststd();
            } catch (...) {
                file->awaiter = nullptr;
                throw;
            }
            task::await_task(task_);
            if (data->error != io_errors::no_error)
                io_error_to_exception(data->error);
        }

        future_ptr<void> fut_append(const uint8_t* data_, uint32_t size) {
            File_* file = File_::command_write(this, _handle, (char*)data_, size, (uint64_t)-1);
            auto [data, task_] = create_dummy_handle(file);
            try {
                file->awaiter = task_;
                file->ststd();
            } catch (...) {
                file->awaiter = nullptr;
                throw;
            }
            return future<void>::start([file, data, task_]() {
                task::await_task(task_);
                file->awaiter = nullptr;
                if (data->error != io_errors::no_error) {
                    io_error_to_exception(data->error);
                }
            });
        }

        task fmake_append(const uint8_t* data_, uint32_t size) {
            File_* file = File_::command_write(this, _handle, (char*)data_, size, (uint64_t)-1);
            auto [data, task_] = create_dummy_handle(file);
            try {
                file->awaiter = task_;
                file->ststd();
            } catch (...) {
                file->awaiter = nullptr;
                throw;
            }
            return task_;
        }

        void append_inline(const uint8_t* data_, uint32_t size) {
            File_* file = File_::command_write_inline(this, _handle, (char*)data_, size, (uint64_t)-1);
            auto [data, task_] = create_dummy_handle(file);
            try {
                file->awaiter = task_;
                file->ststd();
            } catch (...) {
                file->awaiter = nullptr;
                throw;
            }
            task::await_task(task_);
            if (data->error != io_errors::no_error)
                io_error_to_exception(data->error);
        }

        bool seek_pos(int64_t offset, pointer_offset pointer_offset, pointer pointer) {
            switch (pointer_offset) {
            case pointer_offset::begin:
                switch (pointer_mode) {
                case pointer_mode::separated:
                    switch (pointer) {
                    case pointer::read:
                        read_pointer = static_cast<int64_t>(offset);
                        break;
                    case pointer::write:
                        write_pointer = static_cast<int64_t>(offset);
                        break;
                    }
                    break;
                case pointer_mode::combined:
                    read_pointer = write_pointer = static_cast<int64_t>(offset);
                    break;
                }
                break;
            case pointer_offset::current:
                switch (pointer_mode) {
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
                    switch (pointer_mode) {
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
            if (res == -1)
                return 0;
            else
                return res;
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
            //remove \\?\ prefix
            if (len > 4 && wpath.compare(0, 4, L"\\\\?\\") == 0)
                return std::filesystem::path(wpath.data() + 4, wpath.data() + len).string();
            return std::filesystem::path(wpath.data(), wpath.data() + len).string();
        }
    };

    static std::shared_ptr<file_pending_state> file_manager_pending_state(file_manager* fm) noexcept {
        return fm ? fm->get_pending_state() : nullptr;
    }

    void* file_handle::internal_get_handle() const noexcept {
        return handle ? handle->get_handle() : nullptr;
    }
}

namespace fast_task::file {
    template <>
    bool io_operation<std::vector<uint8_t>>::is_done() const noexcept {
        return !slot_ || slot_.is_ended();
    }

    template <>
    std::optional<io_errors> io_operation<std::vector<uint8_t>>::get_error() {
        if (!slot_ || !slot_.is_ended())
            return std::nullopt;
        std::optional<io_errors> res;
        slot_.access_dummy([&](void* e_data) {
            auto data = (completion_struct*)e_data;
            if (data->error != io_errors::no_error)
                res = data->error;
        });
        return res;
    }

    template <>
    std::optional<std::vector<uint8_t>> io_operation<std::vector<uint8_t>>::try_get() {
        if (!slot_ || !slot_.is_ended())
            return std::nullopt;
        std::optional<std::vector<uint8_t>> res;
        slot_.access_dummy([&](void* e_data) {
            auto data = (completion_struct*)e_data;

            if (data->error == io_errors::no_error || data->error == io_errors::eof)
                res = {data->data, data->data + data->completed_bytes};
        });
        return res;
    }

    template <>
    std::vector<uint8_t> io_operation<std::vector<uint8_t>>::get() {
        if (!slot_ || !slot_.is_ended())
            throw std::runtime_error("The operations is not complete");
        std::optional<std::vector<uint8_t>> res;
        slot_.access_dummy([&](void* e_data) {
            auto data = (completion_struct*)e_data;

            if (data->error == io_errors::no_error || data->error == io_errors::eof)
                res = {data->data, data->data + data->completed_bytes};
            else
                io_error_to_exception(data->error);
        });
        return res.value_or(std::vector<uint8_t>{});
    }

    template <>
    bool io_operation<std::vector<uint8_t>>::enter_wait(const task& t, enter_state& state) {
        if (slot_)
            return slot_.enter_wait(t, state);
        else
            return true;
    }

    template <>
    bool io_operation<std::vector<uint8_t>>::enter_wait_until(const task& t, enter_state& state, fast_task::time_point tp) {
        if (slot_)
            return slot_.enter_wait_until(t, state, tp);
        else
            return true;
    }

    template <>
    bool io_operation<std::vector<uint8_t>>::enter_cancel(const task& t, enter_state& state) {
        if (slot_)
            return slot_.enter_cancel(t, state);
        return true;
    }

    template <>
    bool io_operation<void>::is_done() const noexcept {
        return !slot_ || slot_.is_ended();
    }

    template <>
    std::optional<io_errors> io_operation<void>::get_error() {
        if (!slot_)
            return io_errors::unknown_error;
        if (!slot_.is_ended())
            return std::nullopt;
        std::optional<io_errors> res;
        slot_.access_dummy([&](void* e_data) {
            auto data = (completion_struct*)e_data;
            if (data->error != io_errors::no_error)
                res = data->error;
        });
        return res;
    }

    template <>
    bool io_operation<void>::try_get() {
        return slot_ && slot_.is_ended();
    }

    template <>
    void io_operation<void>::get() {
        if (!slot_ || !slot_.is_ended())
            throw std::runtime_error("The operations is not complete");
        slot_.access_dummy([&](void* e_data) {
            auto data = (completion_struct*)e_data;

            if (data->error != io_errors::no_error && data->error != io_errors::eof)
                io_error_to_exception(data->error);
        });
    }

    template <>
    bool io_operation<void>::enter_wait(const task& t, enter_state& state) {
        if (slot_)
            return slot_.enter_wait(t, state);
        return true;
    }

    template <>
    bool io_operation<void>::enter_wait_until(const task& t, enter_state& state, fast_task::time_point tp) {
        if (slot_)
            return slot_.enter_wait_until(t, state, tp);
        return true;
    }

    template <>
    bool io_operation<void>::enter_cancel(const task& t, enter_state& state) {
        if (slot_)
            return slot_.enter_cancel(t, state);
        return true;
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

    file_handle::file_handle() {
        handle = nullptr;
    }

    file_handle::file_handle(file_handle&& other) {
        handle = other.handle;
        other.handle = nullptr;
    }

    file_handle& file_handle::operator=(file_handle&& other) {
        if (this == &other)
            return *this;
        if (handle)
            delete handle;
        handle = other.handle;
        other.handle = nullptr;
        return *this;
    }

    file_handle::~file_handle() {
        if (handle)
            delete handle;
    }

    bool file_handle::is_open() const {
        return handle;
    }

    void file_handle::close() {
        if (handle)
            delete handle;
        handle = nullptr;
    }

    uint32_t file_handle::read(uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            return handle->read(data, size, false);
        } else
            return handle->read(data, size, false);
    }

    uint32_t file_handle::read_at(uint64_t offset, uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            return handle->read_at(offset, data, size, false);
        } else
            return handle->read_at(offset, data, size, false);
    }

    uint32_t file_handle::read_fixed(uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            return handle->read(data, size, true);
        } else
            return handle->read(data, size, true);
    }

    uint32_t file_handle::read_fixed_at(uint64_t offset, uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            return handle->read_at(offset, data, size, true);
        } else
            return handle->read_at(offset, data, size, true);
    }

    void file_handle::write(const uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            handle->write_inline(data, size);
        } else
            handle->write_inline(data, size);
    }

    void file_handle::write_at(uint64_t offset, const uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            handle->write_inline_at(offset, data, size);
        } else
            handle->write_inline_at(offset, data, size);
    }

    void file_handle::append(const uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            handle->append_inline(data, size);
        } else
            handle->append_inline(data, size);
    }

    bool file_handle::seek_pos(int64_t offset, pointer_offset pointer_offset, pointer pointer) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            return handle->seek_pos(offset, pointer_offset, pointer);
        } else
            return handle->seek_pos(offset, pointer_offset, pointer);
    }

    bool file_handle::seek_pos(int64_t offset, pointer_offset pointer_offset) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            return handle->seek_pos(offset, pointer_offset);
        } else
            return handle->seek_pos(offset, pointer_offset);
    }

    int64_t file_handle::tell_pos(pointer pointer) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            return handle->tell_pos(pointer);
        } else
            return handle->tell_pos(pointer);
    }

    bool file_handle::flush() {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            return handle->flush();
        } else
            return handle->flush();
    }

    int64_t file_handle::size() {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            return handle->file_size();
        } else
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
        } else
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
        } else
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
        } else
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
        } else
            return handle->fut_read_at(offset, size, true);
    }

    future_ptr<void> file_handle::fut_write(const uint8_t* data, uint32_t size) {
        if (!handle)
            throw file_closed();
        if (handle->mimic_non_async.has_value()) {
            fast_task::lock_guard lock(*handle->mimic_non_async);
            auto res = handle->fut_write(data, size);
            res->wait();
            return res;
        } else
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
        } else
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
        } else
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
}

#endif