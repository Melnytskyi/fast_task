// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)


#ifndef _WIN32
    #include <dirent.h>
    #include <errno.h>
    #include <ext/stdio_filebuf.h>
    #include <fcntl.h>
    #include <stdio.h>
    #include <stdlib.h>
    #include <sys/inotify.h>
    #include <sys/stat.h>
    #include <sys/types.h>
    #include <unistd.h>


    #include <filesystem>

    #include <fast_task/file.hpp>
    #include <fast_task/interrupt.hpp>
    #include <fast_task/task.hpp>
    #include <fast_task/task/future.hpp>
    #include <tasks/core/execution/executors_local.hpp>
    #include <tasks/core/execution/task_access.hpp>
    #include <tasks/core/notify/driver.hpp>
    #include <tasks/core/runtime/runtime.hpp>
    #include <tasks/io/io_reactor.hpp>
    #include <tasks/io/linux_io.hpp>
    #include <variant>
    #include <vector>

namespace fast_task::file {
    class File_;
    class file_manager;

    struct FT_API_LOCAL file_pending_state {
        int handle = -1;
        bool delete_on_close = false;
        std::filesystem::path delete_path;
        std::atomic<size_t> pending_ops{0};
        mutex pending_mut;
        condition_variable pending_cv;
        bool close_requested = false;

        void begin_op() noexcept {
            pending_ops.fetch_add(1, std::memory_order_acq_rel);
        }

        void close_handle_locked() noexcept {
            if (handle != -1) {
                close(handle);
                handle = -1;
                if (delete_on_close && !delete_path.empty())
                    ::unlink(delete_path.c_str());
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
            if (handle != -1) {
                close(handle);
                handle = -1;
                if (delete_on_close && !delete_path.empty())
                    ::unlink(delete_path.c_str());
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

    void io_error_to_exception(io_errors error) {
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
        int handle;
        char* buffer = nullptr;
        bool fullifed = false;
        bool in_flight = false;
        bool destroy_on_complete = false;

        static void iocp_callback(class io::io_request* overlapped, int32_t res, uint32_t) noexcept {
            auto file = static_cast<File_*>(overlapped);
            try {
                if (res <= 0)
                    file->error_filter(-res);
                else
                    file->operation_fullifed(res);
            } catch (...) {
                file->mark_completed();
                try {
                    file->exception(io_errors::no_enough_memory);
                } catch (...) {
                }
            }
        }

        File_(file_manager* manager, int handle, const char* buffer, uint32_t buffer_size, uint64_t offset)
            : io::io_request(&iocp_callback), pending_state(file_manager_pending_state(manager)), handle(handle), buffer_size(buffer_size), offset(offset), is_read(false), required_full(true), buffer_alloc(true) {
            this->buffer = new char[buffer_size];
            if (buffer_size > 0)
                memcpy(this->buffer, buffer, buffer_size);
        }

        File_(file_manager* manager, int handle, uint32_t buffer_size, uint64_t offset, bool required_full = true)
            : io::io_request(&iocp_callback), pending_state(file_manager_pending_state(manager)), handle(handle), buffer_size(buffer_size), offset(offset), is_read(true), required_full(required_full), buffer_alloc(true) {
            this->buffer = new char[buffer_size];
        }

        File_(bool buffer_alloc, file_manager* manager, int handle, char* buffer, uint32_t buffer_size, uint64_t offset)
            : io::io_request(&iocp_callback), pending_state(file_manager_pending_state(manager)), handle(handle), buffer_size(buffer_size), offset(offset), is_read(false), required_full(true), buffer_alloc(buffer_alloc) {
            if (buffer_alloc) {
                this->buffer = new char[buffer_size];
                if (buffer_size > 0)
                    memcpy(this->buffer, buffer, buffer_size);
            } else
                this->buffer = buffer;
        }

        File_(file_manager* manager, int handle, char* buffer, uint32_t buffer_size, uint64_t offset, bool required_full)
            : io::io_request(&iocp_callback), pending_state(file_manager_pending_state(manager)), handle(handle), buffer_size(buffer_size), offset(offset), is_read(true), required_full(required_full), buffer_alloc(false) {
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

        static File_* command_write(file_manager* manager, int handle, char* buffer, uint32_t buffer_size, uint64_t offset) {
            return new File_(true, manager, handle, buffer, buffer_size, offset);
        }

        static File_* command_write_inline(file_manager* manager, int handle, char* buffer, uint32_t buffer_size, uint64_t offset) {
            return new File_(false, manager, handle, buffer, buffer_size, offset);
        }

        static File_* command_read(file_manager* manager, int handle, uint32_t buffer_size, uint64_t offset, bool required_full = true) {
            return new File_(manager, handle, buffer_size, offset, required_full);
        }

        static File_* command_read_inline(file_manager* manager, int handle, char* buffer, uint32_t buffer_size, uint64_t offset, bool required_full = true) {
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
            bool should_cancel = false;
            {
                fast_task::lock_guard lock(mut);
                should_cancel = !fullifed && (!awaiter || !get_data(awaiter).is_ended());
            }
            if (should_cancel) {
                request_cancel();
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
                mark_completed();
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
                mark_completed();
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

        void resubmit() {
            if (is_cancel_requested()) {
                exception(io_errors::operation_canceled);
                return;
            }
            uint64_t new_offset = (offset == static_cast<uint64_t>(-1)) ? static_cast<uint64_t>(-1) : (offset + fullifed_bytes);
            try {
                if (is_read)
                    io::post_read_resubmit(this, handle, buffer + fullifed_bytes, buffer_size - fullifed_bytes, new_offset);
                else
                    io::post_write_resubmit(this, handle, buffer + fullifed_bytes, buffer_size - fullifed_bytes, new_offset);
            } catch (...) {
                exception(io_errors::unknown_error);
            }
        }

        void readed(uint32_t len) {
            if (is_read) {
                fullifed_bytes += len;
                if (buffer_size > fullifed_bytes)
                    resubmit();
                else
                    now_fullifed();
            }
        }

        void written(uint32_t len) {
            if (!is_read) {
                fullifed_bytes += len;
                if (buffer_size > fullifed_bytes)
                    resubmit();
                else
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
            try {
                if (is_read)
                    io::post_read(this, handle, buffer, buffer_size, offset);
                else
                    io::post_write(this, handle, buffer, buffer_size, offset);
            } catch (...) {
                {
                    fast_task::lock_guard lock(mut);
                    in_flight = false;
                }
                if (state)
                    state->end_op();
                throw;
            }
        }

        bool error_filter(int error) {
            switch (error) {
            case 0: { //EOF
                if (is_read && !required_full) {
                    now_fullifed();
                    return false;
                } else {
                    exception(io_errors::eof);
                    return true;
                }
            }
            case ENOMEM:
                exception(io_errors::no_enough_memory);
                return true;
            case ENOBUFS:
                exception(io_errors::invalid_user_buffer);
                return true;
            case EDQUOT:
                exception(io_errors::no_enough_quota);
                return true;
            case ECANCELED:
                exception(io_errors::operation_canceled);
                return true;
            case EINTR:
            case EAGAIN:
#if EWOULDBLOCK != EAGAIN
            case EWOULDBLOCK:
#endif
                resubmit();
                return false;
            case ESPIPE:
                exception(io_errors::eof);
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
        auto res = new completion_struct(file);
        return {res, task::callback_dummy(res, file_overlapped_on_await, file_overlapped_on_cancel, file_overlapped_on_destruct)};
    }

    namespace user_flags {
        enum _ : uint16_t {
            FILE_FLAG_DELETE_ON_CLOSE = 1,
            FILE_FLAG_NO_BUFFERING = 2
        };
    } // namespace name

    class FT_API_LOCAL file_manager {
        int _handle = -1;
        uint64_t write_pointer = 0;
        uint64_t read_pointer = 0;
        pointer_mode _pointer_mode;
        std::shared_ptr<file_pending_state> pending_state = std::make_shared<file_pending_state>();
        std::filesystem::path delete_path;
        friend class File_;


        uint16_t uflags = 0;

        int64_t _file_size() {
            int64_t size = 0;
            struct stat st;
            if (fstat(_handle, &st) == 0)
                size = st.st_size;
            return size;
        }

    public:
        std::optional<mutex> mimic_non_async;

        const std::shared_ptr<file_pending_state>& get_pending_state() const noexcept {
            return pending_state;
        }

        static std::variant<file_manager*, std::string> open(const std::filesystem::path& path, open_mode open, on_open_action action, [[maybe_unused]] share_mode share, file_flags flags, pointer_mode _pointer_mode) {
            std::unique_ptr<file_manager> ptr;
            ptr.reset(new file_manager{});
            ptr->_pointer_mode = _pointer_mode;
            int mode = O_CLOEXEC;

            //if(share.read)
            //    wshare_mode |= FILE_SHARE_READ;
            //if(share.write)
            //    wshare_mode |= FILE_SHARE_WRITE;
            //if(share._delete)
            //    wshare_mode |= FILE_SHARE_DELETE;

            //int wflags = 0;
            if (flags.delete_on_close) {
                ptr->uflags |= user_flags::FILE_FLAG_DELETE_ON_CLOSE;
                ptr->delete_path = path;
            }
            if (flags.no_buffering)
                mode |= O_DIRECT;
            //if(flags.posix_semantics)
            //    wflags |= FILE_FLAG_POSIX_SEMANTICS;
            //if(flags.random_access)
            //    wflags |= FILE_FLAG_RANDOM_ACCESS;
            //if(flags.sequential_scan)
            //    wflags |= FILE_FLAG_SEQUENTIAL_SCAN;
            //if(flags.write_through)
            //    wflags |= FILE_FLAG_WRITE_THROUGH;


            switch (open) {
            case open_mode::read:
                mode |= O_RDONLY;
                break;
            case open_mode::write:
                mode |= O_WRONLY;
                break;
            case open_mode::append:
                mode |= O_WRONLY;
                mode |= O_APPEND;
                break;
            case open_mode::read_write:
                mode |= O_RDWR;
                break;
            default:
                return "Invalid open mode, excepted read, write, read_write or append, but got " + std::to_string((int)open);
            }
            switch (action) {
            case on_open_action::open:
                mode |= O_CREAT;
                break;
            case on_open_action::always_new:
                mode |= O_CREAT;
                mode |= O_TRUNC;
                break;
            case on_open_action::create_new:
                mode |= O_CREAT | O_EXCL;
                break;
            case on_open_action::open_exists:
                if (!std::filesystem::exists(path))
                    return "FileException, File not found";
                break;
            case on_open_action::truncate_exists:
                if (!std::filesystem::exists(path))
                    return "FileException, File not found";
                mode |= O_TRUNC;
                break;
            default:
                return "Invalid open action, excepted open, always_new, create_new, open_exists or truncate_exists, but got " + std::to_string((int)open);
            }
            ptr->_handle = open64(path.c_str(), mode, 0644);
            if (ptr->_handle == -1) {
                switch (errno) {
                case ENOENT:
                    return "FileException, File not found";
                case EACCES:
                case EPERM:
                    return "FileException, Access denied";
                case EEXIST:
                    return "FileException, File exists";
                case EISDIR:
                    return "FileException, File invalid";
                case EFBIG:
                    return "FileException, File too large";
                case E2BIG:
                case EINVAL:
                    return "FileException, Invalid parameter";
                //case ERROR_SHARING_VIOLATION:
                //    throw std::runtime_error("FileException, Sharing violation");
                default:
                    return "FileException, Unknown error";
                }
            }
            if (flags.at_end)
                ptr->seek_pos(0, pointer_offset::end);
            ptr->pending_state->handle = ptr->_handle;
            ptr->pending_state->delete_on_close = (ptr->uflags & user_flags::FILE_FLAG_DELETE_ON_CLOSE) != 0;
            ptr->pending_state->delete_path = ptr->delete_path;
            return ptr.release();
        }

        ~file_manager() {
            if (_handle != -1) {
                if (pending_state->pending_ops.load(std::memory_order_acquire) > 0)
                    io::cleanup_fd(_handle);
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
                    return false;
                };
                if (in_stackless_coro) {
                    while (pending_state->pending_ops.load(std::memory_order_acquire) > 0) {
                        if (pump_for_drain())
                            break;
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
                pending_state->request_close();
                _handle = -1;
            }
        }

        future_ptr<std::vector<uint8_t>> fut_read(uint32_t size, bool require_all) {
            File_* file = File_::command_read(this, _handle, size, read_pointer, require_all);
            switch (_pointer_mode) {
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
            return future<std::vector<uint8_t>>::start([data, task_]() -> std::vector<uint8_t> {
                task::await_task(task_);
                if (data->error != io_errors::no_error && data->error != io_errors::eof) {
                    io_error_to_exception(data->error);
                    throw std::runtime_error("Unreachable");
                } else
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
            return future<std::vector<uint8_t>>::start([data, task_]() -> std::vector<uint8_t> {
                task::await_task(task_);
                if (data->error != io_errors::no_error && data->error != io_errors::eof) {
                    io_error_to_exception(data->error);
                    throw std::runtime_error("Unreachable");
                } else
                    return std::vector<uint8_t>((uint8_t*)data->data, (uint8_t*)data->data + data->completed_bytes);
            });
        }

        task fmake_read(uint32_t size, bool require_all) {
            File_* file = File_::command_read(this, _handle, size, read_pointer, require_all);
            switch (_pointer_mode) {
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
            if (data->error != io_errors::no_error && data->error != io_errors::eof) {
                io_error_to_exception(data->error);
                throw std::runtime_error("Unreachable");
            }
            switch (_pointer_mode) {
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
            if (data->error != io_errors::no_error && data->error != io_errors::eof) {
                io_error_to_exception(data->error);
                throw std::runtime_error("Unreachable");
            } else
                return data->completed_bytes;
        }

        future_ptr<void> fut_write(const uint8_t* data_, uint32_t size) {
            File_* file = File_::command_write(this, _handle, (char*)data_, size, write_pointer);
            switch (_pointer_mode) {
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
                    throw std::runtime_error("Unreachable");
                }
            });
        }

        future_ptr<void> fut_write_at(uint64_t offset, const uint8_t* data_, uint32_t size) {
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
                    throw std::runtime_error("Unreachable");
                }
            });
        }

        task fmake_write(const uint8_t* data_, uint32_t size) {
            File_* file = File_::command_write(this, _handle, (char*)data_, size, write_pointer);
            switch (_pointer_mode) {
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
            File_* file = File_::command_write_inline(this, _handle, (char*)data_, size, write_pointer);
            switch (_pointer_mode) {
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
            file->awaiter = nullptr;
            if (data->error != io_errors::no_error) {
                io_error_to_exception(data->error);
                throw std::runtime_error("Unreachable");
            }
        }

        void write_inline_at(uint64_t offset, const uint8_t* data_, uint32_t size) {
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
            file->awaiter = nullptr;
            if (data->error != io_errors::no_error) {
                io_error_to_exception(data->error);
                throw std::runtime_error("Unreachable");
            }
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
                    throw std::runtime_error("Unreachable");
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
            file->awaiter = nullptr;
            if (data->error != io_errors::no_error) {
                io_error_to_exception(data->error);
                throw std::runtime_error("Unreachable");
            }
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
                return 0;
            }
        }

        bool flush() {
            return (bool)fsync(_handle) == 0; //TODO replace with post_fsync
        }

        int64_t file_size() {
            auto res = _file_size();
            if (res == -1)
                return 0;
            else
                return res;
        }

        std::string get_path() const {
            struct stat st;
            if (fstat(_handle, &st) == 0) {
                if (st.st_nlink == 0)
                    return "";
            }
            char path[PATH_MAX];
            ssize_t len = readlink(("/proc/self/fd/" + std::to_string(_handle)).c_str(), path, PATH_MAX);
            if (len == -1)
                return "";
            else
                return std::string(path, len);
        }

        int get_handle() const {
            return _handle;
        }
    };

    static std::shared_ptr<file_pending_state> file_manager_pending_state(file_manager* fm) noexcept {
        return fm ? fm->get_pending_state() : nullptr;
    }

    int file_handle::internal_get_handle() const noexcept {
        return handle ? handle->get_handle() : -1;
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
