// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include <cerrno>
#include <mutex>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <system_error>
#include <unistd.h>

#include <fast_task/internal/futex.hpp>
#include <tasks/core/execution/executors_local.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/io/io_config.hpp>
#include <tasks/io/io_reactor.hpp>
#include <tasks/io/linux/linux_state.hpp>
#include <tasks/io/worker_io.hpp>
#if FT_HAS_IO_URING
    #include <tasks/io/linux/worker_uring.hpp>
#endif

namespace fast_task::io {
    namespace detail {
        thread_local uint8_t tl_io_batch_count = 0;

        namespace {
            constexpr uint8_t TL_IO_BATCH_CAP = 64;
            thread_local io_request* tl_io_batch[TL_IO_BATCH_CAP]{};

            struct tl_io_batch_exit_flusher {
                ~tl_io_batch_exit_flusher() noexcept {
                    if (tl_io_batch_count != 0)
                        flush_tl_io_batch();
                }
            };
            thread_local tl_io_batch_exit_flusher tl_batch_flusher;

            void complete_unsubmitted_batch(io_request** handles, size_t count, int32_t err) noexcept {
                if (count == 0)
                    return;
                completing_batch_guard guard;
                for (size_t i = 0; i < count; ++i) {
                    io_request* h = handles[i];
                    if (!h)
                        continue;
                    guard.set_request(h);
                    auto cb = linux_io_access::callback(h);
                    if (!cb) {
                        h->mark_completed();
                        continue;
                    }
                    try {
                        cb(h, err, 0);
                    } catch (...) {
                        h->mark_completed();
                    }
                }
            }
        }
    }

    void flush_tl_io_batch() noexcept {
        const uint8_t n = detail::tl_io_batch_count;
        if (n == 0)
            return;
        io_request* local[detail::TL_IO_BATCH_CAP];
        for (uint8_t i = 0; i < n; ++i)
            local[i] = detail::tl_io_batch[i];
        detail::tl_io_batch_count = 0;

        if (detail::io_is_disabled()) {
            detail::complete_unsubmitted_batch(local, n, -ENOSYS);
            detail::on_tl_batch_flushed(n);
            return;
        }

        try {
            auto lease = detail::acquire_backend(detail::reactor_context(), true);
            if (!lease) {
                detail::complete_unsubmitted_batch(local, n, -ECANCELED);
                detail::on_tl_batch_flushed(n);
                return;
            }
            static_cast<detail::linux_io_backend*>(lease.get())->submit_bulk(local, n, /*allow_spawn=*/true, /*pre_marked=*/true);
            detail::on_tl_batch_flushed(n);
        } catch (...) {
            detail::complete_unsubmitted_batch(local, n, -ENOMEM);
            detail::on_tl_batch_flushed(n);
        }
    }

    io_request::io_request(io_callback callback) noexcept
        : callback(callback) {
        new (payload_.bytes) detail::linux_request_data{};
    }

    bool io_request::is_accept() const noexcept {
        return detail::linux_io_access::data(this).opcode == detail::operations::accept;
    }

    namespace {
        void release_flight_waiter_bit(void* addr, size_t, bool has_remaining) noexcept {
            auto& st = *reinterpret_cast<std::atomic<uint16_t>*>(addr);
            if (has_remaining)
                st.fetch_or(2u, std::memory_order_release);
            else
                st.fetch_and(static_cast<uint16_t>(~2u), std::memory_order_release);
        }

        bool check_not_in_flight(void* addr, void*) noexcept {
            auto& st = *reinterpret_cast<std::atomic<uint16_t>*>(addr);
            uint16_t cur = st.load(std::memory_order_acquire);
            for (;;) {
                if ((cur & 1u) == 0)
                    return true;
                if ((cur & 2u) != 0)
                    return false;
                if (st.compare_exchange_weak(
                        cur,
                        static_cast<uint16_t>(cur | 2u),
                        std::memory_order_acq_rel,
                        std::memory_order_acquire
                    ))
                    return false;
            }
        }
    }

    void io_request::mark_completed() noexcept {
        const uint16_t prev = flight_state.fetch_and(static_cast<uint16_t>(~in_flight_bit), std::memory_order_acq_rel);
        if ((prev & waiter_bit) != 0)
            fast_task::futex::wake_on_address(&flight_state, &release_flight_waiter_bit, SIZE_MAX);
    }

    void io_request::wait_completed() noexcept {
        while (is_in_flight())
            fast_task::futex::wait_on_address(&flight_state, &check_not_in_flight, nullptr);
    }

    bool io_request::wait_completed_until(fast_task::time_point deadline) noexcept {
        if (!is_in_flight())
            return true;
        fast_task::futex::wait_on_address_until(&flight_state, &check_not_in_flight, deadline, nullptr);
        return !is_in_flight();
    }

    namespace detail {
        namespace {
            struct failed_reactor_state final : linux_io_backend {
                explicit failed_reactor_state(int err) noexcept {
                    init_error = err ? err : ENOSYS;
                }

                bool has_ready_work() noexcept override {
                    return false;
                }

                bool poll(int) override {
                    return false;
                }

                void wake() noexcept override {}

                [[noreturn]] void submit(io_request*, bool, bool) override {
                    throw std::system_error(init_error, std::generic_category(), "native IO backend is not initialized");
                }
            };

            void complete_cancelled_handle(io_request* handle) noexcept {
                completing_request_guard guard(handle);
                auto cb = linux_io_access::callback(handle);
                if (cb) {
                    try {
                        cb(handle, -ECANCELED, 0);
                    } catch (...) {
                        handle->mark_completed();
                    }
                } else {
                    handle->mark_completed();
                }
            }

            void submit_request(io_request* handle, bool allow_spawn = true, bool is_resubmit = false, bool deferred = false) {
                if (io_is_disabled())
                    throw std::system_error(ENOSYS, std::generic_category(), "IO backend is disabled");

#if FT_HAS_IO_URING
                if (allow_spawn) {
                    // Defer SQE flush when more ready tasks sit in this worker's local deque so
                    // multiple concurrent coroutines coalesce into a single io_uring_enter (F-4).
                    bool effective_deferred = deferred;
                    if (!effective_deferred) {
                        if (auto* loc = get_loc(); loc && loc->is_task_thread && !loc->local_tasks.empty())
                            effective_deferred = true;
                    }
                    const auto t1 = worker_uring_try_submit(handle, effective_deferred, is_resubmit);
                    if (t1 == local_submit_result::submitted)
                        return;
                    if (t1 == local_submit_result::cancelled) {
                        complete_cancelled_handle(handle);
                        return;
                    }
                }
#else
                (void)deferred;
#endif

                auto lease = acquire_backend(reactor_context(), true);
                if (!lease) {
                    throw std::system_error(
                        io_is_disabled() ? ENOSYS : ECANCELED,
                        std::generic_category(),
                        io_is_disabled() ? "IO backend is disabled" : "native IO backend is shut down"
                    );
                }
                static_cast<linux_io_backend*>(lease.get())->submit(handle, allow_spawn, is_resubmit);
            }

            void submit_batched_or_local(io_request* handle) {
                if (io_is_disabled())
                    throw std::system_error(ENOSYS, std::generic_category(), "IO backend is disabled");
#if FT_HAS_IO_URING
                const auto t1 = worker_uring_try_submit(handle, /*deferred=*/true, /*is_resubmit=*/false);
                if (t1 == local_submit_result::submitted)
                    return;
                if (t1 == local_submit_result::cancelled) {
                    complete_cancelled_handle(handle);
                    return;
                }
#endif
                linux_io_access::cancel_requested(handle).store(false, std::memory_order_relaxed);
                linux_io_access::mark_in_flight(handle);
                on_tl_batch_queued();
                tl_io_batch[tl_io_batch_count++] = handle;
                const uint8_t cap = active_submit_batch_size();
                if (tl_io_batch_count >= cap)
                    flush_tl_io_batch();
            }

            void post_cancel_impl(io_request* cancel_req, io_request* target, bool allow_spawn) {
                if (target)
                    linux_io_access::cancel_requested(target).store(true, std::memory_order_release);
                auto& req = linux_io_access::data(cancel_req);
                req.opcode = operations::async_cancel;
                req.cancel_target = target;
                // Cancel requests targeting Tier 2 go straight to Tier 2 (never onto another worker_uring).
                auto lease = acquire_backend(reactor_context(), true);
                if (!lease)
                    throw std::system_error(ECANCELED, std::generic_category(), "native IO backend is shut down");
                static_cast<linux_io_backend*>(lease.get())->submit(cancel_req, allow_spawn, /*is_resubmit=*/false);
            }
        }

        void wake_eventfd(int fd) noexcept {
            if (fd < 0)
                return;
            uint64_t val = 1;
            ssize_t r = ::write(fd, &val, sizeof(val));
            (void)r;
        }

        void drain_eventfd(int fd) noexcept {
            if (fd < 0)
                return;
            uint64_t val = 0;
            ssize_t r = ::read(fd, &val, sizeof(val));
            (void)r;
        }

        ssize_t raw_pwrite_append(int fd, const void* buf, uint32_t len) noexcept {
            struct iovec iov{const_cast<void*>(buf), len};
            ssize_t n;
            do {
                n = ::pwritev2(fd, &iov, 1, -1, RWF_APPEND);
            } while (n < 0 && errno == EINTR);
            return (n >= 0) ? n : -errno;
        }

        int32_t fallback_append_write(linux_io_backend& st, int fd, const void* buf, uint32_t len) noexcept {
            std::lock_guard<std::mutex> alk(st.file_append_mtx);
            struct stat sbuf{};
            ssize_t n;
            if (::fstat(fd, &sbuf) == 0 && S_ISREG(sbuf.st_mode)) {
                do {
                    n = ::pwrite(fd, buf, len, sbuf.st_size);
                } while (n < 0 && errno == EINTR);
            } else {
                do {
                    n = ::write(fd, buf, len);
                } while (n < 0 && errno == EINTR);
            }
            return (n >= 0) ? static_cast<int32_t>(n) : -errno;
        }

        io_backend* create_platform_reactor() {
            const auto cfg = snapshot_io_config();
            if (cfg.kind == active_backend_kind::disabled)
                return nullptr;

            unique_fd wakeup_fd(::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC));
            int uring_err = 0;
            int epoll_err = 0;

            if (cfg.kind == active_backend_kind::epoll) {
                const epoll_options eopts = to_epoll_options(cfg);
                if (linux_io_backend* epoll_st = create_epoll_reactor(wakeup_fd.get(), epoll_err, eopts)) {
                    (void)wakeup_fd.release();
                    return epoll_st;
                }
                return new failed_reactor_state(epoll_err);
            }

#if FT_HAS_IO_URING
            const uring_options uopts = to_uring_options(cfg);
            if (linux_io_backend* uring_st = try_create_uring_reactor(wakeup_fd.get(), uring_err, uopts)) {
                (void)wakeup_fd.release();
                return uring_st;
            }
            if (cfg.kind == active_backend_kind::io_uring)
                return new failed_reactor_state(uring_err);
#endif
            if (linux_io_backend* epoll_st = create_epoll_reactor(wakeup_fd.get(), epoll_err)) {
                (void)wakeup_fd.release();
                return epoll_st;
            }
            return new failed_reactor_state(epoll_err ? epoll_err : uring_err);
        }
    }

    void post_connect(io_request* handle, int hSocket, const sockaddr* pAddr, socklen_t addrLen) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::connect;
        req.fd = hSocket;
        req.addr_target.addr = pAddr;
        req.addr_target.len = addrLen;
        detail::submit_request(handle);
    }

    void post_fast_connect(io_request* handle, int hSocket, const sockaddr* pAddr, socklen_t addrLen, void* buffer, uint32_t buffer_len) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::fast_connect;
        req.fd = hSocket;
        req.addr_target.addr = pAddr;
        req.addr_target.len = addrLen;
        req.b.buf = buffer;
        req.b.len = buffer_len;
        detail::submit_request(handle);
    }

    void post_recv(io_request* handle, int hSocket, void* pBuffer, uint32_t nBuffer, int32_t flags) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::recv;
        req.fd = hSocket;
        req.b.buf = pBuffer;
        req.b.len = nBuffer;
        req.flags = flags;
        req.addr_recv.addr = nullptr;
        req.addr_recv.len = nullptr;
        detail::submit_request(handle);
    }

    void post_send(io_request* handle, int hSocket, const void* pBuffer, uint32_t nBuffer, int32_t flags) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::send;
        req.fd = hSocket;
        req.b.buf = pBuffer;
        req.b.len = nBuffer;
        req.flags = flags;
        detail::submit_request(handle);
    }

    void post_close(io_request* handle, int hFile) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::close;
        req.fd = hFile;
        detail::submit_request(handle);
    }

    void post_close_no_spawn(io_request* handle, int hFile) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::close;
        req.fd = hFile;
        detail::submit_request(handle, /*allow_spawn=*/false);
    }

    void post_accept(io_request* handle, int hSocket, sockaddr* pAddr, socklen_t* pAddrLen, int32_t flags) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::accept;
        req.fd = hSocket;
        req.addr_recv.addr = pAddr;
        req.addr_recv.len = pAddrLen;
        req.flags = flags;
        detail::submit_request(handle);
    }

    void post_recvmsg(io_request* handle, int hSocket, msghdr* pMsg, int32_t flags) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::recvmsg;
        req.fd = hSocket;
        req.pMsg = pMsg;
        req.flags = flags;
        detail::submit_request(handle);
    }

    void post_sendmsg(io_request* handle, int hSocket, const msghdr* pMsg, int32_t flags) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::sendmsg;
        req.fd = hSocket;
        req.pMsg = const_cast<msghdr*>(pMsg);
        req.flags = flags;
        detail::submit_request(handle);
    }

    void post_sendfile(io_request* handle, int hSocket, int file_fd, int pipe_rfd, int pipe_wfd, uint32_t data_len, uint64_t offset) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::sendfile;
        req.fd = hSocket;
        req.offset = offset;
        req.splice_fds.file_fd = file_fd;
        req.splice_fds.pipe_rfd = pipe_rfd;
        req.splice_fds.pipe_wfd = pipe_wfd;
        req.splice_fds.len = data_len;
        req.send_file_v.prefix = nullptr;
        req.send_file_v.prefix_len = 0;
        req.send_file_v.pipe_buffered = 0;
        req.send_file_v.postfix = nullptr;
        req.send_file_v.postfix_len = 0;
        req.send_file_v.splice_stage = static_cast<uint8_t>(detail::splice_stage_t::file_to_pipe);
        req.splice_total = 0;
        req.linked_error = 0;
        detail::submit_request(handle);
    }

    void post_sendv_file(io_request* handle, int hSocket, int file_fd, int pipe_rfd, int pipe_wfd, uint32_t data_len, uint64_t offset, const void* prefix, uint32_t prefix_len, const void* postfix, uint32_t postfix_len) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::sendv_file;
        req.fd = hSocket;
        req.offset = offset;
        req.splice_fds.file_fd = file_fd;
        req.splice_fds.pipe_rfd = pipe_rfd;
        req.splice_fds.pipe_wfd = pipe_wfd;
        req.splice_fds.len = data_len;
        req.send_file_v.prefix = prefix;
        req.send_file_v.prefix_len = prefix_len;
        req.send_file_v.pipe_buffered = 0;
        req.send_file_v.postfix = postfix;
        req.send_file_v.postfix_len = postfix_len;
        if (prefix_len > 0)
            req.send_file_v.splice_stage = static_cast<uint8_t>(detail::splice_stage_t::prefix);
        else if (data_len > 0)
            req.send_file_v.splice_stage = static_cast<uint8_t>(detail::splice_stage_t::file_to_pipe);
        else if (postfix_len > 0)
            req.send_file_v.splice_stage = static_cast<uint8_t>(detail::splice_stage_t::postfix);
        else
            req.send_file_v.splice_stage = static_cast<uint8_t>(detail::splice_stage_t::file_to_pipe);
        req.splice_total = 0;
        req.linked_error = 0;
        detail::submit_request(handle);
    }

    void post_read(io_request* handle, int hFile, void* pBuffer, uint32_t nBuffer, uint64_t offset) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::read;
        req.fd = hFile;
        req.b.buf = pBuffer;
        req.b.len = nBuffer;
        req.offset = offset;
        detail::submit_request(handle);
    }

    void post_read_batched(io_request* handle, int hFile, void* pBuffer, uint32_t nBuffer, uint64_t offset) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::read;
        req.fd = hFile;
        req.b.buf = pBuffer;
        req.b.len = nBuffer;
        req.offset = offset;
        detail::submit_batched_or_local(handle);
    }

    void post_read_resubmit(io_request* handle, int hFile, void* pBuffer, uint32_t nBuffer, uint64_t offset) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::read;
        req.fd = hFile;
        req.b.buf = pBuffer;
        req.b.len = nBuffer;
        req.offset = offset;
        detail::submit_request(handle, /*allow_spawn=*/true, /*is_resubmit=*/true);
    }

    void post_write(io_request* handle, int hFile, const void* pBuffer, uint32_t nBuffer, uint64_t offset) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::write;
        req.fd = hFile;
        req.b.buf = pBuffer;
        req.b.len = nBuffer;
        req.offset = offset;
        detail::submit_request(handle);
    }

    void post_write_batched(io_request* handle, int hFile, const void* pBuffer, uint32_t nBuffer, uint64_t offset) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::write;
        req.fd = hFile;
        req.b.buf = pBuffer;
        req.b.len = nBuffer;
        req.offset = offset;
        detail::submit_batched_or_local(handle);
    }

    void post_write_resubmit(io_request* handle, int hFile, const void* pBuffer, uint32_t nBuffer, uint64_t offset) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::write;
        req.fd = hFile;
        req.b.buf = pBuffer;
        req.b.len = nBuffer;
        req.offset = offset;
        detail::submit_request(handle, /*allow_spawn=*/true, /*is_resubmit=*/true);
    }

    void post_fsync(io_request* handle, int hFile, bool datasync) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::fsync;
        req.fd = hFile;
        req.flags = datasync ? 1 : 0;
        detail::submit_request(handle);
    }

    void post_readv(io_request* handle, int hSocket, struct iovec* iovs, uint32_t iovcnt, int32_t flags) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::readv;
        req.fd = hSocket;
        req.offset = 0;
        req.vector.iovs = iovs;
        req.vector.iovcnt = iovcnt;
        req.flags = flags;
        detail::submit_request(handle);
    }

    void post_writev(io_request* handle, int hSocket, struct iovec* iovs, uint32_t iovcnt, int32_t flags) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::writev;
        req.fd = hSocket;
        req.offset = 0;
        req.vector.iovs = iovs;
        req.vector.iovcnt = iovcnt;
        req.flags = flags;
        detail::submit_request(handle);
    }

    void post_poll_add(io_request* handle, int fd, short events) {
        auto& req = detail::linux_io_access::data(handle);
        req.opcode = detail::operations::poll_add;
        req.fd = fd;
        req.mask = events;
        detail::submit_request(handle);
    }

    void post_cancel_handle(io_request* cancel_req, io_request* target) {
        detail::post_cancel_impl(cancel_req, target, /*allow_spawn=*/true);
    }

    void post_cancel_handle_no_spawn(io_request* cancel_req, io_request* target) {
        detail::post_cancel_impl(cancel_req, target, /*allow_spawn=*/false);
    }

    void cleanup_fd(int fd) {
        if (fd < 0)
            return;
        worker_io::cleanup_fd_local(fd);
        if (auto lease = detail::acquire_backend(detail::reactor_context(), false))
            static_cast<detail::linux_io_backend*>(lease.get())->cleanup_fd(fd);
    }

    void unregister_fixed_fd(int fd) noexcept {
        if (fd < 0)
            return;
        worker_io::notify_fixed_fd_closed(fd);
    }
}

#endif /* !_WIN32 */
