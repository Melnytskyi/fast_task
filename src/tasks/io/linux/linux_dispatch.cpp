// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include <tasks/io/io_platform.hpp>
#include <cerrno>
#include <fcntl.h>
#include <mutex>
#if FT_OS_LINUX
    #include <sys/eventfd.h>
#endif
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

#include <fast_task/futex.hpp>
#include <fast_task/io_error.hpp>
#include <io_error_internal.hpp>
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
        futex::check_result check_not_in_flight(void* addr, void*) noexcept {
            auto& st = *reinterpret_cast<std::atomic<uint16_t>*>(addr);
            uint16_t cur = st.load(std::memory_order_acquire);
            for (;;) {
                if ((cur & 1u) == 0)
                    return futex::check_result::ready;
                if ((cur & 2u) != 0)
                    return futex::check_result::park;
                if (st.compare_exchange_weak(
                        cur,
                        static_cast<uint16_t>(cur | 2u),
                        std::memory_order_acq_rel,
                        std::memory_order_acquire
                    ))
                    return futex::check_result::park;
            }
        }
    }

    void io_request::mark_completed() noexcept {
        const uint16_t prev = flight_state.exchange(0, std::memory_order_acq_rel);
        if ((prev & waiter_bit) != 0)
            fast_task::futex::wake_on_address(&flight_state, SIZE_MAX);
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
                    throw io_exception(fast_task::detail::io_error_from_errno(init_error), "native IO backend is not initialized");
                }
            };

#if FT_HAS_IO_URING
            void complete_cancelled_handle(io_request* handle) noexcept {
                complete_io_handle</*FinishGlobalOp=*/false>(handle, -ECANCELED, 0);
            }
#endif

            void submit_request(io_request* handle, bool allow_spawn = true, bool is_resubmit = false, bool deferred = false) {
                if (io_is_disabled())
                    throw io_exception(io_error::not_supported, "IO backend is disabled");

#if FT_HAS_IO_URING
                if (allow_spawn) {
                    // Defer SQE flush on serving workers so concurrent coroutines coalesce and
                    // a single suspending op fuses submit+get_events+wait into one io_uring_enter.
                    bool effective_deferred = deferred;
                    if (!effective_deferred && !is_resubmit) {
                        if (auto* loc = get_loc(); loc && loc->is_task_thread && loc->driver_polling_enabled)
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
                    throw io_exception(
                        io_is_disabled() ? io_error::not_supported : io_error::canceled,
                        io_is_disabled() ? "IO backend is disabled" : "native IO backend is shut down"
                    );
                }
                static_cast<linux_io_backend*>(lease.get())->submit(handle, allow_spawn, is_resubmit);
            }

            void submit_batched_or_local(io_request* handle) {
                if (io_is_disabled())
                    throw io_exception(io_error::not_supported, "IO backend is disabled");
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
                auto& req = linux_io_access::data(cancel_req);
                req.opcode = operations::async_cancel;
                req.cancel_target = target;
                req.fd = -1;
                req.flags = 0;
                if (target) {
                    linux_io_access::cancel_requested(target).store(true, std::memory_order_release);
                    const auto& treq = linux_io_access::data(target);
                    req.fd = treq.fd;
                    req.flags = ((treq.opcode == operations::read ||
                                  treq.opcode == operations::write ||
                                  treq.opcode == operations::fsync)
                                     ? 1
                                     : 0) |
                                ((treq.opcode == operations::fast_connect && treq.b.buf && treq.b.len > 0)
                                     ? 2
                                     : 0);
                }
                // Cancel requests targeting Tier 2 go straight to Tier 2 (never onto another worker_uring).
                auto lease = acquire_backend(reactor_context(), true);
                if (!lease)
                    throw io_exception(io_error::canceled, "native IO backend is shut down");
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

        int create_wakeup_fd(int& out_write_fd) noexcept {
#if FT_OS_LINUX
            const int fd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
            out_write_fd = fd;
            return fd;
#else
            int fds[2]{-1, -1};
            if (::pipe(fds) != 0) {
                out_write_fd = -1;
                return -1;
            }
            for (int i = 0; i < 2; ++i) {
                const int fl = ::fcntl(fds[i], F_GETFL, 0);
                if (fl >= 0)
                    (void)::fcntl(fds[i], F_SETFL, fl | O_NONBLOCK);
                const int fdfl = ::fcntl(fds[i], F_GETFD, 0);
                if (fdfl >= 0)
                    (void)::fcntl(fds[i], F_SETFD, fdfl | FD_CLOEXEC);
            }
            out_write_fd = fds[1];
            return fds[0];
#endif
        }

        ssize_t raw_pwrite_append(int fd, const void* buf, uint32_t len) noexcept {
#if FT_OS_LINUX
            struct iovec iov{const_cast<void*>(buf), len};
            ssize_t n;
            do {
                n = ::pwritev2(fd, &iov, 1, -1, RWF_APPEND);
            } while (n < 0 && errno == EINTR);
            return (n >= 0) ? n : -errno;
#else
            (void)fd;
            (void)buf;
            (void)len;
            return -ENOTSUP;
#endif
        }

        int32_t fallback_append_write(int fd, const void* buf, uint32_t len) noexcept {
            const int fl = ::fcntl(fd, F_GETFL);
            if (fl >= 0 && (fl & O_APPEND) != 0) {
                ssize_t n;
                do {
                    n = ::write(fd, buf, len);
                } while (n < 0 && errno == EINTR);
                return (n >= 0) ? static_cast<int32_t>(n) : -errno;
            }
            std::lock_guard<std::mutex> alk(reactor_context().append_mtx);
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

#if FT_OS_LINUX
            unique_fd wakeup_fd(::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC));
            if (!wakeup_fd)
                return new failed_reactor_state(errno ? errno : EMFILE);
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
                notify_auto_fallback_backend(active_backend_kind::epoll);
                return epoll_st;
            }
            return new failed_reactor_state(epoll_err ? epoll_err : uring_err);
#elif FT_HAS_KQUEUE
            int kq_err = 0;
            if (linux_io_backend* kq_st = create_kqueue_reactor(-1, kq_err, to_kqueue_options(cfg)))
                return kq_st;
            return new failed_reactor_state(kq_err);
#else
            int wfd_write = -1;
            const int wfd_read = create_wakeup_fd(wfd_write);
            if (wfd_read < 0)
                return new failed_reactor_state(errno ? errno : EMFILE);
            int poll_err = 0;
            if (linux_io_backend* poll_st = create_posix_poll_reactor(wfd_read, poll_err, to_posix_poll_options(cfg))) {
                poll_st->wakeup_write_fd = (wfd_write != wfd_read) ? wfd_write : -1;
                return poll_st;
            }
            ::close(wfd_read);
            if (wfd_write >= 0 && wfd_write != wfd_read)
                ::close(wfd_write);
            return new failed_reactor_state(poll_err);
#endif
        }
    }

    void post_op(io_request* handle, const io_op_desc& desc) {
        auto& req = detail::linux_io_access::data(handle);
        req.fd = desc.fd;
        switch (desc.op) {
        case io_op::connect:
            req.opcode = detail::operations::connect;
            req.addr_target = detail::addr_target_args{desc.target_addr, desc.target_len};
            break;
        case io_op::fast_connect:
            req.opcode = detail::operations::fast_connect;
            req.addr_target = detail::addr_target_args{desc.target_addr, desc.target_len};
            req.b = detail::buf_args{desc.buf, desc.len};
            break;
        case io_op::accept:
            req.opcode = detail::operations::accept;
            req.addr_recv = detail::addr_recv_args{desc.peer_addr, desc.peer_len};
            req.flags = desc.flags;
            break;
        case io_op::recv:
            req.opcode = detail::operations::recv;
            req.b = detail::buf_args{desc.buf, desc.len};
            req.flags = desc.flags;
            req.addr_recv = detail::addr_recv_args{nullptr, nullptr};
            break;
        case io_op::send:
            req.opcode = detail::operations::send;
            req.b = detail::buf_args{desc.cbuf ? desc.cbuf : desc.buf, desc.len};
            req.flags = desc.flags;
            break;
        case io_op::readv:
            req.opcode = detail::operations::readv;
            req.offset = 0;
            req.vector = detail::vector_args{desc.iovs, desc.len};
            req.flags = desc.flags;
            break;
        case io_op::recvmsg:
        case io_op::sendmsg:
            req.opcode = (desc.op == io_op::recvmsg) ? detail::operations::recvmsg : detail::operations::sendmsg;
            req.pMsg = desc.msg;
            req.flags = desc.flags;
            break;
        case io_op::read:
        case io_op::write:
            req.opcode = (desc.op == io_op::read) ? detail::operations::read : detail::operations::write;
            req.b = detail::buf_args{(desc.op == io_op::read || desc.buf) ? desc.buf : desc.cbuf, desc.len};
            req.offset = desc.offset;
            break;
        case io_op::fsync:
            req.opcode = detail::operations::fsync;
            req.flags = desc.flags;
            break;
        case io_op::close:
            req.opcode = detail::operations::close;
            worker_io::notify_fixed_fd_closed(desc.fd);
            break;
        case io_op::poll_add:
            req.opcode = detail::operations::poll_add;
            req.mask = desc.events;
            break;
        case io_op::sendfile:
            req.opcode = detail::operations::sendfile;
            req.offset = desc.offset;
            req.splice_fds = detail::splice_args{desc.file_fd, desc.pipe_rfd, desc.pipe_wfd, desc.len};
            if (desc.splice_state) {
                *desc.splice_state = send_file_v_args{
                    nullptr, 0, 0, nullptr, 0, static_cast<uint8_t>(detail::splice_stage_t::file_to_pipe)
                };
            }
            req.send_file_v = desc.splice_state;
            req.splice_total = 0;
            req.linked_error = 0;
            break;
        case io_op::sendv_file: {
            req.opcode = detail::operations::sendv_file;
            req.offset = desc.offset;
            req.splice_fds = detail::splice_args{desc.file_fd, desc.pipe_rfd, desc.pipe_wfd, desc.len};
            if (desc.splice_state) {
                const uint32_t pref_len = desc.splice_state->prefix_len;
                const uint32_t post_len = desc.splice_state->postfix_len;
                desc.splice_state->pipe_buffered = 0;
                desc.splice_state->splice_stage = (pref_len > 0)
                                                      ? static_cast<uint8_t>(detail::splice_stage_t::prefix)
                                                      : ((desc.len > 0)
                                                             ? static_cast<uint8_t>(detail::splice_stage_t::file_to_pipe)
                                                             : ((post_len > 0)
                                                                    ? static_cast<uint8_t>(detail::splice_stage_t::postfix)
                                                                    : static_cast<uint8_t>(detail::splice_stage_t::file_to_pipe)));
            }
            req.send_file_v = desc.splice_state;
            req.splice_total = 0;
            req.linked_error = 0;
            break;
        }
        }
        if (desc.mode == post_mode::batched)
            detail::submit_batched_or_local(handle);
        else
            detail::submit_request(
                handle,
                /*allow_spawn=*/desc.mode != post_mode::no_spawn,
                /*is_resubmit=*/desc.mode == post_mode::resubmit
            );
    }

    void post_cancel_handle(io_request* cancel_req, io_request* target, bool allow_spawn) {
        detail::post_cancel_impl(cancel_req, target, allow_spawn);
    }

    void cleanup_fd(int fd) {
        if (fd < 0)
            return;
        worker_io::notify_fixed_fd_closed(fd);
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
