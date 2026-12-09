
// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)
#ifndef SRC_TASKS_UTIL_NATIVE_WORKERS_SINGLETON_LINUX
#define SRC_TASKS_UTIL_NATIVE_WORKERS_SINGLETON_LINUX
#ifndef FT_ENABLE_IO_URING
    #define FT_ENABLE_IO_URING 1
#endif
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <concurrentqueue/moodycamel/concurrentqueue.h>
#include <condition_variable>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <deque>
#include <fast_task/native/thread.hpp>
#include <fast_task/shared.hpp>
#if FT_ENABLE_IO_URING
    #include <liburing.h>
#endif
#include <list>
#include <mutex>
#include <system_error>
#include <unordered_map>
#include <vector>

#include <fcntl.h>
#include <poll.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/resource.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

namespace fast_task::util {
    void driver_notify_io_submission() noexcept;
    void driver_notify_io_submission_no_spawn() noexcept;

    class FT_API_LOCAL native_worker_manager {
    public:
        virtual void handle(class native_worker_handle* overlapped, int32_t res, uint32_t flags) = 0;
        virtual ~native_worker_manager() noexcept(false) = default;
    };
    enum class operations : uint8_t {
        nop,
        connect,
        fast_connect,
        recv,
        send,
        close,
        accept,
        recvmsg,
        sendmsg,
        sendfile,
        sendv_file,
        read,
        write,
        readv,
        writev,
        poll_add,
        async_cancel,
        sendv_file_postfix,
    };

    class FT_API_LOCAL native_worker_handle {
        friend class native_workers_singleton;
        native_worker_manager* manager;

        struct iov_args {
            const iovec* iov;
            uint32_t iovcnt;
        };

        struct buf_args {
            const void* buf;
            uint32_t len;
            int32_t buf_index;
        };

        struct open_args {
            const char* pPath;
            mode_t mode;
        };

        struct splice_args {
            int file_fd;
            int pipe_rfd;
            int pipe_wfd;
            uint32_t len;
        };

        struct vector_args {
            struct iovec* iovs;
            uint32_t iovcnt;
        };

        struct addr_recv_args {
            sockaddr* addr;
            socklen_t* len;
        };

        struct addr_target_args {
            const sockaddr* addr;
            socklen_t len;
        };

        struct send_file_v_args {
            const void* prefix;
            uint32_t prefix_len;
            uint32_t pipe_buffered;
            const void* postfix;
            uint32_t postfix_len;
            uint8_t splice_stage;
        };

        struct {
            operations opcode = operations::nop;
            int fd = 0;
            uint64_t offset = 0;

            union {
                iov_args v;
                buf_args b;
                open_args f_o;
                splice_args splice_fds;
                vector_args vector;
                msghdr* pMsg;
                uint64_t range;
                short mask;
                int how;
            };

            union {
                addr_recv_args addr_recv;
                addr_target_args addr_target;
                send_file_v_args send_file_v;
                uint64_t user_data;
                void* cancel_target;
            };

            int32_t flags = 0;
            int32_t linked_error = 0;
            uint32_t splice_total = 0;
            uint32_t splice_last_chunk = 0;
        } request_data;

        std::atomic<bool> io_in_flight{false};
        std::atomic<bool> cancel_requested{false};
        uint32_t fd_epoch = 0;

    public:
        operations opcode() const noexcept {
            return request_data.opcode;
        }

        bool is_cancel_requested() const noexcept {
            return cancel_requested.load(std::memory_order_acquire);
        }

        void request_cancel() noexcept {
            cancel_requested.store(true, std::memory_order_release);
        }

        bool is_in_flight() const noexcept {
            return io_in_flight.load(std::memory_order_acquire);
        }

        void mark_completed() noexcept {
            io_in_flight.store(false, std::memory_order_release);
        }
        native_worker_handle(native_worker_manager* manager)
            : manager(manager) {
            request_data.b.buf = nullptr;
            request_data.b.buf_index = 0;
            request_data.b.len = 0;
            request_data.addr_recv.addr = nullptr;
            request_data.addr_recv.len = nullptr;
        }

        native_worker_handle() = delete;
        native_worker_handle(const native_worker_handle&) = delete;
        native_worker_handle(native_worker_handle&&) = delete;
        native_worker_handle& operator=(const native_worker_handle&) = delete;
        native_worker_handle& operator=(native_worker_handle&&) = delete;
    };

    static_assert(alignof(native_worker_handle) >= 4, "native_worker_handle alignment too small for user_data tagging");
    static_assert(sizeof(native_worker_handle) == 96, "native_worker_handle size must remain 96 bytes");

    class FT_API_LOCAL native_workers_singleton {
        static constexpr uintptr_t WAKEUP_USER_DATA = 1;
        static constexpr uintptr_t LINKED_PREREQ_TAG = 2;
        static constexpr uint32_t MAX_SPLICE_CHUNK = 65536u;
        static constexpr uint64_t EPOLL_WAKEUP_TAG = UINT64_MAX;
        static constexpr size_t FD_VEC_FAST_LIMIT = 4096;

        enum class backend_kind : uint8_t {
            none,
            uring,
            epoll
        };

        enum class op_status : uint8_t {
            done,
            wait_read,
            wait_write,
            wait_poll
        };

        enum class splice_stage_t : uint8_t {
            prefix = 0,
            file_to_pipe,
            pipe_to_sock,
            postfix,
            wait_pollout_prefix,
            wait_pollout_pipe,
            wait_pollout_postfix
        };

        struct fd_epoll_slot {
            native_worker_handle* read_handle = nullptr;
            native_worker_handle* write_handle = nullptr;
            native_worker_handle* poll_handle = nullptr;
            std::vector<native_worker_handle*> extra_reads;
            std::vector<native_worker_handle*> extra_writes;
            std::vector<native_worker_handle*> extra_polls;
            uint32_t armed_mask = 0;
            uint32_t poll_events = 0;
            uint32_t epoch = 0;
            bool in_epfd = false;

            bool empty() const noexcept {
                return !in_epfd && !read_handle && !write_handle && !poll_handle &&
                       extra_reads.empty() && extra_writes.empty() && extra_polls.empty();
            }
        };

        struct sigpipe_guard {
            sigset_t old_mask{};
            sigset_t pipe_mask{};
            bool blocked_here = false;
            bool saw_epipe = false;

            sigpipe_guard() noexcept {
                sigemptyset(&pipe_mask);
                sigaddset(&pipe_mask, SIGPIPE);
                if (::pthread_sigmask(SIG_BLOCK, &pipe_mask, &old_mask) == 0)
                    blocked_here = (sigismember(&old_mask, SIGPIPE) == 0);
            }

            void mark_epipe() noexcept {
                saw_epipe = true;
            }

            ~sigpipe_guard() noexcept {
                if (!blocked_here)
                    return;
                const int saved_errno = errno;
                if (saw_epipe) {
                    struct timespec ts{0, 0};
                    int rc;
                    do {
                        rc = ::sigtimedwait(&pipe_mask, nullptr, &ts);
                    } while (rc < 0 && errno == EINTR);
                }
                ::pthread_sigmask(SIG_SETMASK, &old_mask, nullptr);
                errno = saved_errno;
            }

            sigpipe_guard(const sigpipe_guard&) = delete;
            sigpipe_guard& operator=(const sigpipe_guard&) = delete;
        };

        struct completed_file_op {
            native_worker_handle* handle;
            int32_t res;
        };

#if FT_ENABLE_IO_URING
        io_uring ring{};
        std::mutex cq_lock;
        bool wake_armed = false;
        bool ring_initialized = false;
        int ring_init_error = 0;
#endif
        backend_kind backend = backend_kind::none;
        moodycamel::ConcurrentQueue<native_worker_handle*> queue;
        int wakeup_eventfd = -1;
        int epfd = -1;
        int epoll_init_error = 0;

        std::mutex epoll_fd_mtx;
        std::vector<fd_epoll_slot> fd_vec;
        std::unordered_map<int, fd_epoll_slot> fd_map;

        std::mutex file_append_mtx;
        std::mutex file_pool_mtx;
        std::condition_variable file_pool_cv;
        std::deque<native_worker_handle*> file_pool_queue;
        std::vector<fast_task::native::thread> file_pool_threads;
        bool file_pool_started = false;
        bool file_pool_stop = false;

        std::mutex file_comp_mtx;
        std::vector<completed_file_op> file_completions;
        std::atomic<uint32_t> ready_completions{0};

        std::atomic<uint32_t> pending_submissions{0};
        static inline std::atomic<bool> backend_live{false};
        static inline std::atomic<bool> backend_destroyed{false};
        static inline std::atomic<uint32_t> active_users{0};
        static inline std::atomic<uint64_t> active_io_ops{0};

        struct user_scope_guard {
            bool active = false;

            user_scope_guard() noexcept {
                if (backend_destroyed.load(std::memory_order_acquire))
                    return;
                active_users.fetch_add(1, std::memory_order_seq_cst);
                if (backend_destroyed.load(std::memory_order_seq_cst)) {
                    active_users.fetch_sub(1, std::memory_order_release);
                    return;
                }
                active = true;
            }

            ~user_scope_guard() noexcept {
                if (active)
                    active_users.fetch_sub(1, std::memory_order_release);
            }

            user_scope_guard(const user_scope_guard&) = delete;
            user_scope_guard& operator=(const user_scope_guard&) = delete;
        };

        static void* linked_prereq_data(native_worker_handle* h) noexcept {
            return reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(h) | LINKED_PREREQ_TAG);
        }

        static unsigned needed_sqes_for(const native_worker_handle* h) noexcept {
            switch (h->request_data.opcode) {
            case operations::fast_connect:
                return (h->request_data.b.buf && h->request_data.b.len > 0) ? 2u : 1u;
            case operations::sendfile:
            case operations::sendv_file:
            case operations::sendv_file_postfix:
            case operations::async_cancel:
                return 1u;
            default:
                return 1u;
            }
        }

        void init_epoll() {
            epfd = ::epoll_create1(EPOLL_CLOEXEC);
            if (epfd < 0) {
                epoll_init_error = errno;
                backend = backend_kind::none;
                std::fprintf(stderr, "fast_task: epoll_create1 failed: %s\n", std::strerror(epoll_init_error));
                return;
            }
            if (wakeup_eventfd >= 0) {
                epoll_event ev{};
                ev.events = EPOLLIN;
                ev.data.u64 = EPOLL_WAKEUP_TAG;
                if (::epoll_ctl(epfd, EPOLL_CTL_ADD, wakeup_eventfd, &ev) < 0) {
                    epoll_init_error = errno;
                    ::close(epfd);
                    epfd = -1;
                    backend = backend_kind::none;
                    std::fprintf(stderr, "fast_task: epoll_ctl wakeup_eventfd failed: %s\n", std::strerror(epoll_init_error));
                    return;
                }
            }
            backend = backend_kind::epoll;
            backend_live.store(true, std::memory_order_release);
        }

        native_workers_singleton() {
            wakeup_eventfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);

#if FT_ENABLE_IO_URING
            struct rlimit mem_rl = {};
            getrlimit(RLIMIT_MEMLOCK, &mem_rl);
            size_t locked_kb = 0;
            if (mem_rl.rlim_cur != RLIM_INFINITY) {
                if (FILE* f = fopen("/proc/self/status", "r")) {
                    char line[256];
                    while (fgets(line, sizeof(line), f))
                        if (sscanf(line, "VmLck: %zu kB", &locked_kb) == 1)
                            break;
                    fclose(f);
                }
            }

            auto ring_bytes_estimate = [](unsigned int q) -> size_t {
                return static_cast<size_t>(q) * 112 + 16384;
            };

            static constexpr unsigned int candidates[] = {1024, 512, 256, 128, 64};
            static constexpr unsigned int num_candidates = sizeof(candidates) / sizeof(*candidates);
            unsigned int start_idx = 0;
            if (mem_rl.rlim_cur != RLIM_INFINITY) {
                size_t available = static_cast<size_t>(mem_rl.rlim_cur) > locked_kb * 1024
                                       ? static_cast<size_t>(mem_rl.rlim_cur) - locked_kb * 1024
                                       : 0;
                start_idx = num_candidates - 1;
                for (unsigned int ci = 0; ci < num_candidates; ++ci) {
                    if (ring_bytes_estimate(candidates[ci]) <= available) {
                        start_idx = ci;
                        break;
                    }
                }
            }

            struct io_uring_params params;
            std::memset(&params, 0, sizeof(params));
            int uring_ret = -ENOMEM;
            for (unsigned int ci = start_idx; ci < num_candidates && uring_ret == -ENOMEM; ++ci) {
                for (int attempt = 0; attempt < 10 && uring_ret == -ENOMEM; ++attempt) {
                    uring_ret = io_uring_queue_init_params(candidates[ci], &ring, &params);
                    if (uring_ret != -ENOMEM)
                        break;
                    struct timespec ts = {0, static_cast<long>(20000000L * (attempt + 1))};
                    nanosleep(&ts, nullptr);
                }
                if (uring_ret == 0)
                    break;
                std::memset(&params, 0, sizeof(params));
            }
            if (uring_ret < 0) {
                ring_initialized = false;
                ring_init_error = -uring_ret;
                init_epoll();
                return;
            }

            ring_initialized = true;
            backend = backend_kind::uring;
            arm_wakeup_on(*this);
            backend_live.store(true, std::memory_order_release);
#else
            init_epoll();
#endif
        }

#if FT_ENABLE_IO_URING
        static void arm_wakeup_on(native_workers_singleton& self) {
            if (!self.ring_initialized || self.wakeup_eventfd < 0) {
                self.wake_armed = false;
                return;
            }
            io_uring_sqe* sqe = io_uring_get_sqe(&self.ring);
            if (!sqe) {
                io_uring_submit(&self.ring);
                sqe = io_uring_get_sqe(&self.ring);
            }
            if (!sqe) {
                self.wake_armed = false;
                return;
            }
            io_uring_prep_poll_add(sqe, self.wakeup_eventfd, POLLIN);
            io_uring_sqe_set_data(sqe, reinterpret_cast<void*>(WAKEUP_USER_DATA));
            self.wake_armed = true;
        }

        static void arm_wakeup() {
            arm_wakeup_on(get_instance());
        }

        static bool prepare_handle_sqe(native_worker_handle* h) {
            auto& self = get_instance();
            if (!self.ring_initialized)
                return false;

            const unsigned needed = needed_sqes_for(h);
            if (io_uring_sq_space_left(&self.ring) < needed)
                io_uring_submit(&self.ring);
            if (io_uring_sq_space_left(&self.ring) < needed) {
                drain();
                io_uring_submit(&self.ring);
            }
            if (io_uring_sq_space_left(&self.ring) < needed)
                return false;

            io_uring_sqe* sqes[4] = {};
            for (unsigned i = 0; i < needed; ++i) {
                sqes[i] = io_uring_get_sqe(&self.ring);
                if (!sqes[i]) {
                    for (unsigned j = 0; j < i; ++j) {
                        io_uring_prep_nop(sqes[j]);
                        io_uring_sqe_set_data(sqes[j], nullptr);
                    }
                    return false;
                }
            }

            h->request_data.linked_error = 0;

            switch (h->request_data.opcode) {
            case operations::nop:
                io_uring_prep_nop(sqes[0]);
                io_uring_sqe_set_data(sqes[0], h);
                break;
            case operations::connect:
                io_uring_prep_connect(sqes[0], h->request_data.fd, h->request_data.addr_target.addr, h->request_data.addr_target.len);
                io_uring_sqe_set_data(sqes[0], h);
                break;
            case operations::fast_connect:
                io_uring_prep_connect(sqes[0], h->request_data.fd, h->request_data.addr_target.addr, h->request_data.addr_target.len);
                if (needed == 2u) {
                    io_uring_sqe_set_data(sqes[0], linked_prereq_data(h));
                    sqes[0]->flags |= IOSQE_IO_LINK;
                    io_uring_prep_send(sqes[1], h->request_data.fd, h->request_data.b.buf, h->request_data.b.len, 0);
                    io_uring_sqe_set_data(sqes[1], h);
                } else {
                    io_uring_sqe_set_data(sqes[0], h);
                }
                break;
            case operations::recv:
                io_uring_prep_recv(sqes[0], h->request_data.fd, const_cast<void*>(h->request_data.b.buf), h->request_data.b.len, h->request_data.flags);
                io_uring_sqe_set_data(sqes[0], h);
                break;
            case operations::send:
                io_uring_prep_send(sqes[0], h->request_data.fd, h->request_data.b.buf, h->request_data.b.len, h->request_data.flags);
                io_uring_sqe_set_data(sqes[0], h);
                break;
            case operations::close:
                io_uring_prep_close(sqes[0], h->request_data.fd);
                io_uring_sqe_set_data(sqes[0], h);
                break;
            case operations::accept:
                io_uring_prep_accept(sqes[0], h->request_data.fd, h->request_data.addr_recv.addr, h->request_data.addr_recv.len, h->request_data.flags);
                io_uring_sqe_set_data(sqes[0], h);
                break;
            case operations::recvmsg:
                io_uring_prep_recvmsg(sqes[0], h->request_data.fd, h->request_data.pMsg, h->request_data.flags);
                io_uring_sqe_set_data(sqes[0], h);
                break;
            case operations::sendmsg:
                io_uring_prep_sendmsg(sqes[0], h->request_data.fd, h->request_data.pMsg, h->request_data.flags);
                io_uring_sqe_set_data(sqes[0], h);
                break;
            case operations::sendfile:
            case operations::sendv_file: {
                const auto stage = static_cast<splice_stage_t>(h->request_data.send_file_v.splice_stage);
                switch (stage) {
                case splice_stage_t::prefix:
                    io_uring_prep_send(sqes[0], h->request_data.fd, h->request_data.send_file_v.prefix, h->request_data.send_file_v.prefix_len, MSG_NOSIGNAL);
                    io_uring_sqe_set_data(sqes[0], h);
                    break;
                case splice_stage_t::file_to_pipe:
                    if (h->request_data.splice_fds.len == 0) {
                        if (h->request_data.opcode == operations::sendv_file &&
                            h->request_data.send_file_v.postfix_len > 0) {
                            h->request_data.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::postfix);
                            io_uring_prep_send(sqes[0], h->request_data.fd, h->request_data.send_file_v.postfix, h->request_data.send_file_v.postfix_len, MSG_NOSIGNAL);
                        } else {
                            io_uring_prep_nop(sqes[0]);
                        }
                        io_uring_sqe_set_data(sqes[0], h);
                    } else {
                        const uint32_t splice_len = std::min<uint32_t>(h->request_data.splice_fds.len, MAX_SPLICE_CHUNK);
                        io_uring_prep_splice(sqes[0], h->request_data.splice_fds.file_fd, static_cast<int64_t>(h->request_data.offset), h->request_data.splice_fds.pipe_wfd, -1, splice_len, SPLICE_F_MOVE);
                        io_uring_sqe_set_data(sqes[0], h);
                    }
                    break;
                case splice_stage_t::pipe_to_sock:
                    io_uring_prep_splice(sqes[0], h->request_data.splice_fds.pipe_rfd, -1, h->request_data.fd, -1, h->request_data.send_file_v.pipe_buffered, SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
                    io_uring_sqe_set_data(sqes[0], h);
                    break;
                case splice_stage_t::postfix:
                    io_uring_prep_send(sqes[0], h->request_data.fd, h->request_data.send_file_v.postfix, h->request_data.send_file_v.postfix_len, MSG_NOSIGNAL);
                    io_uring_sqe_set_data(sqes[0], h);
                    break;
                case splice_stage_t::wait_pollout_prefix:
                case splice_stage_t::wait_pollout_pipe:
                case splice_stage_t::wait_pollout_postfix:
                    io_uring_prep_poll_add(sqes[0], h->request_data.fd, POLLOUT);
                    io_uring_sqe_set_data(sqes[0], h);
                    break;
                default:
                    io_uring_prep_nop(sqes[0]);
                    io_uring_sqe_set_data(sqes[0], h);
                    break;
                }
                break;
            }
            case operations::sendv_file_postfix:
                io_uring_prep_send(sqes[0], h->request_data.fd, h->request_data.send_file_v.postfix, h->request_data.send_file_v.postfix_len, MSG_NOSIGNAL);
                io_uring_sqe_set_data(sqes[0], h);
                break;
            case operations::async_cancel:
                io_uring_prep_cancel(sqes[0], h->request_data.cancel_target, 0);
                io_uring_sqe_set_data(sqes[0], h);
                break;
            case operations::read:
                io_uring_prep_read(sqes[0], h->request_data.fd, const_cast<void*>(h->request_data.b.buf), h->request_data.b.len, h->request_data.offset);
                io_uring_sqe_set_data(sqes[0], h);
                break;
            case operations::write:
                io_uring_prep_write(sqes[0], h->request_data.fd, h->request_data.b.buf, h->request_data.b.len, h->request_data.offset);
                if (h->request_data.offset == UINT64_MAX)
                    sqes[0]->rw_flags |= RWF_APPEND;
                io_uring_sqe_set_data(sqes[0], h);
                break;
            case operations::readv:
                io_uring_prep_readv2(sqes[0], h->request_data.fd, h->request_data.vector.iovs, h->request_data.vector.iovcnt, h->request_data.offset, h->request_data.flags);
                io_uring_sqe_set_data(sqes[0], h);
                break;
            case operations::writev:
                io_uring_prep_writev2(sqes[0], h->request_data.fd, h->request_data.vector.iovs, h->request_data.vector.iovcnt, h->request_data.offset, h->request_data.flags);
                io_uring_sqe_set_data(sqes[0], h);
                break;
            case operations::poll_add:
                io_uring_prep_poll_add(sqes[0], h->request_data.fd, (uint32_t)(unsigned short)h->request_data.mask);
                io_uring_sqe_set_data(sqes[0], h);
                break;
            default:
                io_uring_prep_nop(sqes[0]);
                io_uring_sqe_set_data(sqes[0], h);
                break;
            }
            return true;
        }

        static bool resubmit_uring(native_worker_handle* handle) {
            if (handle->cancel_requested.load(std::memory_order_acquire))
                return false;
            auto& self = get_instance();
            self.pending_submissions.fetch_add(1, std::memory_order_release);
            try {
                self.queue.enqueue(handle);
            } catch (...) {
                self.pending_submissions.fetch_sub(1, std::memory_order_release);
                throw;
            }
            return true;
        }

        static void drain() {
            auto& self = get_instance();
            if (!self.ring_initialized)
                return;

            for (;;) {
                io_uring_cqe* cqe = nullptr;
                uintptr_t user_data = 0;
                int32_t res = 0;
                uint32_t flags = 0;
                {
                    std::lock_guard cq_guard(self.cq_lock);
                    if (io_uring_peek_cqe(&self.ring, &cqe) != 0)
                        break;
                    user_data = reinterpret_cast<uintptr_t>(io_uring_cqe_get_data(cqe));
                    res = cqe->res;
                    flags = cqe->flags;
                    io_uring_cqe_seen(&self.ring, cqe);
                }

                if (user_data == static_cast<uintptr_t>(LIBURING_UDATA_TIMEOUT))
                    continue;

                if (user_data == WAKEUP_USER_DATA) {
                    if (self.wakeup_eventfd >= 0) {
                        uint64_t val = 0;
                        ssize_t r = read(self.wakeup_eventfd, &val, sizeof(val));
                        (void)r;
                    }
                    self.wake_armed = false;
                    arm_wakeup_on(self);
                    continue;
                }

                if ((user_data & LINKED_PREREQ_TAG) != 0) {
                    auto handle = reinterpret_cast<native_worker_handle*>(user_data & ~LINKED_PREREQ_TAG);
                    if (handle && res < 0 && handle->request_data.linked_error == 0)
                        handle->request_data.linked_error = res;
                    continue;
                }

                auto handle = reinterpret_cast<native_worker_handle*>(user_data);
                if (!handle)
                    continue;

                if (handle->request_data.opcode == operations::async_cancel) {
                    handle->mark_completed();
                    active_io_ops.fetch_sub(1, std::memory_order_release);
                    continue;
                }

                if (!handle->manager) {
                    handle->mark_completed();
                    active_io_ops.fetch_sub(1, std::memory_order_release);
                    continue;
                }

                if (res == -ECANCELED && handle->request_data.linked_error < 0)
                    res = handle->request_data.linked_error;

                if (handle->request_data.opcode == operations::write &&
                    handle->request_data.offset == UINT64_MAX &&
                    (res == -EOPNOTSUPP || res == -ENOTSUP || res == -EINVAL || res == -ENOSYS)) {
                    std::lock_guard<std::mutex> alk(self.file_append_mtx);
                    struct stat st{};
                    ssize_t n;
                    if (::fstat(handle->request_data.fd, &st) == 0 && S_ISREG(st.st_mode)) {
                        do {
                            n = ::pwrite(handle->request_data.fd, handle->request_data.b.buf, handle->request_data.b.len, st.st_size);
                        } while (n < 0 && errno == EINTR);
                    } else {
                        do {
                            n = ::write(handle->request_data.fd, handle->request_data.b.buf, handle->request_data.b.len);
                        } while (n < 0 && errno == EINTR);
                    }
                    res = (n >= 0) ? static_cast<int32_t>(n) : -errno;
                }

                if (handle->request_data.opcode == operations::sendfile ||
                    handle->request_data.opcode == operations::sendv_file) {
                    auto try_resubmit = [&]() -> bool {
                        try {
                            if (resubmit_uring(handle))
                                return true;
                        } catch (...) {
                            active_io_ops.fetch_sub(1, std::memory_order_release);
                            throw;
                        }
                        res = -ECANCELED;
                        return false;
                    };

                    auto next_after_pipe_empty = [&]() -> bool {
                        if (handle->request_data.splice_fds.len > 0) {
                            handle->request_data.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::file_to_pipe);
                            return try_resubmit();
                        }
                        if (handle->request_data.opcode == operations::sendv_file &&
                            handle->request_data.send_file_v.postfix_len > 0) {
                            handle->request_data.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::postfix);
                            return try_resubmit();
                        }
                        res = static_cast<int32_t>(handle->request_data.splice_total);
                        return false;
                    };

                    const auto stage = static_cast<splice_stage_t>(handle->request_data.send_file_v.splice_stage);
                    bool need_resubmit = false;
                    switch (stage) {
                    case splice_stage_t::prefix:
                        if (res > 0) {
                            const uint32_t sent = static_cast<uint32_t>(res);
                            const uint32_t adv = std::min(sent, handle->request_data.send_file_v.prefix_len);
                            handle->request_data.send_file_v.prefix =
                                static_cast<const uint8_t*>(handle->request_data.send_file_v.prefix) + adv;
                            handle->request_data.send_file_v.prefix_len -= adv;
                            handle->request_data.splice_total += adv;
                            if (handle->request_data.send_file_v.prefix_len > 0)
                                need_resubmit = try_resubmit();
                            else
                                need_resubmit = next_after_pipe_empty();
                        } else if (res == -EAGAIN || res == -EWOULDBLOCK) {
                            handle->request_data.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::wait_pollout_prefix);
                            need_resubmit = try_resubmit();
                        } else if (res == -EINTR) {
                            need_resubmit = try_resubmit();
                        } else if (res == 0) {
                            res = -EPIPE;
                        }
                        break;

                    case splice_stage_t::wait_pollout_prefix:
                        if (res >= 0) {
                            handle->request_data.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::prefix);
                            need_resubmit = try_resubmit();
                        }
                        break;

                    case splice_stage_t::file_to_pipe:
                        if (handle->request_data.splice_fds.len == 0) {
                            res = static_cast<int32_t>(handle->request_data.splice_total);
                        } else if (res > 0) {
                            const uint32_t got = static_cast<uint32_t>(res);
                            handle->request_data.send_file_v.pipe_buffered = got;
                            handle->request_data.offset += got;
                            if (handle->request_data.splice_fds.len != UINT32_MAX) {
                                handle->request_data.splice_fds.len =
                                    (handle->request_data.splice_fds.len > got)
                                        ? (handle->request_data.splice_fds.len - got)
                                        : 0;
                            }
                            handle->request_data.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::pipe_to_sock);
                            need_resubmit = try_resubmit();
                        } else if (res == 0) {
                            handle->request_data.splice_fds.len = 0;
                            need_resubmit = next_after_pipe_empty();
                        } else if (res == -EINTR || res == -EAGAIN || res == -EWOULDBLOCK) {
                            need_resubmit = try_resubmit();
                        }
                        break;

                    case splice_stage_t::pipe_to_sock:
                        if (res > 0) {
                            const uint32_t sent = static_cast<uint32_t>(res);
                            const uint32_t drained = std::min(sent, handle->request_data.send_file_v.pipe_buffered);
                            handle->request_data.send_file_v.pipe_buffered -= drained;
                            handle->request_data.splice_total += drained;
                            if (handle->request_data.send_file_v.pipe_buffered > 0)
                                need_resubmit = try_resubmit();
                            else
                                need_resubmit = next_after_pipe_empty();
                        } else if (res == -EAGAIN || res == -EWOULDBLOCK) {
                            handle->request_data.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::wait_pollout_pipe);
                            need_resubmit = try_resubmit();
                        } else if (res == -EINTR) {
                            need_resubmit = try_resubmit();
                        } else if (res == 0) {
                            res = -EPIPE;
                        }
                        break;

                    case splice_stage_t::wait_pollout_pipe:
                        if (res >= 0) {
                            handle->request_data.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::pipe_to_sock);
                            need_resubmit = try_resubmit();
                        }
                        break;

                    case splice_stage_t::postfix:
                        if (res > 0) {
                            const uint32_t sent = static_cast<uint32_t>(res);
                            const uint32_t adv = std::min(sent, handle->request_data.send_file_v.postfix_len);
                            handle->request_data.send_file_v.postfix =
                                static_cast<const uint8_t*>(handle->request_data.send_file_v.postfix) + adv;
                            handle->request_data.send_file_v.postfix_len -= adv;
                            handle->request_data.splice_total += adv;
                            if (handle->request_data.send_file_v.postfix_len > 0)
                                need_resubmit = try_resubmit();
                            else
                                res = static_cast<int32_t>(handle->request_data.splice_total);
                        } else if (res == -EAGAIN || res == -EWOULDBLOCK) {
                            handle->request_data.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::wait_pollout_postfix);
                            need_resubmit = try_resubmit();
                        } else if (res == -EINTR) {
                            need_resubmit = try_resubmit();
                        } else if (res == 0) {
                            res = -EPIPE;
                        }
                        break;

                    case splice_stage_t::wait_pollout_postfix:
                        if (res >= 0) {
                            handle->request_data.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::postfix);
                            need_resubmit = try_resubmit();
                        }
                        break;

                    default:
                        break;
                    }

                    if (need_resubmit)
                        continue;
                } else if (handle->request_data.opcode == operations::sendv_file_postfix) {
                    if (res >= 0)
                        res += static_cast<int32_t>(handle->request_data.splice_total);
                }

                handle->manager->handle(handle, res, flags);
                active_io_ops.fetch_sub(1, std::memory_order_release);
            }
        }

        static void build_submissions() {
            auto& self = get_instance();
            if (!self.ring_initialized)
                return;

            native_worker_handle* handles[256];
            size_t count;
            while ((count = self.queue.try_dequeue_bulk(handles, 256)) > 0) {
                bool stalled = false;
                for (size_t i = 0; i < count; ++i) {
                    if (!prepare_handle_sqe(handles[i])) {
                        size_t remaining = count - i;
                        self.pending_submissions.fetch_add(
                            static_cast<uint32_t>(remaining), std::memory_order_release
                        );
                        self.queue.enqueue_bulk(handles + i, remaining);
                        stalled = true;
                        break;
                    }
                }
                self.pending_submissions.fetch_sub(
                    static_cast<uint32_t>(count), std::memory_order_acq_rel
                );
                if (stalled)
                    break;
            }
        }
#endif

        static void complete_epoll_handle(native_worker_handle* h, int32_t res, uint32_t flags) {
            if (!h)
                return;
            if (h->request_data.opcode == operations::async_cancel || !h->manager) {
                h->mark_completed();
                active_io_ops.fetch_sub(1, std::memory_order_release);
                return;
            }
            h->manager->handle(h, res, flags);
            active_io_ops.fetch_sub(1, std::memory_order_release);
        }

        fd_epoll_slot* get_fd_slot(int fd, bool create) {
            if (fd < 0)
                return nullptr;
            if (static_cast<size_t>(fd) < FD_VEC_FAST_LIMIT) {
                if (!create) {
                    if (static_cast<size_t>(fd) >= fd_vec.size())
                        return nullptr;
                    return fd_vec[fd].empty() ? nullptr : &fd_vec[fd];
                }
                if (static_cast<size_t>(fd) >= fd_vec.size())
                    fd_vec.resize(static_cast<size_t>(fd) + 1);
                return &fd_vec[fd];
            }
            if (!create) {
                auto it = fd_map.find(fd);
                return it != fd_map.end() ? &it->second : nullptr;
            }
            return &fd_map[fd];
        }

        void erase_fd_slot_if_empty(int fd, fd_epoll_slot& slot) {
            if (fd >= 0 && static_cast<size_t>(fd) >= FD_VEC_FAST_LIMIT && slot.empty() && slot.epoch == 0)
                fd_map.erase(fd);
        }

        uint32_t get_fd_epoch_locked(int fd) const noexcept {
            if (fd < 0)
                return 0;
            if (static_cast<size_t>(fd) < FD_VEC_FAST_LIMIT)
                return static_cast<size_t>(fd) < fd_vec.size() ? fd_vec[fd].epoch : 0;
            auto it = fd_map.find(fd);
            return it != fd_map.end() ? it->second.epoch : 0;
        }

        void detach_fd_locked(int fd, std::vector<native_worker_handle*>& dangling) {
            if (fd < 0)
                return;
            fd_epoll_slot* slot = get_fd_slot(fd, true);
            if (!slot)
                return;
            ++slot->epoch;
            if (slot->in_epfd && epfd >= 0) {
                ::epoll_ctl(epfd, EPOLL_CTL_DEL, fd, nullptr);
                slot->in_epfd = false;
                slot->armed_mask = 0;
            }
            if (slot->read_handle) {
                dangling.push_back(slot->read_handle);
                slot->read_handle = nullptr;
            }
            if (slot->write_handle) {
                dangling.push_back(slot->write_handle);
                slot->write_handle = nullptr;
            }
            if (slot->poll_handle) {
                dangling.push_back(slot->poll_handle);
                slot->poll_handle = nullptr;
                slot->poll_events = 0;
            }
            dangling.insert(dangling.end(), slot->extra_reads.begin(), slot->extra_reads.end());
            slot->extra_reads.clear();
            dangling.insert(dangling.end(), slot->extra_writes.begin(), slot->extra_writes.end());
            slot->extra_writes.clear();
            dangling.insert(dangling.end(), slot->extra_polls.begin(), slot->extra_polls.end());
            slot->extra_polls.clear();
        }

        static uint32_t poll_mask_to_epoll(short mask) noexcept {
            uint32_t ev = 0;
            if (mask & POLLIN)
                ev |= EPOLLIN;
            if (mask & POLLOUT)
                ev |= EPOLLOUT;
            if (mask & POLLPRI)
                ev |= EPOLLPRI;
            if (mask & POLLRDHUP)
                ev |= EPOLLRDHUP;
            return ev;
        }

        static int32_t epoll_to_poll_mask(uint32_t ev) noexcept {
            int32_t res = 0;
            if (ev & EPOLLIN)
                res |= POLLIN;
            if (ev & EPOLLOUT)
                res |= POLLOUT;
            if (ev & EPOLLPRI)
                res |= POLLPRI;
            if (ev & EPOLLRDHUP)
                res |= POLLRDHUP;
            if (ev & EPOLLERR)
                res |= POLLERR;
            if (ev & EPOLLHUP)
                res |= POLLHUP;
            return res;
        }

        int sync_fd_epoll(int fd, fd_epoll_slot& slot) {
            const uint32_t want = (slot.read_handle ? EPOLLIN : 0u) |
                                  (slot.write_handle ? EPOLLOUT : 0u) |
                                  (slot.poll_handle ? slot.poll_events : 0u);
            if (want == 0) {
                if (slot.in_epfd) {
                    ::epoll_ctl(epfd, EPOLL_CTL_DEL, fd, nullptr);
                    slot.in_epfd = false;
                    slot.armed_mask = 0;
                }
                erase_fd_slot_if_empty(fd, slot);
                return 0;
            }

            const uint32_t target = want | EPOLLONESHOT;
            epoll_event ev{};
            ev.events = target;
            ev.data.u64 = static_cast<uint64_t>(fd);

            if (!slot.in_epfd) {
                if (::epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) == 0) {
                    slot.in_epfd = true;
                    slot.armed_mask = target;
                    return 0;
                }
                int err = errno;
                if (err == EEXIST) {
                    if (::epoll_ctl(epfd, EPOLL_CTL_MOD, fd, &ev) == 0) {
                        slot.in_epfd = true;
                        slot.armed_mask = target;
                        return 0;
                    }
                    err = errno;
                }
                return err;
            }

            if (slot.armed_mask != target) {
                if (::epoll_ctl(epfd, EPOLL_CTL_MOD, fd, &ev) == 0) {
                    slot.armed_mask = target;
                    return 0;
                }
                int err = errno;
                if (err == ENOENT) {
                    if (::epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) == 0) {
                        slot.armed_mask = target;
                        return 0;
                    }
                    err = errno;
                }
                slot.in_epfd = false;
                slot.armed_mask = 0;
                return err;
            }
            return 0;
        }

        op_status try_execute_socket_op(native_worker_handle* h, int32_t& out_res, uint32_t& out_poll_mask) {
            out_res = 0;
            out_poll_mask = 0;
            if (h->cancel_requested.load(std::memory_order_acquire)) {
                out_res = -ECANCELED;
                return op_status::done;
            }

            const int fd = h->request_data.fd;
            switch (h->request_data.opcode) {
            case operations::nop:
                out_res = 0;
                return op_status::done;

            case operations::connect: {
                if (fd < 0) {
                    out_res = -EBADF;
                    return op_status::done;
                }
                if (h->request_data.linked_error == 0) {
                    int rc = ::connect(fd, h->request_data.addr_target.addr, h->request_data.addr_target.len);
                    if (rc == 0) {
                        out_res = 0;
                        return op_status::done;
                    }
                    int err = errno;
                    if (err == EINPROGRESS || err == EALREADY || err == EINTR) {
                        h->request_data.linked_error = 1;
                        return op_status::wait_write;
                    }
                    out_res = -err;
                    return op_status::done;
                } else {
                    int err = 0;
                    socklen_t len = sizeof(err);
                    if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) < 0)
                        err = errno;
                    out_res = (err == 0) ? 0 : -err;
                    return op_status::done;
                }
            }

            case operations::fast_connect: {
                if (fd < 0) {
                    out_res = -EBADF;
                    return op_status::done;
                }
                if (h->request_data.linked_error == 0) {
                    int rc = ::connect(fd, h->request_data.addr_target.addr, h->request_data.addr_target.len);
                    if (rc == 0) {
                        h->request_data.linked_error = 2;
                    } else {
                        int err = errno;
                        if (err == EINPROGRESS || err == EALREADY || err == EINTR) {
                            h->request_data.linked_error = 1;
                            return op_status::wait_write;
                        }
                        out_res = -err;
                        return op_status::done;
                    }
                } else if (h->request_data.linked_error == 1) {
                    int err = 0;
                    socklen_t len = sizeof(err);
                    if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) < 0)
                        err = errno;
                    if (err != 0) {
                        out_res = -err;
                        return op_status::done;
                    }
                    h->request_data.linked_error = 2;
                }

                if (!h->request_data.b.buf || h->request_data.b.len == 0) {
                    out_res = 0;
                    return op_status::done;
                }
                for (;;) {
                    ssize_t n = ::send(fd, h->request_data.b.buf, h->request_data.b.len, h->request_data.flags | MSG_NOSIGNAL | MSG_DONTWAIT);
                    if (n >= 0) {
                        out_res = static_cast<int32_t>(n);
                        return op_status::done;
                    }
                    int err = errno;
                    if (err == EINTR)
                        continue;
                    if (err == EAGAIN || err == EWOULDBLOCK)
                        return op_status::wait_write;
                    out_res = -err;
                    return op_status::done;
                }
            }

            case operations::recv: {
                if (fd < 0) {
                    out_res = -EBADF;
                    return op_status::done;
                }
                for (;;) {
                    ssize_t n = ::recv(fd, const_cast<void*>(h->request_data.b.buf), h->request_data.b.len, h->request_data.flags | MSG_DONTWAIT);
                    if (n >= 0) {
                        out_res = static_cast<int32_t>(n);
                        return op_status::done;
                    }
                    int err = errno;
                    if (err == EINTR)
                        continue;
                    if (err == EAGAIN || err == EWOULDBLOCK)
                        return op_status::wait_read;
                    out_res = -err;
                    return op_status::done;
                }
            }

            case operations::send: {
                if (fd < 0) {
                    out_res = -EBADF;
                    return op_status::done;
                }
                for (;;) {
                    ssize_t n = ::send(fd, h->request_data.b.buf, h->request_data.b.len, h->request_data.flags | MSG_NOSIGNAL | MSG_DONTWAIT);
                    if (n >= 0) {
                        out_res = static_cast<int32_t>(n);
                        return op_status::done;
                    }
                    int err = errno;
                    if (err == EINTR)
                        continue;
                    if (err == EAGAIN || err == EWOULDBLOCK)
                        return op_status::wait_write;
                    out_res = -err;
                    return op_status::done;
                }
            }

            case operations::readv: {
                if (fd < 0) {
                    out_res = -EBADF;
                    return op_status::done;
                }
                struct msghdr msg{};
                msg.msg_iov = h->request_data.vector.iovs;
                msg.msg_iovlen = h->request_data.vector.iovcnt;
                for (;;) {
                    ssize_t n = ::recvmsg(fd, &msg, h->request_data.flags | MSG_DONTWAIT);
                    if (n >= 0) {
                        out_res = static_cast<int32_t>(n);
                        return op_status::done;
                    }
                    int err = errno;
                    if (err == EINTR)
                        continue;
                    if (err == EAGAIN || err == EWOULDBLOCK)
                        return op_status::wait_read;
                    out_res = -err;
                    return op_status::done;
                }
            }

            case operations::writev: {
                if (fd < 0) {
                    out_res = -EBADF;
                    return op_status::done;
                }
                struct msghdr msg{};
                msg.msg_iov = h->request_data.vector.iovs;
                msg.msg_iovlen = h->request_data.vector.iovcnt;
                for (;;) {
                    ssize_t n = ::sendmsg(fd, &msg, h->request_data.flags | MSG_NOSIGNAL | MSG_DONTWAIT);
                    if (n >= 0) {
                        out_res = static_cast<int32_t>(n);
                        return op_status::done;
                    }
                    int err = errno;
                    if (err == EINTR)
                        continue;
                    if (err == EAGAIN || err == EWOULDBLOCK)
                        return op_status::wait_write;
                    out_res = -err;
                    return op_status::done;
                }
            }

            case operations::accept: {
                if (fd < 0) {
                    out_res = -EBADF;
                    return op_status::done;
                }
                for (;;) {
                    int nfd = ::accept4(fd, h->request_data.addr_recv.addr, h->request_data.addr_recv.len, h->request_data.flags | SOCK_CLOEXEC | SOCK_NONBLOCK);
                    if (nfd >= 0) {
                        out_res = nfd;
                        return op_status::done;
                    }
                    int err = errno;
                    if (err == EINTR)
                        continue;
                    if (err == EAGAIN || err == EWOULDBLOCK)
                        return op_status::wait_read;
                    out_res = -err;
                    return op_status::done;
                }
            }

            case operations::recvmsg: {
                if (fd < 0) {
                    out_res = -EBADF;
                    return op_status::done;
                }
                for (;;) {
                    ssize_t n = ::recvmsg(fd, h->request_data.pMsg, h->request_data.flags | MSG_DONTWAIT);
                    if (n >= 0) {
                        out_res = static_cast<int32_t>(n);
                        return op_status::done;
                    }
                    int err = errno;
                    if (err == EINTR)
                        continue;
                    if (err == EAGAIN || err == EWOULDBLOCK)
                        return op_status::wait_read;
                    out_res = -err;
                    return op_status::done;
                }
            }

            case operations::sendmsg: {
                if (fd < 0) {
                    out_res = -EBADF;
                    return op_status::done;
                }
                for (;;) {
                    ssize_t n = ::sendmsg(fd, h->request_data.pMsg, h->request_data.flags | MSG_NOSIGNAL | MSG_DONTWAIT);
                    if (n >= 0) {
                        out_res = static_cast<int32_t>(n);
                        return op_status::done;
                    }
                    int err = errno;
                    if (err == EINTR)
                        continue;
                    if (err == EAGAIN || err == EWOULDBLOCK)
                        return op_status::wait_write;
                    out_res = -err;
                    return op_status::done;
                }
            }

            case operations::sendfile:
            case operations::sendv_file:
            case operations::sendv_file_postfix: {
                if (fd < 0) {
                    out_res = -EBADF;
                    return op_status::done;
                }
                if (h->request_data.opcode == operations::sendv_file &&
                    h->request_data.send_file_v.prefix_len > 0) {
                    while (h->request_data.send_file_v.prefix_len > 0) {
                        ssize_t n = ::send(
                            fd,
                            h->request_data.send_file_v.prefix,
                            h->request_data.send_file_v.prefix_len,
                            MSG_NOSIGNAL | MSG_DONTWAIT
                        );
                        if (n > 0) {
                            h->request_data.send_file_v.prefix =
                                static_cast<const uint8_t*>(h->request_data.send_file_v.prefix) + n;
                            h->request_data.send_file_v.prefix_len -= static_cast<uint32_t>(n);
                            h->request_data.splice_total += static_cast<uint32_t>(n);
                        } else if (n == 0) {
                            break;
                        } else {
                            int err = errno;
                            if (err == EINTR)
                                continue;
                            if (err == EAGAIN || err == EWOULDBLOCK)
                                return op_status::wait_write;
                            out_res = -err;
                            return op_status::done;
                        }
                    }
                }

                if (h->request_data.opcode != operations::sendv_file_postfix) {
                    int chunks = 0;
                    sigpipe_guard sp_guard;
                    while (h->request_data.splice_fds.len > 0 && chunks < 16) {
                        ++chunks;
                        off_t off = static_cast<off_t>(h->request_data.offset);
                        const size_t chunk = (h->request_data.splice_fds.len == UINT32_MAX)
                                                 ? MAX_SPLICE_CHUNK
                                                 : std::min<size_t>(h->request_data.splice_fds.len, MAX_SPLICE_CHUNK);
                        ssize_t n = ::sendfile(fd, h->request_data.splice_fds.file_fd, &off, chunk);
                        if (n > 0) {
                            h->request_data.offset = static_cast<uint64_t>(off);
                            h->request_data.splice_total += static_cast<uint32_t>(n);
                            if (h->request_data.splice_fds.len != UINT32_MAX) {
                                h->request_data.splice_fds.len =
                                    (h->request_data.splice_fds.len > static_cast<uint32_t>(n))
                                        ? (h->request_data.splice_fds.len - static_cast<uint32_t>(n))
                                        : 0;
                            }
                        } else if (n == 0) {
                            h->request_data.splice_fds.len = 0;
                            break;
                        } else {
                            int err = errno;
                            if (err == EPIPE)
                                sp_guard.mark_epipe();
                            if (err == EINTR) {
                                --chunks;
                                continue;
                            }
                            if (err == EAGAIN || err == EWOULDBLOCK)
                                return op_status::wait_write;
                            if (err == EINVAL || err == ENOSYS) {
                                char tmp_buf[16384];
                                const size_t to_read = std::min<size_t>(chunk, sizeof(tmp_buf));
                                ssize_t r;
                                do {
                                    r = ::pread(h->request_data.splice_fds.file_fd, tmp_buf, to_read, static_cast<off_t>(h->request_data.offset));
                                } while (r < 0 && errno == EINTR);
                                if (r == 0) {
                                    h->request_data.splice_fds.len = 0;
                                    break;
                                }
                                if (r < 0) {
                                    out_res = -errno;
                                    return op_status::done;
                                }
                                size_t off_in_buf = 0;
                                while (off_in_buf < static_cast<size_t>(r)) {
                                    ssize_t sn = ::send(fd, tmp_buf + off_in_buf, static_cast<size_t>(r) - off_in_buf, MSG_NOSIGNAL | MSG_DONTWAIT);
                                    if (sn > 0) {
                                        off_in_buf += static_cast<size_t>(sn);
                                        h->request_data.offset += static_cast<uint64_t>(sn);
                                        h->request_data.splice_total += static_cast<uint32_t>(sn);
                                        if (h->request_data.splice_fds.len != UINT32_MAX) {
                                            h->request_data.splice_fds.len =
                                                (h->request_data.splice_fds.len > static_cast<uint32_t>(sn))
                                                    ? (h->request_data.splice_fds.len - static_cast<uint32_t>(sn))
                                                    : 0;
                                        }
                                    } else if (sn < 0 && errno == EINTR) {
                                        continue;
                                    } else if (sn < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                                        return op_status::wait_write;
                                    } else {
                                        out_res = sn < 0 ? -errno : -EPIPE;
                                        return op_status::done;
                                    }
                                }
                            } else {
                                out_res = -err;
                                return op_status::done;
                            }
                        }
                    }
                    if (h->request_data.splice_fds.len > 0)
                        return op_status::wait_write;
                }

                if ((h->request_data.opcode == operations::sendv_file ||
                     h->request_data.opcode == operations::sendv_file_postfix) &&
                    h->request_data.send_file_v.postfix_len > 0) {
                    h->request_data.opcode = operations::sendv_file_postfix;
                    while (h->request_data.send_file_v.postfix_len > 0) {
                        ssize_t n = ::send(
                            fd,
                            h->request_data.send_file_v.postfix,
                            h->request_data.send_file_v.postfix_len,
                            MSG_NOSIGNAL | MSG_DONTWAIT
                        );
                        if (n > 0) {
                            h->request_data.send_file_v.postfix =
                                static_cast<const uint8_t*>(h->request_data.send_file_v.postfix) + n;
                            h->request_data.send_file_v.postfix_len -= static_cast<uint32_t>(n);
                            h->request_data.splice_total += static_cast<uint32_t>(n);
                        } else if (n == 0) {
                            break;
                        } else {
                            int err = errno;
                            if (err == EINTR)
                                continue;
                            if (err == EAGAIN || err == EWOULDBLOCK)
                                return op_status::wait_write;
                            out_res = -err;
                            return op_status::done;
                        }
                    }
                }

                out_res = static_cast<int32_t>(h->request_data.splice_total);
                return op_status::done;
            }

            case operations::poll_add: {
                if (fd < 0) {
                    out_res = -EBADF;
                    return op_status::done;
                }
                out_poll_mask = poll_mask_to_epoll(h->request_data.mask);
                if (out_poll_mask == 0) {
                    out_res = 0;
                    return op_status::done;
                }
                return op_status::wait_poll;
            }

            default:
                out_res = -ENOTSUP;
                return op_status::done;
            }
        }

        struct pending_done {
            native_worker_handle* h;
            int32_t res;
        };

        void handle_close_epoll(native_worker_handle* h) {
            const int fd = h->request_data.fd;
            std::vector<native_worker_handle*> dangling;
            int32_t res = 0;
            {
                std::lock_guard<std::mutex> lk(epoll_fd_mtx);
                if (fd >= 0)
                    detach_fd_locked(fd, dangling);
                int rc = (fd >= 0) ? ::close(fd) : -1;
                res = (rc == 0) ? 0 : -(fd >= 0 ? errno : EBADF);
            }
            for (auto* dh : dangling)
                complete_epoll_handle(dh, -ECANCELED, 0);
            complete_epoll_handle(h, res, 0);
        }

        void handle_async_cancel_epoll(native_worker_handle* cancel_req) {
            auto* target = static_cast<native_worker_handle*>(cancel_req->request_data.cancel_target);
            bool cancelled_target = false;
            if (target && target->is_in_flight()) {
                const auto op = target->request_data.opcode;
                if (op == operations::read || op == operations::write) {
                    std::lock_guard<std::mutex> lk(file_pool_mtx);
                    for (auto it = file_pool_queue.begin(); it != file_pool_queue.end(); ++it) {
                        if (*it == target) {
                            file_pool_queue.erase(it);
                            cancelled_target = true;
                            break;
                        }
                    }
                } else {
                    const int fd = target->request_data.fd;
                    if (fd >= 0) {
                        std::lock_guard<std::mutex> lk(epoll_fd_mtx);
                        if (fd_epoll_slot* slot = get_fd_slot(fd, false)) {
                            if (slot->read_handle == target) {
                                slot->read_handle = nullptr;
                                if (!slot->extra_reads.empty()) {
                                    slot->read_handle = slot->extra_reads.front();
                                    slot->extra_reads.erase(slot->extra_reads.begin());
                                }
                                cancelled_target = true;
                            } else {
                                auto it = std::find(slot->extra_reads.begin(), slot->extra_reads.end(), target);
                                if (it != slot->extra_reads.end()) {
                                    slot->extra_reads.erase(it);
                                    cancelled_target = true;
                                }
                            }

                            if (!cancelled_target) {
                                if (slot->write_handle == target) {
                                    slot->write_handle = nullptr;
                                    if (!slot->extra_writes.empty()) {
                                        slot->write_handle = slot->extra_writes.front();
                                        slot->extra_writes.erase(slot->extra_writes.begin());
                                    }
                                    cancelled_target = true;
                                } else {
                                    auto it = std::find(slot->extra_writes.begin(), slot->extra_writes.end(), target);
                                    if (it != slot->extra_writes.end()) {
                                        slot->extra_writes.erase(it);
                                        cancelled_target = true;
                                    }
                                }
                            }

                            if (!cancelled_target) {
                                if (slot->poll_handle == target) {
                                    slot->poll_handle = nullptr;
                                    slot->poll_events = 0;
                                    if (!slot->extra_polls.empty()) {
                                        slot->poll_handle = slot->extra_polls.front();
                                        slot->poll_events = poll_mask_to_epoll(slot->poll_handle->request_data.mask);
                                        slot->extra_polls.erase(slot->extra_polls.begin());
                                    }
                                    cancelled_target = true;
                                } else {
                                    auto it = std::find(slot->extra_polls.begin(), slot->extra_polls.end(), target);
                                    if (it != slot->extra_polls.end()) {
                                        slot->extra_polls.erase(it);
                                        cancelled_target = true;
                                    }
                                }
                            }

                            if (cancelled_target)
                                sync_fd_epoll(fd, *slot);
                        }
                    }
                }
            }
            if (cancelled_target)
                complete_epoll_handle(target, -ECANCELED, 0);
            complete_epoll_handle(cancel_req, 0, 0);
        }

        void fail_slot_on_epoll_error_locked(int fd, fd_epoll_slot& slot, int err, std::vector<pending_done>& completed) {
            if (slot.read_handle) {
                completed.push_back({slot.read_handle, -err});
                slot.read_handle = nullptr;
            }
            if (slot.write_handle) {
                completed.push_back({slot.write_handle, -err});
                slot.write_handle = nullptr;
            }
            if (slot.poll_handle) {
                completed.push_back({slot.poll_handle, -err});
                slot.poll_handle = nullptr;
                slot.poll_events = 0;
            }
            for (auto* fh : slot.extra_reads)
                completed.push_back({fh, -err});
            slot.extra_reads.clear();
            for (auto* fh : slot.extra_writes)
                completed.push_back({fh, -err});
            slot.extra_writes.clear();
            for (auto* fh : slot.extra_polls)
                completed.push_back({fh, -err});
            slot.extra_polls.clear();
            slot.in_epfd = false;
            slot.armed_mask = 0;
            erase_fd_slot_if_empty(fd, slot);
        }

        bool build_submissions_epoll() {
            native_worker_handle* handles[256];
            size_t count;
            bool any = false;
            std::vector<pending_done> completed;
            while ((count = queue.try_dequeue_bulk(handles, 256)) > 0) {
                any = true;
                pending_submissions.fetch_sub(static_cast<uint32_t>(count), std::memory_order_acq_rel);
                size_t idx = 0;
                while (idx < count) {
                    native_worker_handle* h0 = handles[idx];
                    if (h0->request_data.opcode == operations::async_cancel) {
                        handle_async_cancel_epoll(h0);
                        ++idx;
                        continue;
                    }
                    if (h0->request_data.opcode == operations::close) {
                        handle_close_epoll(h0);
                        ++idx;
                        continue;
                    }
                    completed.clear();
                    {
                        std::lock_guard<std::mutex> lk(epoll_fd_mtx);
                        while (idx < count) {
                            native_worker_handle* h = handles[idx];
                            if (h->request_data.opcode == operations::async_cancel ||
                                h->request_data.opcode == operations::close)
                                break;
                            ++idx;
                            if (h->request_data.opcode == operations::connect ||
                                h->request_data.opcode == operations::fast_connect) {
                                h->request_data.linked_error = 0;
                            }

                            const int fd = h->request_data.fd;
                            if (h->request_data.opcode != operations::nop && fd >= 0 &&
                                get_fd_epoch_locked(fd) != h->fd_epoch) {
                                completed.push_back({h, -ECANCELED});
                                continue;
                            }

                            int32_t res = 0;
                            uint32_t poll_mask = 0;
                            const op_status st = try_execute_socket_op(h, res, poll_mask);
                            if (st == op_status::done) {
                                completed.push_back({h, res});
                                continue;
                            }

                            fd_epoll_slot* slot = get_fd_slot(fd, true);
                            if (!slot) {
                                completed.push_back({h, -EBADF});
                                continue;
                            }
                            if (st == op_status::wait_read) {
                                if (!slot->read_handle)
                                    slot->read_handle = h;
                                else
                                    slot->extra_reads.push_back(h);
                            } else if (st == op_status::wait_write) {
                                if (!slot->write_handle)
                                    slot->write_handle = h;
                                else
                                    slot->extra_writes.push_back(h);
                            } else {
                                if (!slot->poll_handle) {
                                    slot->poll_handle = h;
                                    slot->poll_events = poll_mask;
                                } else {
                                    slot->extra_polls.push_back(h);
                                }
                            }
                            if (int err = sync_fd_epoll(fd, *slot); err != 0)
                                fail_slot_on_epoll_error_locked(fd, *slot, err, completed);
                        }
                    }
                    for (const auto& item : completed)
                        complete_epoll_handle(item.h, item.res, 0);
                }
            }
            return any;
        }

        void dispatch_epoll_event(const epoll_event& ev) {
            const int fd = static_cast<int>(ev.data.u64);
            std::vector<pending_done> completed;
            {
                std::lock_guard<std::mutex> lk(epoll_fd_mtx);
                fd_epoll_slot* slot = get_fd_slot(fd, false);
                if (!slot)
                    return;

                slot->armed_mask = 0;

                if (slot->read_handle && (ev.events & (EPOLLIN | EPOLLERR | EPOLLHUP | EPOLLRDHUP))) {
                    native_worker_handle* rh = slot->read_handle;
                    int32_t res = 0;
                    uint32_t unused = 0;
                    if (try_execute_socket_op(rh, res, unused) == op_status::done) {
                        slot->read_handle = nullptr;
                        if (!slot->extra_reads.empty()) {
                            slot->read_handle = slot->extra_reads.front();
                            slot->extra_reads.erase(slot->extra_reads.begin());
                        }
                        completed.push_back({rh, res});
                    }
                }

                if (slot->write_handle && (ev.events & (EPOLLOUT | EPOLLERR | EPOLLHUP))) {
                    native_worker_handle* wh = slot->write_handle;
                    int32_t res = 0;
                    uint32_t unused = 0;
                    if (try_execute_socket_op(wh, res, unused) == op_status::done) {
                        slot->write_handle = nullptr;
                        if (!slot->extra_writes.empty()) {
                            slot->write_handle = slot->extra_writes.front();
                            slot->extra_writes.erase(slot->extra_writes.begin());
                        }
                        completed.push_back({wh, res});
                    }
                }

                if (slot->poll_handle && (ev.events & (slot->poll_events | EPOLLERR | EPOLLHUP))) {
                    native_worker_handle* ph = slot->poll_handle;
                    slot->poll_handle = nullptr;
                    slot->poll_events = 0;
                    if (!slot->extra_polls.empty()) {
                        slot->poll_handle = slot->extra_polls.front();
                        slot->poll_events = poll_mask_to_epoll(slot->poll_handle->request_data.mask);
                        slot->extra_polls.erase(slot->extra_polls.begin());
                    }
                    const int32_t poll_res = ph->cancel_requested.load(std::memory_order_acquire)
                                                 ? -ECANCELED
                                                 : epoll_to_poll_mask(ev.events);
                    completed.push_back({ph, poll_res});
                }

                if (int err = sync_fd_epoll(fd, *slot); err != 0)
                    fail_slot_on_epoll_error_locked(fd, *slot, err, completed);
            }

            for (const auto& item : completed)
                complete_epoll_handle(item.h, item.res, 0);
        }

        bool drain_file_completions_epoll() {
            std::vector<completed_file_op> batch;
            {
                std::lock_guard<std::mutex> lk(file_comp_mtx);
                if (file_completions.empty())
                    return false;
                batch.swap(file_completions);
                ready_completions.store(0, std::memory_order_release);
            }
            for (const auto& item : batch)
                complete_epoll_handle(item.handle, item.res, 0);
            return true;
        }

        bool poll_epoll(int timeout_ms) {
            if (epfd < 0)
                return false;
            bool progressed = false;
            while (build_submissions_epoll() || drain_file_completions_epoll())
                progressed = true;

            int wait_ms = progressed ? 0 : timeout_ms;
            for (;;) {
                epoll_event events[64];
                int n = ::epoll_wait(epfd, events, 64, wait_ms);
                if (n < 0) {
                    if (errno == EINTR) {
                        while (build_submissions_epoll() || drain_file_completions_epoll()) {}
                        return true;
                    }
                    return false;
                }
                if (n == 0)
                    break;

                bool got_wakeup = false;
                for (int i = 0; i < n; ++i) {
                    if (events[i].data.u64 == EPOLL_WAKEUP_TAG)
                        got_wakeup = true;
                    else
                        dispatch_epoll_event(events[i]);
                }
                if (got_wakeup && wakeup_eventfd >= 0) {
                    uint64_t val = 0;
                    ssize_t r = ::read(wakeup_eventfd, &val, sizeof(val));
                    (void)r;
                }

                bool more = false;
                while (build_submissions_epoll() || drain_file_completions_epoll())
                    more = true;

                if (n < 64 && !more)
                    break;
                wait_ms = 0;
            }
            return true;
        }

        static void file_pool_worker_loop(native_workers_singleton& self) {
            for (;;) {
                native_worker_handle* h = nullptr;
                {
                    std::unique_lock<std::mutex> lk(self.file_pool_mtx);
                    self.file_pool_cv.wait(lk, [&] {
                        return self.file_pool_stop || !self.file_pool_queue.empty();
                    });
                    if (self.file_pool_stop && self.file_pool_queue.empty())
                        return;
                    h = self.file_pool_queue.front();
                    self.file_pool_queue.pop_front();
                }

                int32_t res = 0;
                if (h->cancel_requested.load(std::memory_order_acquire)) {
                    res = -ECANCELED;
                } else {
                    const int fd = h->request_data.fd;
                    const uint64_t off = h->request_data.offset;
                    const uint32_t len = h->request_data.b.len;
                    if (h->request_data.opcode == operations::read) {
                        void* buf = const_cast<void*>(h->request_data.b.buf);
                        ssize_t n;
                        do {
                            n = (off == UINT64_MAX)
                                    ? ::read(fd, buf, len)
                                    : ::pread(fd, buf, len, static_cast<off_t>(off));
                        } while (n < 0 && errno == EINTR);
                        res = (n >= 0) ? static_cast<int32_t>(n) : -errno;
                    } else {
                        const void* buf = h->request_data.b.buf;
                        ssize_t n;
                        if (off == UINT64_MAX) {
                            struct iovec iov{const_cast<void*>(buf), len};
                            do {
                                n = ::pwritev2(fd, &iov, 1, -1, RWF_APPEND);
                            } while (n < 0 && errno == EINTR);
                            if (n < 0 && (errno == ENOTSUP || errno == EOPNOTSUPP || errno == ENOSYS || errno == EINVAL)) {
                                std::lock_guard<std::mutex> alk(self.file_append_mtx);
                                struct stat st{};
                                if (::fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
                                    do {
                                        n = ::pwrite(fd, buf, len, st.st_size);
                                    } while (n < 0 && errno == EINTR);
                                } else {
                                    do {
                                        n = ::write(fd, buf, len);
                                    } while (n < 0 && errno == EINTR);
                                }
                            }
                        } else {
                            do {
                                n = ::pwrite(fd, buf, len, static_cast<off_t>(off));
                            } while (n < 0 && errno == EINTR);
                        }
                        res = (n >= 0) ? static_cast<int32_t>(n) : -errno;
                    }
                }

                {
                    std::lock_guard<std::mutex> clk(self.file_comp_mtx);
                    self.file_completions.push_back({h, res});
                    self.ready_completions.fetch_add(1, std::memory_order_release);
                }
                if (self.wakeup_eventfd >= 0) {
                    uint64_t one = 1;
                    ssize_t r = ::write(self.wakeup_eventfd, &one, sizeof(one));
                    (void)r;
                }
                if (backend_live.load(std::memory_order_acquire))
                    driver_notify_io_submission();
            }
        }

        static native_workers_singleton& get_instance() {
            static native_workers_singleton instance;
            return instance;
        }

        static void sumbmit(native_worker_handle* handle, int /*hFile*/, bool allow_spawn = true, bool is_resubmit = false) {
            user_scope_guard uguard;
            if (!uguard.active) {
                throw std::system_error(
                    ECANCELED,
                    std::generic_category(),
                    "native IO backend is shut down"
                );
            }
            auto& self = get_instance();
            if (self.backend == backend_kind::none) {
                int err = self.epoll_init_error ? self.epoll_init_error : ENOSYS;
#if FT_ENABLE_IO_URING
                if (!self.epoll_init_error && self.ring_init_error)
                    err = self.ring_init_error;
#endif
                throw std::system_error(
                    err,
                    std::generic_category(),
                    "native IO backend is not initialized"
                );
            }
            if (!is_resubmit && handle->request_data.opcode != operations::async_cancel)
                handle->cancel_requested.store(false, std::memory_order_relaxed);
            handle->io_in_flight.store(true, std::memory_order_release);
            active_io_ops.fetch_add(1, std::memory_order_acq_rel);

            if (self.backend == backend_kind::epoll &&
                (handle->request_data.opcode == operations::read ||
                 handle->request_data.opcode == operations::write)) {
                try {
                    {
                        std::lock_guard<std::mutex> lk(self.file_pool_mtx);
                        if (self.file_pool_stop)
                            throw std::system_error(ECANCELED, std::generic_category(), "file IO pool stopped");
                        if (!self.file_pool_started) {
                            const unsigned nthreads = std::clamp(
                                static_cast<unsigned>(fast_task::native::thread::hardware_concurrency()),
                                2u,
                                4u
                            );
                            self.file_pool_started = true;
                            try {
                                self.file_pool_threads.reserve(nthreads);
                                for (unsigned i = 0; i < nthreads; ++i) {
                                    self.file_pool_threads.emplace_back([&self]() {
                                        file_pool_worker_loop(self);
                                    });
                                }
                            } catch (...) {
                                self.file_pool_stop = true;
                                self.file_pool_cv.notify_all();
                                throw;
                            }
                        }
                        self.file_pool_queue.push_back(handle);
                    }
                    self.file_pool_cv.notify_one();
                } catch (...) {
                    active_io_ops.fetch_sub(1, std::memory_order_release);
                    handle->io_in_flight.store(false, std::memory_order_release);
                    throw;
                }
                if (allow_spawn)
                    driver_notify_io_submission();
                else
                    driver_notify_io_submission_no_spawn();
                return;
            }

            if (self.backend == backend_kind::epoll &&
                handle->request_data.opcode != operations::async_cancel &&
                handle->request_data.opcode != operations::nop &&
                handle->request_data.opcode != operations::close &&
                handle->request_data.fd >= 0) {
                std::lock_guard<std::mutex> lk(self.epoll_fd_mtx);
                handle->fd_epoch = self.get_fd_epoch_locked(handle->request_data.fd);
            }

            self.pending_submissions.fetch_add(1, std::memory_order_release);
            try {
                self.queue.enqueue(handle);
            } catch (...) {
                self.pending_submissions.fetch_sub(1, std::memory_order_release);
                active_io_ops.fetch_sub(1, std::memory_order_release);
                handle->io_in_flight.store(false, std::memory_order_release);
                throw;
            }
            if (allow_spawn)
                driver_notify_io_submission();
            else
                driver_notify_io_submission_no_spawn();
        }

    public:
        ~native_workers_singleton() {
            backend_destroyed.store(true, std::memory_order_seq_cst);
            backend_live.store(false, std::memory_order_release);
            if (wakeup_eventfd >= 0) {
                uint64_t val = 1;
                ssize_t r = ::write(wakeup_eventfd, &val, sizeof(val));
                (void)r;
            }
            for (unsigned spins = 0; active_users.load(std::memory_order_acquire) != 0; ++spins) {
                if (wakeup_eventfd >= 0 && (spins & 0xFFu) == 0) {
                    uint64_t val = 1;
                    ssize_t r = ::write(wakeup_eventfd, &val, sizeof(val));
                    (void)r;
                }
                if (spins < 1024)
                    std::this_thread::yield();
                else
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            if (backend == backend_kind::epoll) {
                {
                    std::lock_guard<std::mutex> lk(file_pool_mtx);
                    if (file_pool_started)
                        file_pool_stop = true;
                }
                file_pool_cv.notify_all();
                for (auto& t : file_pool_threads) {
                    if (t.joinable())
                        t.join();
                }
                file_pool_threads.clear();
                if (epfd >= 0) {
                    ::close(epfd);
                    epfd = -1;
                }
                fd_vec.clear();
                fd_map.clear();
                file_completions.clear();
                file_pool_queue.clear();
            }
#if FT_ENABLE_IO_URING
            if (ring_initialized) {
                io_uring_queue_exit(&ring);
                ring_initialized = false;
            }
#endif
            if (wakeup_eventfd >= 0) {
                ::close(wakeup_eventfd);
                wakeup_eventfd = -1;
            }
        }

        static bool has_active_or_pending_io() noexcept {
            if (!backend_live.load(std::memory_order_acquire))
                return false;
            return active_io_ops.load(std::memory_order_acquire) != 0;
        }

        static bool has_ready_work() {
            if (!backend_live.load(std::memory_order_acquire))
                return false;
            user_scope_guard uguard;
            if (!uguard.active)
                return false;
            auto& self = get_instance();
            if (self.backend == backend_kind::none)
                return false;
            if (self.pending_submissions.load(std::memory_order_acquire) != 0)
                return true;
            if (self.backend == backend_kind::epoll)
                return self.ready_completions.load(std::memory_order_acquire) != 0;
#if FT_ENABLE_IO_URING
            if (!self.cq_lock.try_lock())
                return false;
            std::lock_guard cq_guard(self.cq_lock, std::adopt_lock);
            return io_uring_cq_ready(&self.ring) != 0 || io_uring_cq_has_overflow(&self.ring);
#else
            return false;
#endif
        }

        static bool poll_all(int timeout_ms) {
            user_scope_guard uguard;
            if (!uguard.active)
                return false;
            auto& self = get_instance();
            if (self.backend == backend_kind::epoll)
                return self.poll_epoll(timeout_ms);
#if FT_ENABLE_IO_URING
            if (self.backend != backend_kind::uring || !self.ring_initialized)
                return false;
            if (!self.wake_armed && self.wakeup_eventfd >= 0)
                arm_wakeup_on(self);

            auto flush_uring_nonblocking = [&]() -> bool {
                for (int round = 0; round < 64; ++round) {
                    build_submissions();
                    const bool has_sq = io_uring_sq_ready(&self.ring) != 0;
                    const bool has_overflow = io_uring_cq_has_overflow(&self.ring);
                    if (has_sq || has_overflow) {
                        int sret = io_uring_submit(&self.ring);
                        if (sret < 0 && sret != -EINTR && sret != -EBUSY && sret != -EAGAIN) {
                            drain();
                            return false;
                        }
                    }
                    drain();
                    if (self.pending_submissions.load(std::memory_order_acquire) == 0 &&
                        io_uring_sq_ready(&self.ring) == 0 &&
                        io_uring_cq_ready(&self.ring) == 0 &&
                        !io_uring_cq_has_overflow(&self.ring)) {
                        break;
                    }
                }
                return true;
            };

            if (timeout_ms == 0)
                return flush_uring_nonblocking();

            build_submissions();
            if (io_uring_cq_ready(&self.ring) != 0 || io_uring_cq_has_overflow(&self.ring))
                return flush_uring_nonblocking();

            io_uring_cqe* cqe = nullptr;
            __kernel_timespec ts{};
            __kernel_timespec* ts_ptr = nullptr;
            if (timeout_ms > 0) {
                ts.tv_sec = timeout_ms / 1000;
                ts.tv_nsec = static_cast<long long>(timeout_ms % 1000) * 1000000LL;
                ts_ptr = &ts;
            }

            int ret = io_uring_submit_and_wait_timeout(&self.ring, &cqe, 1, ts_ptr, nullptr);
            if (ret < 0 && ret != -ETIME && ret != -EINTR && ret != -EBUSY && ret != -EAGAIN) {
                drain();
                return false;
            }

            drain();
            return flush_uring_nonblocking();
#else
            (void)timeout_ms;
            return false;
#endif
        }

        static void wake_all() {
            if (!backend_live.load(std::memory_order_acquire))
                return;
            user_scope_guard uguard;
            if (!uguard.active)
                return;
            auto& self = get_instance();
            if (self.backend == backend_kind::none || self.wakeup_eventfd < 0)
                return;
            uint64_t val = 1;
            ssize_t r = write(self.wakeup_eventfd, &val, sizeof(val));
            (void)r;
        }

        static void post_connect(native_worker_handle* handle, int hSocket, const sockaddr* pAddr, socklen_t addrLen) {
            handle->request_data.opcode = operations::connect;
            handle->request_data.fd = hSocket;
            handle->request_data.addr_target.addr = pAddr;
            handle->request_data.addr_target.len = addrLen;
            sumbmit(handle, hSocket);
        }

        static void post_fast_connect(native_worker_handle* handle, int hSocket, const sockaddr* pAddr, socklen_t addrLen, void* buffer, uint32_t buffer_len) {
            handle->request_data.opcode = operations::fast_connect;
            handle->request_data.fd = hSocket;
            handle->request_data.addr_target.addr = pAddr;
            handle->request_data.addr_target.len = addrLen;
            handle->request_data.b.buf = buffer;
            handle->request_data.b.len = buffer_len;
            sumbmit(handle, hSocket);
        }

        static void post_recv(native_worker_handle* handle, int hSocket, void* pBuffer, uint32_t nBuffer, int32_t flags) {
            handle->request_data.opcode = operations::recv;
            handle->request_data.fd = hSocket;
            handle->request_data.b.buf = pBuffer;
            handle->request_data.b.len = nBuffer;
            handle->request_data.flags = flags;
            handle->request_data.addr_recv.addr = nullptr;
            handle->request_data.addr_recv.len = 0;
            sumbmit(handle, hSocket);
        }

        static void post_send(native_worker_handle* handle, int hSocket, const void* pBuffer, uint32_t nBuffer, int32_t flags) {
            handle->request_data.opcode = operations::send;
            handle->request_data.fd = hSocket;
            handle->request_data.b.buf = pBuffer;
            handle->request_data.b.len = nBuffer;
            handle->request_data.flags = flags;
            sumbmit(handle, hSocket);
        }

        static void post_close(native_worker_handle* handle, int hFile) {
            handle->request_data.opcode = operations::close;
            handle->request_data.fd = hFile;
            sumbmit(handle, hFile);
        }

        static void post_close_no_spawn(native_worker_handle* handle, int hFile) {
            handle->request_data.opcode = operations::close;
            handle->request_data.fd = hFile;
            sumbmit(handle, hFile, /*allow_spawn=*/false);
        }

        static void post_accept(native_worker_handle* handle, int hSocket, sockaddr* pAddr, socklen_t* pAddrLen, int32_t flags) {
            handle->request_data.opcode = operations::accept;
            handle->request_data.fd = hSocket;
            handle->request_data.addr_recv.addr = pAddr;
            handle->request_data.addr_recv.len = pAddrLen;
            handle->request_data.flags = flags;
            sumbmit(handle, hSocket);
        }

        static void post_recvmsg(native_worker_handle* handle, int hSocket, msghdr* pMsg, int32_t flags) {
            handle->request_data.opcode = operations::recvmsg;
            handle->request_data.fd = hSocket;
            handle->request_data.pMsg = pMsg;
            handle->request_data.flags = flags;
            sumbmit(handle, hSocket);
        }

        static void post_sendmsg(native_worker_handle* handle, int hSocket, const msghdr* pMsg, int32_t flags) {
            handle->request_data.opcode = operations::sendmsg;
            handle->request_data.fd = hSocket;
            handle->request_data.pMsg = const_cast<msghdr*>(pMsg);
            handle->request_data.flags = flags;
            sumbmit(handle, hSocket);
        }

        static void post_sendfile(native_worker_handle* handle, int hSocket, int file_fd, int pipe_rfd, int pipe_wfd, uint32_t data_len, uint64_t offset) {
            handle->request_data.opcode = operations::sendfile;
            handle->request_data.fd = hSocket;
            handle->request_data.offset = offset;
            handle->request_data.splice_fds.file_fd = file_fd;
            handle->request_data.splice_fds.pipe_rfd = pipe_rfd;
            handle->request_data.splice_fds.pipe_wfd = pipe_wfd;
            handle->request_data.splice_fds.len = data_len;
            handle->request_data.send_file_v.prefix = nullptr;
            handle->request_data.send_file_v.prefix_len = 0;
            handle->request_data.send_file_v.pipe_buffered = 0;
            handle->request_data.send_file_v.postfix = nullptr;
            handle->request_data.send_file_v.postfix_len = 0;
            handle->request_data.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::file_to_pipe);
            handle->request_data.splice_total = 0;
            handle->request_data.splice_last_chunk = 0;
            handle->request_data.linked_error = 0;
            sumbmit(handle, hSocket);
        }

        static void post_sendv_file(native_worker_handle* handle, int hSocket, int file_fd, int pipe_rfd, int pipe_wfd, uint32_t data_len, uint64_t offset, const void* prefix, uint32_t prefix_len, const void* postfix, uint32_t postfix_len) {
            handle->request_data.opcode = operations::sendv_file;
            handle->request_data.fd = hSocket;
            handle->request_data.offset = offset;
            handle->request_data.splice_fds.file_fd = file_fd;
            handle->request_data.splice_fds.pipe_rfd = pipe_rfd;
            handle->request_data.splice_fds.pipe_wfd = pipe_wfd;
            handle->request_data.splice_fds.len = data_len;
            handle->request_data.send_file_v.prefix = prefix;
            handle->request_data.send_file_v.prefix_len = prefix_len;
            handle->request_data.send_file_v.pipe_buffered = 0;
            handle->request_data.send_file_v.postfix = postfix;
            handle->request_data.send_file_v.postfix_len = postfix_len;
            if (prefix_len > 0)
                handle->request_data.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::prefix);
            else if (data_len > 0)
                handle->request_data.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::file_to_pipe);
            else if (postfix_len > 0)
                handle->request_data.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::postfix);
            else
                handle->request_data.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::file_to_pipe);
            handle->request_data.splice_total = 0;
            handle->request_data.splice_last_chunk = 0;
            handle->request_data.linked_error = 0;
            sumbmit(handle, hSocket);
        }

        static void post_read(native_worker_handle* handle, int hFile, void* pBuffer, uint32_t nBuffer, uint64_t offset) {
            handle->request_data.opcode = operations::read;
            handle->request_data.fd = hFile;
            handle->request_data.b.buf = pBuffer;
            handle->request_data.b.len = nBuffer;
            handle->request_data.offset = offset;
            sumbmit(handle, hFile);
        }

        static void post_read_resubmit(native_worker_handle* handle, int hFile, void* pBuffer, uint32_t nBuffer, uint64_t offset) {
            handle->request_data.opcode = operations::read;
            handle->request_data.fd = hFile;
            handle->request_data.b.buf = pBuffer;
            handle->request_data.b.len = nBuffer;
            handle->request_data.offset = offset;
            sumbmit(handle, hFile, /*allow_spawn=*/true, /*is_resubmit=*/true);
        }

        static void post_write(native_worker_handle* handle, int hFile, const void* pBuffer, uint32_t nBuffer, uint64_t offset) {
            handle->request_data.opcode = operations::write;
            handle->request_data.fd = hFile;
            handle->request_data.b.buf = pBuffer;
            handle->request_data.b.len = nBuffer;
            handle->request_data.offset = offset;
            sumbmit(handle, hFile);
        }

        static void post_write_resubmit(native_worker_handle* handle, int hFile, const void* pBuffer, uint32_t nBuffer, uint64_t offset) {
            handle->request_data.opcode = operations::write;
            handle->request_data.fd = hFile;
            handle->request_data.b.buf = pBuffer;
            handle->request_data.b.len = nBuffer;
            handle->request_data.offset = offset;
            sumbmit(handle, hFile, /*allow_spawn=*/true, /*is_resubmit=*/true);
        }

        static void post_readv(native_worker_handle* handle, int hSocket, struct iovec* iovs, uint32_t iovcnt, int32_t flags) {
            handle->request_data.opcode = operations::readv;
            handle->request_data.fd = hSocket;
            handle->request_data.offset = 0;
            handle->request_data.vector.iovs = iovs;
            handle->request_data.vector.iovcnt = iovcnt;
            handle->request_data.flags = flags;
            sumbmit(handle, hSocket);
        }

        static void post_writev(native_worker_handle* handle, int hSocket, struct iovec* iovs, uint32_t iovcnt, int32_t flags) {
            handle->request_data.opcode = operations::writev;
            handle->request_data.fd = hSocket;
            handle->request_data.offset = 0;
            handle->request_data.vector.iovs = iovs;
            handle->request_data.vector.iovcnt = iovcnt;
            handle->request_data.flags = flags;
            sumbmit(handle, hSocket);
        }

        static void post_poll_add(native_worker_handle* handle, int fd, short events) {
            handle->request_data.opcode = operations::poll_add;
            handle->request_data.fd = fd;
            handle->request_data.mask = events;
            sumbmit(handle, fd);
        }

        static void post_cancel_handle(native_worker_handle* cancel_req, native_worker_handle* target) {
            if (target)
                target->cancel_requested.store(true, std::memory_order_release);
            cancel_req->request_data.opcode = operations::async_cancel;
            cancel_req->request_data.cancel_target = target;
            sumbmit(cancel_req, -1);
        }

        static void post_cancel_handle_no_spawn(native_worker_handle* cancel_req, native_worker_handle* target) {
            if (target)
                target->cancel_requested.store(true, std::memory_order_release);
            cancel_req->request_data.opcode = operations::async_cancel;
            cancel_req->request_data.cancel_target = target;
            sumbmit(cancel_req, -1, /*allow_spawn=*/false);
        }

        static bool await_cancel_fd(int /*hIn*/) {
            return false; // TODO: implement io_uring async cancel
        }

        static bool await_cancel_fd_all(int /*hIn*/) {
            return false; // TODO: implement io_uring async cancel
        }

        static void cleanup_fd(int fd) {
            if (fd < 0 || !backend_live.load(std::memory_order_acquire))
                return;
            user_scope_guard uguard;
            if (!uguard.active)
                return;
            auto& self = get_instance();
            if (self.backend != backend_kind::epoll)
                return;
            std::vector<native_worker_handle*> dangling;
            {
                std::lock_guard<std::mutex> lk(self.epoll_fd_mtx);
                if (self.epfd < 0)
                    return;
                self.detach_fd_locked(fd, dangling);
            }
            for (auto* dh : dangling)
                complete_epoll_handle(dh, -ECANCELED, 0);
        }
    };
}

#endif /* SRC_TASKS_UTIL_NATIVE_WORKERS_SINGLETON_LINUX */
