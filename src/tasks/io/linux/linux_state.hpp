// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_TASKS_IO_LINUX_STATE
#define SRC_TASKS_IO_LINUX_STATE

#include <tasks/io/io_platform.hpp>

#if FT_OS_POSIX

#include <atomic>
#include <cerrno>
#include <csignal>
#include <concurrentqueue/moodycamel/concurrentqueue.h>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <mutex>
#include <new>
#include <time.h>
#include <type_traits>
#include <unistd.h>
#include <unordered_map>
#include <vector>

#include <fast_task/native/thread.hpp>
#include <tasks/io/io_reactor_ops.hpp>
#include <tasks/io/linux_io.hpp>

namespace fast_task::util {
    void driver_notify_io_submission() noexcept;
    void driver_notify_io_submission_no_spawn() noexcept;
}

namespace fast_task::scheduler::io {
    struct custom_backend_vtable;
}

namespace fast_task::io {
    namespace detail {
        struct FT_API_LOCAL sigpipe_guard {
            sigset_t old_mask{};
            sigset_t pipe_mask{};
            bool blocked_here = false;
            bool drain_on_exit = false;

            explicit sigpipe_guard(bool active = true, bool drain_unconditionally = true) noexcept
                : drain_on_exit(drain_unconditionally) {
                if (!active)
                    return;
                sigemptyset(&pipe_mask);
                sigaddset(&pipe_mask, SIGPIPE);
                if (::pthread_sigmask(SIG_BLOCK, &pipe_mask, &old_mask) == 0)
                    blocked_here = (sigismember(&old_mask, SIGPIPE) == 0);
            }

            void mark_epipe() noexcept {
                drain_on_exit = true;
            }

            ~sigpipe_guard() noexcept {
                if (!blocked_here)
                    return;
                const int saved_errno = errno;
                if (drain_on_exit) {
#if !defined(__APPLE__)
                    struct timespec ts{0, 0};
                    int rc;
                    do {
                        rc = ::sigtimedwait(&pipe_mask, nullptr, &ts);
                    } while (rc < 0 && errno == EINTR);
#endif
                }
                ::pthread_sigmask(SIG_SETMASK, &old_mask, nullptr);
                errno = saved_errno;
            }

            sigpipe_guard(const sigpipe_guard&) = delete;
            sigpipe_guard& operator=(const sigpipe_guard&) = delete;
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
            poll_add,
            async_cancel,
            fsync,
        };

        enum class op_status : uint8_t {
            done,
            wait_read,
            wait_write,
            wait_poll
        };

        // Multi-CQE state machine for io_uring sendfile/sendv_file:
        //   prefix -> file_to_pipe -> pipe_to_sock (repeats until remaining==0) -> postfix.
        //   Any EAGAIN/short write transitions to the corresponding wait_pollout_* stage
        //   and resumes the interrupted stage once POLLOUT fires.
        enum class splice_stage_t : uint8_t {
            prefix = 0,
            file_to_pipe,
            pipe_to_sock,
            postfix,
            wait_pollout_prefix,
            wait_pollout_pipe,
            wait_pollout_postfix
        };

        struct iov_args {
            const iovec* iov;
            uint32_t iovcnt;
        };

        struct buf_args {
            const void* buf;
            uint32_t len;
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

        struct file_comp_args {
            io_request* next;
            int32_t res;
        };

        struct ring_multi_args {
            int32_t main_res;
            uint32_t main_flags;
        };

        struct linux_request_data {
            operations opcode = operations::nop;
            int fd = 0;
            uint64_t offset = 0;

            union {
                iov_args v;
                buf_args b;
                splice_args splice_fds;
                vector_args vector;
                msghdr* pMsg;
                short mask;
            };

            union {
                addr_recv_args addr_recv;
                addr_target_args addr_target;
                send_file_v_args* send_file_v;
                void* cancel_target;
                file_comp_args file_comp;
            };

            int32_t flags = 0;
            int32_t linked_error = 0;
            union {
                uint64_t splice_total = 0;
                ring_multi_args ring_multi;
            };
        };

        static_assert(std::is_trivially_destructible_v<linux_request_data>, "linux_request_data must be trivially destructible");

        struct linux_io_access {
            static constexpr size_t payload_size = sizeof(io_request::payload_storage::bytes);
            static constexpr size_t payload_align = alignof(io_request::payload_storage);

            static linux_request_data& data(io_request* req) noexcept {
                return *std::launder(reinterpret_cast<linux_request_data*>(req->payload_.bytes));
            }

            static const linux_request_data& data(const io_request* req) noexcept {
                return *std::launder(reinterpret_cast<const linux_request_data*>(req->payload_.bytes));
            }

            static uint32_t& fd_epoch(io_request* req) noexcept {
                return req->fd_epoch;
            }

            static io_callback callback(const io_request* req) noexcept {
                return req->callback;
            }

            static void mark_in_flight(io_request* req) noexcept {
                req->mark_in_flight();
            }

            static void clear_in_flight(io_request* req) noexcept {
                req->mark_completed();
            }

            static std::atomic<bool>& cancel_requested(io_request* req) noexcept {
                return req->cancel_requested;
            }

            static uint8_t& uring_flags(io_request* req) noexcept {
                return req->uring_flags_;
            }

            static io_request*& ring_prev(io_request* req) noexcept {
                return req->ring_prev_;
            }

            static io_request*& ring_next(io_request* req) noexcept {
                return req->ring_next_;
            }

            static int32_t& ring_main_res(io_request* req) noexcept {
                return data(req).ring_multi.main_res;
            }

            static uint32_t& ring_main_flags(io_request* req) noexcept {
                return data(req).ring_multi.main_flags;
            }

            static std::atomic<linux_io_engine*>& owner_engine(io_request* req) noexcept {
                return req->owner_engine_;
            }

            static linux_io_engine* tag_worker_engine(linux_io_engine* p) noexcept {
                return p ? reinterpret_cast<linux_io_engine*>(reinterpret_cast<uintptr_t>(p) | uintptr_t(1)) : nullptr;
            }

            static bool is_worker_engine_ptr(const linux_io_engine* p) noexcept {
                return (reinterpret_cast<uintptr_t>(p) & uintptr_t(1)) != 0;
            }

            static linux_io_engine* untag_engine_ptr(linux_io_engine* p) noexcept {
                return reinterpret_cast<linux_io_engine*>(reinterpret_cast<uintptr_t>(p) & ~uintptr_t(1));
            }
        };

        static_assert(sizeof(linux_request_data) <= linux_io_access::payload_size, "linux_request_data must fit inside io_request::payload_");
        static_assert(alignof(linux_request_data) <= linux_io_access::payload_align, "linux_request_data alignment exceeds payload_");

        void wake_eventfd(int fd) noexcept;
        void drain_eventfd(int fd) noexcept;
        int create_wakeup_fd(int& out_write_fd) noexcept;

        // Shared completion helper unifying callback invocation, guard, and error safety across backends.
        template <bool FinishGlobalOp>
        inline void complete_io_handle(io_request* h, int32_t res, uint32_t flags) noexcept {
            if (!h)
                return;
            completing_request_guard comp_guard(h);
            auto cb = linux_io_access::callback(h);
            if constexpr (FinishGlobalOp)
                on_io_op_finished();
            if (!cb) {
                h->mark_completed();
                return;
            }
            try {
                cb(h, res, flags);
            } catch (...) {
                h->mark_completed();
            }
        }

        // Low-bit pointer tag on io_request::owner_engine_ distinguishes Tier-1 worker_uring
        // rings (bit 0 == 1) from Tier-2 shared linux_io_backend engines (bit 0 == 0).
        // Align requirement guarantees bit 0 is always free.
        struct FT_API_LOCAL linux_io_engine {
            virtual ~linux_io_engine() = default;
            virtual void wake() noexcept = 0;
        };
        static_assert(alignof(linux_io_engine) >= 2, "linux_io_engine must be at least 2-byte aligned for low-bit tagging");

        struct FT_API_LOCAL linux_io_backend : io_backend, linux_io_engine {
            int wakeup_eventfd = -1;
            int wakeup_write_fd = -1; // On macOS/BSD self-pipe: write end (!= wakeup_eventfd); on Linux: -1.
            int init_error = 0;
            moodycamel::ConcurrentQueue<io_request*> queue;
            std::atomic<uint32_t> pending_submissions{0};
            std::atomic<bool> wake_sent{false};

            ~linux_io_backend() override {
                if (wakeup_write_fd >= 0 && wakeup_write_fd != wakeup_eventfd)
                    ::close(wakeup_write_fd);
                wakeup_write_fd = -1;
                if (wakeup_eventfd >= 0) {
                    ::close(wakeup_eventfd);
                    wakeup_eventfd = -1;
                }
            }

            void wake() noexcept override {
                wake_eventfd(wakeup_write_fd >= 0 ? wakeup_write_fd : wakeup_eventfd);
            }

            void notify_submission_coalesced(bool allow_spawn) noexcept {
                if (!allow_spawn) {
                    fast_task::util::driver_notify_io_submission_no_spawn();
                    return;
                }
                std::atomic_thread_fence(std::memory_order_seq_cst);
                if (!wake_sent.load(std::memory_order_acquire) &&
                    !wake_sent.exchange(true, std::memory_order_acq_rel)) {
                    fast_task::util::driver_notify_io_submission();
                }
            }

            void clear_wake_sent() noexcept {
                wake_sent.store(false, std::memory_order_release);
                std::atomic_thread_fence(std::memory_order_seq_cst);
            }

            virtual void submit(io_request* handle, bool allow_spawn, bool is_resubmit) = 0;
            virtual void submit_bulk(io_request** handles, size_t count, bool allow_spawn, bool pre_marked) {
                for (size_t i = 0; i < count; ++i)
                    submit(handles[i], allow_spawn, pre_marked);
            }
            virtual void cleanup_fd(int) noexcept {}
            virtual bool is_fd_epoch_current(int, uint32_t) noexcept {
                return true;
            }
        };

        enum class blocking_lane : uint8_t {
            fast = 0, // Local disk I/O (pread/pwrite/fsync)
            slow = 1, // Unbounded / network-blocking ops (DNS fallback, slow mounts)
        };

        struct FT_API_LOCAL blocking_pool_lane_config {
            uint16_t max_threads = 0; // 0 = auto (fast: clamp(hw, 2, 4), slow: clamp(hw, 2, 8))
            uint32_t max_queue = 0;   // 0 = unbounded
        };

        struct FT_API_LOCAL blocking_pool_lane {
            std::mutex mtx;
            std::condition_variable cv;
            io_request* submit_head = nullptr;
            io_request* submit_tail = nullptr;
            uint32_t queued_count = 0;
            uint32_t max_queue = 0;
            std::vector<fast_task::native::thread> threads;
            uint16_t max_threads = 0;
            bool starting = false;
            bool started = false;
            bool stop = false;
        };

        struct FT_API_LOCAL file_pool_state {
            blocking_pool_lane lanes[2];
            std::mutex comp_mtx;
            io_request* comp_head = nullptr;
            io_request* comp_tail = nullptr;
            std::atomic<uint32_t> ready_completions{0};
            std::atomic<linux_io_backend*> bound_backend{nullptr};
            int32_t (*exec_slow_op)(linux_io_backend&, io_request*) noexcept = nullptr;

            void configure(blocking_pool_lane_config fast_cfg, blocking_pool_lane_config slow_cfg = {}) noexcept {
                lanes[0].max_threads = fast_cfg.max_threads;
                lanes[0].max_queue = fast_cfg.max_queue;
                lanes[1].max_threads = slow_cfg.max_threads;
                lanes[1].max_queue = slow_cfg.max_queue;
            }
        };

        file_pool_state& get_global_blocking_pool();
        ssize_t raw_pwrite_append(int fd, const void* buf, uint32_t len) noexcept;
        int32_t fallback_append_write(int fd, const void* buf, uint32_t len) noexcept;

        int32_t file_pool_execute_inline(linux_io_backend& base, io_request* handle) noexcept;
        void file_pool_submit(linux_io_backend& base, file_pool_state& fp, io_request* handle, blocking_lane lane = blocking_lane::fast);
        bool file_pool_try_cancel(file_pool_state& fp, io_request* target) noexcept;
        io_request* file_pool_cancel_fd(file_pool_state& fp, int fd) noexcept;
        bool file_pool_drain_completions(linux_io_backend& base, file_pool_state& fp, void (*complete_fn)(linux_io_backend&, io_request*, int32_t, uint32_t) noexcept) noexcept;
        void file_pool_shutdown(linux_io_backend& base, file_pool_state& fp, void (*complete_fn)(linux_io_backend&, io_request*, int32_t, uint32_t) noexcept) noexcept;

        // Shared socket helpers implemented in epoll_socket_ops.cpp.
        uint32_t poll_mask_to_epoll(short mask) noexcept;
        int32_t epoll_to_poll_mask(uint32_t ev) noexcept;
        op_status try_execute_socket_op(io_request* h, int32_t& out_res, uint32_t& out_poll_mask);

        struct epoll_options {
            uint16_t file_pool_threads = 0;      // 0 = auto (clamp(hw_concurrency, 2, 4))
            uint16_t slow_pool_threads = 0;      // 0 = auto (lazy up to clamp(hw_concurrency, 2, 8))
            uint32_t max_fast_queue = 0;         // 0 = unbounded
            uint32_t max_slow_queue = 0;         // 0 = unbounded
            bool file_inline_on_worker = false;  // epoll_file_mode::inline_on_worker
            uint32_t fast_fd_table_limit = 4096; // flat vector limit before hash-map fallback
            uint16_t max_events_per_wait = 64;   // epoll_wait batch size [8, 512]
        };

        struct posix_poll_options {
            blocking_pool_lane_config fast_lane{};
            blocking_pool_lane_config slow_lane{};
        };

        struct thread_pool_options {
            blocking_pool_lane_config fast_lane{};
            blocking_pool_lane_config slow_lane{};
        };

        struct kqueue_options {
            uint32_t fast_fd_table_limit = 4096;
            uint16_t max_events_per_wait = 64;
            blocking_pool_lane_config fast_lane{};
            blocking_pool_lane_config slow_lane{};
        };

        struct uring_options {
            uint32_t entries = 1024;
            uint32_t fixed_file_slots = 1024;
            bool adaptive_ring_sizing = true;
            bool enable_sqpoll = false;
            uint32_t sqpoll_idle_ms = 2000;
            bool single_poller_dedicated = false;
        };

#if FT_HAS_IO_URING
        linux_io_backend* try_create_uring_reactor(int wakeup_eventfd, int& out_err, const uring_options& opts = {});
#endif
        linux_io_backend* create_epoll_reactor(int wakeup_eventfd, int& out_err, const epoll_options& opts = {});
        linux_io_backend* create_posix_poll_reactor(int wakeup_fd, int& out_err, const posix_poll_options& opts = {});
        linux_io_backend* create_thread_pool_reactor(int wakeup_fd, int& out_err, const thread_pool_options& opts = {});
#if FT_HAS_KQUEUE
        linux_io_backend* create_kqueue_reactor(int wakeup_fd, int& out_err, const kqueue_options& opts = {});
#endif
        linux_io_backend* create_custom_reactor(
            int wakeup_fd,
            const scheduler::io::custom_backend_vtable* vtable,
            blocking_pool_lane_config fast_lane,
            blocking_pool_lane_config slow_lane,
            int& out_err
        );
    }
}

#endif /* !_WIN32 */

#endif /* SRC_TASKS_IO_LINUX_STATE */
