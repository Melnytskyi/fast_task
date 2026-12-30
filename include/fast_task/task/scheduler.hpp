// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_TASK_SCHEDULER
#define FAST_TASK_INCLUDE_TASK_SCHEDULER
#include "task.hpp"
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <list>
#include <span>
#include <string>
#include <vector>

namespace fast_task {
    namespace scheduler {
        enum class preemption_policy {
            allows_preempt = 0,
            cooperative_only = 1,


            default_policy = allows_preempt,
        };

        enum class worker_balancer {
            none,
            hill_climb,
        };

        enum class queue_policy : uint8_t {
            work_stealing_lifo,
            priority_fifo,
        };

        enum class idle_policy : uint8_t {
            wait,
            busy_spin,
        };

        enum class pool_affinity_mode : uint8_t {
            // Every worker gets the whole list.
            mask,
            // Each worker is pinned to one entry, taken in turn
            round_robin,
        };

        struct worker_affinity_options {
            std::vector<uint32_t> cpus;
            pool_affinity_mode mode = pool_affinity_mode::mask;
        };

        class worker_context;
        class worker_pool;

        struct worker_hooks {
            void (*thread_initializer)(void (*back_callback)(void* callback_data), void* callback_data, void* user_state) = nullptr;
            void (*worker_body)(worker_context& ctx, void* state) = nullptr;
            void* state = nullptr;
        };

        struct worker_pool_options {
            std::string name;

            // Worker sizing & scaling
            uint16_t min_workers = 1; // 0 is allowed for host-only pools
            uint16_t max_workers = UINT16_MAX;
            uint16_t initial_workers = 0; // > 0 overrides start_with_worker_per_core
            bool start_with_worker_per_core = true;
            bool fixed_workers = false;

            // Scheduling, idle & balancing policies
            queue_policy queue = queue_policy::work_stealing_lifo;
            idle_policy idle = idle_policy::wait;
            preemption_policy policy = preemption_policy::default_policy;
            worker_balancer balancer = worker_balancer::none;
            // When false, omits hot-path executing/in_run/completed counter updates (stats() reports 0).
            // Quiescence checks (wait_idle, await_no_tasks, await_end_tasks) track queued work, active worker
            // bursts, timers, active I/O, and active await_end_tasks() waiters; tasks suspended on general
            // user synchronization primitives (e.g., mutex, manual_reset_event) without timers/I/O are not
            // tracked when enable_counters == false.
            bool enable_counters = true;

            // Pool runtime & routing behavior
            bool allow_driver_polling = true;
            bool abort_tasks_on_shutdown = false;
            bool allow_dormant_sharing = false;
            bool inherit_pool_on_spawn = false;
            bool allow_implicit_start = false;
            bool prevent_thread_naming = false;

            worker_affinity_options affinity{};
            worker_hooks hooks{};
        };

        struct worker_pool_stats {
            std::string name;
            uint32_t ordinal = 0;
            bool is_global = false;
            queue_policy queue = queue_policy::work_stealing_lifo;
            idle_policy idle = idle_policy::wait;
            worker_balancer balancer = worker_balancer::none;
            uint16_t min_workers = 0;
            uint16_t max_workers = 0;
            uint16_t target_workers = 0;
            uint16_t active_workers = 0;
            uint16_t foreign_workers = 0;
            uint16_t dormant_workers = 0;
            uint16_t borrowed_in = 0;
            uint16_t borrowed_out = 0;
            uint16_t live_threads = 0;
            size_t queued_tasks_approx = 0;
            size_t executing_tasks = 0;
            size_t in_run_tasks = 0;
            uint64_t completed_tasks = 0;
            uint64_t balance_samples = 0;
            uint32_t affinity_failures = 0;
            bool paused = false;
            bool shutting_down = false;
            bool fixed_workers = false;
            bool counters_enabled = true;
        };

        struct runtime_stats {
            size_t active_pools = 0;
            size_t total_active_workers = 0;
            size_t total_foreign_workers = 0;
            size_t total_dormant_workers = 0;
            size_t total_live_threads = 0;
            size_t executing_tasks = 0;
            size_t in_run_tasks = 0;
            size_t timers_pending = 0;
            bool shutting_down = false;
            std::vector<worker_pool_stats> pools;
        };

        struct worker_context_options {
            preemption_policy policy = preemption_policy::default_policy;
            bool allow_driver_polling = true; //allows the thread do I/O polling
            bool prevent_thread_naming = false;
        };

        class FT_API worker_context {
            alignas(64) char data[1024];

            friend struct worker_context_impl;

        public:
            explicit worker_context(worker_context_options options = {});
            ~worker_context();
            worker_context(worker_context&&) = delete;
            worker_context(const worker_context&) = delete;
            worker_context& operator=(worker_context&&) = delete;
            worker_context& operator=(const worker_context&) = delete;

            bool is_shut_down() const noexcept;

            bool is_joined() const noexcept;

            bool next();
            bool next_until(fast_task::time_point time_point);

            template <class Dur_resolution, class Dur_type>
            bool next_for(std::chrono::duration<Dur_resolution, Dur_type> duration) {
                return next_until(fast_task::deadline_after(duration));
            }

            size_t poll_all();
            size_t poll_drained();
            size_t poll(size_t count = 1);
            size_t poll_until(fast_task::time_point time_point);
            size_t poll_until(size_t count, fast_task::time_point time_point);

            template <class Dur_resolution, class Dur_type>
            size_t poll_for(std::chrono::duration<Dur_resolution, Dur_type> duration) {
                return poll_until(fast_task::deadline_after(duration));
            }

            template <class Dur_resolution, class Dur_type>
            size_t poll_for(size_t count, std::chrono::duration<Dur_resolution, Dur_type> duration) {
                return poll_until(count, fast_task::deadline_after(duration));
            }
        };

        class FT_API worker_pool {
            static constexpr size_t storage_size = 12288 + 64;
            alignas(64) std::byte storage[storage_size];

            struct global_pool_tag {};

            explicit worker_pool(global_pool_tag);

            friend struct worker_pool_impl;

        public:
            explicit worker_pool(worker_pool_options options = {});
            ~worker_pool();

            worker_pool(const worker_pool&) = delete;
            worker_pool(worker_pool&&) = delete;
            worker_pool& operator=(const worker_pool&) = delete;
            worker_pool& operator=(worker_pool&&) = delete;

            static worker_pool create(worker_pool_options options = {}) {
                return worker_pool(std::move(options));
            }

            static worker_pool& global();
            static void configure_global(worker_pool_options options);

            bool is_global() const noexcept;

            void join_pool(worker_context& ctx);
            void leave_pool(worker_context& ctx) noexcept;

            void bind(const task& t) noexcept;
            void post(task&& t);
            void post(const task& t);
            void post(std::span<const task> tasks);
            void schedule_until(task&& t, fast_task::time_point time_point);
            void schedule_until(const task& t, fast_task::time_point time_point);

            template <class Rep, class Period>
            void schedule(task&& t, std::chrono::duration<Rep, Period> duration) {
                schedule_until(std::move(t), fast_task::deadline_after(duration));
            }

            template <class Rep, class Period>
            void schedule(const task& t, std::chrono::duration<Rep, Period> duration) {
                schedule_until(t, fast_task::deadline_after(duration));
            }

            void request_workers(uint16_t target);
            void add_workers(uint16_t count = 1);
            void remove_workers(uint16_t count = 1);

            void pause();
            void resume();
            bool is_paused() const noexcept;

            void set_min_workers(uint16_t min);
            void set_max_workers(uint16_t max);

            worker_pool_stats stats() const noexcept;
            bool wait_idle(fast_task::time_point deadline);
        };

        void FT_API schedule_until(task&& task, fast_task::time_point time_point);
        void FT_API schedule_until(const task& task, fast_task::time_point time_point);

        template <class Dur_resolution, class Dur_type>
        void schedule(task&& task, std::chrono::duration<Dur_resolution, Dur_type> duration) {
            schedule_until(std::move(task), fast_task::deadline_after(duration));
        }

        template <class Dur_resolution, class Dur_type>
        void schedule(const task& task, std::chrono::duration<Dur_resolution, Dur_type> duration) {
            schedule_until(task, fast_task::deadline_after(duration));
        }

        void FT_API start(task&& lgr_task);
        void FT_API start(std::list<task>& lgr_task);
        void FT_API start(std::vector<task>& lgr_task);
        void FT_API start(const task& lgr_task);

        void FT_API become_task_executor();
        void FT_API await_no_tasks(bool be_worker = false);
        void FT_API await_end_tasks(bool be_worker = false);

        void FT_API explicit_start_timer();
        void FT_API shut_down();

        FT_API const task& current_context_task();


        /**
         * @brief requests stop the world to scheduler and the scheduler would stop its execution 
         *         and including internal threads and then runs the function. 
         *         This means the function is allowed only and only in native threads.
         *         
         *  @note Could be used for GC or debugging purposes
         *  @param func The function to execute when all workers stopped
         *  @throws `invalid_native_context` in task context
         *  @returns nothing
         */
        void FT_API request_stw(const std::function<void()>& func);

        //clean ups the unused memory
        void FT_API clean_up();
        void FT_API local_clean_up();

        bool FT_API preemption_enabled();
        runtime_stats FT_API get_runtime_stats();

        namespace io {
            // Controls who drives event-completion polling on shared backends (shared io_uring, epoll, IOCP):
            // - workers: scheduler workers (where allow_driver_polling == true) take turns polling via
            //   driver_context when idle or every N tasks (0 extra OS threads, lowest wakeup hop).
            // - dedicated_threads: spawns internal OS poller thread(s) dedicated to reaping I/O completions
            //   and pushing ready tasks into worker pools (isolates I/O latency when all scheduler workers
            //   are saturated with long non-yielding CPU tasks or have allow_driver_polling == false).
            enum class polling_mode : uint8_t {
                workers,
                dedicated_threads,
            };

            namespace backend {
                enum class uring_mode : uint8_t {
                    per_worker_with_shared_fallback, // Architecture B on serving workers + Arch A fallback (default)
                    shared_only,                     // Architecture A only (single shared io_uring)
                };

                struct io_uring {
                    uring_mode mode = uring_mode::per_worker_with_shared_fallback;
                    polling_mode polling = polling_mode::workers; // Poller mode for the shared ring
                    uint32_t worker_entries = 512;                // Power of 2 in [32, 32768]
                    uint32_t shared_entries = 1024;               // Power of 2 in [32, 32768]
                    uint32_t fixed_file_slots = 1024;             // 0 disables IORING_REGISTER_FILES; max 32768
                    uint8_t submit_batch_size = 32;               // [1, 64]; 1 disables deferred batching
                    bool adaptive_ring_sizing = true;             // Step down entries on -ENOMEM before failing
                    bool enable_sqpoll = false;                   // Opt-in IORING_SETUP_SQPOLL on shared ring
                    uint32_t sqpoll_idle_ms = 2000;
                    uint32_t park_spin_iters = 64;                // Bounded user-space CQ spin before kernel wait (0 disables)
                };

                // Linux epoll cannot poll regular disk files (epoll_ctl returns EPERM on regular files).
                // Cache-hit RWF_NOWAIT reads/writes run inline, while blocking cache-miss pread/pwrite/fsync
                // either offload to a separate helper pool or execute inline on the calling worker:
                enum class epoll_file_mode : uint8_t {
                    dedicated_pool,   // Offload blocking disk pread/pwrite/fsync to file_pool threads (default)
                    inline_on_worker, // Run pread/pwrite/fsync directly on the calling worker (0 helper threads)
                };

                struct epoll {
                    polling_mode polling = polling_mode::workers;
                    uint16_t poller_threads = 1; // Used only when polling == polling_mode::dedicated_threads (1)
                    epoll_file_mode file_mode = epoll_file_mode::dedicated_pool;
                    uint16_t file_pool_threads = 0;      // Used when file_mode == dedicated_pool; 0 = auto (2..4)
                    uint32_t fast_fd_table_limit = 4096; // Flat vector limit before hash-map fallback (>= 64)
                    uint8_t submit_batch_size = 32;      // [1, 64]
                    uint16_t max_events_per_wait = 64;   // epoll_wait batch size [8, 512]
                };

                struct iocp {
                    polling_mode polling = polling_mode::workers;
                    uint16_t poller_threads = 1;                      // Used when polling == dedicated_threads (1..256)
                    uint32_t concurrency_hint = 0;                    // NT KQUEUE NumberOfConcurrentThreads (0 = logical CPU count)
                    uint16_t dequeue_batch_size = 64;                 // GetQueuedCompletionStatusEx ulCount [1, 256]
                    bool skip_completion_port_on_sync_success = true; // FILE_SKIP_COMPLETION_PORT_ON_SUCCESS on files & sockets
                    uint32_t shutdown_drain_timeout_ms = 2000;
                };

                struct automatic {};
                struct disabled {};

                /* =========================================================================
                 * Future Backends (Planned / Reserved for Upcoming Platform & Kernel Support)
                 * =========================================================================
                 *
                 * // macOS / FreeBSD / OpenBSD / NetBSD event notification (kevent64 + POSIX AIO / file pool)
                 * struct kqueue {
                 *     polling_mode polling = polling_mode::workers;
                 *     uint16_t poller_threads = 1;
                 *     uint16_t file_pool_threads = 0; // 0 = auto, or POSIX AIO where supported
                 *     uint16_t max_events_per_wait = 64;
                 * };
                 *
                 * // Windows 11+ IoRing API (CreateIoRing / SubmitIoRing — batched SQ/CQ rings on Windows,
                 * // supporting registered file handles & pre-mapped buffers, analogous to Linux io_uring)
                 * struct win_ioring {
                 *     bool per_worker_rings = true;
                 *     uint32_t sq_entries = 512;
                 *     uint32_t cq_entries = 1024;
                 *     uint32_t registered_file_slots = 1024;
                 *     uint8_t submit_batch_size = 32;
                 * };
                 *
                 * // Windows Registered I/O (Winsock RIO — RIOSend / RIOReceive / RIODequeueCompletion
                 * // user-space pinned-buffer socket rings with IOCP or busy-spin completion notification)
                 * struct winsock_rio {
                 *     polling_mode polling = polling_mode::workers;
                 *     uint32_t completion_queue_size = 4096;
                 *     uint32_t max_outstanding_rq = 1024;
                 * };
                 *
                 * // Portable POSIX poll() / ppoll() fallback for embedded / niche UNIX targets without epoll/kqueue
                 * struct posix_poll {
                 *     polling_mode polling = polling_mode::workers;
                 *     uint16_t file_pool_threads = 2;
                 * };
                 *
                 * // Linux AF_XDP / user-space zero-copy UMEM packet rings for kernel-bypass networking
                 * struct af_xdp {
                 *     uint32_t umem_frames = 4096;
                 *     uint32_t frame_size = 2048;
                 *     uint32_t fill_ring_entries = 2048;
                 *     uint32_t comp_ring_entries = 2048;
                 *     bool zero_copy = true;
                 * };
                 */
            }

            enum class active_backend : uint8_t {
                automatic = 0,
                io_uring = 1,
                epoll = 2,
                iocp = 3,
                disabled = 4,
            };

            enum class configure_result : uint8_t {
                ok = 0,
                invalid_config = 1,
                invalid_os = 2,
                unsupported_backend = 3,
                already_in_use = 4,
                already_stopped = 5,
                reentrant = 6,
            };

            // Note: configuring an io backend must not be called from inside an I/O completion
            // callback or while the runtime holds an active backend lease (returns reentrant).
            // All overloads are noexcept. Note that on worker pools with allow_driver_polling == false,
            // per-worker io_uring rings are also suppressed in favor of the shared fallback backend.
            FT_API configure_result configure(const backend::io_uring& config) noexcept;
            FT_API configure_result configure(const backend::epoll& config) noexcept;
            FT_API configure_result configure(const backend::iocp& config) noexcept;
            FT_API configure_result configure(const backend::automatic& config) noexcept;
            FT_API configure_result configure(const backend::disabled& config) noexcept;
            FT_API active_backend current_backend() noexcept;

            // Future overloads:
            // FT_API configure_result configure(backend::kqueue&& config);
            // FT_API configure_result configure(backend::win_ioring&& config);
            // FT_API configure_result configure(backend::winsock_rio&& config);
            // FT_API configure_result configure(backend::posix_poll&& config);
            // FT_API configure_result configure(backend::af_xdp&& config);
        }
    }
}

#endif /* FAST_TASK_INCLUDE_TASK_SCHEDULER */
