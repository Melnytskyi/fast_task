#ifndef FAST_TASK_CORE_TASK_OBJECT
#define FAST_TASK_CORE_TASK_OBJECT
#include <fast_task/shared.hpp>
#include <fast_task/task/task.hpp>
#include <atomic>

namespace fast_task {
    class to_start_override {
    public:
        virtual bool callback(task_object*) = 0;
        virtual void on_destruct(to_start_override*) = 0; //called when task is destructed and requires to_start_override to be freed
        virtual void mark_started() noexcept {}
        virtual bool is_coro_retry() const noexcept { return false; }
        virtual to_start_override* next_override() const noexcept { return nullptr; }
        virtual void set_next_override(to_start_override*) noexcept {}

        virtual ~to_start_override() = default;
    };

    // `task_object::priority` is packed in byte 52 right before `reserved_pad` and
    // `arena_offset_pages`; a wider enum would shift `arena_offset_pages`
    // and break the 128-byte Layout A contract.
    static_assert(sizeof(task_priority) == 1, "task_priority must stay one byte wide: task_object::priority relies on it");

    struct alignas(64) FT_API_LOCAL task_object {
        struct FT_API_LOCAL fiber_stack_header;
        enum class status_e : uint8_t {
            released, //internal, used for allocation
            created,
            scheduled,
            running,
            suspended,
            ended,
            cancelling, //internal, cancelling unstarted scheduled task before ending
        };

        struct state_f {
            enum f : uint16_t {
                is_restartable = 0x1,
                is_on_scheduler = 0x2,
                time_end = 0x4,
                awaked = 0x8,
                is_destructed = 0x10,

                is_sbo = 0x20,
                is_aborted = 0x40,
                cancellation_requested = 0x80,
                invalid_switch_caught = 0x100,
                completed = 0x200,
                has_started = 0x400,
                resume_requested = 0x800,
                exec_accounted = 0x1000,
            };
        };

        static constexpr uint32_t unassigned_pool_slot = UINT32_MAX;
        static constexpr uint32_t pool_index_mask = 0xFFu;
        static constexpr uint32_t pool_gen_shift = 8u;
        static constexpr uint32_t pool_gen_mask = 0x000FFFFFu;

        static constexpr uint8_t slot_index(uint32_t slot_state) noexcept {
            return static_cast<uint8_t>(slot_state & pool_index_mask);
        }

        static constexpr uint32_t slot_gen(uint32_t slot_state) noexcept {
            return (slot_state >> pool_gen_shift) & pool_gen_mask;
        }

        static constexpr uint32_t make_pool_slot(uint8_t index, uint32_t gen) noexcept {
            return (static_cast<uint32_t>(gen & pool_gen_mask) << pool_gen_shift) | static_cast<uint32_t>(index);
        }

        // control (64 bits):
        // [0..12]  state_f:13
        // [13..15] status:3
        // [16]     waiter_hint:1
        // [17]     pool_migrating:1
        // [18..33] awake_check:16
        // [34]     pool_assigned:1
        // [35..42] pool_index:8
        // [43..62] pool_gen:20
        // [63]     has_active_timer:1 (gates active_timer_node loads for schedule_until)
        //
        // Memory-ordering contract (C-11):
        // - CAS transitions that claim a scheduling slot or update pool_assigned/index/gen
        //   must serialize with ctrl_pool_migrating_bit (spin/backoff while migrating) using
        //   acq_rel so pool slot + exec_accounted stay consistent across routers and execute_task.
        // - awake_check increments are release on wake and acquire/acq_rel on arm/sleep so a
        //   concurrent wake never slips past timer/futex parking.
        // - waiter_hint transitions are updated under acq_rel with a seq_cst fence before park.
        static constexpr uint64_t ctrl_state_mask = 0x0000000000001FFFull;
        static constexpr unsigned ctrl_status_shift = 13u;
        static constexpr uint64_t ctrl_status_mask = 0x7ull << ctrl_status_shift;
        static constexpr uint64_t ctrl_waiter_hint_bit = 1ull << 16;
        static constexpr uint64_t ctrl_pool_migrating_bit = 1ull << 17;
        static constexpr unsigned ctrl_awake_check_shift = 18u;
        static constexpr uint64_t ctrl_awake_check_mask = 0xFFFFull << ctrl_awake_check_shift;
        static constexpr uint64_t ctrl_pool_assigned_bit = 1ull << 34;
        static constexpr unsigned ctrl_pool_index_shift = 35u;
        static constexpr uint64_t ctrl_pool_index_mask = 0xFFull << ctrl_pool_index_shift;
        static constexpr unsigned ctrl_pool_gen_shift = 43u;
        static constexpr uint64_t ctrl_pool_gen_mask = 0xFFFFFull << ctrl_pool_gen_shift;
        static constexpr uint64_t ctrl_pool_fields_mask = ctrl_pool_assigned_bit | ctrl_pool_index_mask | ctrl_pool_gen_mask;
        static constexpr uint64_t ctrl_has_active_timer_bit = 1ull << 63;

        static constexpr status_e extract_status(uint64_t c) noexcept {
            return static_cast<status_e>((c & ctrl_status_mask) >> ctrl_status_shift);
        }

        static constexpr uint64_t with_status(uint64_t c, status_e s) noexcept {
            return (c & ~ctrl_status_mask) | (static_cast<uint64_t>(s) << ctrl_status_shift);
        }

        static constexpr uint16_t extract_awake_check(uint64_t c) noexcept {
            return static_cast<uint16_t>((c & ctrl_awake_check_mask) >> ctrl_awake_check_shift);
        }

        static constexpr uint64_t with_awake_check(uint64_t c, uint16_t ac) noexcept {
            return (c & ~ctrl_awake_check_mask) | (static_cast<uint64_t>(ac) << ctrl_awake_check_shift);
        }

        static constexpr uint8_t extract_pool_index(uint64_t c) noexcept {
            return (c & ctrl_pool_assigned_bit)
                       ? static_cast<uint8_t>((c & ctrl_pool_index_mask) >> ctrl_pool_index_shift)
                       : uint8_t{255};
        }

        static constexpr uint32_t extract_pool_slot(uint64_t c) noexcept {
            return (c & ctrl_pool_assigned_bit)
                       ? make_pool_slot(
                             static_cast<uint8_t>((c & ctrl_pool_index_mask) >> ctrl_pool_index_shift),
                             static_cast<uint32_t>((c & ctrl_pool_gen_mask) >> ctrl_pool_gen_shift)
                         )
                       : unassigned_pool_slot;
        }

        static constexpr uint64_t with_pool_slot(uint64_t c, uint32_t slot_state) noexcept {
            if (slot_state == unassigned_pool_slot)
                return c & ~ctrl_pool_fields_mask;
            return (c & ~ctrl_pool_fields_mask) |
                   ctrl_pool_assigned_bit |
                   (static_cast<uint64_t>(slot_index(slot_state)) << ctrl_pool_index_shift) |
                   (static_cast<uint64_t>(slot_gen(slot_state)) << ctrl_pool_gen_shift);
        }

        enum class execution_mode : uint8_t { //uses state_f
            stackfull = 0x0,
            stackless_callback = 0x02,
            as_coroutine = 0x03,
        };

        // Cache line 0 (bytes 0..63):
        std::atomic<fiber_stack_header*> fiber_hdr;         //  0..7   (8B) [also re-used in allocator as free_node::next]
        std::atomic<uint64_t> control;                      //  8..15  (8B)
        std::atomic<void*> tls_slot;                        // 16..23  (8B) [task_local_key<T> root: scoped chain / lazy slab table]
        std::atomic<void*> active_timer_node;               // 24..31  (8B) [ONLY used by scheduler::schedule_until]
        const task_vtable* vtable;                          // 32..39  (8B)
        std::atomic<to_start_override*> on_start_override;  // 40..47  (8B)
        std::atomic<uint32_t> link_counter;                 // 48..51  (4B)
        task_priority priority;                             // 52      (1B)
        execution_mode exec_mode;                           // 53      (1B) [immutable]
        uint16_t arena_offset_pages;                        // 54..55  (2B) [also used for allocator, do not modify!]
        std::atomic<uint32_t> context_switch_count;         // 56..59  (4B)
        std::atomic<uint32_t> interrupt_count;              // 60..63  (4B)

        // Cache line 1 (bytes 64..127):
        alignas(std::max_align_t) std::byte sbo_buffer[64]; // 64..127 (64B)

        bool get_time_end() const noexcept;
        void set_time_end(bool state) noexcept;
        bool get_awaked() const noexcept;
        void set_awaked(bool state) noexcept;
        void reset_wait_flags() noexcept;
        void mark_wait_ready() noexcept;
        void mark_wait_timed_out() noexcept;
        bool get_pool_assigned() const noexcept;
        uint32_t get_pool_slot() const noexcept;
        uint8_t get_pool_index() const noexcept;
        bool get_is_restartable() const noexcept;
        void set_is_restartable(bool state) noexcept;
        bool get_is_on_scheduler() const noexcept;
        bool get_is_sbo() const noexcept;
        bool get_is_aborted() const noexcept;
        bool get_cancellation_requested() const noexcept;
        void set_cancellation_requested(bool state) noexcept;
        bool get_invalid_switch_caught() const noexcept;
        void set_invalid_switch_caught(bool state) noexcept;
        bool get_completed() const noexcept;
        bool get_exec_accounted() const noexcept;
        execution_mode get_execution_mode() const noexcept;

        uint16_t get_awake_check() const noexcept;
        uint16_t increment_awake_check() noexcept;

        task_priority get_priority() const noexcept;
        void set_priority(task_priority p) noexcept;

        status_e get_status() const noexcept;

        bool is_scheduled() const noexcept; // status != created
        bool is_created() const noexcept;   // status == created
        bool is_running() const noexcept;   // status == running
        bool is_ended() const noexcept;     // status == ended
        bool is_released() const noexcept;  // status == released

        void* user_data() const noexcept;
        void end_of_life_notify();
        void spin_wait_migrating(uint64_t& cur) const noexcept;
        bool try_claim_schedule(bool& out_was_created, uint64_t* out_prev_ctrl = nullptr) noexcept;
        bool claim_completion_for_end(uint32_t* out_pool_slot = nullptr) noexcept;
        bool publish_ended_status(bool clear_resume_requested = false, bool clear_restartable = false) noexcept;
        void wake_ended_waiters() noexcept;
        void publish_ended_and_notify(bool clear_resume_requested = false, bool clear_restartable = false) noexcept;
        bool mark_completed_on_ended(uint32_t* out_pool_slot = nullptr) noexcept;
        bool transition_running_to_suspended(
            execution_mode mode,
            bool yield_request,
            bool& out_end_of_life,
            bool& out_should_decrement,
            uint32_t& out_acc_pool_slot,
            bool& out_yield_transfer,
            bool& out_invalid_transfer
        ) noexcept;

        void wait();
        void wait_until(fast_task::time_point);

        bool enter_wait(const task&, enter_state& state);
        bool enter_wait_until(const task&, enter_state& state, enter_state& timer_state, fast_task::time_point);

        static task_object* alloc();
        static task_object* alloc_init(const task_vtable* vtable, uint64_t ctrl);
        static task_object* use(task_object*) noexcept;
        static void free(task_object* obj);

        size_t get_id() const noexcept;
    };

    void destroy_task_local_storage(task_object& obj) noexcept;
}

#endif /* FAST_TASK_CORE_TASK_OBJECT */
