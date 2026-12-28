// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include "sync_destroy_check.hpp"
#include <fast_task/internal/futex.hpp>
#include <fast_task/interrupt.hpp>
#include <fast_task/task.hpp>
#include <tasks/core/execution/task_access.hpp>
#include <tasks/core/runtime/debug_objects.hpp>

namespace fast_task {
    bool rw_mutex::read_probe(void* state_address, void*) noexcept {
        private_values& values = values_of(state_address);
        uint64_t state = values.state.load(std::memory_order_relaxed);
        if (reader_can_acquire(state))
            return true;
        state = values.state.fetch_or(private_values::HAS_READER_WAITERS, std::memory_order_acq_rel) |
                private_values::HAS_READER_WAITERS;
        return reader_can_acquire(state);
    }

    bool rw_mutex::write_probe(void* state_address, void*) noexcept {
        private_values& values = values_of(state_address);
        uint64_t state = values.state.load(std::memory_order_relaxed);
        if (writer_can_acquire(state))
            return true;
        state = values.state.fetch_or(private_values::HAS_WRITER_WAITERS, std::memory_order_acq_rel) |
                private_values::HAS_WRITER_WAITERS;
        return writer_can_acquire(state);
    }

    size_t rw_mutex::wake_writers(private_values& values, size_t count) {
        return futex::wake_and_requeue_on_address_select(
            &values.state,
            [](void* address, size_t, bool has_remaining) {
                if (has_remaining)
                    return;
                values_of(address).state.fetch_and(~private_values::HAS_WRITER_WAITERS, std::memory_order_release);
            },
            [](void*, futex::node_data node, bool) { return node.data == private_values::WRITER_KEY; },
            count,
            count
        );
    }

    size_t rw_mutex::wake_readers(private_values& values) {
        return futex::wake_and_requeue_on_address_select(
            &values.state,
            [](void* address, size_t, bool has_remaining) {
                if (has_remaining)
                    return;
                values_of(address).state.fetch_and(~private_values::HAS_READER_WAITERS, std::memory_order_release);
            },
            [](void*, futex::node_data node, bool) { return node.data == private_values::READER_KEY; },
            SIZE_MAX,
            SIZE_MAX
        );
    }

    void rw_mutex::reader_left(private_values& values, uint64_t state) noexcept {
        if ((state & private_values::READER_COUNT_MASK) != private_values::READER_ONE)
            return;
        if ((state & private_values::WRITER_LOCKED) != 0)
            return;
        if ((state & private_values::HAS_WRITER_WAITERS) != 0) {
            if (wake_writers(values, 1) == 0 && (values.state.load(std::memory_order_acquire) & private_values::HAS_READER_WAITERS) != 0)
                wake_readers(values);
        } else if ((state & private_values::HAS_READER_WAITERS) != 0) {
            wake_readers(values);
        }
    }

    namespace {
        template <uint64_t Bit, uint8_t Key>
        size_t rw_wake_group(std::atomic<uint64_t>& st, size_t count) noexcept {
            return futex::wake_and_requeue_on_address_select(
                &st,
                [](void* addr, size_t, bool has_remaining) {
                    if (!has_remaining)
                        static_cast<std::atomic<uint64_t>*>(addr)->fetch_and(~Bit, std::memory_order_release);
                },
                [](void*, futex::node_data node, bool) { return node.data == Key; },
                count,
                count
            );
        }

        template <uint64_t WriterWaitBit, uint64_t ReaderWaitBit, uint8_t WriterKey, uint8_t ReaderKey>
        void rw_wake_next(std::atomic<uint64_t>& st, uint64_t state_snapshot) noexcept {
            if ((state_snapshot & WriterWaitBit) != 0) {
                if (rw_wake_group<WriterWaitBit, WriterKey>(st, 1) == 0 &&
                    (st.load(std::memory_order_acquire) & ReaderWaitBit) != 0)
                    rw_wake_group<ReaderWaitBit, ReaderKey>(st, SIZE_MAX);
                return;
            }
            if ((state_snapshot & ReaderWaitBit) != 0)
                rw_wake_group<ReaderWaitBit, ReaderKey>(st, SIZE_MAX);
        }
    }

    void rw_mutex::read_rollback_cb(void* state_address) noexcept {
        private_values& vals = values_of(state_address);
        uint64_t previous = vals.state.fetch_sub(private_values::READER_ONE, std::memory_order_acq_rel);
        reader_left(vals, previous);
    }

    void rw_mutex::write_rollback_cb(void* state_address, size_t task_id) noexcept {
        private_values& vals = values_of(state_address);
        uint64_t s = vals.state.load(std::memory_order_relaxed);
        if ((s & private_values::WRITER_LOCKED) == 0 || vals.writer_owner.load(std::memory_order_relaxed) != task_id)
            return;

        vals.writer_owner.store(0, std::memory_order_relaxed);
        uint64_t expected = s;
        while (!vals.state.compare_exchange_weak(
            expected,
            expected & ~private_values::WRITER_LOCKED,
            std::memory_order_release,
            std::memory_order_relaxed
        )) {
        }

        rw_wake_next<private_values::HAS_WRITER_WAITERS, private_values::HAS_READER_WAITERS, private_values::WRITER_KEY, private_values::READER_KEY>(vals.state, expected);
    }

    rw_mutex::rw_mutex() {
        FT_DEBUG_ONLY(register_object(this));
    }

    rw_mutex::~rw_mutex() {
        FT_DEBUG_ONLY(unregister_object(this));
        sync_detail::check_destroyed_waited(
            values.state,
            (values.state.load(std::memory_order_relaxed) & (private_values::HAS_READER_WAITERS | private_values::HAS_WRITER_WAITERS)) != 0,
            "fast_task::rw_mutex destroyed while waited",
            "Mutex destroyed while waited"
        );
        sync_detail::check_destroyed_locked(
            (values.state.load(std::memory_order_relaxed) & private_values::OWNERSHIP_MASK) != 0,
            "fast_task::rw_mutex destroyed while locked",
            "Mutex destroyed while locked"
        );
    }

    void rw_mutex::read_lock() {
        interrupt_unsafe_region region;

        while (true) {
            uint64_t previous = values.state.fetch_add(private_values::READER_ONE, std::memory_order_acq_rel);
            if ((previous & (private_values::WRITER_LOCKED | private_values::HAS_WRITER_WAITERS)) == 0)
                return;

            reader_left(values, values.state.fetch_sub(private_values::READER_ONE, std::memory_order_acq_rel));

            futex::wait_on_address(
                &values.state,
                &rw_mutex::read_probe,
                nullptr,
                {private_values::READER_KEY}
            );
        }
    }

    bool rw_mutex::try_read_lock() {
        interrupt_unsafe_region region;
        uint64_t previous = values.state.fetch_add(private_values::READER_ONE, std::memory_order_acq_rel);
        if ((previous & (private_values::WRITER_LOCKED | private_values::HAS_WRITER_WAITERS)) == 0)
            return true;

        reader_left(values, values.state.fetch_sub(private_values::READER_ONE, std::memory_order_acq_rel));
        return false;
    }

    bool rw_mutex::try_read_lock_until(fast_task::time_point time_point) {
        interrupt_unsafe_region region;

        while (true) {
            uint64_t previous = values.state.fetch_add(private_values::READER_ONE, std::memory_order_acq_rel);
            if ((previous & (private_values::WRITER_LOCKED | private_values::HAS_WRITER_WAITERS)) == 0)
                return true;

            reader_left(values, values.state.fetch_sub(private_values::READER_ONE, std::memory_order_acq_rel));

            if (!futex::wait_on_address_until(
                    &values.state,
                    &rw_mutex::read_probe,
                    time_point,
                    nullptr,
                    {private_values::READER_KEY}
                ))
                return false;
        }
    }

    void rw_mutex::read_unlock() {
        interrupt_unsafe_region region;
        uint64_t previous = values.state.fetch_sub(private_values::READER_ONE, std::memory_order_acq_rel);
        if ((previous & private_values::READER_COUNT_MASK) == 0) {
            values.state.fetch_add(private_values::READER_ONE, std::memory_order_relaxed);
            throw std::logic_error("Tried unlock non owned mutex");
        }
        reader_left(values, previous);
    }

    bool rw_mutex::is_read_locked() {
        return (values.state.load(std::memory_order_relaxed) & private_values::READER_COUNT_MASK) != 0;
    }

    void rw_mutex::lifecycle_read_lock(task&& lock_task) {
        sync_detail::validate_lifecycle_task(lock_task, "rw_mutex::lifecycle_read_lock requires the on_start callback to be set");
        task::run([lock_task, this]() {
            fast_task::read_lock guard(*this);
            task::await_task(lock_task, true);
        });
    }

    void rw_mutex::write_lock() {
        interrupt_unsafe_region region;
        size_t self = this_task::get_id();

        uint64_t state = 0;
        while (true) {
            if (writer_can_acquire(state)) {
                if (values.state.compare_exchange_weak(
                        state,
                        state | private_values::WRITER_LOCKED,
                        std::memory_order_acquire,
                        std::memory_order_relaxed
                    )) {
                    values.writer_owner.store(self, std::memory_order_relaxed);
                    return;
                }
                continue;
            }

            futex::wait_on_address(
                &values.state,
                &rw_mutex::write_probe,
                nullptr,
                {private_values::WRITER_KEY}
            );
            state = 0;
        }
    }

    bool rw_mutex::try_write_lock() {
        interrupt_unsafe_region region;
        size_t self = this_task::get_id();
        uint64_t state = 0;
        while (writer_can_acquire(state)) {
            if (values.state.compare_exchange_weak(
                    state,
                    state | private_values::WRITER_LOCKED,
                    std::memory_order_acquire,
                    std::memory_order_relaxed
                )) {
                values.writer_owner.store(self, std::memory_order_relaxed);
                return true;
            }
        }
        return false;
    }

    bool rw_mutex::try_write_lock_until(fast_task::time_point time_point) {
        interrupt_unsafe_region region;
        size_t self = this_task::get_id();
        uint64_t state = 0;

        while (true) {
            if (writer_can_acquire(state)) {
                if (values.state.compare_exchange_weak(
                        state,
                        state | private_values::WRITER_LOCKED,
                        std::memory_order_acquire,
                        std::memory_order_relaxed
                    )) {
                    values.writer_owner.store(self, std::memory_order_relaxed);
                    return true;
                }
                continue;
            }

            if (!futex::wait_on_address_until(
                    &values.state,
                    &rw_mutex::write_probe,
                    time_point,
                    nullptr,
                    {private_values::WRITER_KEY}
                )) {
                cleanup_timed_out_write_waiter();
                return false;
            }
            state = 0;
        }
    }

    void rw_mutex::write_unlock() {
        interrupt_unsafe_region region;
        size_t self = this_task::get_id();
        uint64_t state = values.state.load(std::memory_order_relaxed);
        if ((state & private_values::WRITER_LOCKED) == 0 || values.writer_owner.load(std::memory_order_relaxed) != self)
            throw std::logic_error("Tried unlock non owned mutex");

        values.writer_owner.store(0, std::memory_order_relaxed);

        uint64_t expected = state;
        while (!values.state.compare_exchange_weak(
            expected,
            expected & ~private_values::WRITER_LOCKED,
            std::memory_order_release,
            std::memory_order_relaxed
        )) {
        }

        rw_wake_next<private_values::HAS_WRITER_WAITERS, private_values::HAS_READER_WAITERS, private_values::WRITER_KEY, private_values::READER_KEY>(values.state, expected);
    }

    void rw_mutex::cleanup_timed_out_write_waiter() noexcept {
        uint64_t s = values.state.load(std::memory_order_acquire);
        if ((s & private_values::OWNERSHIP_MASK) == 0)
            rw_wake_next<private_values::HAS_WRITER_WAITERS, private_values::HAS_READER_WAITERS, private_values::WRITER_KEY, private_values::READER_KEY>(values.state, s);
    }

    bool rw_mutex::is_write_locked() {
        return (values.state.load(std::memory_order_relaxed) & private_values::WRITER_LOCKED) != 0;
    }

    void rw_mutex::lifecycle_write_lock(task&& lock_task) {
        sync_detail::validate_lifecycle_task(lock_task, "rw_mutex::lifecycle_write_lock requires the on_start callback to be set");
        task::run([lock_task, this]() {
            fast_task::write_lock guard(*this);
            task::await_task(lock_task, true);
        });
    }

    bool rw_mutex::is_own() {
        uint64_t state = values.state.load(std::memory_order_relaxed);
        if ((state & private_values::READER_COUNT_MASK) != 0)
            return true;
        if ((state & private_values::WRITER_LOCKED) == 0)
            return false;
        return values.writer_owner.load(std::memory_order_relaxed) == this_task::get_id();
    }

    namespace {
        bool rw_try_read_fast(std::atomic<uint64_t>& st, uint64_t reader_one, uint64_t blocked_mask) noexcept {
            uint64_t current = st.load(std::memory_order_relaxed);
            while ((current & blocked_mask) == 0) {
                if (st.compare_exchange_weak(current, current + reader_one, std::memory_order_acquire, std::memory_order_relaxed))
                    return true;
            }
            return false;
        }

        bool rw_read_lock_cb(void* address, const task&, futex::node_data) noexcept {
            auto& vals = *reinterpret_cast<std::atomic<uint64_t>*>(address);
            return rw_try_read_fast(vals, 1, (uint64_t(1) << 63) | (uint64_t(1) << 62));
        }
    }

    bool rw_mutex::enter_read_wait(const task& task_obj, enter_state& state) {
        interrupt_unsafe_region region;
        if (rw_try_read_fast(values.state, private_values::READER_ONE, private_values::WRITER_LOCKED | private_values::HAS_WRITER_WAITERS))
            return true;
        return futex::enter_wait_on_address_lock(
            task_obj, &values.state, &rw_mutex::read_probe, &rw_read_lock_cb,
            state, nullptr, {private_values::READER_KEY},
            [](void* addr, size_t, futex::node_data) noexcept { rw_mutex::read_rollback_cb(addr); }
        );
    }

    bool rw_mutex::enter_read_wait_until(const task& task_obj, enter_state& state, fast_task::time_point time_point) {
        interrupt_unsafe_region region;
        get_data(task_obj).set_time_end(false);
        if (rw_try_read_fast(values.state, private_values::READER_ONE, private_values::WRITER_LOCKED | private_values::HAS_WRITER_WAITERS))
            return true;
        return futex::enter_wait_on_address_lock_until(
            task_obj, &values.state, &rw_mutex::read_probe, &rw_read_lock_cb,
            state, time_point, nullptr, {private_values::READER_KEY},
            [](void* addr, size_t, futex::node_data) noexcept { rw_mutex::read_rollback_cb(addr); }
        );
    }

    bool rw_mutex::enter_write_wait(const task& task_obj, enter_state& state) {
        interrupt_unsafe_region region;
        auto lock_cb = [](void* address, const task& t, futex::node_data) -> bool {
            private_values& vals = values_of(address);
            uint64_t current = vals.state.load(std::memory_order_relaxed);
            while (writer_can_acquire(current)) {
                if (vals.state.compare_exchange_weak(current, current | private_values::WRITER_LOCKED, std::memory_order_acquire, std::memory_order_relaxed)) {
                    vals.writer_owner.store(t.get_id(), std::memory_order_relaxed);
                    return true;
                }
            }
            return false;
        };
        if (lock_cb(&values.state, task_obj, {0}))
            return true;
        return futex::enter_wait_on_address_lock(
            task_obj, &values.state, &rw_mutex::write_probe, lock_cb,
            state, nullptr, {private_values::WRITER_KEY},
            [](void* addr, size_t tid, futex::node_data) noexcept { rw_mutex::write_rollback_cb(addr, tid); }
        );
    }

    bool rw_mutex::enter_write_wait_until(const task& task_obj, enter_state& state, fast_task::time_point time_point) {
        interrupt_unsafe_region region;
        get_data(task_obj).set_time_end(false);
        auto lock_cb = [](void* address, const task& t, futex::node_data) -> bool {
            private_values& vals = values_of(address);
            uint64_t current = vals.state.load(std::memory_order_relaxed);
            while (writer_can_acquire(current)) {
                if (vals.state.compare_exchange_weak(current, current | private_values::WRITER_LOCKED, std::memory_order_acquire, std::memory_order_relaxed)) {
                    vals.writer_owner.store(t.get_id(), std::memory_order_relaxed);
                    return true;
                }
            }
            return false;
        };
        if (lock_cb(&values.state, task_obj, {0}))
            return true;
        return futex::enter_wait_on_address_lock_until(
            task_obj, &values.state, &rw_mutex::write_probe, lock_cb,
            state, time_point, nullptr, {private_values::WRITER_KEY},
            [](void* addr, size_t tid, futex::node_data) noexcept { rw_mutex::write_rollback_cb(addr, tid); }
        );
    }

    namespace {
        constexpr uint64_t RW_READER_ONE = 1;
        constexpr uint64_t RW_HAS_READER_WAITERS = uint64_t(1) << 61;
        constexpr uint64_t RW_HAS_WRITER_WAITERS = uint64_t(1) << 62;
        constexpr uint64_t RW_WRITER_LOCKED = uint64_t(1) << 63;
        constexpr uint64_t RW_READER_COUNT_MASK = RW_HAS_READER_WAITERS - 1;
        constexpr uint64_t RW_OWNERSHIP_MASK = RW_WRITER_LOCKED | RW_READER_COUNT_MASK;
        constexpr uint8_t RW_READER_KEY = 1;
        constexpr uint8_t RW_WRITER_KEY = 0;

        bool slim_rw_read_probe(void* addr, void*) noexcept {
            auto& st = *static_cast<std::atomic<uint64_t>*>(addr);
            uint64_t s = st.load(std::memory_order_relaxed);
            if ((s & (RW_WRITER_LOCKED | RW_HAS_WRITER_WAITERS)) == 0)
                return true;
            s = st.fetch_or(RW_HAS_READER_WAITERS, std::memory_order_acq_rel) | RW_HAS_READER_WAITERS;
            return (s & (RW_WRITER_LOCKED | RW_HAS_WRITER_WAITERS)) == 0;
        }

        bool slim_rw_write_probe(void* addr, void*) noexcept {
            auto& st = *static_cast<std::atomic<uint64_t>*>(addr);
            uint64_t s = st.load(std::memory_order_relaxed);
            if ((s & RW_OWNERSHIP_MASK) == 0)
                return true;
            s = st.fetch_or(RW_HAS_WRITER_WAITERS, std::memory_order_acq_rel) | RW_HAS_WRITER_WAITERS;
            return (s & RW_OWNERSHIP_MASK) == 0;
        }

        void slim_writer_wake(std::atomic<uint64_t>& st, uint64_t state_snapshot) noexcept {
            rw_wake_next<RW_HAS_WRITER_WAITERS, RW_HAS_READER_WAITERS, RW_WRITER_KEY, RW_READER_KEY>(st, state_snapshot);
        }

        void slim_reader_left(std::atomic<uint64_t>& st, uint64_t prev) noexcept {
            if ((prev & RW_READER_COUNT_MASK) != RW_READER_ONE)
                return;
            if ((prev & RW_WRITER_LOCKED) != 0)
                return;
            slim_writer_wake(st, prev);
        }

        bool slim_rw_read_lock_cb(void* addr, const task&, futex::node_data) noexcept {
            auto& st = *static_cast<std::atomic<uint64_t>*>(addr);
            uint64_t current = st.load(std::memory_order_relaxed);
            while ((current & (RW_WRITER_LOCKED | RW_HAS_WRITER_WAITERS)) == 0) {
                if (st.compare_exchange_weak(current, current + RW_READER_ONE, std::memory_order_acquire, std::memory_order_relaxed))
                    return true;
            }
            return false;
        }

        bool slim_rw_write_lock_cb(void* addr, const task&, futex::node_data) noexcept {
            auto& st = *static_cast<std::atomic<uint64_t>*>(addr);
            uint64_t current = st.load(std::memory_order_relaxed);
            while ((current & RW_OWNERSHIP_MASK) == 0) {
                if (st.compare_exchange_weak(current, current | RW_WRITER_LOCKED, std::memory_order_acquire, std::memory_order_relaxed))
                    return true;
            }
            return false;
        }

        void slim_rw_read_rollback_cb(void* addr, size_t, futex::node_data) noexcept {
            auto& st = *static_cast<std::atomic<uint64_t>*>(addr);
            slim_reader_left(st, st.fetch_sub(RW_READER_ONE, std::memory_order_acq_rel));
        }

        void slim_rw_write_rollback_cb(void* addr, size_t, futex::node_data) noexcept {
            auto& st = *static_cast<std::atomic<uint64_t>*>(addr);
            const uint64_t prev = st.fetch_and(~RW_WRITER_LOCKED, std::memory_order_acq_rel);
            if ((prev & RW_WRITER_LOCKED) != 0)
                slim_writer_wake(st, prev);
        }
    } // namespace

    slim_rw_mutex::~slim_rw_mutex() {
        sync_detail::check_destroyed_waited(
            state,
            (state.load(std::memory_order_relaxed) & (HAS_READER_WAITERS | HAS_WRITER_WAITERS)) != 0,
            "fast_task::slim_rw_mutex destroyed while waited",
            "slim_rw_mutex destroyed while waited"
        );
        sync_detail::check_destroyed_locked(
            (state.load(std::memory_order_relaxed) & OWNERSHIP_MASK) != 0,
            "fast_task::slim_rw_mutex destroyed while locked",
            "slim_rw_mutex destroyed while locked"
        );
    }

    void slim_rw_mutex::cleanup_timed_out_write_waiter() noexcept {
        const uint64_t s = state.load(std::memory_order_acquire);
        if ((s & OWNERSHIP_MASK) == 0)
            slim_writer_wake(state, s);
    }

    void slim_rw_mutex::read_lock() {
        while (true) {
            const uint64_t prev = state.fetch_add(READER_ONE, std::memory_order_acquire);
            if ((prev & (WRITER_LOCKED | HAS_WRITER_WAITERS)) == 0)
                return;
            slim_reader_left(state, state.fetch_sub(READER_ONE, std::memory_order_acq_rel));
            futex::wait_on_address(&state, &slim_rw_read_probe, nullptr, {RW_READER_KEY});
        }
    }

    bool slim_rw_mutex::try_read_lock() noexcept {
        const uint64_t prev = state.fetch_add(READER_ONE, std::memory_order_acquire);
        if ((prev & (WRITER_LOCKED | HAS_WRITER_WAITERS)) == 0)
            return true;
        slim_reader_left(state, state.fetch_sub(READER_ONE, std::memory_order_acq_rel));
        return false;
    }

    bool slim_rw_mutex::try_read_lock_until(fast_task::time_point time_point) {
        while (true) {
            const uint64_t prev = state.fetch_add(READER_ONE, std::memory_order_acquire);
            if ((prev & (WRITER_LOCKED | HAS_WRITER_WAITERS)) == 0)
                return true;
            slim_reader_left(state, state.fetch_sub(READER_ONE, std::memory_order_acq_rel));
            if (!futex::wait_on_address_until(&state, &slim_rw_read_probe, time_point, nullptr, {RW_READER_KEY}))
                return false;
        }
    }

    void slim_rw_mutex::read_unlock() noexcept {
        slim_reader_left(state, state.fetch_sub(READER_ONE, std::memory_order_acq_rel));
    }

    bool slim_rw_mutex::is_read_locked() const noexcept {
        return (state.load(std::memory_order_relaxed) & READER_COUNT_MASK) != 0;
    }

    void slim_rw_mutex::write_lock() {
        uint64_t cur = 0;
        while (true) {
            if ((cur & OWNERSHIP_MASK) == 0) {
                if (state.compare_exchange_weak(cur, cur | WRITER_LOCKED, std::memory_order_acquire, std::memory_order_relaxed))
                    return;
                continue;
            }
            futex::wait_on_address(&state, &slim_rw_write_probe, nullptr, {RW_WRITER_KEY});
            cur = 0;
        }
    }

    bool slim_rw_mutex::try_write_lock() noexcept {
        uint64_t cur = 0;
        while ((cur & OWNERSHIP_MASK) == 0) {
            if (state.compare_exchange_weak(cur, cur | WRITER_LOCKED, std::memory_order_acquire, std::memory_order_relaxed))
                return true;
        }
        return false;
    }

    bool slim_rw_mutex::try_write_lock_until(fast_task::time_point time_point) {
        uint64_t cur = 0;
        while (true) {
            if ((cur & OWNERSHIP_MASK) == 0) {
                if (state.compare_exchange_weak(cur, cur | WRITER_LOCKED, std::memory_order_acquire, std::memory_order_relaxed))
                    return true;
                continue;
            }
            if (!futex::wait_on_address_until(&state, &slim_rw_write_probe, time_point, nullptr, {RW_WRITER_KEY})) {
                cleanup_timed_out_write_waiter();
                return false;
            }
            cur = 0;
        }
    }

    void slim_rw_mutex::write_unlock() noexcept {
        const uint64_t prev = state.fetch_and(~WRITER_LOCKED, std::memory_order_acq_rel);
        if ((prev & (HAS_WRITER_WAITERS | HAS_READER_WAITERS)) != 0)
            slim_writer_wake(state, prev);
    }

    bool slim_rw_mutex::is_write_locked() const noexcept {
        return (state.load(std::memory_order_relaxed) & WRITER_LOCKED) != 0;
    }

    bool slim_rw_mutex::enter_read_wait(const task& task_obj, enter_state& st) {
        uint64_t cur = state.load(std::memory_order_relaxed);
        while ((cur & (WRITER_LOCKED | HAS_WRITER_WAITERS)) == 0) {
            if (state.compare_exchange_weak(cur, cur + READER_ONE, std::memory_order_acquire, std::memory_order_relaxed))
                return true;
        }
        return futex::enter_wait_on_address_lock(
            task_obj,
            &state,
            &slim_rw_read_probe,
            &slim_rw_read_lock_cb,
            st,
            nullptr,
            {RW_READER_KEY},
            &slim_rw_read_rollback_cb
        );
    }

    bool slim_rw_mutex::enter_read_wait_until(const task& task_obj, enter_state& st, fast_task::time_point time_point) {
        get_data(task_obj).set_time_end(false);
        uint64_t cur = state.load(std::memory_order_relaxed);
        while ((cur & (WRITER_LOCKED | HAS_WRITER_WAITERS)) == 0) {
            if (state.compare_exchange_weak(cur, cur + READER_ONE, std::memory_order_acquire, std::memory_order_relaxed))
                return true;
        }
        return futex::enter_wait_on_address_lock_until(
            task_obj,
            &state,
            &slim_rw_read_probe,
            &slim_rw_read_lock_cb,
            st,
            time_point,
            nullptr,
            {RW_READER_KEY},
            &slim_rw_read_rollback_cb
        );
    }

    bool slim_rw_mutex::enter_write_wait(const task& task_obj, enter_state& st) {
        uint64_t cur = 0;
        while ((cur & OWNERSHIP_MASK) == 0) {
            if (state.compare_exchange_weak(cur, cur | WRITER_LOCKED, std::memory_order_acquire, std::memory_order_relaxed))
                return true;
        }
        return futex::enter_wait_on_address_lock(
            task_obj,
            &state,
            &slim_rw_write_probe,
            &slim_rw_write_lock_cb,
            st,
            nullptr,
            {RW_WRITER_KEY},
            &slim_rw_write_rollback_cb
        );
    }

    bool slim_rw_mutex::enter_write_wait_until(const task& task_obj, enter_state& st, fast_task::time_point time_point) {
        get_data(task_obj).set_time_end(false);
        uint64_t cur = 0;
        while ((cur & OWNERSHIP_MASK) == 0) {
            if (state.compare_exchange_weak(cur, cur | WRITER_LOCKED, std::memory_order_acquire, std::memory_order_relaxed))
                return true;
        }
        return futex::enter_wait_on_address_lock_until(
            task_obj,
            &state,
            &slim_rw_write_probe,
            &slim_rw_write_lock_cb,
            st,
            time_point,
            nullptr,
            {RW_WRITER_KEY},
            &slim_rw_write_rollback_cb
        );
    }
}
