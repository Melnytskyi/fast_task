// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <algorithm>
#include <vector>

#include <fast_task/futex.hpp>
#include <fast_task/interrupt.hpp>
#include <fast_task/task.hpp>
#include <tasks/core/execution/task_access.hpp>
#include <tasks/core/notify/driver.hpp>
#include <tasks/core/pool/router.hpp>
#include <tasks/core/runtime/debug_objects.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/core/task_object.hpp>
#include <tasks/util/hashed_timing_wheel.hpp>

namespace fast_task {
    namespace {
        constexpr uint64_t DT_WAITER_BIT = 1ull;
        constexpr uint64_t DT_SEQ_INC = 2ull;

        void dt_release_waiter_bit(void* addr, size_t, bool has_remaining, void*) noexcept {
            auto& st = *reinterpret_cast<std::atomic<uint64_t>*>(addr);
            if (has_remaining)
                st.fetch_or(DT_WAITER_BIT, std::memory_order_release);
            else
                st.fetch_and(~DT_WAITER_BIT, std::memory_order_release);
        }

        futex::check_result dt_check_seq(void* addr, void* user_data) noexcept {
            auto& st = *reinterpret_cast<std::atomic<uint64_t>*>(addr);
            const uint64_t expected_seq = *reinterpret_cast<const uint64_t*>(user_data);
            uint64_t cur = st.load(std::memory_order_acquire);
            for (;;) {
                if ((cur >> 1) != expected_seq)
                    return futex::check_result::ready;
                if (st.compare_exchange_weak(cur, cur | DT_WAITER_BIT, std::memory_order_seq_cst, std::memory_order_acquire))
                    return futex::check_result::park;
            }
        }

        bool try_mark_task_awaked(task_object& td, uint16_t expected_ac, bool has_expected_ac) noexcept {
            uint64_t cur = td.control.load(std::memory_order_acquire);
            for (;;) {
                if (td.is_ended() ||
                    (cur & static_cast<uint64_t>(task_object::state_f::time_end | task_object::state_f::awaked)) != 0)
                    return false;
                if (has_expected_ac && task_object::extract_awake_check(cur) != expected_ac)
                    return false;
                const uint64_t next = cur | static_cast<uint64_t>(task_object::state_f::awaked);
                if (td.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire))
                    return true;
            }
        }
    }

    struct deadline_timer::handle {
        enum class entry_kind : uint8_t {
            task_start,
            callback,
            sleep_waiter,
        };

        struct waiter_entry {
            waiter_entry* prev = nullptr;
            waiter_entry* next = nullptr;
            entry_kind kind = entry_kind::task_start;
            bool linked = false;
        };

        struct task_entry final : waiter_entry {
            task target;
            explicit task_entry(task t) noexcept : target(std::move(t)) {
                kind = entry_kind::task_start;
            }
        };

        struct cb_entry final : waiter_entry {
            std::function<void(status)> cb;
            explicit cb_entry(std::function<void(status)>&& f) noexcept : cb(std::move(f)) {
                kind = entry_kind::callback;
            }
        };

        struct sleep_entry final : waiter_entry {
            handle* owner = nullptr;
            task waiter;
            uint16_t awake_check = 0;

            sleep_entry() noexcept {
                kind = entry_kind::sleep_waiter;
            }

            ~sleep_entry() noexcept {
                if (!owner)
                    return;
                {
                    fast_task::lock_guard<native::spin_lock> lock(owner->no_race);
                    if (linked)
                        owner->unlink_locked(this);
                }
                owner->release();
                owner = nullptr;
            }
        };

        static_assert(sizeof(sleep_entry) <= sizeof(enter_state::data),
                      "deadline_timer sleep_entry must fit in enter_state::data");

        struct wheel_ticket {
            timer_node node{};
            handle* owner = nullptr;
            uint64_t epoch = 0;
        };

        std::atomic_size_t usage_count{1};
        native::spin_lock no_race;
        std::atomic<uint64_t> wait_seq{0};
        std::atomic_size_t waiting_count{0};
        uint64_t wait_epoch = 0;
        uint64_t pending_single_cancels = 0;
        fast_task::time_point time_point{};
        wheel_ticket* active_ticket = nullptr;
        waiter_entry* head = nullptr;
        waiter_entry* tail = nullptr;
        size_t entry_count = 0;
        std::vector<size_t> canceled_sleep_ids;
        bool shutdown = false;

        static handle* create() {
            return new handle{};
        }

        handle* acquire() noexcept {
            usage_count.fetch_add(1, std::memory_order_relaxed);
            return this;
        }

        void release() noexcept {
            if (usage_count.fetch_sub(1, std::memory_order_acq_rel) == 1)
                delete this;
        }

        void push_back_locked(waiter_entry* e) noexcept {
            e->prev = tail;
            e->next = nullptr;
            e->linked = true;
            if (tail)
                tail->next = e;
            else
                head = e;
            tail = e;
            ++entry_count;
        }

        void unlink_locked(waiter_entry* e) noexcept {
            if (!e->linked)
                return;
            if (e->prev)
                e->prev->next = e->next;
            else
                head = e->next;
            if (e->next)
                e->next->prev = e->prev;
            else
                tail = e->prev;
            e->prev = nullptr;
            e->next = nullptr;
            e->linked = false;
            --entry_count;
        }

        waiter_entry* pop_front_locked() noexcept {
            waiter_entry* e = head;
            if (e)
                unlink_locked(e);
            return e;
        }

        waiter_entry* drain_all_locked() noexcept {
            waiter_entry* list = head;
            for (waiter_entry* e = list; e; e = e->next)
                e->linked = false;
            head = nullptr;
            tail = nullptr;
            entry_count = 0;
            return list;
        }

        void ensure_wheel_armed_locked(wheel_ticket*& out_new_ticket) {
            out_new_ticket = nullptr;
            if (active_ticket)
                return;
            auto* ticket = new wheel_ticket{};
            ticket->owner = acquire();
            ticket->epoch = wait_epoch;
            active_ticket = ticket;
            out_new_ticket = ticket;
        }

        static void cancel_ticket(wheel_ticket* ticket) noexcept {
            if (!ticket)
                return;
            if (cancel_timer_node(ticket->node) == remove_result::removed) {
                ticket->owner->release();
                delete ticket;
            }
        }

        void arm_ticket(wheel_ticket* ticket, fast_task::time_point tp) noexcept {
            if (!ticket)
                return;
            startTimeController();
            const uint64_t tick = glob.timing.wheel.to_ticks(tp);
            const timer_payload payload = timer_payload::make_callback(&on_wheel_fire, ticket);
            if (!arm_timer_node(ticket->node, tick, payload, false)) {
                {
                    fast_task::lock_guard<native::spin_lock> lock(no_race);
                    if (active_ticket == ticket)
                        active_ticket = nullptr;
                }
                ticket->owner->release();
                delete ticket;
            }
        }

        static void dispatch_entry(waiter_entry* e, status outcome) {
            switch (e->kind) {
            case entry_kind::task_start: {
                auto* te = static_cast<task_entry*>(e);
                if (outcome == status::timed_out && te->target)
                    scheduler::start(te->target);
                delete te;
                break;
            }
            case entry_kind::callback: {
                auto* ce = static_cast<cb_entry*>(e);
                auto cb = std::move(ce->cb);
                delete ce;
                if (cb)
                    cb(outcome);
                break;
            }
            case entry_kind::sleep_waiter: {
                auto* se = static_cast<sleep_entry*>(e);
                if (se->waiter && try_mark_task_awaked(get_data(se->waiter), se->awake_check, true))
                    transfer_task(task(se->waiter));
                break;
            }
            }
        }

        struct sleep_snapshot {
            task waiter;
            uint16_t awake_check = 0;
        };

        static void dispatch_sleep_snapshots(std::vector<sleep_snapshot>& snaps) {
            for (auto& s : snaps) {
                if (s.waiter && try_mark_task_awaked(get_data(s.waiter), s.awake_check, true))
                    transfer_task(std::move(s.waiter));
            }
            snaps.clear();
        }

        static void snapshot_sleep_entries_locked(waiter_entry* list, std::vector<sleep_snapshot>& out) {
            for (waiter_entry* e = list; e; e = e->next) {
                if (e->kind == entry_kind::sleep_waiter) {
                    auto* se = static_cast<sleep_entry*>(e);
                    if (se->waiter)
                        out.push_back(sleep_snapshot{se->waiter, se->awake_check});
                }
            }
        }

        static void dispatch_list(waiter_entry* list, status outcome) {
            while (list) {
                waiter_entry* next = list->next;
                list->prev = nullptr;
                list->next = nullptr;
                if (list->kind != entry_kind::sleep_waiter)
                    dispatch_entry(list, outcome);
                list = next;
            }
        }

        static void on_wheel_fire(void* raw) noexcept {
            auto* ticket = static_cast<wheel_ticket*>(raw);
            handle* h = ticket->owner;
            waiter_entry* drained = nullptr;
            std::vector<sleep_snapshot> sleeps;
            bool is_shutdown = false;
            {
                fast_task::lock_guard<native::spin_lock> lock(h->no_race);
                if (h->active_ticket == ticket && h->wait_epoch == ticket->epoch) {
                    h->active_ticket = nullptr;
                    is_shutdown = h->shutdown;
                    drained = h->drain_all_locked();
                    try {
                        snapshot_sleep_entries_locked(drained, sleeps);
                    } catch (...) {
                    }
                }
            }
            if (!sleeps.empty())
                dispatch_sleep_snapshots(sleeps);
            if (drained) {
                try {
                    dispatch_list(drained, is_shutdown ? status::shutdown : status::timed_out);
                } catch (...) {
                }
            }
            h->release();
            delete ticket;
        }
    };

    deadline_timer::deadline_timer() : hh(handle::create()) {
        FT_DEBUG_ONLY(register_object(this));
    }

    deadline_timer::deadline_timer(fast_task::clock::duration dur) : deadline_timer() {
        expires_from_now(dur);
    }

    deadline_timer::deadline_timer(fast_task::time_point point) : deadline_timer() {
        expires_at(point);
    }

    deadline_timer::deadline_timer(deadline_timer&& mov) : hh(mov.hh) {
        FT_DEBUG_ONLY(register_object(this));
        mov.hh = nullptr;
    }

    deadline_timer::~deadline_timer() {
        FT_DEBUG_ONLY(unregister_object(this));
        if (hh) {
            {
                fast_task::lock_guard<native::spin_lock> lock(hh->no_race);
                hh->shutdown = true;
            }
            cancel();
            hh->release();
            hh = nullptr;
        }
    }

    size_t deadline_timer::cancel() {
        if (!hh)
            return 0;
        handle::waiter_entry* drained = nullptr;
        handle::wheel_ticket* old_ticket = nullptr;
        size_t res = 0;
        bool has_waiters = false;
        status outcome = status::canceled;
        std::vector<handle::sleep_snapshot> sleeps;
        {
            fast_task::lock_guard<native::spin_lock> lock(hh->no_race);
            if (!(hh->shutdown || hh->time_point > fast_task::clock::now()))
                return 0;
            outcome = hh->shutdown ? status::shutdown : status::canceled;
            res = hh->entry_count + hh->waiting_count.load(std::memory_order_acquire);
            drained = hh->drain_all_locked();
            for (handle::waiter_entry* e = drained; e; e = e->next) {
                if (e->kind == handle::entry_kind::sleep_waiter) {
                    auto* se = static_cast<handle::sleep_entry*>(e);
                    if (se->waiter) {
                        hh->canceled_sleep_ids.push_back(se->waiter.get_id());
                        sleeps.push_back(handle::sleep_snapshot{se->waiter, se->awake_check});
                    }
                }
            }
            old_ticket = hh->active_ticket;
            hh->active_ticket = nullptr;
            ++hh->wait_epoch;
            hh->pending_single_cancels = 0;
            const uint64_t prev = hh->wait_seq.fetch_add(DT_SEQ_INC, std::memory_order_seq_cst);
            has_waiters = (prev & DT_WAITER_BIT) != 0;
        }
        handle::cancel_ticket(old_ticket);
        if (has_waiters)
            futex::wake_on_address_with(&hh->wait_seq, &dt_release_waiter_bit, SIZE_MAX);
        handle::dispatch_sleep_snapshots(sleeps);
        handle::dispatch_list(drained, outcome);
        return res;
    }

    bool deadline_timer::cancel_one() {
        if (!hh)
            return false;
        handle::waiter_entry* one = nullptr;
        handle::sleep_snapshot sleep_snap{};
        bool has_sleep = false;
        bool wake_futex = false;
        bool return_true = false;
        status outcome = status::canceled;
        {
            fast_task::lock_guard<native::spin_lock> lock(hh->no_race);
            if (hh->shutdown || hh->time_point > fast_task::clock::now()) {
                outcome = hh->shutdown ? status::shutdown : status::canceled;
                const size_t waiters = hh->waiting_count.load(std::memory_order_acquire);
                if (waiters > hh->pending_single_cancels) {
                    ++hh->pending_single_cancels;
                    const uint64_t prev = hh->wait_seq.fetch_add(DT_SEQ_INC, std::memory_order_seq_cst);
                    wake_futex = (prev & DT_WAITER_BIT) != 0;
                    return_true = true;
                } else if (handle::waiter_entry* e = hh->pop_front_locked()) {
                    if (e->kind == handle::entry_kind::sleep_waiter) {
                        auto* se = static_cast<handle::sleep_entry*>(e);
                        if (se->waiter) {
                            hh->canceled_sleep_ids.push_back(se->waiter.get_id());
                            sleep_snap = handle::sleep_snapshot{se->waiter, se->awake_check};
                            has_sleep = true;
                        }
                    } else {
                        one = e;
                    }
                    return_true = true;
                }
            }
        }
        if (wake_futex)
            futex::wake_on_address_with(&hh->wait_seq, &dt_release_waiter_bit, 1);
        if (has_sleep && sleep_snap.waiter && try_mark_task_awaked(get_data(sleep_snap.waiter), sleep_snap.awake_check, true))
            transfer_task(std::move(sleep_snap.waiter));
        if (one)
            handle::dispatch_entry(one, outcome);
        return return_true;
    }

    void deadline_timer::async_wait(const task& t) {
        if (!hh)
            return;
        handle::wheel_ticket* new_ticket = nullptr;
        fast_task::time_point tp{};
        {
            fast_task::unique_lock<native::spin_lock> lock(hh->no_race);
            if (hh->shutdown)
                return;
            tp = hh->time_point;
            if (tp <= fast_task::clock::now()) {
                lock.unlock();
                scheduler::start(t);
                return;
            }
            hh->push_back_locked(new handle::task_entry(t));
            hh->ensure_wheel_armed_locked(new_ticket);
        }
        hh->arm_ticket(new_ticket, tp);
    }

    void deadline_timer::async_wait(std::function<void(status)>&& callback) {
        if (!hh)
            return;
        handle::wheel_ticket* new_ticket = nullptr;
        fast_task::time_point tp{};
        {
            fast_task::unique_lock<native::spin_lock> lock(hh->no_race);
            if (hh->shutdown) {
                lock.unlock();
                callback(status::shutdown);
                return;
            }
            tp = hh->time_point;
            if (tp <= fast_task::clock::now()) {
                lock.unlock();
                callback(status::timed_out);
                return;
            }
            hh->push_back_locked(new handle::cb_entry(std::move(callback)));
            hh->ensure_wheel_armed_locked(new_ticket);
        }
        hh->arm_ticket(new_ticket, tp);
    }

    void deadline_timer::async_wait(const std::function<void(status)>& cc) {
        async_wait(std::function(cc));
    }

    size_t deadline_timer::expires_at(fast_task::time_point point) {
        if (!hh)
            return 0;
        handle::waiter_entry* drained = nullptr;
        handle::wheel_ticket* old_ticket = nullptr;
        size_t count = 0;
        bool has_waiters = false;
        status outcome = status::canceled;
        std::vector<handle::sleep_snapshot> sleeps;
        {
            fast_task::lock_guard<native::spin_lock> lock(hh->no_race);
            hh->time_point = point;
            hh->canceled_sleep_ids.clear();
            outcome = hh->shutdown ? status::shutdown : status::canceled;
            count = hh->entry_count + hh->waiting_count.load(std::memory_order_acquire);
            drained = hh->drain_all_locked();
            for (handle::waiter_entry* e = drained; e; e = e->next) {
                if (e->kind == handle::entry_kind::sleep_waiter) {
                    auto* se = static_cast<handle::sleep_entry*>(e);
                    if (se->waiter) {
                        hh->canceled_sleep_ids.push_back(se->waiter.get_id());
                        sleeps.push_back(handle::sleep_snapshot{se->waiter, se->awake_check});
                    }
                }
            }
            old_ticket = hh->active_ticket;
            hh->active_ticket = nullptr;
            ++hh->wait_epoch;
            hh->pending_single_cancels = 0;
            const uint64_t prev = hh->wait_seq.fetch_add(DT_SEQ_INC, std::memory_order_seq_cst);
            has_waiters = (prev & DT_WAITER_BIT) != 0;
        }
        handle::cancel_ticket(old_ticket);
        if (has_waiters)
            futex::wake_on_address_with(&hh->wait_seq, &dt_release_waiter_bit, SIZE_MAX);
        handle::dispatch_sleep_snapshots(sleeps);
        handle::dispatch_list(drained, outcome);
        return count;
    }

    deadline_timer::status deadline_timer::wait() {
        if (!hh)
            return status::shutdown;
        handle* h = hh->acquire();
        struct release_guard {
            handle* ptr;
            ~release_guard() noexcept { ptr->release(); }
        } rguard{h};

        fast_task::unique_lock<native::spin_lock> lock(h->no_race);
        if (h->shutdown)
            return status::shutdown;
        auto timeout_time = h->time_point;
        if (timeout_time <= fast_task::clock::now())
            return status::timed_out;

        const uint64_t epoch = h->wait_epoch;
        if (h->waiting_count.load(std::memory_order_relaxed) == 0)
            h->pending_single_cancels = 0;
        h->waiting_count.fetch_add(1, std::memory_order_relaxed);

        struct FT_API_LOCAL waiting_guard {
            fast_task::unique_lock<native::spin_lock>& lock;
            std::atomic_size_t& count;
            uint64_t& pending_single;
            ~waiting_guard() {
                if (!lock.owns_lock())
                    lock.lock();
                if (count.fetch_sub(1, std::memory_order_acq_rel) == 1)
                    pending_single = 0;
            }
        } wguard{lock, h->waiting_count, h->pending_single_cancels};

        for (;;) {
            if (h->shutdown)
                return status::shutdown;
            if (h->wait_epoch != epoch || h->time_point != timeout_time)
                return status::canceled;
            if (h->pending_single_cancels > 0) {
                --h->pending_single_cancels;
                return status::canceled;
            }
            if (fast_task::clock::now() >= timeout_time)
                return status::timed_out;
            uint64_t expected_seq = h->wait_seq.load(std::memory_order_acquire) >> 1;
            lock.unlock();
            futex::wait_on_address_until(&h->wait_seq, &dt_check_seq, timeout_time, &expected_seq);
            lock.lock();
        }
    }

    bool deadline_timer::timed_out() {
        if (!hh)
            return false;
        fast_task::lock_guard<native::spin_lock> lock(hh->no_race);
        return hh->time_point <= fast_task::clock::now();
    }

    bool deadline_timer::enter_wait(const task& t, enter_state& st, fast_task::time_point& out_time) {
        if (!hh)
            return true;
        handle::wheel_ticket* new_ticket = nullptr;
        fast_task::time_point tp{};
        {
            fast_task::lock_guard<native::spin_lock> lock(hh->no_race);
            tp = hh->time_point;
            out_time = tp;
            if (hh->shutdown || tp <= fast_task::clock::now())
                return true;
            auto& td = get_data(t);
            td.reset_wait_flags();
            auto* entry = st.template use<handle::sleep_entry>();
            entry->owner = hh->acquire();
            entry->waiter = t;
            entry->awake_check = td.get_awake_check();
            hh->push_back_locked(entry);
            hh->ensure_wheel_armed_locked(new_ticket);
        }
        hh->arm_ticket(new_ticket, tp);
        return false;
    }

    deadline_timer::status deadline_timer::get_status(const task& t, fast_task::time_point timeout_time) {
        if (!hh)
            return status::shutdown;
        fast_task::lock_guard<native::spin_lock> lock(hh->no_race);
        bool was_canceled = false;
        const size_t tid = t.get_id();
        auto& ids = hh->canceled_sleep_ids;
        auto it = std::find(ids.begin(), ids.end(), tid);
        if (it != ids.end()) {
            was_canceled = true;
            *it = ids.back();
            ids.pop_back();
        }
        if (hh->shutdown)
            return status::shutdown;
        if (!was_canceled && hh->time_point == timeout_time)
            return status::timed_out;
        return status::canceled;
    }
}
