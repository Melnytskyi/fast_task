
#include <list>
#include <unordered_set>

#include <fast_task/futex.hpp>
#include <tasks/core/task_object.hpp>
#include <fast_task/interrupt.hpp>
#include <fast_task/task.hpp>
#include <tasks/core/execution/executors_local.hpp>
#include <tasks/core/execution/task_access.hpp>
#include <tasks/core/pool/router.hpp>
#include <tasks/core/notify/driver.hpp>
#include <tasks/core/runtime/debug_objects.hpp>
#include <tasks/core/runtime/runtime.hpp>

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
    }

    struct deadline_timer::handle {
        std::atomic_size_t usage_count{1};
        native::spin_lock no_race;
        std::atomic<uint64_t> wait_seq{0};
        std::atomic_size_t waiting_count{0};
        uint64_t wait_epoch = 0;
        uint64_t pending_single_cancels = 0;
        fast_task::time_point time_point{};
        std::unordered_set<size_t> canceled_tasks;
        struct scheduled_entry {
            size_t id = 0;
            task timer_task;
            bool cancel_via_notify = false;
        };
        std::list<scheduled_entry> scheduled_tasks;
        std::list<task> sleeping_tasks;
        bool shutdown = false;

        static handle* create() {
            return new handle{};
        }

        handle* acquire() {
            usage_count.fetch_add(1, std::memory_order_relaxed);
            return this;
        }

        void release() {
            if (usage_count.fetch_sub(1, std::memory_order_acq_rel) == 1) {
                delete this;
            }
        }
    };

    template <class T>
    struct FT_API_LOCAL holder {
        T* res;

        holder(T* res) : res(res ? res->acquire() : nullptr) {}

        holder(const holder& copy) : res(copy.res ? copy.res->acquire() : nullptr) {}

        holder(holder&& mov) : res(mov.res) {
            mov.res = nullptr;
        }

        holder& operator=(holder&& mov) {
            if (this == &mov)
                return *this;
            if (res)
                res->release();
            res = mov.res;
            mov.res = nullptr;
            return *this;
        }

        holder& operator=(const holder& copy) {
            if (this == &copy)
                return *this;
            T* old = res;
            res = copy.res ? copy.res->acquire() : nullptr;
            if (old)
                old->release();
            return *this;
        }

        ~holder() {
            if (res)
                res->release();
        }

        T* operator->() {
            return res;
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

    deadline_timer::deadline_timer(deadline_timer&& mov) : hh(std::move(mov.hh)) {
        FT_DEBUG_ONLY(register_object(this));
        mov.hh = nullptr;
    }

    deadline_timer::~deadline_timer() {
        FT_DEBUG_ONLY(unregister_object(this));
        if (hh) {
            {
                fast_task::unique_lock<native::spin_lock> lock(hh->no_race);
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
        std::list<task> to_wake;
        std::list<task> to_cancel_notify;
        size_t res = 0;
        bool has_waiters = false;
        {
            fast_task::unique_lock<native::spin_lock> lock(hh->no_race);
            if (!(hh->shutdown || hh->time_point > fast_task::clock::now()))
                return 0;
            res = hh->scheduled_tasks.size() + hh->sleeping_tasks.size() + hh->waiting_count.load(std::memory_order_acquire);
            // cancel async_wait registrations
            for (auto& e : hh->scheduled_tasks) {
                hh->canceled_tasks.insert(e.id);
                if (e.cancel_via_notify)
                    to_cancel_notify.push_back(std::move(e.timer_task));
                else
                    to_wake.push_back(std::move(e.timer_task));
            }
            hh->scheduled_tasks.clear();
            // collect sleeping tasks to wake outside spinlock
            for (auto& t : hh->sleeping_tasks) {
                hh->canceled_tasks.insert(t.get_id());
                to_wake.push_back(std::move(t));
            }
            hh->sleeping_tasks.clear();
            // wake up tasks and native threads sleeping in wait()
            ++hh->wait_epoch;
            hh->pending_single_cancels = 0;
            const uint64_t prev = hh->wait_seq.fetch_add(DT_SEQ_INC, std::memory_order_seq_cst);
            has_waiters = (prev & DT_WAITER_BIT) != 0;
        }
        if (has_waiters)
            futex::wake_on_address_with(&hh->wait_seq, &dt_release_waiter_bit, SIZE_MAX);
        for (auto& t : to_cancel_notify)
            t.notify_cancel();
        for (auto& t : to_wake) {
            cancel_and_free_task_timer(get_data(t));
            bool should_transfer = false;
            {
                auto& td = get_data(t);
                uint64_t cur = td.control.load(std::memory_order_acquire);
                for (;;) {
                    if (td.is_ended() ||
                        (cur & static_cast<uint64_t>(task_object::state_f::time_end | task_object::state_f::awaked)) != 0) {
                        should_transfer = false;
                        break;
                    }
                    const uint64_t next = cur | static_cast<uint64_t>(task_object::state_f::awaked);
                    if (td.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                        should_transfer = true;
                        break;
                    }
                }
            }
            if (should_transfer)
                transfer_task(std::move(t));
        }
        return res;
    }

    bool deadline_timer::cancel_one() {
        if (!hh)
            return false;
        task wake_task;
        task cancel_notify_task;
        bool wake_futex = false;
        bool return_true = false;
        {
            fast_task::unique_lock<native::spin_lock> lock(hh->no_race);
            if (hh->shutdown || hh->time_point > fast_task::clock::now()) {
                const size_t waiters = hh->waiting_count.load(std::memory_order_acquire);
                if (waiters > hh->pending_single_cancels) {
                    ++hh->pending_single_cancels;
                    const uint64_t prev = hh->wait_seq.fetch_add(DT_SEQ_INC, std::memory_order_seq_cst);
                    wake_futex = (prev & DT_WAITER_BIT) != 0;
                    return_true = true;
                } else {
                    while (!hh->sleeping_tasks.empty()) {
                        auto t = std::move(hh->sleeping_tasks.front());
                        hh->sleeping_tasks.pop_front();
                        hh->canceled_tasks.insert(t.get_id());
                        bool should_transfer = false;
                        {
                            auto& td = get_data(t);
                            uint64_t cur = td.control.load(std::memory_order_acquire);
                            for (;;) {
                                if ((cur & static_cast<uint64_t>(task_object::state_f::time_end | task_object::state_f::awaked)) != 0) {
                                    should_transfer = false;
                                    break;
                                }
                                const uint64_t next = cur | static_cast<uint64_t>(task_object::state_f::awaked);
                                if (td.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                                    should_transfer = true;
                                    break;
                                }
                            }
                        }
                        if (should_transfer) {
                            wake_task = std::move(t);
                            return_true = true;
                            break;
                        }
                    }
                    if (!return_true && !hh->scheduled_tasks.empty()) {
                        auto e = std::move(hh->scheduled_tasks.front());
                        hh->scheduled_tasks.pop_front();
                        hh->canceled_tasks.insert(e.id);
                        if (e.cancel_via_notify) {
                            cancel_notify_task = std::move(e.timer_task);
                            return_true = true;
                        } else {
                            auto& td = get_data(e.timer_task);
                            uint64_t cur = td.control.load(std::memory_order_acquire);
                            for (;;) {
                                if (td.is_ended() ||
                                    (cur & static_cast<uint64_t>(task_object::state_f::time_end | task_object::state_f::awaked)) != 0)
                                    break;
                                const uint64_t next = cur | static_cast<uint64_t>(task_object::state_f::awaked);
                                if (td.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                                    wake_task = std::move(e.timer_task);
                                    break;
                                }
                            }
                            return_true = true;
                        }
                    }
                }
            }
        }
        if (wake_futex)
            futex::wake_on_address_with(&hh->wait_seq, &dt_release_waiter_bit, 1);
        if (cancel_notify_task)
            cancel_notify_task.notify_cancel();
        if (wake_task) {
            cancel_and_free_task_timer(get_data(wake_task));
            transfer_task(std::move(wake_task));
        }
        return return_true;
    }

    void deadline_timer::async_wait(const task& t) {
        if (!hh)
            return;
        fast_task::unique_lock<native::spin_lock> lock(hh->no_race);
        if (hh->shutdown)
            return;
        if (hh->time_point <= fast_task::clock::now()) {
            lock.unlock();
            scheduler::start(t);
        } else {
            auto timeout_time = hh->time_point;
            auto timer_task = task::create([hh = holder(hh), t, timeout_time]() mutable {
                bool should_start = false;
                {
                    fast_task::unique_lock<native::spin_lock> lock(hh->no_race);
                    auto& st = hh->scheduled_tasks;
                    auto sit = std::find_if(st.begin(), st.end(), [&](const handle::scheduled_entry& e) {
                        return e.id == t.get_id();
                    });
                    if (sit != st.end())
                        st.erase(sit);
                    auto& ct = hh->canceled_tasks;
                    auto cit = ct.find(t.get_id());
                    if (cit == ct.end()) {
                        if (!hh->shutdown && hh->time_point == timeout_time)
                            should_start = true;
                    } else
                        ct.erase(cit);
                }
                if (should_start)
                    scheduler::start(t);
            });
            hh->scheduled_tasks.push_back(handle::scheduled_entry{t.get_id(), timer_task, true});
            lock.unlock();
            scheduler::schedule_until(std::move(timer_task), timeout_time);
        }
    }

    //true if got timeout
    void deadline_timer::async_wait(std::function<void(status)>&& callback) {
        if (!hh)
            return;
        fast_task::unique_lock<native::spin_lock> lock(hh->no_race);
        if (hh->shutdown) {
            lock.unlock();
            callback(status::shutdown);
            return;
        }
        if (hh->time_point <= fast_task::clock::now()) {
            lock.unlock();
            callback(status::timed_out);
            return;
        }
        auto timeout_time = hh->time_point;
        auto scheduled = task::create([hh = holder(hh), callback = std::move(callback), timeout_time]() mutable {
            status result = status::canceled;
            {
                fast_task::unique_lock<native::spin_lock> lock(hh->no_race);
                auto curr_task = get_loc() ? get_loc()->curr_task : task{};
                if (curr_task) {
                    auto& st = hh->scheduled_tasks;
                    auto sit = std::find_if(st.begin(), st.end(), [&](const handle::scheduled_entry& e) {
                        return e.id == curr_task.get_id();
                    });
                    if (sit != st.end())
                        st.erase(sit);
                }
                auto& ct = hh->canceled_tasks;
                bool was_canceled = false;
                if (curr_task) {
                    auto cit = ct.find(curr_task.get_id());
                    if (cit != ct.end()) {
                        was_canceled = true;
                        ct.erase(cit);
                    }
                }
                if (hh->shutdown)
                    result = status::shutdown;
                else if (!was_canceled && hh->time_point == timeout_time)
                    result = status::timed_out;
                else
                    result = status::canceled;
            }
            callback(result);
        });
        hh->scheduled_tasks.push_back(handle::scheduled_entry{scheduled.get_id(), scheduled, false});
        lock.unlock();
        scheduler::schedule_until(std::move(scheduled), timeout_time);
    }

    //true if got timeout
    void deadline_timer::async_wait(const std::function<void(status)>& cc) {
        async_wait(std::function(cc));
    }

    size_t deadline_timer::expires_at(fast_task::time_point point) {
        if (!hh)
            return 0;
        std::list<task> to_wake;
        std::list<task> to_cancel_notify;
        size_t count = 0;
        bool has_waiters = false;
        {
            fast_task::unique_lock<native::spin_lock> lock(hh->no_race);
            hh->time_point = point;
            hh->canceled_tasks.clear();
            count = hh->scheduled_tasks.size() + hh->sleeping_tasks.size() + hh->waiting_count.load(std::memory_order_acquire);
            for (auto& e : hh->scheduled_tasks) {
                hh->canceled_tasks.insert(e.id);
                if (e.cancel_via_notify)
                    to_cancel_notify.push_back(std::move(e.timer_task));
                else
                    to_wake.push_back(std::move(e.timer_task));
            }
            hh->scheduled_tasks.clear();
            for (auto& t : hh->sleeping_tasks) {
                hh->canceled_tasks.insert(t.get_id());
                to_wake.push_back(std::move(t));
            }
            hh->sleeping_tasks.clear();
            ++hh->wait_epoch;
            hh->pending_single_cancels = 0;
            const uint64_t prev = hh->wait_seq.fetch_add(DT_SEQ_INC, std::memory_order_seq_cst);
            has_waiters = (prev & DT_WAITER_BIT) != 0;
        }
        if (has_waiters)
            futex::wake_on_address_with(&hh->wait_seq, &dt_release_waiter_bit, SIZE_MAX);
        for (auto& t : to_cancel_notify)
            t.notify_cancel();
        for (auto& t : to_wake) {
            cancel_and_free_task_timer(get_data(t));
            bool should_transfer = false;
            {
                auto& td = get_data(t);
                uint64_t cur = td.control.load(std::memory_order_acquire);
                for (;;) {
                    if (td.is_ended() ||
                        (cur & static_cast<uint64_t>(task_object::state_f::time_end | task_object::state_f::awaked)) != 0) {
                        should_transfer = false;
                        break;
                    }
                    const uint64_t next = cur | static_cast<uint64_t>(task_object::state_f::awaked);
                    if (td.control.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                        should_transfer = true;
                        break;
                    }
                }
            }
            if (should_transfer)
                transfer_task(std::move(t));
        }
        return count;
    }

    deadline_timer::status deadline_timer::wait() {
        if (!hh)
            return status::shutdown;
        holder h(hh);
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
            std::atomic_size_t& count;
            uint64_t& pending_single;
            ~waiting_guard() {
                if (count.fetch_sub(1, std::memory_order_acq_rel) == 1)
                    pending_single = 0;
            }
        } wguard{h->waiting_count, h->pending_single_cancels};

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
        fast_task::unique_lock<native::spin_lock> lock(hh->no_race);
        return hh->time_point <= fast_task::clock::now();
    }

    bool deadline_timer::enter_wait(const task& task, enter_state&, fast_task::time_point& out_time) {
        if (!hh)
            return true;
        fast_task::lock_guard<native::spin_lock> lock(hh->no_race);
        out_time = hh->time_point;
        if (hh->shutdown || hh->time_point <= fast_task::clock::now()) {
            return true;
        } else {
            hh->sleeping_tasks.push_back(task);
            fast_task::makeTimeWait_extern(task, hh->time_point);
            return false;
        }
    }

    deadline_timer::status deadline_timer::get_status(const task& task, fast_task::time_point timeout_time) {
        if (!hh)
            return status::shutdown;
        fast_task::lock_guard<native::spin_lock> lock(hh->no_race);
        auto& st = hh->sleeping_tasks;
        auto sit = std::find(st.begin(), st.end(), task);
        if (sit != st.end())
            st.erase(sit);
        auto& ct = hh->canceled_tasks;
        auto cit = ct.find(task.get_id());
        bool was_canceled = false;
        if (cit != ct.end()) {
            was_canceled = true;
            ct.erase(cit);
        }
        if (hh->shutdown)
            return status::shutdown;
        if (!was_canceled && hh->time_point == timeout_time)
            return status::timed_out;
        return status::canceled;
    }
}