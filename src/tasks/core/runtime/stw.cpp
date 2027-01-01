// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <mutex>

#include <tasks/core/notify/pool_wake.hpp>
#include <tasks/core/pool/pool_table.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/core/runtime/stw.hpp>

namespace fast_task {
    void stw_manager::register_slot(stw_slot& slot) noexcept {
        slot.active.store(0, std::memory_order_relaxed);
        fast_task::unique_lock guard(cv_mutex);
        if (slot.registered)
            return;
        slot.prev = nullptr;
        slot.next = slots_head;
        if (slots_head)
            slots_head->prev = &slot;
        slots_head = &slot;
        slot.registered = true;
    }

    void stw_manager::unregister_slot(stw_slot& slot) noexcept {
        slot.active.store(0, std::memory_order_release);
        std::atomic_thread_fence(std::memory_order_seq_cst);
        fast_task::unique_lock guard(cv_mutex);
        if (slot.registered) {
            if (slot.prev)
                slot.prev->next = slot.next;
            else
                slots_head = slot.next;
            if (slot.next)
                slot.next->prev = slot.prev;
            slot.prev = nullptr;
            slot.next = nullptr;
            slot.registered = false;
        }
        if (request.load(std::memory_order_acquire))
            cv.notify_all();
    }

    bool stw_manager::any_slot_active_locked() const noexcept {
        for (const stw_slot* s = slots_head; s != nullptr; s = s->next) {
            if (s->active.load(std::memory_order_acquire) != 0)
                return true;
        }
        return false;
    }

    void stw_manager::reacquire_slow(stw_slot& slot) noexcept {
        slot.active.store(0, std::memory_order_release);
        std::atomic_thread_fence(std::memory_order_seq_cst);
        fast_task::unique_lock guard(cv_mutex);
        if (request.load(std::memory_order_acquire))
            cv.notify_all();
        while (request.load(std::memory_order_acquire))
            cv.wait(guard);
    }

    void stw_manager::release_notify_slow() noexcept {
        fast_task::unique_lock guard(cv_mutex);
        if (request.load(std::memory_order_acquire))
            cv.notify_all();
    }

    void stw_manager::safepoint_slow(stw_slot& slot) noexcept {
        if (slot.active.load(std::memory_order_relaxed) == 0)
            return;
        slot.active.store(0, std::memory_order_release);
        std::atomic_thread_fence(std::memory_order_seq_cst);
        {
            fast_task::unique_lock guard(cv_mutex);
            if (request.load(std::memory_order_acquire))
                cv.notify_all();
            while (request.load(std::memory_order_acquire))
                cv.wait(guard);
        }
        for (;;) {
            slot.active.store(1, std::memory_order_relaxed);
            std::atomic_thread_fence(std::memory_order_seq_cst);
            if (!request.load(std::memory_order_acquire))
                return;
            reacquire_slow(slot);
        }
    }

    void unsafe_perform_stop_the_world(const std::function<void()>& work) {
        std::lock_guard lock(glob.stw.request_mutex);
        glob.stw.request.store(true, std::memory_order_seq_cst);
        std::atomic_thread_fence(std::memory_order_seq_cst);

        struct stw_release_guard {
            ~stw_release_guard() {
                fast_task::unique_lock guard(glob.stw.cv_mutex);
                glob.stw.request.store(false, std::memory_order_seq_cst);
                glob.stw.cv.notify_all();
            }
        } release_guard;

        glob.pools.for_each_active_pool([](uint8_t i) noexcept {
            if (auto pool = acquire_pool_ref(i))
                wake_control(*pool);
            return false;
        });

        {
            fast_task::unique_lock guard(glob.stw.cv_mutex);
            while (glob.stw.any_slot_active_locked())
                glob.stw.cv.wait(guard);
        }

        work();
    }
}
