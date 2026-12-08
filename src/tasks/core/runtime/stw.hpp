// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_CORE_STW
#define FAST_TASK_CORE_STW

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>

#include <fast_task/native/condition_variable.hpp>
#include <fast_task/native/mutex.hpp>
#include <fast_task/shared.hpp>
#include <tasks/core/runtime/hdi.hpp>

namespace fast_task {
    struct alignas(hardware_destructive_interference_size) FT_API_LOCAL stw_slot {
        std::atomic<uint8_t> active{0};
        bool registered = false;
        stw_slot* prev = nullptr;
        stw_slot* next = nullptr;
    };
    static_assert(alignof(stw_slot) == hardware_destructive_interference_size,
                  "stw_slot must be cache-line aligned");
    static_assert(sizeof(stw_slot) == hardware_destructive_interference_size,
                  "stw_slot must occupy exactly one cache line");

    struct FT_API_LOCAL stw_manager {
        // Cache line 1: read-mostly in normal operation; mutated only at STW start/end.
        alignas(hardware_destructive_interference_size) std::atomic<bool> request{false};

        // Cache line 2: cold / active-STW & join/leave membership state.
        alignas(hardware_destructive_interference_size) fast_task::native::mutex request_mutex;
        fast_task::native::mutex cv_mutex;
        fast_task::native::condition_variable cv;
        stw_slot* slots_head = nullptr;

        // Cache line 3: poll_all() context tracking (entry/exit only).
        alignas(hardware_destructive_interference_size) std::atomic<size_t> serving_contexts{0};

        void register_slot(stw_slot& slot) noexcept;
        void unregister_slot(stw_slot& slot) noexcept;
        bool any_slot_active_locked() const noexcept;

        void reacquire_slow(stw_slot& slot) noexcept;
        void release_notify_slow() noexcept;
        void safepoint_slow(stw_slot& slot) noexcept;

        inline void safepoint(stw_slot& slot) noexcept {
            if (request.load(std::memory_order_relaxed)) [[unlikely]]
                safepoint_slow(slot);
        }
    };

    struct FT_API_LOCAL stw_active_guard {
        stw_manager* mgr = nullptr;
        stw_slot* slot = nullptr;
        bool held = false;

        explicit stw_active_guard(stw_manager& m, stw_slot& s) noexcept
            : mgr(&m), slot(&s) {
            reacquire();
        }

        ~stw_active_guard() noexcept {
            if (held)
                release();
        }

        stw_active_guard(const stw_active_guard&) = delete;
        stw_active_guard& operator=(const stw_active_guard&) = delete;

        inline void reacquire() noexcept {
            if (held || !mgr || !slot)
                return;
            for (;;) {
                slot->active.store(1, std::memory_order_relaxed);
                std::atomic_thread_fence(std::memory_order_seq_cst);
                if (!mgr->request.load(std::memory_order_acquire)) [[likely]] {
                    held = true;
                    return;
                }
                mgr->reacquire_slow(*slot);
            }
        }

        inline void release() noexcept {
            if (!held)
                return;
            held = false;
            if (!mgr || !slot)
                return;
            slot->active.store(0, std::memory_order_release);
            std::atomic_thread_fence(std::memory_order_seq_cst);
            if (mgr->request.load(std::memory_order_acquire)) [[unlikely]]
                mgr->release_notify_slow();
        }
    };

    void FT_API_LOCAL unsafe_perform_stop_the_world(const std::function<void()>& work);

    template <class Mut>
    void FT_API_LOCAL check_stw(Mut&) {}

    inline void FT_API_LOCAL check_stw() {}
}

#endif /* FAST_TASK_CORE_STW */
