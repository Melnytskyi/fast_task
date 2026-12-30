// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_CORE_WAIT_WORD
#define FAST_TASK_CORE_WAIT_WORD

#include <atomic>
#include <cstdint>

#include <fast_task/clock.hpp>
#include <fast_task/futex.hpp>
#include <fast_task/shared.hpp>
#include <tasks/core/runtime/futex_global.hpp>
#include <tasks/util/log.hpp>
#include <tasks/util/macro.hpp>

namespace fast_task {
    // Task- and native-thread-aware event/generation word built on fast_task::futex.
    // Producers mutate guarded state with release/acq_rel ordering, then call bump().
    // Waiters observe state, then recheck predicate inside wait_until().
    class FT_API_LOCAL wait_word {
        static constexpr uint64_t waiter_bit = 1ULL;
        static constexpr uint64_t epoch_step = 2ULL;
        static constexpr uint64_t epoch_mask = ~waiter_bit;
        static constexpr uint32_t waker_count_mask = 0x7FFFFFFFu;
        static constexpr uint32_t waker_drain_bit = 0x80000000u;

        std::atomic<uint64_t> state{0};
        std::atomic<uint32_t> active_wakers{0};
        [[maybe_unused]] uint32_t reserved_{0};

        static void release_waiter_bit(void* addr, size_t, bool has_remaining, void*) noexcept {
            auto& st = *reinterpret_cast<std::atomic<uint64_t>*>(addr);
            if (has_remaining)
                st.fetch_or(waiter_bit, std::memory_order_release);
            else
                st.fetch_and(epoch_mask, std::memory_order_release);
        }

        static futex::check_result check_epoch_changed(void* addr, void* expected_epoch_ptr) noexcept {
            auto& st = *reinterpret_cast<std::atomic<uint64_t>*>(addr);
            const uint64_t expected_epoch = *reinterpret_cast<const uint64_t*>(expected_epoch_ptr);
            uint64_t cur = st.load(std::memory_order_acquire);
            for (;;) {
                if ((cur & epoch_mask) != expected_epoch)
                    return futex::check_result::ready;
                if ((cur & waiter_bit) != 0)
                    return futex::check_result::park;
                if (st.compare_exchange_weak(
                        cur,
                        cur | waiter_bit,
                        std::memory_order_acq_rel,
                        std::memory_order_acquire
                    ))
                    return futex::check_result::park;
            }
        }

        struct waker_guard {
            std::atomic<uint32_t>& counter;

            explicit waker_guard(std::atomic<uint32_t>& c) noexcept : counter(c) {
                counter.fetch_add(1, std::memory_order_acq_rel);
            }

            ~waker_guard() noexcept {
                const uint32_t prev = counter.fetch_sub(1, std::memory_order_acq_rel);
                if ((prev & waker_drain_bit) != 0 && (prev & waker_count_mask) == 1u)
                    native_futex_wake(&counter, UINT32_MAX);
            }
        };

    public:
        wait_word() noexcept = default;
        wait_word(const wait_word&) = delete;
        wait_word& operator=(const wait_word&) = delete;

        ~wait_word() noexcept {
            drain_wakers();
        }

        void drain_wakers() noexcept {
            if ((active_wakers.load(std::memory_order_acquire) & waker_count_mask) == 0)
                return;
            uint32_t cur = active_wakers.fetch_or(waker_drain_bit, std::memory_order_seq_cst) | waker_drain_bit;
            while ((cur & waker_count_mask) != 0) {
                native_futex_wait(&active_wakers, cur);
                cur = active_wakers.load(std::memory_order_acquire);
            }
            active_wakers.fetch_and(waker_count_mask, std::memory_order_release);
        }

        void bump() noexcept {
            waker_guard wg(active_wakers);
            const uint64_t prev = state.fetch_add(epoch_step, std::memory_order_seq_cst);
            if ((prev & waiter_bit) != 0)
                futex::wake_on_address_with(&state, &release_waiter_bit, SIZE_MAX);
        }

        void bump_if_waiting() noexcept {
            if ((state.load(std::memory_order_seq_cst) & waiter_bit) != 0)
                bump();
        }

        template <class Pred>
        void wait(Pred&& pred) noexcept {
            for (;;) {
                uint64_t snap = state.load(std::memory_order_seq_cst) & epoch_mask;
                if (pred())
                    return;
                futex::wait_on_address(&state, &check_epoch_changed, &snap);
            }
        }

        template <class Pred>
        bool enter_wait(const task& task_obj, enter_state& st, Pred&& pred) noexcept {
            for (;;) {
                uint64_t snap = state.load(std::memory_order_seq_cst) & epoch_mask;
                if (pred())
                    return true;
                if (futex::enter_wait_on_address(task_obj, &state, &check_epoch_changed, st, &snap) == futex::enter_result::parked)
                    return false;
            }
        }

        template <class Pred>
        bool enter_wait_until(const task& task_obj, enter_state& st, enter_state& timer_st, fast_task::time_point deadline, Pred&& pred) noexcept {
            const bool bounded = deadline != fast_task::time_point::max() && !fast_task::is_no_deadline(deadline);
            for (;;) {
                uint64_t snap = state.load(std::memory_order_seq_cst) & epoch_mask;
                if (pred())
                    return true;
                if (futex::enter_wait_on_address_until(task_obj, &state, &check_epoch_changed, st, timer_st, deadline, &snap) == futex::enter_result::parked)
                    return false;
                if (pred())
                    return true;
                if (fast_task::is_no_deadline(deadline) || (bounded && fast_task::clock::now() >= deadline))
                    return true;
            }
        }

        template <class Pred>
        bool wait_until(Pred&& pred, fast_task::time_point deadline) noexcept {
            const bool bounded = deadline != fast_task::time_point::max() && !fast_task::is_no_deadline(deadline);
            for (;;) {
                uint64_t snap = state.load(std::memory_order_seq_cst) & epoch_mask;
                if (pred())
                    return true;
                if (bounded && fast_task::clock::now() >= deadline)
                    return pred();
                if (!futex::wait_on_address_until(&state, &check_epoch_changed, deadline, &snap))
                    return pred();
            }
        }

        template <class Pred, class DumpFn>
        void wait_with_diagnostics(
            Pred&& pred,
            const char* component,
            const char* context_name,
            DumpFn&& dump_fn,
            fast_task::duration warn_after = std::chrono::seconds(5)
        ) noexcept {
            const auto first_warn = fast_task::deadline_after(warn_after);
            bool warned = false;
            for (;;) {
                uint64_t snap = state.load(std::memory_order_seq_cst) & epoch_mask;
                if (pred())
                    return;
                if (!warned && detail::should_log()) {
                    if (!futex::wait_on_address_until(&state, &check_epoch_changed, first_warn, &snap)) {
                        if (pred())
                            return;
                        warned = true;
                        dump_fn(component, context_name);
                    }
                } else {
                    futex::wait_on_address(&state, &check_epoch_changed, &snap);
                }
            }
        }
    };

    static_assert(sizeof(wait_word) == 16, "wait_word size must remain 16 bytes");
    static_assert(alignof(wait_word) == 8, "wait_word alignment must remain 8 bytes");
}

#endif /* FAST_TASK_CORE_WAIT_WORD */
