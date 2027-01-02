// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_TASK_WATCH_CHANNEL
#define FAST_TASK_INCLUDE_TASK_WATCH_CHANNEL

#include "../clock.hpp"
#include "../futex.hpp"
#include "../native/spin_lock.hpp"
#include "enter_state.hpp"
#include "task.hpp"
#include <atomic>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <type_traits>
#include <utility>

    #include "../coroutine/core.hpp"
    #include "detail/coro_enter_awaiter.hpp"
    #include <concepts>
    #include <coroutine>

namespace fast_task {
    namespace detail {
        inline constexpr uint64_t watch_closed_bit = 1ull << 0;
        inline constexpr uint64_t watch_waiter_bit = 1ull << 1;
        inline constexpr uint64_t watch_version_shift = 2;
        inline constexpr uint64_t watch_version_inc = 1ull << watch_version_shift;

        inline futex::check_result watch_check_changed(void* addr, void* user_data) noexcept {
            auto& ver = *reinterpret_cast<std::atomic<uint64_t>*>(addr);
            const uint64_t seen_version = (sizeof(uintptr_t) >= sizeof(uint64_t))
                                              ? static_cast<uint64_t>(reinterpret_cast<uintptr_t>(user_data))
                                              : *reinterpret_cast<const uint64_t*>(user_data);
            uint64_t cur = ver.load(std::memory_order_acquire);
            for (;;) {
                if ((cur & watch_closed_bit) != 0 || (cur >> watch_version_shift) != seen_version)
                    return futex::check_result::ready;
                if (ver.compare_exchange_weak(
                        cur, cur | watch_waiter_bit, std::memory_order_seq_cst, std::memory_order_acquire
                    ))
                    return futex::check_result::park;
            }
        }

        template <class T>
        struct watch_state {
            using lock_t = fast_task::native::spin_lock;

            mutable lock_t lock;
            T value;
            alignas(64) std::atomic<uint64_t> version{watch_version_inc};

            template <class... Args>
            explicit watch_state(Args&&... args)
                : value(std::forward<Args>(args)...) {}
        };
    }

    template <class T>
    class watch_channel;

    // Lightweight subscriber handle (8-byte version cursor; zero per-subscriber queue).
    template <class T>
    class watch_receiver {
        std::shared_ptr<detail::watch_state<T>> state_;
        uint64_t seen_version_ = 0;

        friend class watch_channel<T>;

        explicit watch_receiver(std::shared_ptr<detail::watch_state<T>> st) noexcept
            : state_(std::move(st)),
              seen_version_(state_ ? (state_->version.load(std::memory_order_acquire) >> detail::watch_version_shift) : 0) {}

    public:
        watch_receiver() noexcept = default;

        T borrow_copy() const {
            if (!state_)
                throw std::logic_error("watch_receiver is empty");
            fast_task::lock_guard<typename detail::watch_state<T>::lock_t> guard(state_->lock);
            return state_->value;
        }

        T borrow_and_mark_seen() {
            if (!state_)
                throw std::logic_error("watch_receiver is empty");
            fast_task::lock_guard<typename detail::watch_state<T>::lock_t> guard(state_->lock);
            T copy = state_->value;
            seen_version_ = state_->version.load(std::memory_order_acquire) >> detail::watch_version_shift;
            return copy;
        }

        bool has_changed() const noexcept {
            if (!state_)
                return false;
            return (state_->version.load(std::memory_order_acquire) >> detail::watch_version_shift) != seen_version_;
        }

        bool is_closed() const noexcept {
            return !state_ || (state_->version.load(std::memory_order_acquire) & detail::watch_closed_bit) != 0;
        }

        // Waits until a newer version is published (returns true) or channel is closed (returns false).
        bool changed() {
            if (!state_)
                return false;
            for (;;) {
                uint64_t raw = state_->version.load(std::memory_order_acquire);
                uint64_t cur_ver = raw >> detail::watch_version_shift;
                if (cur_ver != seen_version_) {
                    seen_version_ = cur_ver;
                    return true;
                }
                if ((raw & detail::watch_closed_bit) != 0)
                    return false;
                void* ud = (sizeof(uintptr_t) >= sizeof(uint64_t))
                               ? reinterpret_cast<void*>(static_cast<uintptr_t>(seen_version_))
                               : static_cast<void*>(&seen_version_);
                futex::wait_on_address(&state_->version, &detail::watch_check_changed, ud);
            }
        }

        bool changed_until(fast_task::time_point time_point) {
            if (!state_)
                return false;
            for (;;) {
                uint64_t raw = state_->version.load(std::memory_order_acquire);
                uint64_t cur_ver = raw >> detail::watch_version_shift;
                if (cur_ver != seen_version_) {
                    seen_version_ = cur_ver;
                    return true;
                }
                if ((raw & detail::watch_closed_bit) != 0)
                    return false;
                void* ud = (sizeof(uintptr_t) >= sizeof(uint64_t))
                               ? reinterpret_cast<void*>(static_cast<uintptr_t>(seen_version_))
                               : static_cast<void*>(&seen_version_);
                bool wait_ok = futex::wait_on_address_until(&state_->version, &detail::watch_check_changed, time_point, ud);
                if (!wait_ok) {
                    uint64_t after = state_->version.load(std::memory_order_acquire) >> detail::watch_version_shift;
                    if (after != seen_version_) {
                        seen_version_ = after;
                        return true;
                    }
                    return false;
                }
            }
        }

        template <class Rep, class Period>
        bool changed_for(const std::chrono::duration<Rep, Period>& duration) {
            return changed_until(fast_task::deadline_after(duration));
        }

        bool enter_changed(const task& t, enter_state& state) {
            if (!state_)
                return true;
            uint64_t raw = state_->version.load(std::memory_order_acquire);
            if ((raw & detail::watch_closed_bit) != 0 || (raw >> detail::watch_version_shift) != seen_version_)
                return true;
            void* ud = (sizeof(uintptr_t) >= sizeof(uint64_t))
                           ? reinterpret_cast<void*>(static_cast<uintptr_t>(seen_version_))
                           : static_cast<void*>(&seen_version_);
            return futex::enter_wait_on_address(t, &state_->version, &detail::watch_check_changed, state, ud) != futex::enter_result::parked;
        }

        bool enter_changed_until(const task& t, enter_state& state, enter_state& timer_state, fast_task::time_point time_point) {
            if (!state_)
                return true;
            uint64_t raw = state_->version.load(std::memory_order_acquire);
            if ((raw & detail::watch_closed_bit) != 0 || (raw >> detail::watch_version_shift) != seen_version_)
                return true;
            void* ud = (sizeof(uintptr_t) >= sizeof(uint64_t))
                           ? reinterpret_cast<void*>(static_cast<uintptr_t>(seen_version_))
                           : static_cast<void*>(&seen_version_);
            return futex::enter_wait_on_address_until(t, &state_->version, &detail::watch_check_changed, state, timer_state, time_point, ud) != futex::enter_result::parked;
        }

    private:
        struct changed_policy {
            static constexpr bool timed = false;
            watch_receiver& rx;
            bool result = false;

            explicit changed_policy(watch_receiver& r) noexcept : rx(r) {}

            bool try_resolve(bool) noexcept {
                if (!rx.state_) {
                    result = false;
                    return true;
                }
                uint64_t raw = rx.state_->version.load(std::memory_order_acquire);
                uint64_t cur_ver = raw >> detail::watch_version_shift;
                if (cur_ver != rx.seen_version_) {
                    rx.seen_version_ = cur_ver;
                    result = true;
                    return true;
                }
                if ((raw & detail::watch_closed_bit) != 0) {
                    result = false;
                    return true;
                }
                return false;
            }

            bool enter(const task& t, enter_state& st) {
                return rx.enter_changed(t, st);
            }

            bool take_result() const noexcept { return result; }
        };

    public:
        [[nodiscard]] auto async_changed() {
            return detail::coro_enter_awaiter<changed_policy>(*this);
        }
    };

    // 1-to-N latest-value broadcast channel.
    // Writers never block on slow subscribers; zero allocations per update.
    template <class T>
    class watch_channel {
        std::shared_ptr<detail::watch_state<T>> state_;

    public:
        template <class... Args>
        explicit watch_channel(Args&&... args)
            : state_(std::make_shared<detail::watch_state<T>>(std::forward<Args>(args)...)) {}

        watch_channel(const watch_channel&) = delete;
        watch_channel& operator=(const watch_channel&) = delete;
        watch_channel(watch_channel&&) noexcept = default;
        watch_channel& operator=(watch_channel&&) noexcept = default;

        ~watch_channel() {
            close();
        }

        watch_receiver<T> subscribe() const noexcept {
            return watch_receiver<T>(state_);
        }

        bool send(const T& value) {
            return send_impl(value);
        }

        bool send(T&& value) {
            return send_impl(std::move(value));
        }

    private:
        template <class V>
        bool send_impl(V&& value) {
            if (!state_)
                return false;
            uint64_t prev = 0;
            {
                fast_task::lock_guard<typename detail::watch_state<T>::lock_t> guard(state_->lock);
                prev = state_->version.load(std::memory_order_acquire);
                if ((prev & detail::watch_closed_bit) != 0)
                    return false;
                state_->value = std::forward<V>(value);
                while (!state_->version.compare_exchange_weak(
                    prev,
                    (prev + detail::watch_version_inc) & ~detail::watch_waiter_bit,
                    std::memory_order_seq_cst,
                    std::memory_order_acquire
                )) {
                    if ((prev & detail::watch_closed_bit) != 0)
                        return false;
                }
            }
            if ((prev & detail::watch_waiter_bit) != 0)
                futex::wake_on_address(&state_->version, SIZE_MAX);
            return true;
        }

    public:

        T borrow_copy() const {
            if (!state_)
                throw std::logic_error("watch_channel is moved-from");
            fast_task::lock_guard<typename detail::watch_state<T>::lock_t> guard(state_->lock);
            return state_->value;
        }

        void close() noexcept {
            if (!state_)
                return;
            uint64_t prev = state_->version.load(std::memory_order_acquire);
            while (!state_->version.compare_exchange_weak(
                prev,
                (prev | detail::watch_closed_bit) & ~detail::watch_waiter_bit,
                std::memory_order_acq_rel,
                std::memory_order_acquire
            )) {
            }
            if ((prev & detail::watch_waiter_bit) != 0)
                futex::wake_on_address(&state_->version, SIZE_MAX);
        }

        bool is_closed() const noexcept {
            return !state_ || (state_->version.load(std::memory_order_acquire) & detail::watch_closed_bit) != 0;
        }
    };
}

#endif /* FAST_TASK_INCLUDE_TASK_WATCH_CHANNEL */
