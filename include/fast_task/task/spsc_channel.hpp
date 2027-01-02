// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_TASK_SPSC_CHANNEL
#define FAST_TASK_INCLUDE_TASK_SPSC_CHANNEL

#include "../clock.hpp"
#include "../futex.hpp"
#include "channel.hpp"
#include "enter_state.hpp"
#include "task.hpp"
#include <atomic>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <new>
#include <optional>
#include <stdexcept>
#include <utility>

    #include "../coroutine/core.hpp"
    #include <concepts>
    #include <coroutine>

namespace fast_task {
    // Wait-free Single-Producer / Single-Consumer bounded ring buffer channel.
    // Fast path uses zero atomic RMWs (load/store with cached remote indices).
    // Slow path (empty/full) parks via fast_task::futex and supports enter_* & foreign coroutines.
    template <class T>
    class spsc_channel : public detail::bounded_channel_sync_ops<spsc_channel<T>, T> {
        friend class detail::bounded_channel_sync_ops<spsc_channel<T>, T>;
        struct alignas(alignof(T) > 64 ? alignof(T) : 64) slot_t {
            alignas(T) std::byte storage[sizeof(T)];

            T* ptr() noexcept {
                return std::launder(reinterpret_cast<T*>(storage));
            }
        };

        struct alignas(64) futex_word {
            std::atomic<uint64_t> bits{0};
            spsc_channel* owner = nullptr;
        };

        size_t capacity_;
        size_t mask_;
        std::unique_ptr<slot_t[]> slots_;

        alignas(64) std::atomic<size_t> head_{0};
        size_t cached_tail_ = 0;

        alignas(64) std::atomic<size_t> tail_{0};
        size_t cached_head_ = 0;

        futex_word recv_futex_;
        futex_word send_futex_;

        bool has_item() const noexcept {
            return head_.load(std::memory_order_seq_cst) != tail_.load(std::memory_order_seq_cst);
        }

        bool has_space() const noexcept {
            const size_t h = head_.load(std::memory_order_seq_cst);
            const size_t t = tail_.load(std::memory_order_seq_cst);
            return (h - t) < capacity_;
        }

        static futex::check_result check_recv_ready(void* addr, void* user_data) noexcept {
            auto& bits = *reinterpret_cast<std::atomic<uint64_t>*>(addr);
            auto* self = static_cast<spsc_channel*>(user_data);
            uint64_t prev = bits.fetch_or(detail::channel_has_waiter_bit, std::memory_order_seq_cst);
            if ((prev & detail::channel_closed_bit) != 0)
                return futex::check_result::ready;
            return self->has_item() ? futex::check_result::ready : futex::check_result::park;
        }

        static futex::check_result check_send_ready(void* addr, void* user_data) noexcept {
            auto& bits = *reinterpret_cast<std::atomic<uint64_t>*>(addr);
            auto* self = static_cast<spsc_channel*>(user_data);
            uint64_t prev = bits.fetch_or(detail::channel_has_waiter_bit, std::memory_order_seq_cst);
            if ((prev & detail::channel_closed_bit) != 0)
                return futex::check_result::ready;
            return self->has_space() ? futex::check_result::ready : futex::check_result::park;
        }

        void wake_receiver() noexcept {
            if ((recv_futex_.bits.load(std::memory_order_seq_cst) & detail::channel_has_waiter_bit) != 0)
                futex::wake_on_address(&recv_futex_.bits, 1);
        }

        void wake_sender() noexcept {
            if ((send_futex_.bits.load(std::memory_order_seq_cst) & detail::channel_has_waiter_bit) != 0)
                futex::wake_on_address(&send_futex_.bits, 1);
        }

    public:
        static constexpr bool is_lock_free = true;

        // Capacity is rounded up to the next power of 2 (minimum 2) for single-cycle bitmask indexing.
        explicit spsc_channel(size_t min_capacity) {
            if (min_capacity == 0 || min_capacity > (size_t(1) << (sizeof(size_t) * 8 - 1)))
                throw std::invalid_argument("spsc_channel capacity out of range");
            size_t cap = std::bit_ceil(min_capacity < 2 ? size_t(2) : min_capacity);
            capacity_ = cap;
            mask_ = cap - 1;
            slots_ = std::make_unique<slot_t[]>(capacity_);
            recv_futex_.owner = this;
            send_futex_.owner = this;
        }

        spsc_channel(const spsc_channel&) = delete;
        spsc_channel& operator=(const spsc_channel&) = delete;
        spsc_channel(spsc_channel&&) = delete;
        spsc_channel& operator=(spsc_channel&&) = delete;

        ~spsc_channel() {
            close();
            while (try_recv().has_value()) {
            }
        }

        void close() noexcept {
            const uint64_t rprev = recv_futex_.bits.exchange(detail::channel_closed_bit, std::memory_order_seq_cst);
            const uint64_t sprev = send_futex_.bits.exchange(detail::channel_closed_bit, std::memory_order_seq_cst);
            if ((rprev & detail::channel_has_waiter_bit) != 0)
                futex::wake_on_address(&recv_futex_.bits, SIZE_MAX);
            if ((sprev & detail::channel_has_waiter_bit) != 0)
                futex::wake_on_address(&send_futex_.bits, SIZE_MAX);
        }

        bool is_closed() const noexcept {
            return (recv_futex_.bits.load(std::memory_order_acquire) & detail::channel_closed_bit) != 0;
        }

        size_t capacity() const noexcept {
            return capacity_;
        }

        size_t size() const noexcept {
            const size_t h = head_.load(std::memory_order_acquire);
            const size_t t = tail_.load(std::memory_order_acquire);
            return h - t;
        }

        bool empty() const noexcept {
            return !has_item();
        }

        template <class... Args>
        bool try_emplace(Args&&... args) {
            if (is_closed())
                return false;
            const size_t h = head_.load(std::memory_order_relaxed);
            if (h - cached_tail_ >= capacity_) {
                cached_tail_ = tail_.load(std::memory_order_acquire);
                if (h - cached_tail_ >= capacity_)
                    return false;
            }
            ::new (static_cast<void*>(slots_[h & mask_].storage)) T(std::forward<Args>(args)...);
            head_.store(h + 1, std::memory_order_release);
            std::atomic_thread_fence(std::memory_order_seq_cst);
            wake_receiver();
            return true;
        }

        bool try_send(const T& value) {
            return try_emplace(value);
        }

        bool try_send(T&& value) {
            return try_emplace(std::move(value));
        }

        std::optional<T> try_recv() {
            const size_t t = tail_.load(std::memory_order_relaxed);
            if (t == cached_head_) {
                cached_head_ = head_.load(std::memory_order_acquire);
                if (t == cached_head_)
                    return std::nullopt;
            }
            slot_t& slot = slots_[t & mask_];
            struct destroy_guard {
                T* p;
                std::atomic<size_t>& tail;
                size_t next;
                ~destroy_guard() noexcept {
                    std::destroy_at(p);
                    tail.store(next, std::memory_order_release);
                }
            } dg{slot.ptr(), tail_, t + 1};
            std::optional<T> res(std::move(*slot.ptr()));
            std::atomic_thread_fence(std::memory_order_seq_cst);
            wake_sender();
            return res;
        }

        bool enter_send(const task& t, enter_state& state) {
            if (has_space() || is_closed())
                return true;
            return futex::enter_wait_on_address(t, &send_futex_.bits, &check_send_ready, state, this) != futex::enter_result::parked;
        }

        bool enter_send_until(const task& t, enter_state& state, enter_state& timer_state, fast_task::time_point time_point) {
            if (has_space() || is_closed())
                return true;
            return futex::enter_wait_on_address_until(t, &send_futex_.bits, &check_send_ready, state, timer_state, time_point, this) != futex::enter_result::parked;
        }

        bool enter_recv(const task& t, enter_state& state) {
            if (has_item() || is_closed())
                return true;
            return futex::enter_wait_on_address(t, &recv_futex_.bits, &check_recv_ready, state, this) != futex::enter_result::parked;
        }

        bool enter_recv_until(const task& t, enter_state& state, enter_state& timer_state, fast_task::time_point time_point) {
            if (has_item() || is_closed())
                return true;
            return futex::enter_wait_on_address_until(t, &recv_futex_.bits, &check_recv_ready, state, timer_state, time_point, this) != futex::enter_result::parked;
        }

        [[nodiscard]] auto async_send(T value) {
            return detail::channel_send_awaiter<spsc_channel, T>(*this, std::move(value));
        }

        [[nodiscard]] auto async_send_until(T value, fast_task::time_point time_point) {
            return detail::channel_send_until_awaiter<spsc_channel, T>(*this, std::move(value), time_point);
        }

        template <class Rep, class Period>
        [[nodiscard]] auto async_send_for(T value, const std::chrono::duration<Rep, Period>& duration) {
            return async_send_until(std::move(value), fast_task::deadline_after(duration));
        }

        [[nodiscard]] auto async_recv() {
            return detail::channel_recv_awaiter<spsc_channel, T>(*this);
        }

        [[nodiscard]] auto async_recv_until(fast_task::time_point time_point) {
            return detail::channel_recv_until_awaiter<spsc_channel, T>(*this, time_point);
        }

        template <class Rep, class Period>
        [[nodiscard]] auto async_recv_for(const std::chrono::duration<Rep, Period>& duration) {
            return async_recv_until(fast_task::deadline_after(duration));
        }
    };
}

#endif /* FAST_TASK_INCLUDE_TASK_SPSC_CHANNEL */
