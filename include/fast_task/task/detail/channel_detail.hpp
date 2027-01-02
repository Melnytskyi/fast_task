// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_TASK_DETAIL_CHANNEL_DETAIL
#define FAST_TASK_INCLUDE_TASK_DETAIL_CHANNEL_DETAIL

#include "../mutex.hpp"
#include "../../clock.hpp"
#include "../../futex.hpp"
#include "../../native/spin_lock.hpp"
#include "../enter_state.hpp"
#include "../task.hpp"
#include "coro_enter_awaiter.hpp"
namespace fast_task {
    namespace detail {
        inline constexpr uint64_t channel_closed_bit = 1ull << 0;
        inline constexpr uint64_t channel_has_waiter_bit = 1ull << 1;

        template <class Channel, class T, bool Timed>
        struct channel_send_policy {
            static constexpr bool timed = Timed;
            Channel& ch;
            T value;
            fast_task::time_point deadline{};
            bool result = false;

            channel_send_policy(Channel& c, T&& v, fast_task::time_point dl = {}) noexcept(std::is_nothrow_move_constructible_v<T>)
                : ch(c), value(std::move(v)), deadline(dl) {}

            bool try_resolve(bool timed_out_flag) {
                if (ch.try_send(std::move(value))) {
                    result = true;
                    return true;
                }
                if (ch.is_closed()) {
                    result = false;
                    return true;
                }
                if constexpr (Timed) {
                    if (timed_out_flag || (!fast_task::is_no_deadline(deadline) && fast_task::clock::now() >= deadline)) {
                        result = false;
                        return true;
                    }
                }
                return false;
            }

            bool enter(const task& t, enter_state& st, enter_state& timer_st) requires Timed {
                return ch.enter_send_until(t, st, timer_st, deadline);
            }

            bool enter(const task& t, enter_state& st) requires (!Timed) {
                return ch.enter_send(t, st);
            }

            bool take_result() const noexcept { return result; }
        };

        template <class Channel, class T, bool Timed>
        struct channel_recv_policy {
            static constexpr bool timed = Timed;
            Channel& ch;
            fast_task::time_point deadline{};
            std::optional<T> result{};

            explicit channel_recv_policy(Channel& c, fast_task::time_point dl = {}) noexcept
                : ch(c), deadline(dl) {}

            bool try_resolve(bool timed_out_flag) {
                result = ch.try_recv();
                if (result.has_value())
                    return true;
                if (ch.is_closed()) {
                    result = ch.try_recv();
                    return true;
                }
                if constexpr (Timed) {
                    if (timed_out_flag || (!fast_task::is_no_deadline(deadline) && fast_task::clock::now() >= deadline))
                        return true;
                }
                return false;
            }

            bool enter(const task& t, enter_state& st, enter_state& timer_st) requires Timed {
                return ch.enter_recv_until(t, st, timer_st, deadline);
            }

            bool enter(const task& t, enter_state& st) requires (!Timed) {
                return ch.enter_recv(t, st);
            }

            std::optional<T> take_result() noexcept { return std::move(result); }
        };

        template <class Channel, class T>
        using channel_send_awaiter = coro_enter_awaiter<channel_send_policy<Channel, T, false>>;

        template <class Channel, class T>
        using channel_send_until_awaiter = coro_enter_awaiter<channel_send_policy<Channel, T, true>>;

        template <class Channel, class T>
        using channel_recv_awaiter = coro_enter_awaiter<channel_recv_policy<Channel, T, false>>;

        template <class Channel, class T>
        using channel_recv_until_awaiter = coro_enter_awaiter<channel_recv_policy<Channel, T, true>>;

        // =========================================================================
        // Shared CRTP channel protocol (sync + coroutine awaiters) for bounded channels
        // =========================================================================
        template <class Derived, class T>
        class bounded_channel_sync_ops {
            Derived& self() noexcept {
                return *static_cast<Derived*>(this);
            }

        public:
            template <class... Args>
            bool emplace(Args&&... args) {
                T tmp(std::forward<Args>(args)...);
                return send(std::move(tmp));
            }

            bool send(const T& value) {
                if (self().try_send(value))
                    return true;
                while (!self().is_closed()) {
                    futex::wait_on_address(&self().send_futex_.bits, &Derived::check_send_ready, &self());
                    if (self().try_send(value))
                        return true;
                }
                return false;
            }

            bool send(T&& value) {
                if (self().try_send(std::move(value)))
                    return true;
                while (!self().is_closed()) {
                    futex::wait_on_address(&self().send_futex_.bits, &Derived::check_send_ready, &self());
                    if (self().try_send(std::move(value)))
                        return true;
                }
                return false;
            }

            bool send_until(T value, fast_task::time_point time_point) {
                if (self().try_send(std::move(value)))
                    return true;
                while (!self().is_closed()) {
                    if (!futex::wait_on_address_until(&self().send_futex_.bits, &Derived::check_send_ready, time_point, &self()))
                        return self().try_send(std::move(value));
                    if (self().try_send(std::move(value)))
                        return true;
                }
                return false;
            }

            template <class Rep, class Period>
            bool send_for(T value, const std::chrono::duration<Rep, Period>& duration) {
                return send_until(std::move(value), fast_task::deadline_after(duration));
            }

            std::optional<T> recv() {
                if (auto v = self().try_recv())
                    return v;
                for (;;) {
                    if (self().is_closed())
                        return self().try_recv();
                    futex::wait_on_address(&self().recv_futex_.bits, &Derived::check_recv_ready, &self());
                    if (auto v = self().try_recv())
                        return v;
                    if (self().is_closed())
                        return self().try_recv();
                }
            }

            std::optional<T> recv_until(fast_task::time_point time_point) {
                if (auto v = self().try_recv())
                    return v;
                for (;;) {
                    if (self().is_closed())
                        return self().try_recv();
                    if (!futex::wait_on_address_until(&self().recv_futex_.bits, &Derived::check_recv_ready, time_point, &self()))
                        return self().try_recv();
                    if (auto v = self().try_recv())
                        return v;
                    if (self().is_closed())
                        return self().try_recv();
                }
            }

            template <class Rep, class Period>
            std::optional<T> recv_for(const std::chrono::duration<Rep, Period>& duration) {
                return recv_until(fast_task::deadline_after(duration));
            }

            [[nodiscard]] auto async_send(T value) {
                return channel_send_awaiter<Derived, T>(self(), std::move(value));
            }

            [[nodiscard]] auto async_send_until(T value, fast_task::time_point time_point) {
                return channel_send_until_awaiter<Derived, T>(self(), std::move(value), time_point);
            }

            template <class Rep, class Period>
            [[nodiscard]] auto async_send_for(T value, const std::chrono::duration<Rep, Period>& duration) {
                return async_send_until(std::move(value), fast_task::deadline_after(duration));
            }

            [[nodiscard]] auto async_recv() {
                return channel_recv_awaiter<Derived, T>(self());
            }

            [[nodiscard]] auto async_recv_until(fast_task::time_point time_point) {
                return channel_recv_until_awaiter<Derived, T>(self(), time_point);
            }

            template <class Rep, class Period>
            [[nodiscard]] auto async_recv_for(const std::chrono::duration<Rep, Period>& duration) {
                return async_recv_until(fast_task::deadline_after(duration));
            }
        };

        // =========================================================================
        // Bounded channel: Lock-free Vyukov MPMC ring buffer (even/odd sequence)
        // Selected for nothrow-movable & nothrow-destructible T.
        // Supports any capacity >= 1 (power-of-2 uses bitmask; arbitrary uses modulo).
        // =========================================================================
        template <class T>
        class bounded_channel_lockfree : public bounded_channel_sync_ops<bounded_channel_lockfree<T>, T> {
            friend class bounded_channel_sync_ops<bounded_channel_lockfree<T>, T>;
            struct alignas(64) slot_t {
                std::atomic<size_t> seq{0};
                alignas(T) std::byte storage[sizeof(T)];

                T* ptr() noexcept {
                    return std::launder(reinterpret_cast<T*>(storage));
                }
            };

            struct alignas(64) futex_word {
                std::atomic<uint64_t> bits{0};
                bounded_channel_lockfree* owner = nullptr;
            };

            size_t capacity_;
            size_t mask_;
            std::unique_ptr<slot_t[]> slots_;

            alignas(64) std::atomic<size_t> enqueue_pos_{0};
            alignas(64) std::atomic<size_t> dequeue_pos_{0};
            futex_word recv_futex_;
            futex_word send_futex_;

            size_t index_of(size_t pos) const noexcept {
                return mask_ ? (pos & mask_) : (pos % capacity_);
            }

            bool has_ready_item() const noexcept {
                size_t pos = dequeue_pos_.load(std::memory_order_acquire);
                for (;;) {
                    const size_t seq = slots_[index_of(pos)].seq.load(std::memory_order_seq_cst);
                    const ptrdiff_t diff = static_cast<ptrdiff_t>(seq) - static_cast<ptrdiff_t>(pos * 2 + 1);
                    if (diff == 0)
                        return true;
                    if (diff < 0)
                        return false;
                    pos = dequeue_pos_.load(std::memory_order_acquire);
                }
            }

            bool has_free_slot() const noexcept {
                size_t pos = enqueue_pos_.load(std::memory_order_acquire);
                for (;;) {
                    const size_t seq = slots_[index_of(pos)].seq.load(std::memory_order_seq_cst);
                    const ptrdiff_t diff = static_cast<ptrdiff_t>(seq) - static_cast<ptrdiff_t>(pos * 2);
                    if (diff == 0)
                        return true;
                    if (diff < 0)
                        return false;
                    pos = enqueue_pos_.load(std::memory_order_acquire);
                }
            }

            static futex::check_result check_recv_ready(void* addr, void* user_data) noexcept {
                auto& bits = *reinterpret_cast<std::atomic<uint64_t>*>(addr);
                auto* self = static_cast<bounded_channel_lockfree*>(user_data);
                uint64_t prev = bits.fetch_or(channel_has_waiter_bit, std::memory_order_seq_cst);
                if ((prev & channel_closed_bit) != 0)
                    return futex::check_result::ready;
                return self->has_ready_item() ? futex::check_result::ready : futex::check_result::park;
            }

            static futex::check_result check_send_ready(void* addr, void* user_data) noexcept {
                auto& bits = *reinterpret_cast<std::atomic<uint64_t>*>(addr);
                auto* self = static_cast<bounded_channel_lockfree*>(user_data);
                uint64_t prev = bits.fetch_or(channel_has_waiter_bit, std::memory_order_seq_cst);
                if ((prev & channel_closed_bit) != 0)
                    return futex::check_result::ready;
                return self->has_free_slot() ? futex::check_result::ready : futex::check_result::park;
            }

            void wake_one_receiver() noexcept {
                if ((recv_futex_.bits.load(std::memory_order_seq_cst) & channel_has_waiter_bit) != 0)
                    futex::wake_on_address(&recv_futex_.bits, 1);
            }

            void wake_one_sender() noexcept {
                if ((send_futex_.bits.load(std::memory_order_seq_cst) & channel_has_waiter_bit) != 0)
                    futex::wake_on_address(&send_futex_.bits, 1);
            }

            template <class... Args>
            bool try_emplace_impl(Args&&... args) {
                if (is_closed())
                    return false;

                if constexpr (std::is_nothrow_constructible_v<T, Args&&...>) {
                    size_t pos = enqueue_pos_.load(std::memory_order_relaxed);
                    for (;;) {
                        slot_t& slot = slots_[index_of(pos)];
                        const size_t seq = slot.seq.load(std::memory_order_acquire);
                        const ptrdiff_t diff = static_cast<ptrdiff_t>(seq) - static_cast<ptrdiff_t>(pos * 2);
                        if (diff == 0) {
                            if (enqueue_pos_.compare_exchange_weak(pos, pos + 1, std::memory_order_relaxed, std::memory_order_relaxed)) {
                                ::new (static_cast<void*>(slot.storage)) T(std::forward<Args>(args)...);
                                slot.seq.store(pos * 2 + 1, std::memory_order_seq_cst);
                                wake_one_receiver();
                                return true;
                            }
                        } else if (diff < 0) {
                            return false; // full
                        } else {
                            pos = enqueue_pos_.load(std::memory_order_relaxed);
                        }
                        if (is_closed())
                            return false;
                    }
                } else {
                    T tmp(std::forward<Args>(args)...);
                    size_t pos = enqueue_pos_.load(std::memory_order_relaxed);
                    for (;;) {
                        slot_t& slot = slots_[index_of(pos)];
                        const size_t seq = slot.seq.load(std::memory_order_acquire);
                        const ptrdiff_t diff = static_cast<ptrdiff_t>(seq) - static_cast<ptrdiff_t>(pos * 2);
                        if (diff == 0) {
                            if (enqueue_pos_.compare_exchange_weak(pos, pos + 1, std::memory_order_relaxed, std::memory_order_relaxed)) {
                                ::new (static_cast<void*>(slot.storage)) T(std::move(tmp));
                                slot.seq.store(pos * 2 + 1, std::memory_order_seq_cst);
                                wake_one_receiver();
                                return true;
                            }
                        } else if (diff < 0) {
                            return false; // full
                        } else {
                            pos = enqueue_pos_.load(std::memory_order_relaxed);
                        }
                        if (is_closed())
                            return false;
                    }
                }
            }

        public:
            static constexpr bool is_lock_free = true;

            explicit bounded_channel_lockfree(size_t capacity)
                : capacity_(capacity), mask_((capacity >= 2 && (capacity & (capacity - 1)) == 0) ? (capacity - 1) : 0) {
                if (capacity_ == 0)
                    throw std::invalid_argument("bounded_channel capacity must be >= 1");
                slots_ = std::make_unique<slot_t[]>(capacity_);
                for (size_t i = 0; i < capacity_; ++i)
                    slots_[i].seq.store(i * 2, std::memory_order_relaxed);
                recv_futex_.owner = this;
                send_futex_.owner = this;
            }

            bounded_channel_lockfree(const bounded_channel_lockfree&) = delete;
            bounded_channel_lockfree& operator=(const bounded_channel_lockfree&) = delete;
            bounded_channel_lockfree(bounded_channel_lockfree&&) = delete;
            bounded_channel_lockfree& operator=(bounded_channel_lockfree&&) = delete;

            ~bounded_channel_lockfree() {
                close();
                while (try_recv().has_value()) {
                }
            }

            void close() noexcept {
                const uint64_t rprev = recv_futex_.bits.exchange(channel_closed_bit, std::memory_order_seq_cst);
                const uint64_t sprev = send_futex_.bits.exchange(channel_closed_bit, std::memory_order_seq_cst);
                if ((rprev & channel_has_waiter_bit) != 0)
                    futex::wake_on_address(&recv_futex_.bits, SIZE_MAX);
                if ((sprev & channel_has_waiter_bit) != 0)
                    futex::wake_on_address(&send_futex_.bits, SIZE_MAX);
            }

            bool is_closed() const noexcept {
                return (recv_futex_.bits.load(std::memory_order_acquire) & channel_closed_bit) != 0;
            }

            size_t capacity() const noexcept {
                return capacity_;
            }

            size_t size() const noexcept {
                const size_t enq = enqueue_pos_.load(std::memory_order_acquire);
                const size_t deq = dequeue_pos_.load(std::memory_order_acquire);
                if (enq <= deq)
                    return 0;
                const size_t diff = enq - deq;
                return diff > capacity_ ? capacity_ : diff;
            }

            bool empty() const noexcept {
                return !has_ready_item();
            }

            template <class... Args>
            bool try_emplace(Args&&... args) {
                return try_emplace_impl(std::forward<Args>(args)...);
            }

            bool try_send(const T& value) {
                return try_emplace_impl(value);
            }

            bool try_send(T&& value) {
                return try_emplace_impl(std::move(value));
            }

            std::optional<T> try_recv() noexcept {
                size_t pos = dequeue_pos_.load(std::memory_order_relaxed);
                for (;;) {
                    slot_t& slot = slots_[index_of(pos)];
                    const size_t seq = slot.seq.load(std::memory_order_acquire);
                    const ptrdiff_t diff = static_cast<ptrdiff_t>(seq) - static_cast<ptrdiff_t>(pos * 2 + 1);
                    if (diff == 0) {
                        if (dequeue_pos_.compare_exchange_weak(pos, pos + 1, std::memory_order_relaxed, std::memory_order_relaxed)) {
                            std::optional<T> res(std::move(*slot.ptr()));
                            std::destroy_at(slot.ptr());
                            slot.seq.store((pos + capacity_) * 2, std::memory_order_seq_cst);
                            wake_one_sender();
                            return res;
                        }
                    } else if (diff < 0) {
                        return std::nullopt; // empty
                    } else {
                        pos = dequeue_pos_.load(std::memory_order_relaxed);
                    }
                }
            }

            // Low-level readiness registration API for foreign coroutines / custom schedulers.
            // Returns true if space is available or channel is closed right now;
            // returns false if `t` was registered to be woken on space/close.
            bool enter_send(const task& t, enter_state& state) {
                if (has_free_slot() || is_closed())
                    return true;
                return futex::enter_wait_on_address(t, &send_futex_.bits, &check_send_ready, state, this) != futex::enter_result::parked;
            }

            bool enter_send_until(const task& t, enter_state& state, enter_state& timer_state, fast_task::time_point time_point) {
                if (has_free_slot() || is_closed())
                    return true;
                return futex::enter_wait_on_address_until(t, &send_futex_.bits, &check_send_ready, state, timer_state, time_point, this) != futex::enter_result::parked;
            }

            bool enter_recv(const task& t, enter_state& state) {
                if (has_ready_item() || is_closed())
                    return true;
                return futex::enter_wait_on_address(t, &recv_futex_.bits, &check_recv_ready, state, this) != futex::enter_result::parked;
            }

            bool enter_recv_until(const task& t, enter_state& state, enter_state& timer_state, fast_task::time_point time_point) {
                if (has_ready_item() || is_closed())
                    return true;
                return futex::enter_wait_on_address_until(t, &recv_futex_.bits, &check_recv_ready, state, timer_state, time_point, this) != futex::enter_result::parked;
            }
        };

        // =========================================================================
        // Bounded channel: Exception-safe blocking fallback
        // Selected when T's move constructor or destructor may throw.
        // =========================================================================
        template <class T>
        class bounded_channel_blocking : public bounded_channel_sync_ops<bounded_channel_blocking<T>, T> {
            friend class bounded_channel_sync_ops<bounded_channel_blocking<T>, T>;
            struct futex_word {
                std::atomic<uint64_t> bits{0};
                bounded_channel_blocking* owner = nullptr;
            };

            mutable fast_task::native::spin_lock mut_;
            size_t capacity_;
            std::vector<std::optional<T>> ring_;
            size_t head_ = 0;
            size_t tail_ = 0;
            size_t count_ = 0;
            futex_word recv_futex_;
            futex_word send_futex_;

            bool closed_locked() const noexcept {
                return (recv_futex_.bits.load(std::memory_order_acquire) & channel_closed_bit) != 0;
            }

            static futex::check_result check_recv_ready(void* addr, void* user_data) noexcept {
                auto& bits = *reinterpret_cast<std::atomic<uint64_t>*>(addr);
                auto* self = static_cast<bounded_channel_blocking*>(user_data);
                bits.fetch_or(channel_has_waiter_bit, std::memory_order_seq_cst);
                fast_task::lock_guard<fast_task::native::spin_lock> guard(self->mut_);
                return (self->count_ > 0 || self->closed_locked()) ? futex::check_result::ready : futex::check_result::park;
            }

            static futex::check_result check_send_ready(void* addr, void* user_data) noexcept {
                auto& bits = *reinterpret_cast<std::atomic<uint64_t>*>(addr);
                auto* self = static_cast<bounded_channel_blocking*>(user_data);
                bits.fetch_or(channel_has_waiter_bit, std::memory_order_seq_cst);
                fast_task::lock_guard<fast_task::native::spin_lock> guard(self->mut_);
                return (self->count_ < self->capacity_ || self->closed_locked()) ? futex::check_result::ready : futex::check_result::park;
            }

            void wake_one_receiver() noexcept {
                if ((recv_futex_.bits.load(std::memory_order_seq_cst) & channel_has_waiter_bit) != 0)
                    futex::wake_on_address(&recv_futex_.bits, 1);
            }

            void wake_one_sender() noexcept {
                if ((send_futex_.bits.load(std::memory_order_seq_cst) & channel_has_waiter_bit) != 0)
                    futex::wake_on_address(&send_futex_.bits, 1);
            }

        public:
            static constexpr bool is_lock_free = false;

            explicit bounded_channel_blocking(size_t capacity)
                : capacity_(capacity), ring_(capacity) {
                if (capacity_ == 0)
                    throw std::invalid_argument("bounded_channel capacity must be >= 1");
                recv_futex_.owner = this;
                send_futex_.owner = this;
            }

            bounded_channel_blocking(const bounded_channel_blocking&) = delete;
            bounded_channel_blocking& operator=(const bounded_channel_blocking&) = delete;
            bounded_channel_blocking(bounded_channel_blocking&&) = delete;
            bounded_channel_blocking& operator=(bounded_channel_blocking&&) = delete;

            ~bounded_channel_blocking() {
                close();
            }

            void close() {
                uint64_t rprev = 0;
                uint64_t sprev = 0;
                {
                    fast_task::lock_guard<fast_task::native::spin_lock> guard(mut_);
                    rprev = recv_futex_.bits.exchange(channel_closed_bit, std::memory_order_seq_cst);
                    sprev = send_futex_.bits.exchange(channel_closed_bit, std::memory_order_seq_cst);
                }
                if ((rprev & channel_has_waiter_bit) != 0)
                    futex::wake_on_address(&recv_futex_.bits, SIZE_MAX);
                if ((sprev & channel_has_waiter_bit) != 0)
                    futex::wake_on_address(&send_futex_.bits, SIZE_MAX);
            }

            bool is_closed() const noexcept {
                return (recv_futex_.bits.load(std::memory_order_acquire) & channel_closed_bit) != 0;
            }

            size_t capacity() const noexcept {
                return capacity_;
            }

            size_t size() const {
                fast_task::lock_guard<fast_task::native::spin_lock> guard(mut_);
                return count_;
            }

            bool empty() const {
                fast_task::lock_guard<fast_task::native::spin_lock> guard(mut_);
                return count_ == 0;
            }

            template <class... Args>
            bool try_emplace(Args&&... args) {
                {
                    fast_task::lock_guard<fast_task::native::spin_lock> guard(mut_);
                    if (closed_locked() || count_ >= capacity_)
                        return false;
                    ring_[tail_].emplace(std::forward<Args>(args)...);
                    tail_ = (tail_ + 1 == capacity_) ? 0 : (tail_ + 1);
                    ++count_;
                }
                wake_one_receiver();
                return true;
            }

            bool try_send(const T& value) {
                return try_emplace(value);
            }

            bool try_send(T&& value) {
                return try_emplace(std::move(value));
            }

            std::optional<T> try_recv() {
                std::optional<T> res;
                {
                    fast_task::lock_guard<fast_task::native::spin_lock> guard(mut_);
                    if (count_ == 0)
                        return std::nullopt;
                    res.emplace(std::move(*ring_[head_]));
                    ring_[head_].reset();
                    head_ = (head_ + 1 == capacity_) ? 0 : (head_ + 1);
                    --count_;
                }
                wake_one_sender();
                return res;
            }

            bool enter_send(const task& t, enter_state& state) {
                return futex::enter_wait_on_address(t, &send_futex_.bits, &check_send_ready, state, this) != futex::enter_result::parked;
            }

            bool enter_send_until(const task& t, enter_state& state, enter_state& timer_state, fast_task::time_point time_point) {
                return futex::enter_wait_on_address_until(t, &send_futex_.bits, &check_send_ready, state, timer_state, time_point, this) != futex::enter_result::parked;
            }

            bool enter_recv(const task& t, enter_state& state) {
                return futex::enter_wait_on_address(t, &recv_futex_.bits, &check_recv_ready, state, this) != futex::enter_result::parked;
            }

            bool enter_recv_until(const task& t, enter_state& state, enter_state& timer_state, fast_task::time_point time_point) {
                return futex::enter_wait_on_address_until(t, &recv_futex_.bits, &check_recv_ready, state, timer_state, time_point, this) != futex::enter_result::parked;
            }
        };

        // =========================================================================
        // Unbounded channel: Chunked 64-slot block queue using native::spin_lock
        // (fast_task::mutex cannot be locked from stackless task_coro or under a
        // futex bucket lock without risking deadlock/illegal swapCtx).
        // + futex parking on empty + enter_recv for foreign coroutines.
        // =========================================================================
        template <class T>
        class unbounded_channel_impl {
            inline static constexpr size_t block_size = 64;

            struct block_t {
                block_t* next = nullptr;
                size_t head = 0;
                size_t tail = 0;
                alignas(T) std::byte storage[block_size * sizeof(T)];

                T* slot(size_t i) noexcept {
                    return std::launder(reinterpret_cast<T*>(storage + i * sizeof(T)));
                }
            };

            struct alignas(64) futex_word {
                std::atomic<uint64_t> bits{0};
                unbounded_channel_impl* owner = nullptr;
            };

            using lock_t = fast_task::native::spin_lock;

            mutable lock_t lock_;
            block_t* head_block_ = nullptr;
            block_t* tail_block_ = nullptr;
            block_t* cached_block_ = nullptr;
            std::atomic<size_t> count_{0};
            futex_word recv_futex_;

            block_t* alloc_block() {
                if (cached_block_) {
                    block_t* b = cached_block_;
                    cached_block_ = nullptr;
                    b->next = nullptr;
                    b->head = 0;
                    b->tail = 0;
                    return b;
                }
                return new block_t();
            }

            void free_block(block_t* b) noexcept {
                if (!cached_block_) {
                    cached_block_ = b;
                } else {
                    delete b;
                }
            }

            static futex::check_result check_recv_ready(void* addr, void* user_data) noexcept {
                auto& bits = *reinterpret_cast<std::atomic<uint64_t>*>(addr);
                auto* self = static_cast<unbounded_channel_impl*>(user_data);
                uint64_t prev = bits.fetch_or(channel_has_waiter_bit, std::memory_order_seq_cst);
                if ((prev & channel_closed_bit) != 0)
                    return futex::check_result::ready;
                return self->count_.load(std::memory_order_seq_cst) != 0 ? futex::check_result::ready : futex::check_result::park;
            }

            void wake_one_receiver() noexcept {
                if ((recv_futex_.bits.load(std::memory_order_seq_cst) & channel_has_waiter_bit) != 0)
                    futex::wake_on_address(&recv_futex_.bits, 1);
            }

        public:
            static constexpr bool is_lock_free = false;

            unbounded_channel_impl() {
                recv_futex_.owner = this;
            }

            unbounded_channel_impl(const unbounded_channel_impl&) = delete;
            unbounded_channel_impl& operator=(const unbounded_channel_impl&) = delete;
            unbounded_channel_impl(unbounded_channel_impl&&) = delete;
            unbounded_channel_impl& operator=(unbounded_channel_impl&&) = delete;

            ~unbounded_channel_impl() {
                close();
                while (head_block_) {
                    block_t* b = head_block_;
                    head_block_ = b->next;
                    for (size_t i = b->head; i < b->tail; ++i)
                        std::destroy_at(b->slot(i));
                    delete b;
                }
                delete cached_block_;
            }

            void close() {
                uint64_t rprev = 0;
                {
                    fast_task::lock_guard<lock_t> guard(lock_);
                    rprev = recv_futex_.bits.exchange(channel_closed_bit, std::memory_order_seq_cst);
                }
                if ((rprev & channel_has_waiter_bit) != 0)
                    futex::wake_on_address(&recv_futex_.bits, SIZE_MAX);
            }

            bool is_closed() const noexcept {
                return (recv_futex_.bits.load(std::memory_order_acquire) & channel_closed_bit) != 0;
            }

            size_t size() const noexcept {
                return count_.load(std::memory_order_acquire);
            }

            bool empty() const noexcept {
                return count_.load(std::memory_order_acquire) == 0;
            }

            template <class... Args>
            bool emplace(Args&&... args) {
                {
                    fast_task::lock_guard<lock_t> guard(lock_);
                    if (is_closed())
                        return false;
                    if (!tail_block_ || tail_block_->tail == block_size) {
                        block_t* nb = alloc_block();
                        if (tail_block_)
                            tail_block_->next = nb;
                        else
                            head_block_ = nb;
                        tail_block_ = nb;
                    }
                    ::new (static_cast<void*>(tail_block_->storage + tail_block_->tail * sizeof(T))) T(std::forward<Args>(args)...);
                    ++tail_block_->tail;
                    count_.fetch_add(1, std::memory_order_seq_cst);
                }
                wake_one_receiver();
                return true;
            }

            bool send(const T& value) {
                return emplace(value);
            }

            bool send(T&& value) {
                return emplace(std::move(value));
            }

            bool try_send(const T& value) {
                return emplace(value);
            }

            bool try_send(T&& value) {
                return emplace(std::move(value));
            }

            std::optional<T> try_recv() {
                if (count_.load(std::memory_order_acquire) == 0)
                    return std::nullopt;
                fast_task::lock_guard<lock_t> guard(lock_);
                if (!head_block_ || head_block_->head == head_block_->tail)
                    return std::nullopt;
                T* ptr = head_block_->slot(head_block_->head);
                struct destroy_guard {
                    T* p;
                    unbounded_channel_impl* self;
                    ~destroy_guard() noexcept {
                        std::destroy_at(p);
                        ++self->head_block_->head;
                        self->count_.fetch_sub(1, std::memory_order_release);
                        if (self->head_block_->head == self->head_block_->tail) {
                            if (self->head_block_->next) {
                                block_t* old = self->head_block_;
                                self->head_block_ = old->next;
                                self->free_block(old);
                            } else {
                                self->head_block_->head = 0;
                                self->head_block_->tail = 0;
                            }
                        }
                    }
                } dg{ptr, this};
                std::optional<T> res(std::move(*ptr));
                return res;
            }

            std::optional<T> recv() {
                if (auto v = try_recv())
                    return v;
                for (;;) {
                    if (is_closed())
                        return try_recv();
                    futex::wait_on_address(&recv_futex_.bits, &check_recv_ready, this);
                    if (auto v = try_recv())
                        return v;
                    if (is_closed())
                        return try_recv();
                }
            }

            std::optional<T> recv_until(fast_task::time_point time_point) {
                if (auto v = try_recv())
                    return v;
                for (;;) {
                    if (is_closed())
                        return try_recv();
                    if (!futex::wait_on_address_until(&recv_futex_.bits, &check_recv_ready, time_point, this))
                        return try_recv();
                    if (auto v = try_recv())
                        return v;
                    if (is_closed())
                        return try_recv();
                }
            }

            template <class Rep, class Period>
            std::optional<T> recv_for(const std::chrono::duration<Rep, Period>& duration) {
                return recv_until(fast_task::deadline_after(duration));
            }

            // Low-level readiness registration API for foreign coroutines / custom schedulers.
            bool enter_recv(const task& t, enter_state& state) {
                if (count_.load(std::memory_order_acquire) != 0 || is_closed())
                    return true;
                return futex::enter_wait_on_address(t, &recv_futex_.bits, &check_recv_ready, state, this) != futex::enter_result::parked;
            }

            bool enter_recv_until(const task& t, enter_state& state, enter_state& timer_state, fast_task::time_point time_point) {
                if (count_.load(std::memory_order_acquire) != 0 || is_closed())
                    return true;
                return futex::enter_wait_on_address_until(t, &recv_futex_.bits, &check_recv_ready, state, timer_state, time_point, this) != futex::enter_result::parked;
            }

            [[nodiscard]] auto async_recv() {
                return channel_recv_awaiter<unbounded_channel_impl, T>(*this);
            }

            [[nodiscard]] auto async_recv_until(fast_task::time_point time_point) {
                return channel_recv_until_awaiter<unbounded_channel_impl, T>(*this, time_point);
            }

            template <class Rep, class Period>
            [[nodiscard]] auto async_recv_for(const std::chrono::duration<Rep, Period>& duration) {
                return async_recv_until(fast_task::deadline_after(duration));
            }
        };
    }

}
#endif /* FAST_TASK_INCLUDE_TASK_DETAIL_CHANNEL_DETAIL */
