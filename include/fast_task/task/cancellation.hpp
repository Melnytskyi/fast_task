// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_TASK_CANCELLATION
#define FAST_TASK_INCLUDE_TASK_CANCELLATION

#include "../clock.hpp"
#include "../futex.hpp"
#include "../native/spin_lock.hpp"
#include "enter_state.hpp"
#include "event.hpp"
#include "task.hpp"
#include <atomic>
#include <cstdint>
#include <memory>
#include <thread>
#include <utility>

#if __cplusplus >= 202002 || (defined(_MSVC_LANG) && _MSVC_LANG >= 202002)
    #include "../coroutine/core.hpp"
    #include <concepts>
    #include <coroutine>
#endif

namespace fast_task {
    namespace detail {
        inline constexpr uint8_t cancel_flag_canceled = 1u << 0;
        inline constexpr uint8_t cancel_flag_waiter = 1u << 1;

        struct cancel_node {
            cancel_node* prev = nullptr;
            cancel_node* next = nullptr;
            void (*invoke)(cancel_node*) noexcept = nullptr;
            std::atomic<bool> running{false};
            bool* self_destroyed_flag = nullptr;
            bool linked = false;
        };

        FT_API void* arm_cancel_deadline(void* cancel_state_ptr, fast_task::time_point tp) noexcept;
        FT_API void disarm_cancel_deadline(void* node) noexcept;

        struct cancel_wait_until_awaiter;

        struct cancel_state {
            std::atomic<uint8_t> flags{0};
            fast_task::native::spin_lock cb_lock;
            cancel_node* head = nullptr;
            std::atomic<std::thread::id> cancel_tid{};
            std::atomic<void*> timer_node_ptr{nullptr};

            ~cancel_state() noexcept {
                if (void* n = timer_node_ptr.exchange(nullptr, std::memory_order_acq_rel))
                    disarm_cancel_deadline(n);
            }

            static futex::check_result check_canceled(void* addr, void*) noexcept {
                auto& f = *reinterpret_cast<std::atomic<uint8_t>*>(addr);
                uint8_t cur = f.load(std::memory_order_acquire);
                for (;;) {
                    if ((cur & cancel_flag_canceled) != 0)
                        return futex::check_result::ready;
                    if (f.compare_exchange_weak(
                            cur,
                            static_cast<uint8_t>(cur | cancel_flag_waiter),
                            std::memory_order_acq_rel,
                            std::memory_order_acquire
                        ))
                        return futex::check_result::park;
                }
            }

            bool is_canceled() const noexcept {
                return (flags.load(std::memory_order_acquire) & cancel_flag_canceled) != 0;
            }

            bool request_cancel(bool from_timer = false) noexcept {
                uint8_t prev = flags.exchange(cancel_flag_canceled, std::memory_order_acq_rel);
                if ((prev & cancel_flag_canceled) != 0)
                    return false;

                if (!from_timer) {
                    if (void* n = timer_node_ptr.exchange(nullptr, std::memory_order_acq_rel))
                        disarm_cancel_deadline(n);
                }

                cancel_tid.store(std::this_thread::get_id(), std::memory_order_release);

                if ((prev & cancel_flag_waiter) != 0)
                    futex::wake_on_address(&flags, SIZE_MAX);

                for (;;) {
                    cancel_node* node = nullptr;
                    bool self_destroyed = false;
                    {
                        fast_task::lock_guard<fast_task::native::spin_lock> guard(cb_lock);
                        node = head;
                        if (!node)
                            break;
                        head = node->next;
                        if (head)
                            head->prev = nullptr;
                        node->next = nullptr;
                        node->prev = nullptr;
                        node->linked = false;
                        node->running.store(true, std::memory_order_release);
                        node->self_destroyed_flag = &self_destroyed;
                    }
                    node->invoke(node);
                    {
                        fast_task::lock_guard<fast_task::native::spin_lock> guard(cb_lock);
                        if (!self_destroyed) {
                            node->self_destroyed_flag = nullptr;
                            node->running.store(false, std::memory_order_release);
                        }
                    }
                }
                return true;
            }

            bool register_node(cancel_node* node) noexcept {
                {
                    fast_task::lock_guard<fast_task::native::spin_lock> guard(cb_lock);
                    if (is_canceled())
                        return false;
                    node->prev = nullptr;
                    node->next = head;
                    if (head)
                        head->prev = node;
                    head = node;
                    node->linked = true;
                }
                return true;
            }

            void unregister_node(cancel_node* node) noexcept {
                bool was_linked = false;
                const bool on_cancel_thread = (cancel_tid.load(std::memory_order_acquire) == std::this_thread::get_id());
                {
                    fast_task::lock_guard<fast_task::native::spin_lock> guard(cb_lock);
                    if (node->linked) {
                        if (node->prev)
                            node->prev->next = node->next;
                        else
                            head = node->next;
                        if (node->next)
                            node->next->prev = node->prev;
                        node->prev = nullptr;
                        node->next = nullptr;
                        node->linked = false;
                        was_linked = true;
                    } else if (on_cancel_thread && node->self_destroyed_flag) {
                        *node->self_destroyed_flag = true;
                    }
                }
                if (!was_linked && !on_cancel_thread) {
                    while (node->running.load(std::memory_order_acquire))
                        std::this_thread::yield();
                }
            }
        };
    }

    class cancellation_source;

    template <class Callback>
    class cancellation_callback;

    class cancellation_token {
        std::shared_ptr<detail::cancel_state> state_;

        friend class cancellation_source;
        template <class Callback>
        friend class cancellation_callback;

        explicit cancellation_token(std::shared_ptr<detail::cancel_state> st) noexcept
            : state_(std::move(st)) {}

    public:
        cancellation_token() noexcept = default;

        static cancellation_token none() noexcept {
            return cancellation_token{};
        }

        bool can_be_canceled() const noexcept {
            return state_ != nullptr;
        }

        bool is_canceled() const noexcept {
            return state_ && state_->is_canceled();
        }

        bool try_wait() const noexcept {
            return is_canceled();
        }

        void wait() const {
            if (!state_)
                return;
            while (!state_->is_canceled())
                futex::wait_on_address(&state_->flags, &detail::cancel_state::check_canceled);
        }

        bool wait_until(fast_task::time_point time_point) const {
            if (!state_)
                return false;
            if (state_->is_canceled())
                return true;
            while (!state_->is_canceled()) {
                if (!futex::wait_on_address_until(&state_->flags, &detail::cancel_state::check_canceled, time_point))
                    return state_->is_canceled();
            }
            return true;
        }

        template <class Rep, class Period>
        bool wait_for(const std::chrono::duration<Rep, Period>& duration) const {
            return wait_until(fast_task::deadline_after(duration));
        }

        bool enter_wait(const task& t, enter_state& state) const {
            if (!state_ || state_->is_canceled())
                return true;
            return futex::enter_wait_on_address(t, &state_->flags, &detail::cancel_state::check_canceled, state) != futex::enter_result::parked;
        }

        bool enter_wait_until(const task& t, enter_state& state, enter_state& timer_state, fast_task::time_point time_point) const {
            if (!state_) {
                t.reset_awake();
                return true;
            }
            if (state_->is_canceled()) {
                t.reset_awake();
                return true;
            }
            return futex::enter_wait_on_address_until(t, &state_->flags, &detail::cancel_state::check_canceled, state, timer_state, time_point) != futex::enter_result::parked;
        }

        cancellation_source create_child_source() const;
        template <class Rep, class Period>
        cancellation_source create_child_source_after(const std::chrono::duration<Rep, Period>& duration) const;

#if __cplusplus >= 202002 || (defined(_MSVC_LANG) && _MSVC_LANG >= 202002)
        [[nodiscard]] auto async_wait() const {
            return detail::event_wait_awaiter<const cancellation_token>{{}, *this};
        }

        [[nodiscard]] detail::cancel_wait_until_awaiter async_wait_until(fast_task::time_point time_point) const;

        template <class Rep, class Period>
        [[nodiscard]] auto async_wait_for(const std::chrono::duration<Rep, Period>& duration) const {
            return async_wait_until(fast_task::deadline_after(duration));
        }
#endif
    };

#if __cplusplus >= 202002 || (defined(_MSVC_LANG) && _MSVC_LANG >= 202002)
    namespace detail {
        struct cancel_wait_until_awaiter {
            event_wait_until_awaiter<const cancellation_token> inner;
            bool is_none = false;

            bool await_ready() noexcept {
                return is_none || inner.await_ready();
            }

            template <class Promise>
            bool await_suspend(std::coroutine_handle<Promise> h) {
                return is_none ? false : inner.await_suspend(h);
            }

            bool await_resume() noexcept {
                return is_none ? false : inner.await_resume();
            }
        };
    }

    inline detail::cancel_wait_until_awaiter cancellation_token::async_wait_until(fast_task::time_point time_point) const {
        return detail::cancel_wait_until_awaiter{
            {{}, {}, *this, time_point, {}},
            state_ == nullptr
        };
    }
#endif

    // Intrusive zero-allocation cancellation callback.
    // Automatically unregisters in destructor (waiting if currently executing on another thread).
    template <class Callback>
    class cancellation_callback {
        struct node_with_cb : detail::cancel_node {
            Callback cb;

            template <class Fn>
            explicit node_with_cb(Fn&& fn)
                : cb(std::forward<Fn>(fn)) {
                this->invoke = [](detail::cancel_node* base) noexcept {
                    static_cast<node_with_cb*>(base)->cb();
                };
            }
        };

        std::shared_ptr<detail::cancel_state> state_;
        node_with_cb node_;

    public:
        template <class Fn>
        cancellation_callback(const cancellation_token& token, Fn&& fn)
            : state_(token.state_), node_(std::forward<Fn>(fn)) {
            if (state_) {
                if (!state_->register_node(&node_)) {
                    state_.reset();
                    node_.cb();
                }
            }
        }

        cancellation_callback(const cancellation_callback&) = delete;
        cancellation_callback& operator=(const cancellation_callback&) = delete;
        cancellation_callback(cancellation_callback&&) = delete;
        cancellation_callback& operator=(cancellation_callback&&) = delete;

        ~cancellation_callback() noexcept {
            if (state_)
                state_->unregister_node(&node_);
        }
    };

    template <class Fn>
    cancellation_callback(const cancellation_token&, Fn&&) -> cancellation_callback<std::decay_t<Fn>>;

    class cancellation_source {
        struct parent_link_node : detail::cancel_node {
            std::weak_ptr<detail::cancel_state> child;

            explicit parent_link_node(std::shared_ptr<detail::cancel_state> c)
                : child(std::move(c)) {
                this->invoke = [](detail::cancel_node* base) noexcept {
                    if (auto st = static_cast<parent_link_node*>(base)->child.lock())
                        st->request_cancel();
                };
            }
        };

        std::shared_ptr<detail::cancel_state> state_;
        std::shared_ptr<detail::cancel_state> parent_state_;
        std::unique_ptr<parent_link_node> parent_node_;

    public:
        cancellation_source()
            : state_(std::make_shared<detail::cancel_state>()) {}

        // Linked child source: cancelling parent automatically cancels this source.
        explicit cancellation_source(const cancellation_token& parent)
            : state_(std::make_shared<detail::cancel_state>()), parent_state_(parent.state_) {
            if (parent_state_) {
                parent_node_ = std::make_unique<parent_link_node>(state_);
                if (!parent_state_->register_node(parent_node_.get())) {
                    parent_node_.reset();
                    parent_state_.reset();
                    state_->request_cancel();
                }
            }
        }

        cancellation_source(const cancellation_source&) = delete;
        cancellation_source& operator=(const cancellation_source&) = delete;
        cancellation_source(cancellation_source&&) noexcept = default;
        cancellation_source& operator=(cancellation_source&& other) noexcept {
            if (this != &other) {
                if (parent_state_ && parent_node_)
                    parent_state_->unregister_node(parent_node_.get());
                state_ = std::move(other.state_);
                parent_state_ = std::move(other.parent_state_);
                parent_node_ = std::move(other.parent_node_);
            }
            return *this;
        }

        ~cancellation_source() noexcept {
            if (parent_state_ && parent_node_)
                parent_state_->unregister_node(parent_node_.get());
        }

        cancellation_token token() const noexcept {
            return cancellation_token(state_);
        }

        bool is_canceled() const noexcept {
            return state_ && state_->is_canceled();
        }

        bool cancel() noexcept {
            return state_ && state_->request_cancel();
        }

        cancellation_source create_child() const {
            return cancellation_source(token());
        }

        void cancel_at(fast_task::time_point tp) noexcept {
            if (!state_ || state_->is_canceled())
                return;
            if (fast_task::is_no_deadline(tp) || fast_task::clock::now() >= tp) {
                (void)state_->request_cancel();
                return;
            }
            if (void* prev = state_->timer_node_ptr.exchange(nullptr, std::memory_order_acq_rel))
                detail::disarm_cancel_deadline(prev);
            if (state_->is_canceled())
                return;
            void* node = detail::arm_cancel_deadline(state_.get(), tp);
            void* expected = nullptr;
            if (!state_->timer_node_ptr.compare_exchange_strong(expected, node, std::memory_order_acq_rel, std::memory_order_acquire))
                detail::disarm_cancel_deadline(node);
            else if (state_->is_canceled()) {
                if (void* cur = state_->timer_node_ptr.exchange(nullptr, std::memory_order_acq_rel))
                    detail::disarm_cancel_deadline(cur);
            }
        }

        template <class Rep, class Period>
        void cancel_after(const std::chrono::duration<Rep, Period>& duration) noexcept {
            cancel_at(fast_task::deadline_after(duration));
        }

        template <class Rep, class Period>
        static cancellation_source with_timeout(const std::chrono::duration<Rep, Period>& duration) {
            cancellation_source src;
            src.cancel_after(duration);
            return src;
        }
    };

    inline cancellation_source cancellation_token::create_child_source() const {
        return cancellation_source(*this);
    }

    template <class Rep, class Period>
    inline cancellation_source cancellation_token::create_child_source_after(const std::chrono::duration<Rep, Period>& duration) const {
        cancellation_source src(*this);
        src.cancel_after(duration);
        return src;
    }
}

#endif /* FAST_TASK_INCLUDE_TASK_CANCELLATION */
