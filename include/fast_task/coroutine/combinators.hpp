// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_COROUTINE_COMBINATORS
#define FAST_TASK_INCLUDE_COROUTINE_COMBINATORS

#include "../clock.hpp"
#include "../task/event.hpp"
#include "../task/future.hpp"
#include "../task/scheduler.hpp"
#include "core.hpp"
#include <atomic>
#include <cstddef>
#include <exception>
#include <memory>
#include <optional>
#include <tuple>
#include <type_traits>
#include <utility>
#include <variant>

namespace fast_task {
    namespace detail {
        template <class T>
        struct combinator_result {
            using type = T;
        };

        template <>
        struct combinator_result<void> {
            using type = std::monostate;
        };

        template <class T>
        struct combinator_value;

        template <class T>
        struct combinator_value<task_coro<T>> {
            using raw_type = T;
            using type = typename combinator_result<T>::type;

            static task get_task(const task_coro<T>& c) {
                return c.get_task();
            }

            static void ensure_started(const task_coro<T>& c) {
                auto t = c.get_task();
                if (t && !t.is_ended())
                    scheduler::start(t);
            }
        };

        template <class T>
        struct combinator_value<task_auto_start_coro<T>> {
            using raw_type = T;
            using type = typename combinator_result<T>::type;

            static task get_task(const task_auto_start_coro<T>& c) {
                return c.get_task();
            }

            static void ensure_started(const task_auto_start_coro<T>&) noexcept {}
        };

        template <class T>
        struct is_task_coro_like : std::false_type {};

        template <class T>
        struct is_task_coro_like<task_coro<T>> : std::true_type {};

        template <class T>
        struct is_task_coro_like<task_auto_start_coro<T>> : std::true_type {};

        template <class T>
        struct combinator_value<future_ptr<T>> {
            using raw_type = T;
            using type = typename combinator_result<T>::type;

            static task get_task(const future_ptr<T>& f) {
                return detail::future_access::get_task(f);
            }

            static void ensure_started(const future_ptr<T>&) noexcept {}
        };

        template <class Item>
        using combinator_result_t = typename combinator_value<std::decay_t<Item>>::type;

        template <class Item>
        using combinator_raw_t = typename combinator_value<std::decay_t<Item>>::raw_type;

        template <size_t I, class Tuple, class OptResultTuple>
        task_coro<void> await_one_for_all(Tuple& items, OptResultTuple& out, std::exception_ptr& first_ex) {
            using Item = std::decay_t<std::tuple_element_t<I, Tuple>>;
            try {
                if constexpr (std::is_void_v<combinator_raw_t<Item>>) {
                    co_await combinator_value<Item>::get_task(std::get<I>(items));
                    std::get<I>(out).emplace(std::monostate{});
                } else if constexpr (std::is_same_v<Item, future_ptr<combinator_raw_t<Item>>> &&
                                     std::is_copy_constructible_v<combinator_raw_t<Item>>) {
                    std::get<I>(out).emplace(co_await std::get<I>(items));
                } else {
                    std::get<I>(out).emplace(co_await std::move(std::get<I>(items)));
                }
            } catch (...) {
                if (!first_ex)
                    first_ex = std::current_exception();
            }
            co_return;
        }

        template <size_t I, class Tuple, class Variant>
        task_coro<void> handle_one_for_any(
            Tuple& items,
            size_t win,
            std::optional<Variant>& result,
            std::exception_ptr& win_ex
        ) {
            using Item = std::decay_t<std::tuple_element_t<I, Tuple>>;
            if (I == win) {
                try {
                    if constexpr (std::is_void_v<combinator_raw_t<Item>>) {
                        co_await combinator_value<Item>::get_task(std::get<I>(items));
                        result.emplace(std::in_place_index<I>, std::monostate{});
                    } else if constexpr (std::is_same_v<Item, future_ptr<combinator_raw_t<Item>>> &&
                                         std::is_copy_constructible_v<combinator_raw_t<Item>>) {
                        result.emplace(std::in_place_index<I>, co_await std::get<I>(items));
                    } else {
                        result.emplace(std::in_place_index<I>, co_await std::move(std::get<I>(items)));
                    }
                } catch (...) {
                    win_ex = std::current_exception();
                }
            } else {
                try {
                    co_await combinator_value<Item>::get_task(std::get<I>(items));
                } catch (...) {
                }
            }
            co_return;
        }
    }

    // Heterogeneous when_all for task_coro<T>, task_auto_start_coro<T>, and future_ptr<T>.
    // Launches all items concurrently, awaits every item to completion, and returns
    // std::tuple<Results...> (using std::monostate for void items).
    // Supports move-only and non-default-constructible result types.
    // Rethrows the first exception after all items have finished.
    template <class... Items>
        requires (sizeof...(Items) > 0)
    [[nodiscard]] auto when_all(Items&&... items)
        -> task_coro<std::tuple<detail::combinator_result_t<Items>...>> {
        using Tuple = std::tuple<std::decay_t<Items>...>;
        using ResultTuple = std::tuple<detail::combinator_result_t<Items>...>;
        using OptResultTuple = std::tuple<std::optional<detail::combinator_result_t<Items>>...>;

        return []<size_t... Is>(Tuple tup, std::index_sequence<Is...>) -> task_coro<ResultTuple> {
            (detail::combinator_value<std::tuple_element_t<Is, Tuple>>::ensure_started(std::get<Is>(tup)), ...);

            OptResultTuple results{};
            std::exception_ptr first_ex;
            ((co_await detail::await_one_for_all<Is>(tup, results, first_ex)), ...);

            if (first_ex)
                std::rethrow_exception(first_ex);
            co_return ResultTuple{std::move(*std::get<Is>(results))...};
        }(std::make_tuple(std::forward<Items>(items)...), std::index_sequence_for<Items...>{});
    }

    // Heterogeneous when_any for task_coro<T>, task_auto_start_coro<T>, and future_ptr<T>.
    // Races all items concurrently, cancels losers on first completion, waits for losers
    // safely via a shared completion state, and returns {winner_index, std::variant<...>}.
    template <class... Items>
        requires (sizeof...(Items) > 0)
    [[nodiscard]] auto when_any(Items&&... items)
        -> task_coro<std::pair<size_t, std::variant<detail::combinator_result_t<Items>...>>> {
        using Tuple = std::tuple<std::decay_t<Items>...>;
        using Variant = std::variant<detail::combinator_result_t<Items>...>;
        using Return = std::pair<size_t, Variant>;

        struct race_state {
            std::atomic<size_t> winner{SIZE_MAX};
            manual_reset_event ready;
        };

        return []<size_t... Is>(Tuple tup, std::index_sequence<Is...>) -> task_coro<Return> {
            auto st = std::make_shared<race_state>();

            auto arm_one = [&]<size_t I>() {
                auto& elem = std::get<I>(tup);
                task t = detail::combinator_value<std::tuple_element_t<I, Tuple>>::get_task(elem);
                if (!t || t.is_ended()) {
                    size_t expected = SIZE_MAX;
                    if (st->winner.compare_exchange_strong(expected, I, std::memory_order_acq_rel))
                        st->ready.set();
                } else {
                    task cb = task::create([st] {
                        size_t expected = SIZE_MAX;
                        if (st->winner.compare_exchange_strong(expected, I, std::memory_order_acq_rel))
                            st->ready.set();
                    });
                    t.callback(cb);
                    detail::combinator_value<std::tuple_element_t<I, Tuple>>::ensure_started(elem);
                }
            };
            (arm_one.template operator()<Is>(), ...);

            co_await st->ready.async_wait();
            const size_t win = st->winner.load(std::memory_order_acquire);

            auto cancel_one = [&]<size_t I>() {
                if (I != win) {
                    auto& elem = std::get<I>(tup);
                    task t = detail::combinator_value<std::tuple_element_t<I, Tuple>>::get_task(elem);
                    if (t && !t.is_ended())
                        t.notify_cancel();
                }
            };
            (cancel_one.template operator()<Is>(), ...);

            std::optional<Variant> result;
            std::exception_ptr win_ex;
            ((co_await detail::handle_one_for_any<Is>(tup, win, result, win_ex)), ...);

            if (win_ex)
                std::rethrow_exception(win_ex);
            co_return Return{win, std::move(*result)};
        }(std::make_tuple(std::forward<Items>(items)...), std::index_sequence_for<Items...>{});
    }

    // Bounds a task_coro<T> or task_auto_start_coro<T> by a timeout.
    // Returns std::optional<T> (std::nullopt on timeout) or bool (false on timeout) for void.
    template <class Coro, class Rep, class Period>
        requires detail::is_task_coro_like<std::decay_t<Coro>>::value
    [[nodiscard]] auto with_timeout(Coro&& coro, const std::chrono::duration<Rep, Period>& duration)
        -> task_coro<std::conditional_t<
            std::is_void_v<detail::combinator_raw_t<Coro>>,
            bool,
            std::optional<detail::combinator_raw_t<Coro>>>> {
        using CoroT = std::decay_t<Coro>;
        using T = detail::combinator_raw_t<CoroT>;
        using Ret = std::conditional_t<std::is_void_v<T>, bool, std::optional<T>>;

        auto wrapper = [](CoroT c, std::chrono::duration<Rep, Period> dur) -> task_coro<Ret> {
            const auto dl = fast_task::deadline_after(dur);
            auto done = std::make_shared<manual_reset_event>();
            task child = c.get_task();
            if (!child)
                throw std::invalid_argument("with_timeout called on moved-from task");
            if (!child.is_ended()) {
                task cb = task::create([done] { done->set(); });
                child.callback(cb);
                detail::combinator_value<CoroT>::ensure_started(c);
            } else {
                done->set();
            }

            bool finished_in_time = co_await done->async_wait_until(dl);
            if (!finished_in_time) {
                child.notify_cancel();
                try {
                    co_await child;
                } catch (...) {
                }
                if constexpr (std::is_void_v<T>)
                    co_return false;
                else
                    co_return std::nullopt;
            }

            try {
                if constexpr (std::is_void_v<T>) {
                    co_await std::move(c);
                    co_return true;
                } else {
                    co_return co_await std::move(c);
                }
            } catch (const no_return_value&) {
                if (child.is_cancellation_requested() || (!fast_task::is_no_deadline(dl) && fast_task::clock::now() >= dl)) {
                    if constexpr (std::is_void_v<T>)
                        co_return false;
                    else
                        co_return std::nullopt;
                }
                throw;
            }
        }(std::forward<Coro>(coro), duration);
        return wrapper;
    }
}

#endif /* FAST_TASK_INCLUDE_COROUTINE_COMBINATORS */
