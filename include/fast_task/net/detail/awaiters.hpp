// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_NET_DETAIL_AWAITERS
#define FAST_TASK_INCLUDE_NET_DETAIL_AWAITERS

#include "../../clock.hpp"
#include "../../coroutine/core.hpp"
#include "../../io_error.hpp"
#include "../../polyfill/expected.hpp"
#include <chrono>
#include <concepts>
#include <optional>
#include <type_traits>
#include <utility>

namespace fast_task::net {
    struct opaque_network_state;

    namespace detail {
        FT_API bool net_state_timed_out(const opaque_network_state& state) noexcept;

        // Starter producing Result directly via fn(task, state, Result&).
        template <class Result, class StartFn>
        struct net_value_starter {
            StartFn fn;
            Result res{};

            bool start(const task& t, opaque_network_state& st, fast_task::time_point dl) {
                return fn(t, st, res, dl);
            }

            Result take(io_error&) {
                return std::move(res);
            }
        };

        // Starter producing Result from std::optional<Result> (for connect / accept).
        template <class Result, class StartFn>
        struct net_optional_starter {
            StartFn fn;
            std::optional<Result> res{};

            bool start(const task& t, opaque_network_state& st, fast_task::time_point dl) {
                return fn(t, st, res, dl);
            }

            Result take(io_error& err) {
                if (!res.has_value()) {
                    if (err == io_error::none)
                        err = io_error::unknown;
                    return Result{};
                }
                return std::move(*res);
            }
        };

        // Starter producing void.
        template <class StartFn>
        struct net_void_starter {
            StartFn fn;

            bool start(const task& t, opaque_network_state& st, fast_task::time_point dl) {
                return fn(t, st, dl);
            }
        };

        // Strict zero-allocation lazy C++20 network awaiter holding opaque_network_state
        // inline inside the coroutine frame. Unawaited awaiters are no-ops.
        // Supports .as_expected() (all ops) and .with_timeout() / .with_deadline() (socket/listener ops).
        template <class Result, bool SupportsTimeout, bool Expect, bool Timed, class Starter>
        class [[nodiscard("network operations must be awaited")]] net_lazy_awaiter {
            Starter starter_;
            fast_task::time_point deadline_{(fast_task::time_point::max)()};
            opaque_network_state state_{};
            bool timed_out_early_ = false;

            template <class R2, bool ST2, bool E2, bool T2, class S2>
            friend class net_lazy_awaiter;

            using raw_ret_t = std::conditional_t<
                Timed,
                std::conditional_t<std::is_void_v<Result>, bool, std::optional<Result>>,
                Result>;
            using final_ret_t = std::conditional_t<Expect, polyfill::expected<raw_ret_t, io_error>, raw_ret_t>;

        public:
            explicit net_lazy_awaiter(Starter s, fast_task::time_point dl = (fast_task::time_point::max)())
                : starter_(std::move(s)), deadline_(dl) {}

            net_lazy_awaiter(const net_lazy_awaiter&) = delete;
            net_lazy_awaiter& operator=(const net_lazy_awaiter&) = delete;
            net_lazy_awaiter(net_lazy_awaiter&&) = delete;
            net_lazy_awaiter& operator=(net_lazy_awaiter&&) = delete;

            bool await_ready() noexcept {
                if constexpr (Timed) {
                    if (fast_task::clock::now() >= deadline_) {
                        timed_out_early_ = true;
                        return true;
                    }
                }
                return false;
            }

            template <class Promise>
            bool await_suspend(std::coroutine_handle<Promise> h) {
                if constexpr (Timed)
                    return !starter_.start(fast_task::detail::await_task_for(h), state_, deadline_);
                else
                    return !starter_.start(fast_task::detail::await_task_for(h), state_, (fast_task::time_point::max)());
            }

            final_ret_t await_resume() {
                if constexpr (Timed) {
                    if (timed_out_early_) {
                        if constexpr (std::is_void_v<Result>)
                            return false;
                        else
                            return std::nullopt;
                    }
                }
                io_error err = state_.get_io_error();
                if constexpr (Timed) {
                    if (err == io_error::canceled && net_state_timed_out(state_)) {
                        if constexpr (std::is_void_v<Result>)
                            return false;
                        else
                            return std::nullopt;
                    }
                }
                if (err != io_error::none) {
                    if constexpr (Expect)
                        return polyfill::unexpected(err);
                    else
                        throw io_exception(err);
                }
                if constexpr (std::is_void_v<Result>) {
                    if constexpr (Timed)
                        return true;
                    else if constexpr (Expect)
                        return {};
                    else
                        return;
                } else {
                    Result v = starter_.take(err);
                    if (err != io_error::none) {
                        if constexpr (Expect)
                            return polyfill::unexpected(err);
                        else
                            throw io_exception(err);
                    }
                    if constexpr (Timed)
                        return raw_ret_t{std::move(v)};
                    else
                        return std::move(v);
                }
            }

            [[nodiscard]] auto as_expected() && {
                return net_lazy_awaiter<Result, SupportsTimeout, true, Timed, Starter>(std::move(starter_), deadline_);
            }

            [[nodiscard]] auto with_deadline(fast_task::time_point tp) &&
                requires (SupportsTimeout)
            {
                return net_lazy_awaiter<Result, SupportsTimeout, Expect, true, Starter>(std::move(starter_), tp);
            }

            template <class Rep, class Period>
            [[nodiscard]] auto with_timeout(const std::chrono::duration<Rep, Period>& dur) &&
                requires (SupportsTimeout)
            {
                return std::move(*this).with_deadline(fast_task::deadline_after(dur));
            }
        };

        template <class Result, bool SupportsTimeout = true, class StartFn>
        auto make_net_value(StartFn&& fn) {
            net_value_starter<Result, std::decay_t<StartFn>> s{std::forward<StartFn>(fn)};
            return net_lazy_awaiter<Result, SupportsTimeout, false, false, decltype(s)>(std::move(s));
        }

        template <class Result, bool SupportsTimeout = true, class StartFn>
        auto make_net_optional(StartFn&& fn) {
            net_optional_starter<Result, std::decay_t<StartFn>> s{std::forward<StartFn>(fn)};
            return net_lazy_awaiter<Result, SupportsTimeout, false, false, decltype(s)>(std::move(s));
        }

        template <bool SupportsTimeout = true, class StartFn>
        auto make_net_void(StartFn&& fn) {
            net_void_starter<std::decay_t<StartFn>> s{std::forward<StartFn>(fn)};
            return net_lazy_awaiter<void, SupportsTimeout, false, false, decltype(s)>(std::move(s));
        }
    } // namespace detail
} // namespace fast_task::net

#endif /* FAST_TASK_INCLUDE_NET_DETAIL_AWAITERS */
