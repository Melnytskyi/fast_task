// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_FILE_DETAIL_AWAITERS
#define FAST_TASK_INCLUDE_FILE_DETAIL_AWAITERS

#include "../../clock.hpp"
#include "../../coroutine/core.hpp"
#include "../../polyfill/expected.hpp"
#include "../../task/enter_state.hpp"
#include <chrono>
#include <concepts>
#include <cstdint>
#include <optional>
#include <type_traits>
#include <utility>
#include <vector>

namespace fast_task::file {
    enum class io_errors : uint8_t;
    struct opaque_file_state;
    template <class T>
    class io_operation;
    class file_handle;

    namespace detail {
        FT_API void io_operation_release(void* slot) noexcept;
        FT_API void io_operation_cancel(void* slot) noexcept;
        FT_API void throw_io_error(io_errors error);
        FT_API void set_next_file_deadline(fast_task::time_point tp) noexcept;
        FT_API void clear_next_file_deadline() noexcept;
        FT_API bool file_state_timed_out(const opaque_file_state& state) noexcept;

        // C++20 awaiter for eager, movable file::io_operation<T> handles.
        // Owned == true holds the io_operation by value (rvalue make_*().with_timeout(...)
        // or co_await make_*()); Owned == false borrows an lvalue io_operation*.
        template <typename T, bool Owned, bool Expect, bool Timed>
        class [[nodiscard("I/O operations must be awaited or explicitly canceled")]] io_op_awaiter {
            using storage_t = std::conditional_t<Owned, file::io_operation<T>, file::io_operation<T>*>;
            storage_t op_;
            fast_task::time_point deadline_{fast_task::time_point::max()};
            enter_state state_{};

            template <typename U, bool O2, bool E2, bool T2>
            friend class io_op_awaiter;

            file::io_operation<T>& ref() noexcept {
                if constexpr (Owned)
                    return op_;
                else
                    return *op_;
            }

            using raw_ret_t = std::conditional_t<
                Timed,
                std::conditional_t<std::is_void_v<T>, bool, std::optional<T>>,
                T>;
            using final_ret_t = std::conditional_t<Expect, polyfill::expected<raw_ret_t, io_errors>, raw_ret_t>;

        public:
            explicit io_op_awaiter(storage_t op, fast_task::time_point dl = fast_task::time_point::max()) noexcept
                : op_(std::move(op)), deadline_(dl) {}

            io_op_awaiter(const io_op_awaiter&) = delete;
            io_op_awaiter& operator=(const io_op_awaiter&) = delete;
            io_op_awaiter(io_op_awaiter&&) = default;
            io_op_awaiter& operator=(io_op_awaiter&&) = default;

            bool await_ready() noexcept {
                if (ref().is_done())
                    return true;
                if constexpr (Timed) {
                    if (fast_task::clock::now() >= deadline_)
                        return true;
                }
                return false;
            }

            template <std::derived_from<task_promise_base> Promise>
            bool await_suspend(std::coroutine_handle<Promise> h) {
                if constexpr (Timed)
                    return !ref().enter_wait_until(h.promise().task_object, state_, deadline_);
                else
                    return !ref().enter_wait(h.promise().task_object, state_);
            }

            final_ret_t await_resume() {
                if constexpr (Expect) {
                    if (auto err = ref().get_error())
                        return polyfill::unexpected(*err);
                    if constexpr (Timed) {
                        if constexpr (std::is_void_v<T>)
                            return ref().is_done();
                        else
                            return ref().try_get();
                    } else {
                        if constexpr (std::is_void_v<T>) {
                            ref().get();
                            return {};
                        } else {
                            return ref().get();
                        }
                    }
                } else if constexpr (Timed) {
                    if (ref().is_done()) {
                        if constexpr (std::is_void_v<T>) {
                            ref().get();
                            return true;
                        } else {
                            return ref().get();
                        }
                    }
                    if constexpr (std::is_void_v<T>)
                        return false;
                    else
                        return std::nullopt;
                } else {
                    return ref().get();
                }
            }

            [[nodiscard]] auto as_expected() && noexcept {
                return io_op_awaiter<T, Owned, true, Timed>(std::move(op_), deadline_);
            }

            [[nodiscard]] auto with_deadline(fast_task::time_point tp) && noexcept {
                return io_op_awaiter<T, Owned, Expect, true>(std::move(op_), tp);
            }

            template <class Rep, class Period>
            [[nodiscard]] auto with_timeout(const std::chrono::duration<Rep, Period>& dur) && noexcept {
                return std::move(*this).with_deadline(fast_task::deadline_after(dur));
            }
        };

        template <typename T>
        struct [[nodiscard("cancel awaiter must be co_awaited")]] io_op_cancel_awaiter {
            enter_state state{};
            file::io_operation<T>& op;

            bool await_ready() noexcept {
                return op.is_done();
            }

            template <std::derived_from<task_promise_base> Promise>
            bool await_suspend(std::coroutine_handle<Promise> h) {
                return !op.enter_cancel(h.promise().task_object, state);
            }

            void await_resume() noexcept {}
        };

        // Starter producing uint32_t bytes read (zero-alloc borrowed buffer).
        template <class StartFn>
        struct borrowed_read_starter {
            StartFn fn;
            uint32_t bytes = 0;

            bool start(const task& t, opaque_file_state& st) {
                return fn(t, st, bytes);
            }

            uint32_t take() noexcept {
                return bytes;
            }
        };

        // Starter producing std::vector<uint8_t> (lazy allocation only on co_await).
        struct vec_read_starter {
            file_handle* fh;
            uint64_t offset;
            uint32_t req_size;
            bool has_offset;
            bool fixed;
            uint32_t bytes = 0;
            std::vector<uint8_t> buf{};

            bool start(const task& t, opaque_file_state& st);

            std::vector<uint8_t> take() noexcept {
                if (!fixed)
                    buf.resize(bytes);
                return std::move(buf);
            }
        };

        // Starter producing void (write / write_at / append).
        template <class StartFn>
        struct void_starter {
            StartFn fn;

            bool start(const task& t, opaque_file_state& st) {
                return fn(t, st);
            }
        };

        // Strict zero-allocation lazy C++20 file I/O awaiter storing opaque_file_state
        // directly in the coroutine frame. Unawaited awaiters are no-ops.
        // Supports chaining .as_expected() and .with_timeout(...) / .with_deadline(...) in any order.
        template <class Result, bool Expect, bool Timed, class Starter>
        class [[nodiscard("I/O operations must be awaited or explicitly canceled")]] file_lazy_awaiter {
            Starter starter_;
            fast_task::time_point deadline_{fast_task::time_point::max()};
            opaque_file_state state_{};
            bool timed_out_early_ = false;

            template <class R2, bool E2, bool T2, class S2>
            friend class file_lazy_awaiter;

            using raw_ret_t = std::conditional_t<
                Timed,
                std::conditional_t<std::is_void_v<Result>, bool, std::optional<Result>>,
                Result>;
            using final_ret_t = std::conditional_t<Expect, polyfill::expected<raw_ret_t, io_errors>, raw_ret_t>;

        public:
            explicit file_lazy_awaiter(Starter s, fast_task::time_point dl = fast_task::time_point::max())
                : starter_(std::move(s)), deadline_(dl) {}

            file_lazy_awaiter(const file_lazy_awaiter&) = delete;
            file_lazy_awaiter& operator=(const file_lazy_awaiter&) = delete;
            file_lazy_awaiter(file_lazy_awaiter&&) = delete;
            file_lazy_awaiter& operator=(file_lazy_awaiter&&) = delete;

            bool await_ready() noexcept {
                if constexpr (Timed) {
                    if (fast_task::clock::now() >= deadline_) {
                        timed_out_early_ = true;
                        return true;
                    }
                }
                return false;
            }

            template <std::derived_from<task_promise_base> Promise>
            bool await_suspend(std::coroutine_handle<Promise> h) {
                if constexpr (Timed)
                    set_next_file_deadline(deadline_);
                const bool sync_done = starter_.start(h.promise().task_object, state_);
                if (sync_done) {
                    if constexpr (Timed)
                        clear_next_file_deadline();
                    return false;
                }
                return true;
            }

            final_ret_t await_resume() {
                if constexpr (Timed) {
                    if (timed_out_early_ || file_state_timed_out(state_)) {
                        if constexpr (Expect) {
                            if constexpr (std::is_void_v<Result>)
                                return false;
                            else
                                return raw_ret_t{std::nullopt};
                        } else {
                            if constexpr (std::is_void_v<Result>)
                                return false;
                            else
                                return std::nullopt;
                        }
                    }
                }
                const auto err = state_.get_error();
                if (err != io_errors::no_error) {
                    if constexpr (Expect)
                        return polyfill::unexpected(err);
                    else
                        throw_io_error(err);
                }
                if constexpr (std::is_void_v<Result>) {
                    if constexpr (Timed)
                        return true;
                    else if constexpr (Expect)
                        return {};
                    else
                        return;
                } else {
                    Result v = starter_.take();
                    if constexpr (Timed)
                        return raw_ret_t{std::move(v)};
                    else
                        return std::move(v);
                }
            }

            [[nodiscard]] auto as_expected() && {
                return file_lazy_awaiter<Result, true, Timed, Starter>(std::move(starter_), deadline_);
            }

            [[nodiscard]] auto with_deadline(fast_task::time_point tp) && {
                return file_lazy_awaiter<Result, Expect, true, Starter>(std::move(starter_), tp);
            }

            template <class Rep, class Period>
            [[nodiscard]] auto with_timeout(const std::chrono::duration<Rep, Period>& dur) && {
                return std::move(*this).with_deadline(fast_task::deadline_after(dur));
            }
        };
    } // namespace detail
} // namespace fast_task::file

#endif /* FAST_TASK_INCLUDE_FILE_DETAIL_AWAITERS */
