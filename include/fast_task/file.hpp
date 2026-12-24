// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_FILE
#define FAST_TASK_INCLUDE_FILE
#include "shared.hpp"
#include "task.hpp"
#include "task/future.hpp"
#include <filesystem>
#include <istream>
#include <memory>
#include <optional>
#include <ostream>
#include <vector>


#if __cplusplus >= 202002 || (defined(_MSVC_LANG) && _MSVC_LANG >= 202002)
    #include "coroutine/core.hpp"
    #include "coroutine/detail/lock_misc.hpp"
    #include "polyfill/expected.hpp"
    #include <span>
#endif

namespace fast_task::file {
    enum open_mode : uint8_t {
        read,
        write,
        read_write,
        append
    };

    struct FT_API share_mode { //used in windows
        bool read : 1;
        bool write : 1;
        bool _delete : 1;

        share_mode(bool read = true, bool write = true, bool _delete = false)
            : read(read), write(write), _delete(_delete) {}

        uint8_t get() const {
            return static_cast<uint8_t>(
                (read ? 1u : 0u) |
                (write ? 2u : 0u) |
                (_delete ? 4u : 0u)
            );
        }

        void set(uint8_t value) {
            read = (value & 1u) != 0;
            write = (value & 2u) != 0;
            _delete = (value & 4u) != 0;
        }
    };

    enum class pointer : uint8_t {
        read,
        write
    };
    enum class pointer_offset : uint8_t {
        begin,
        current,
        end
    };
    enum class pointer_mode : uint8_t {
        separated,
        combined
    };

    enum class on_open_action : uint8_t {
        open,
        always_new,
        create_new,
        open_exists,
        truncate_exists
    };

    struct FT_API file_flags {
        bool delete_on_close : 1 = false;
        bool posix_semantics : 1 = false; //used in windows
        bool random_access : 1 = false;   //hint to cache manager
        bool sequential_scan : 1 = false; //hint to cache manager
        bool no_buffering : 1 = false;    //hint to cache manager, ignored with use_lock set to false, affect seek and read write operations, like disc page size aligned operations
        bool write_through : 1 = false;   //hint to cache manager, ignored with use_lock set to false
        bool at_end : 1 = false;
        bool use_lock : 1 = false;
    };

    enum class io_errors : uint8_t {
        no_error,
        eof,
        no_enough_memory,
        invalid_user_buffer,
        no_enough_quota,
        unknown_error,
        operation_canceled
    };

    namespace detail {
        FT_API void io_operation_release(void* slot) noexcept;
        FT_API void io_operation_cancel(void* slot) noexcept;
        FT_API void throw_io_error(io_errors error);
    }

    struct alignas(std::max_align_t) FT_API opaque_file_state {
        std::byte data[256];
        void (*destruct)(void*) = nullptr;

        template <class T, class... Args>
        T* use(Args&&... args) {
            static_assert(sizeof(opaque_file_state::data) >= sizeof(T), "opaque_file_state inline storage too small for this type");
            static_assert(alignof(opaque_file_state) >= alignof(T), "opaque_file_state alignment too small for this type");
            release();
            T* ptr = new (data) T(std::forward<Args>(args)...);
            destruct = [](void* self) { reinterpret_cast<T*>(self)->~T(); };
            return ptr;
        }

        void release() noexcept {
            if (destruct) {
                auto fn = destruct;
                destruct = nullptr;
                fn(data);
            }
        }

        opaque_file_state() = default;
        opaque_file_state(const opaque_file_state&) = delete;
        opaque_file_state& operator=(const opaque_file_state&) = delete;
        opaque_file_state(opaque_file_state&&) = delete;
        opaque_file_state& operator=(opaque_file_state&&) = delete;

        ~opaque_file_state() {
            release();
        }

        io_errors get_error() const noexcept;
        uint32_t get_bytes() const noexcept;
    };

    template <class T>
    class io_operation {
        void* slot_ = nullptr;

        using try_get_t = std::conditional_t<std::is_same_v<T, void>, bool, std::optional<T>>;

    public:
        explicit io_operation(void* slot) noexcept : slot_(slot) {}

        io_operation(const io_operation&) = delete;
        io_operation& operator=(const io_operation&) = delete;

        io_operation(io_operation&& o) noexcept : slot_(o.slot_) {
            o.slot_ = nullptr;
        }

        io_operation& operator=(io_operation&& o) noexcept {
            if (this != &o) {
                detail::io_operation_release(slot_);
                slot_ = o.slot_;
                o.slot_ = nullptr;
            }
            return *this;
        }

        ~io_operation() noexcept {
            detail::io_operation_release(slot_);
            slot_ = nullptr;
        }

        bool is_done() const noexcept;
        std::optional<io_errors> get_error();

        try_get_t try_get();
        T get();
        bool enter_wait(const task& t, enter_state& state);
        bool enter_wait_until(const task& t, enter_state& state, fast_task::time_point tp);

        bool enter_cancel(const task& t, enter_state& state);

        void cancel() noexcept {
            detail::io_operation_cancel(slot_);
        }
    };

    template <>
    FT_API bool io_operation<std::vector<uint8_t>>::is_done() const noexcept;
    template <>
    FT_API std::optional<io_errors> io_operation<std::vector<uint8_t>>::get_error();
    template <>
    FT_API std::optional<std::vector<uint8_t>> io_operation<std::vector<uint8_t>>::try_get();
    template <>
    FT_API std::vector<uint8_t> io_operation<std::vector<uint8_t>>::get();
    template <>
    FT_API bool io_operation<std::vector<uint8_t>>::enter_wait(const task& t, enter_state& state);
    template <>
    FT_API bool io_operation<std::vector<uint8_t>>::enter_wait_until(const task& t, enter_state& state, fast_task::time_point tp);
    template <>
    FT_API bool io_operation<std::vector<uint8_t>>::enter_cancel(const task& t, enter_state& state);
    template <>
    FT_API bool io_operation<uint32_t>::is_done() const noexcept;
    template <>
    FT_API std::optional<io_errors> io_operation<uint32_t>::get_error();
    template <>
    FT_API std::optional<uint32_t> io_operation<uint32_t>::try_get();
    template <>
    FT_API uint32_t io_operation<uint32_t>::get();
    template <>
    FT_API bool io_operation<uint32_t>::enter_wait(const task& t, enter_state& state);
    template <>
    FT_API bool io_operation<uint32_t>::enter_wait_until(const task& t, enter_state& state, fast_task::time_point tp);
    template <>
    FT_API bool io_operation<uint32_t>::enter_cancel(const task& t, enter_state& state);
    template <>
    FT_API bool io_operation<void>::is_done() const noexcept;
    template <>
    FT_API std::optional<io_errors> io_operation<void>::get_error();
    template <>
    FT_API bool io_operation<void>::try_get();
    template <>
    FT_API void io_operation<void>::get();
    template <>
    FT_API bool io_operation<void>::enter_wait(const task& t, enter_state& state);
    template <>
    FT_API bool io_operation<void>::enter_wait_until(const task& t, enter_state& state, fast_task::time_point tp);
    template <>
    FT_API bool io_operation<void>::enter_cancel(const task& t, enter_state& state);

    namespace detail {

#if __cplusplus >= 202002 || (defined(_MSVC_LANG) && _MSVC_LANG >= 202002)
        template <typename T>
        class [[nodiscard("I/O operations must be awaited or explicitly canceled")]] io_handle {
            file::io_operation<T> op;

        public:
            io_handle(file::io_operation<T>&& op)
                : op(std::move(op)) {}

            io_handle(const io_handle&) = delete;
            io_handle& operator=(const io_handle&) = delete;

            io_handle(io_handle&&) noexcept = default;
            io_handle& operator=(io_handle&&) noexcept = default;

            ~io_handle() {
                if (!op.is_done())
                    op.cancel();
            }

            struct awaiter {
                enter_state state;
                io_handle& self;

                bool await_ready() noexcept {
                    return self.op.is_done();
                }

                template <std::derived_from<task_promise_base> Promise>
                bool await_suspend(std::coroutine_handle<Promise> h) {
                    return !self.op.enter_wait(h.promise().task_object, state);
                }

                T await_resume() {
                    return self.op.get();
                }
            };

            awaiter operator co_await() noexcept {
                return awaiter{{}, *this};
            }

            struct cancel_awaiter {
                enter_state state;
                io_handle& self;

                bool await_ready() noexcept {
                    return self.op.is_done();
                }

                template <std::derived_from<task_promise_base> Promise>
                bool await_suspend(std::coroutine_handle<Promise> h) {
                    return !self.op.enter_cancel(h.promise().task_object, state);
                }

                void await_resume() {}
            };

            cancel_awaiter cancel() noexcept {
                return cancel_awaiter{{}, *this};
            }
        };

        template <>
        class [[nodiscard("I/O operations must be awaited or explicitly canceled")]] io_handle<void> {
            file::io_operation<void> op;

        public:
            io_handle(file::io_operation<void>&& op)
                : op(std::move(op)) {}

            io_handle(const io_handle&) = delete;
            io_handle& operator=(const io_handle&) = delete;

            io_handle(io_handle&&) noexcept = default;
            io_handle& operator=(io_handle&&) noexcept = default;

            ~io_handle() {
                if (!op.is_done())
                    op.cancel();
            }

            struct awaiter {
                enter_state state;
                io_handle& self;

                bool await_ready() noexcept {
                    return self.op.is_done();
                }

                template <std::derived_from<task_promise_base> Promise>
                bool await_suspend(std::coroutine_handle<Promise> h) {
                    return !self.op.enter_wait(h.promise().task_object, state);
                }

                void await_resume() {
                    self.op.get();
                }
            };

            awaiter operator co_await() noexcept {
                return awaiter{{}, *this};
            }

            struct cancel_awaiter {
                enter_state state;
                io_handle& self;

                bool await_ready() noexcept {
                    return self.op.is_done();
                }

                template <std::derived_from<task_promise_base> Promise>
                bool await_suspend(std::coroutine_handle<Promise> h) {
                    return !self.op.enter_cancel(h.promise().task_object, state);
                }

                void await_resume() {}
            };

            cancel_awaiter cancel() noexcept {
                return cancel_awaiter{{}, *this};
            }
        };

        template <typename T>
        class [[nodiscard("I/O operations must be awaited or explicitly canceled")]] io_handle_until {
            file::io_operation<T> op;
            fast_task::time_point tp;

        public:
            io_handle_until(file::io_operation<T>&& op, fast_task::time_point tp)
                : op(std::move(op)), tp(tp) {}

            io_handle_until(const io_handle_until&) = delete;
            io_handle_until& operator=(const io_handle_until&) = delete;

            io_handle_until(io_handle_until&&) noexcept = default;
            io_handle_until& operator=(io_handle_until&&) noexcept = default;

            ~io_handle_until() {
                if (!op.is_done())
                    op.cancel();
            }

            struct awaiter {
                enter_state state;
                io_handle_until& self;

                bool await_ready() noexcept {
                    return self.op.is_done();
                }

                template <std::derived_from<task_promise_base> Promise>
                bool await_suspend(std::coroutine_handle<Promise> h) {
                    return !self.op.enter_wait_until(h.promise().task_object, state, self.tp);
                }

                std::optional<T> await_resume() {
                    if (self.op.is_done())
                        return self.op.get();
                    return std::nullopt;
                }
            };

            awaiter operator co_await() noexcept {
                return awaiter{{}, *this};
            }

            struct cancel_awaiter {
                enter_state state;
                io_handle_until& self;

                bool await_ready() noexcept {
                    return self.op.is_done();
                }

                template <std::derived_from<task_promise_base> Promise>
                bool await_suspend(std::coroutine_handle<Promise> h) {
                    return !self.op.enter_cancel(h.promise().task_object, state);
                }

                void await_resume() {}
            };

            cancel_awaiter cancel() noexcept {
                return cancel_awaiter{{}, *this};
            }
        };

        template <>
        class [[nodiscard("I/O operations must be awaited or explicitly canceled")]] io_handle_until<void> {
            file::io_operation<void> op;
            fast_task::time_point tp;

        public:
            io_handle_until(file::io_operation<void>&& op, fast_task::time_point tp)
                : op(std::move(op)), tp(tp) {}

            io_handle_until(const io_handle_until&) = delete;
            io_handle_until& operator=(const io_handle_until&) = delete;

            io_handle_until(io_handle_until&&) noexcept = default;
            io_handle_until& operator=(io_handle_until&&) noexcept = default;

            ~io_handle_until() {
                if (!op.is_done())
                    op.cancel();
            }

            struct awaiter {
                enter_state state;
                io_handle_until& self;

                bool await_ready() noexcept {
                    return self.op.is_done();
                }

                template <std::derived_from<task_promise_base> Promise>
                bool await_suspend(std::coroutine_handle<Promise> h) {
                    return !self.op.enter_wait_until(h.promise().task_object, state, self.tp);
                }

                bool await_resume() {
                    if (self.op.is_done()) {
                        self.op.get();
                        return true;
                    }
                    return false;
                }
            };

            awaiter operator co_await() noexcept {
                return awaiter{{}, *this};
            }

            struct cancel_awaiter {
                enter_state state;
                io_handle_until& self;

                bool await_ready() noexcept {
                    return self.op.is_done();
                }

                template <std::derived_from<task_promise_base> Promise>
                bool await_suspend(std::coroutine_handle<Promise> h) {
                    return !self.op.enter_cancel(h.promise().task_object, state);
                }

                void await_resume() {}
            };

            cancel_awaiter cancel() noexcept {
                return cancel_awaiter{{}, *this};
            }
        };

        template <typename T>
        class [[nodiscard("I/O operations must be awaited or explicitly canceled")]] safe_io_handle {
            file::io_operation<T> op;

        public:
            safe_io_handle(file::io_operation<T>&& op)
                : op(std::move(op)) {}

            safe_io_handle(const safe_io_handle&) = delete;
            safe_io_handle& operator=(const safe_io_handle&) = delete;

            safe_io_handle(safe_io_handle&&) noexcept = default;
            safe_io_handle& operator=(safe_io_handle&&) noexcept = default;

            ~safe_io_handle() {
                if (!op.is_done())
                    op.cancel();
            }

            struct awaiter {
                enter_state state;
                safe_io_handle& self;

                bool await_ready() noexcept {
                    return self.op.is_done();
                }

                template <std::derived_from<task_promise_base> Promise>
                bool await_suspend(std::coroutine_handle<Promise> h) {
                    return !self.op.enter_wait(h.promise().task_object, state);
                }

                polyfill::expected<T, file::io_errors> await_resume() {
                    if (auto err = self.op.get_error())
                        return polyfill::unexpected(*err);
                    return *self.op.try_get();
                }
            };

            awaiter operator co_await() noexcept {
                return awaiter{{}, *this};
            }

            struct cancel_awaiter {
                enter_state state;
                safe_io_handle& self;

                bool await_ready() noexcept {
                    return self.op.is_done();
                }

                template <std::derived_from<task_promise_base> Promise>
                bool await_suspend(std::coroutine_handle<Promise> h) {
                    return !self.op.enter_cancel(h.promise().task_object, state);
                }

                void await_resume() {}
            };

            cancel_awaiter cancel() noexcept {
                return cancel_awaiter{{}, *this};
            }
        };

        template <>
        class [[nodiscard("I/O operations must be awaited or explicitly canceled")]] safe_io_handle<void> {
            file::io_operation<void> op;

        public:
            safe_io_handle(file::io_operation<void>&& op)
                : op(std::move(op)) {}

            safe_io_handle(const safe_io_handle&) = delete;
            safe_io_handle& operator=(const safe_io_handle&) = delete;

            safe_io_handle(safe_io_handle&&) noexcept = default;
            safe_io_handle& operator=(safe_io_handle&&) noexcept = default;

            ~safe_io_handle() {
                if (!op.is_done())
                    op.cancel();
            }

            struct awaiter {
                enter_state state;
                safe_io_handle& self;

                bool await_ready() noexcept {
                    return self.op.is_done();
                }

                template <std::derived_from<task_promise_base> Promise>
                bool await_suspend(std::coroutine_handle<Promise> h) {
                    return !self.op.enter_wait(h.promise().task_object, state);
                }

                polyfill::expected<void, file::io_errors> await_resume() {
                    if (auto err = self.op.get_error())
                        return polyfill::unexpected(*err);
                    return {};
                }
            };

            awaiter operator co_await() noexcept {
                return awaiter{{}, *this};
            }

            struct cancel_awaiter {
                enter_state state;
                safe_io_handle& self;

                bool await_ready() noexcept {
                    return self.op.is_done();
                }

                template <std::derived_from<task_promise_base> Promise>
                bool await_suspend(std::coroutine_handle<Promise> h) {
                    return !self.op.enter_cancel(h.promise().task_object, state);
                }

                void await_resume() {}
            };

            cancel_awaiter cancel() noexcept {
                return cancel_awaiter{{}, *this};
            }
        };

        template <typename T>
        class [[nodiscard("I/O operations must be awaited or explicitly canceled")]] safe_io_handle_until {
            file::io_operation<T> op;
            fast_task::time_point tp;

        public:
            safe_io_handle_until(file::io_operation<T>&& op, fast_task::time_point tp)
                : op(std::move(op)), tp(tp) {}

            safe_io_handle_until(const safe_io_handle_until&) = delete;
            safe_io_handle_until& operator=(const safe_io_handle_until&) = delete;

            safe_io_handle_until(safe_io_handle_until&&) noexcept = default;
            safe_io_handle_until& operator=(safe_io_handle_until&&) noexcept = default;

            ~safe_io_handle_until() {
                if (!op.is_done())
                    op.cancel();
            }

            struct awaiter {
                enter_state state;
                safe_io_handle_until& self;

                bool await_ready() noexcept {
                    return self.op.is_done();
                }

                template <std::derived_from<task_promise_base> Promise>
                bool await_suspend(std::coroutine_handle<Promise> h) {
                    return !self.op.enter_wait_until(h.promise().task_object, state, self.tp);
                }

                polyfill::expected<std::optional<T>, file::io_errors> await_resume() {
                    if (auto err = self.op.get_error())
                        return polyfill::unexpected(*err);
                    return self.op.try_get();
                }
            };

            awaiter operator co_await() noexcept {
                return awaiter{{}, *this};
            }

            struct cancel_awaiter {
                enter_state state;
                safe_io_handle_until& self;

                bool await_ready() noexcept {
                    return self.op.is_done();
                }

                template <std::derived_from<task_promise_base> Promise>
                bool await_suspend(std::coroutine_handle<Promise> h) {
                    return !self.op.enter_cancel(h.promise().task_object, state);
                }

                void await_resume() {}
            };

            cancel_awaiter cancel() noexcept {
                return cancel_awaiter{{}, *this};
            }
        };

        template <>
        class [[nodiscard("I/O operations must be awaited or explicitly canceled")]] safe_io_handle_until<void> {
            file::io_operation<void> op;
            fast_task::time_point tp;

        public:
            safe_io_handle_until(file::io_operation<void>&& op, fast_task::time_point tp)
                : op(std::move(op)), tp(tp) {}

            safe_io_handle_until(const safe_io_handle_until&) = delete;
            safe_io_handle_until& operator=(const safe_io_handle_until&) = delete;

            safe_io_handle_until(safe_io_handle_until&&) noexcept = default;
            safe_io_handle_until& operator=(safe_io_handle_until&&) noexcept = default;

            ~safe_io_handle_until() {
                if (!op.is_done())
                    op.cancel();
            }

            struct awaiter {
                enter_state state;
                safe_io_handle_until& self;

                bool await_ready() noexcept {
                    return self.op.is_done();
                }

                template <std::derived_from<task_promise_base> Promise>
                bool await_suspend(std::coroutine_handle<Promise> h) {
                    return !self.op.enter_wait_until(h.promise().task_object, state, self.tp);
                }

                polyfill::expected<bool, file::io_errors> await_resume() {
                    if (auto err = self.op.get_error())
                        return polyfill::unexpected(*err);
                    return {self.op.is_done()};
                }
            };

            awaiter operator co_await() noexcept {
                return awaiter{{}, *this};
            }

            struct cancel_awaiter {
                enter_state state;
                safe_io_handle_until& self;

                bool await_ready() noexcept {
                    return self.op.is_done();
                }

                template <std::derived_from<task_promise_base> Promise>
                bool await_suspend(std::coroutine_handle<Promise> h) {
                    return !self.op.enter_cancel(h.promise().task_object, state);
                }

                void await_resume() {}
            };

            cancel_awaiter cancel() noexcept {
                return cancel_awaiter{{}, *this};
            }
        };

        // Strict zero-alloc lazy awaiters backed by opaque_file_state directly in the coroutine frame.
        // The operation starts lazily on suspension; an unawaited awaiter is a no-op.
        template <class Starter>
        struct [[nodiscard("I/O operations must be awaited")]] file_read_awaiter {
            Starter start;
            opaque_file_state state{};
            uint32_t bytes = 0;

            bool await_ready() const noexcept {
                return false;
            }

            template <std::derived_from<task_promise_base> Promise>
            bool await_suspend(std::coroutine_handle<Promise> h) {
                return !start(h.promise().task_object, state, bytes);
            }

            uint32_t await_resume() {
                const auto err = state.get_error();
                if (err != io_errors::no_error)
                    throw_io_error(err);
                return bytes;
            }
        };

        template <class Starter>
        struct [[nodiscard("I/O operations must be awaited")]] file_safe_read_awaiter {
            Starter start;
            opaque_file_state state{};
            uint32_t bytes = 0;

            bool await_ready() const noexcept {
                return false;
            }

            template <std::derived_from<task_promise_base> Promise>
            bool await_suspend(std::coroutine_handle<Promise> h) {
                return !start(h.promise().task_object, state, bytes);
            }

            polyfill::expected<uint32_t, file::io_errors> await_resume() {
                const auto err = state.get_error();
                if (err != io_errors::no_error)
                    return polyfill::unexpected(err);
                return bytes;
            }
        };

        template <class Starter>
        struct [[nodiscard("I/O operations must be awaited")]] file_void_awaiter {
            Starter start;
            opaque_file_state state{};

            bool await_ready() const noexcept {
                return false;
            }

            template <std::derived_from<task_promise_base> Promise>
            bool await_suspend(std::coroutine_handle<Promise> h) {
                return !start(h.promise().task_object, state);
            }

            void await_resume() {
                const auto err = state.get_error();
                if (err != io_errors::no_error)
                    throw_io_error(err);
            }
        };

        template <class Starter>
        struct [[nodiscard("I/O operations must be awaited")]] file_safe_void_awaiter {
            Starter start;
            opaque_file_state state{};

            bool await_ready() const noexcept {
                return false;
            }

            template <std::derived_from<task_promise_base> Promise>
            bool await_suspend(std::coroutine_handle<Promise> h) {
                return !start(h.promise().task_object, state);
            }

            polyfill::expected<void, file::io_errors> await_resume() {
                const auto err = state.get_error();
                if (err != io_errors::no_error)
                    return polyfill::unexpected(err);
                return {};
            }
        };

        template <class Starter>
        file_read_awaiter<std::decay_t<Starter>> make_file_read_awaiter(Starter&& s) {
            return file_read_awaiter<std::decay_t<Starter>>{std::forward<Starter>(s)};
        }

        template <class Starter>
        file_safe_read_awaiter<std::decay_t<Starter>> make_file_safe_read_awaiter(Starter&& s) {
            return file_safe_read_awaiter<std::decay_t<Starter>>{std::forward<Starter>(s)};
        }

        template <class Starter>
        file_void_awaiter<std::decay_t<Starter>> make_file_void_awaiter(Starter&& s) {
            return file_void_awaiter<std::decay_t<Starter>>{std::forward<Starter>(s)};
        }

        template <class Starter>
        file_safe_void_awaiter<std::decay_t<Starter>> make_file_safe_void_awaiter(Starter&& s) {
            return file_safe_void_awaiter<std::decay_t<Starter>>{std::forward<Starter>(s)};
        }
#endif
    }

    class FT_API file_handle {
        class file_manager* handle;

    public:
        static file_handle open(const std::filesystem::path& path, open_mode open, on_open_action action, file_flags flags = {}, share_mode share = {}, pointer_mode pointer_mode = pointer_mode::combined);
        static file_handle open_throws(const std::filesystem::path& path, open_mode open, on_open_action action, file_flags flags = {}, share_mode share = {}, pointer_mode pointer_mode = pointer_mode::combined);

        file_handle();
        file_handle(file_handle&& other);
        file_handle(const file_handle&) = delete;
        file_handle& operator=(const file_handle&) = delete;
        file_handle& operator=(file_handle&& other);
        ~file_handle();

        bool is_open() const;
        void close();

        uint32_t read(uint8_t* data, uint32_t size);
        uint32_t read_at(uint64_t offset, uint8_t* data, uint32_t size);
        uint32_t read_fixed(uint8_t* data, uint32_t size);
        uint32_t read_fixed_at(uint64_t offset, uint8_t* data, uint32_t size);

        void write(const uint8_t* data, uint32_t size);
        void write_at(uint64_t offset, const uint8_t* data, uint32_t size);
        void append(const uint8_t* data, uint32_t size);

#if __cplusplus >= 202002 || (defined(_MSVC_LANG) && _MSVC_LANG >= 202002)
        uint32_t read(std::span<uint8_t> data) {
            return read(data.data(), static_cast<uint32_t>(data.size()));
        }

        uint32_t read_at(uint64_t offset, std::span<uint8_t> data) {
            return read_at(offset, data.data(), static_cast<uint32_t>(data.size()));
        }

        uint32_t read_fixed(std::span<uint8_t> data) {
            return read_fixed(data.data(), static_cast<uint32_t>(data.size()));
        }

        uint32_t read_fixed_at(uint64_t offset, std::span<uint8_t> data) {
            return read_fixed_at(offset, data.data(), static_cast<uint32_t>(data.size()));
        }

        void write(std::span<const uint8_t> data) {
            write(data.data(), static_cast<uint32_t>(data.size()));
        }

        void write_at(uint64_t offset, std::span<const uint8_t> data) {
            write_at(offset, data.data(), static_cast<uint32_t>(data.size()));
        }

        void append(std::span<const uint8_t> data) {
            append(data.data(), static_cast<uint32_t>(data.size()));
        }
#endif


        bool seek_pos(int64_t offset, pointer_offset pointer_offset, pointer pointer);
        bool seek_pos(int64_t offset, pointer_offset pointer_offset);
        int64_t tell_pos(pointer pointer);

        bool flush();

        int64_t size();

        // All asynchronous write operations (fut_write*, fut_append, make_write*, make_append,
        // async_write*, async_append*, safe_async_write*, safe_async_append*, enter_write*,
        // enter_append, lazy_async_write*, lazy_async_append*) BORROW the caller's buffer without
        // copying it. The buffer MUST remain valid and unmodified until the operation completes
        // (or is canceled and drained).
        // Borrowed-buffer read overloads likewise borrow `data` until completion and return the
        // number of bytes read (uint32_t).
        future_ptr<std::vector<uint8_t>> fut_read(uint32_t size);
        future_ptr<std::vector<uint8_t>> fut_read_at(uint64_t offset, uint32_t size);
        future_ptr<std::vector<uint8_t>> fut_read_fixed(uint32_t size);
        future_ptr<std::vector<uint8_t>> fut_read_fixed_at(uint64_t offset, uint32_t size);
        future_ptr<uint32_t> fut_read(uint8_t* data, uint32_t size);
        future_ptr<uint32_t> fut_read_at(uint64_t offset, uint8_t* data, uint32_t size);
        future_ptr<uint32_t> fut_read_fixed(uint8_t* data, uint32_t size);
        future_ptr<uint32_t> fut_read_fixed_at(uint64_t offset, uint8_t* data, uint32_t size);
        future_ptr<void> fut_write(const uint8_t* data, uint32_t size);
        future_ptr<void> fut_write_at(uint64_t offset, const uint8_t* data, uint32_t size);
        future_ptr<void> fut_append(const uint8_t* data, uint32_t size);


        io_operation<std::vector<uint8_t>> make_read(uint32_t size);
        io_operation<std::vector<uint8_t>> make_read_at(uint64_t offset, uint32_t size);
        io_operation<std::vector<uint8_t>> make_read_fixed(uint32_t size);
        io_operation<std::vector<uint8_t>> make_read_fixed_at(uint64_t offset, uint32_t size);
        io_operation<uint32_t> make_read(uint8_t* data, uint32_t size);
        io_operation<uint32_t> make_read_at(uint64_t offset, uint8_t* data, uint32_t size);
        io_operation<uint32_t> make_read_fixed(uint8_t* data, uint32_t size);
        io_operation<uint32_t> make_read_fixed_at(uint64_t offset, uint8_t* data, uint32_t size);

        io_operation<void> make_write(const uint8_t* data, uint32_t size);
        io_operation<void> make_write_at(uint64_t offset, const uint8_t* data, uint32_t size);
        io_operation<void> make_append(const uint8_t* data, uint32_t size);

        // Strict zero-allocation low-level API (matches net.hpp opaque_network_state + enter_*).
        // Returns true if completed synchronously (do not suspend), false if suspended and the task
        // will be resumed on completion. Check state.get_error() after completion.
        // Caller's buffer is borrowed until completion (or until `state` is destroyed).
        bool enter_read(const task& t, opaque_file_state& state, uint8_t* data, uint32_t size, uint32_t& out_bytes);
        bool enter_read_at(const task& t, opaque_file_state& state, uint64_t offset, uint8_t* data, uint32_t size, uint32_t& out_bytes);
        bool enter_read_fixed(const task& t, opaque_file_state& state, uint8_t* data, uint32_t size, uint32_t& out_bytes);
        bool enter_read_fixed_at(const task& t, opaque_file_state& state, uint64_t offset, uint8_t* data, uint32_t size, uint32_t& out_bytes);
        bool enter_write(const task& t, opaque_file_state& state, const uint8_t* data, uint32_t size);
        bool enter_write_at(const task& t, opaque_file_state& state, uint64_t offset, const uint8_t* data, uint32_t size);
        bool enter_append(const task& t, opaque_file_state& state, const uint8_t* data, uint32_t size);

#ifdef _WIN32
        using native_file_handle = void*;
#else /*UNIX*/
        using native_file_handle = int;
#endif

        native_file_handle internal_get_handle() const noexcept;

        //extract full path from handle, could be not same as path in constructor
        std::string get_path() const;

#if __cplusplus >= 202002 || (defined(_MSVC_LANG) && _MSVC_LANG >= 202002)
        inline future_ptr<uint32_t> fut_read(std::span<uint8_t> data) {
            return fut_read(data.data(), static_cast<uint32_t>(data.size()));
        }

        inline future_ptr<uint32_t> fut_read_at(uint64_t offset, std::span<uint8_t> data) {
            return fut_read_at(offset, data.data(), static_cast<uint32_t>(data.size()));
        }

        inline future_ptr<uint32_t> fut_read_fixed(std::span<uint8_t> data) {
            return fut_read_fixed(data.data(), static_cast<uint32_t>(data.size()));
        }

        inline future_ptr<uint32_t> fut_read_fixed_at(uint64_t offset, std::span<uint8_t> data) {
            return fut_read_fixed_at(offset, data.data(), static_cast<uint32_t>(data.size()));
        }

        inline io_operation<uint32_t> make_read(std::span<uint8_t> data) {
            return make_read(data.data(), static_cast<uint32_t>(data.size()));
        }

        inline io_operation<uint32_t> make_read_at(uint64_t offset, std::span<uint8_t> data) {
            return make_read_at(offset, data.data(), static_cast<uint32_t>(data.size()));
        }

        inline io_operation<uint32_t> make_read_fixed(std::span<uint8_t> data) {
            return make_read_fixed(data.data(), static_cast<uint32_t>(data.size()));
        }

        inline io_operation<uint32_t> make_read_fixed_at(uint64_t offset, std::span<uint8_t> data) {
            return make_read_fixed_at(offset, data.data(), static_cast<uint32_t>(data.size()));
        }

        inline bool enter_read(const task& t, opaque_file_state& state, std::span<uint8_t> data, uint32_t& out_bytes) {
            return enter_read(t, state, data.data(), static_cast<uint32_t>(data.size()), out_bytes);
        }

        inline bool enter_read_at(const task& t, opaque_file_state& state, uint64_t offset, std::span<uint8_t> data, uint32_t& out_bytes) {
            return enter_read_at(t, state, offset, data.data(), static_cast<uint32_t>(data.size()), out_bytes);
        }

        inline bool enter_read_fixed(const task& t, opaque_file_state& state, std::span<uint8_t> data, uint32_t& out_bytes) {
            return enter_read_fixed(t, state, data.data(), static_cast<uint32_t>(data.size()), out_bytes);
        }

        inline bool enter_read_fixed_at(const task& t, opaque_file_state& state, uint64_t offset, std::span<uint8_t> data, uint32_t& out_bytes) {
            return enter_read_fixed_at(t, state, offset, data.data(), static_cast<uint32_t>(data.size()), out_bytes);
        }

        inline bool enter_write(const task& t, opaque_file_state& state, std::span<const uint8_t> data) {
            return enter_write(t, state, data.data(), static_cast<uint32_t>(data.size()));
        }

        inline bool enter_write_at(const task& t, opaque_file_state& state, uint64_t offset, std::span<const uint8_t> data) {
            return enter_write_at(t, state, offset, data.data(), static_cast<uint32_t>(data.size()));
        }

        inline bool enter_append(const task& t, opaque_file_state& state, std::span<const uint8_t> data) {
            return enter_append(t, state, data.data(), static_cast<uint32_t>(data.size()));
        }

        inline auto async_read(uint8_t* data, uint32_t size) {
            return detail::io_handle{make_read(data, size)};
        }

        inline auto async_read(std::span<uint8_t> data) {
            return detail::io_handle{make_read(data)};
        }

        inline auto async_read_at(uint64_t offset, uint8_t* data, uint32_t size) {
            return detail::io_handle{make_read_at(offset, data, size)};
        }

        inline auto async_read_at(uint64_t offset, std::span<uint8_t> data) {
            return detail::io_handle{make_read_at(offset, data)};
        }

        inline auto async_read_fixed(uint8_t* data, uint32_t size) {
            return detail::io_handle{make_read_fixed(data, size)};
        }

        inline auto async_read_fixed(std::span<uint8_t> data) {
            return detail::io_handle{make_read_fixed(data)};
        }

        inline auto async_read_fixed_at(uint64_t offset, uint8_t* data, uint32_t size) {
            return detail::io_handle{make_read_fixed_at(offset, data, size)};
        }

        inline auto async_read_fixed_at(uint64_t offset, std::span<uint8_t> data) {
            return detail::io_handle{make_read_fixed_at(offset, data)};
        }

        inline auto async_read_until(uint8_t* data, uint32_t size, fast_task::time_point time_point) {
            return detail::io_handle_until{make_read(data, size), time_point};
        }

        inline auto async_read_until(std::span<uint8_t> data, fast_task::time_point time_point) {
            return detail::io_handle_until{make_read(data), time_point};
        }

        inline auto async_read_at_until(uint64_t offset, uint8_t* data, uint32_t size, fast_task::time_point time_point) {
            return detail::io_handle_until{make_read_at(offset, data, size), time_point};
        }

        inline auto async_read_at_until(uint64_t offset, std::span<uint8_t> data, fast_task::time_point time_point) {
            return detail::io_handle_until{make_read_at(offset, data), time_point};
        }

        inline auto async_read_fixed_until(uint8_t* data, uint32_t size, fast_task::time_point time_point) {
            return detail::io_handle_until{make_read_fixed(data, size), time_point};
        }

        inline auto async_read_fixed_until(std::span<uint8_t> data, fast_task::time_point time_point) {
            return detail::io_handle_until{make_read_fixed(data), time_point};
        }

        inline auto async_read_fixed_at_until(uint64_t offset, uint8_t* data, uint32_t size, fast_task::time_point time_point) {
            return detail::io_handle_until{make_read_fixed_at(offset, data, size), time_point};
        }

        inline auto async_read_fixed_at_until(uint64_t offset, std::span<uint8_t> data, fast_task::time_point time_point) {
            return detail::io_handle_until{make_read_fixed_at(offset, data), time_point};
        }

        template <class Rep, class Period>
        inline auto async_read_for(uint8_t* data, uint32_t size, const std::chrono::duration<Rep, Period>& duration) {
            return detail::io_handle_until{make_read(data, size), fast_task::deadline_after(duration)};
        }

        template <class Rep, class Period>
        inline auto async_read_for(std::span<uint8_t> data, const std::chrono::duration<Rep, Period>& duration) {
            return detail::io_handle_until{make_read(data), fast_task::deadline_after(duration)};
        }

        template <class Rep, class Period>
        inline auto async_read_at_for(uint64_t offset, uint8_t* data, uint32_t size, const std::chrono::duration<Rep, Period>& duration) {
            return detail::io_handle_until{make_read_at(offset, data, size), fast_task::deadline_after(duration)};
        }

        template <class Rep, class Period>
        inline auto async_read_at_for(uint64_t offset, std::span<uint8_t> data, const std::chrono::duration<Rep, Period>& duration) {
            return detail::io_handle_until{make_read_at(offset, data), fast_task::deadline_after(duration)};
        }

        template <class Rep, class Period>
        inline auto async_read_fixed_for(uint8_t* data, uint32_t size, const std::chrono::duration<Rep, Period>& duration) {
            return detail::io_handle_until{make_read_fixed(data, size), fast_task::deadline_after(duration)};
        }

        template <class Rep, class Period>
        inline auto async_read_fixed_for(std::span<uint8_t> data, const std::chrono::duration<Rep, Period>& duration) {
            return detail::io_handle_until{make_read_fixed(data), fast_task::deadline_after(duration)};
        }

        template <class Rep, class Period>
        inline auto async_read_fixed_at_for(uint64_t offset, uint8_t* data, uint32_t size, const std::chrono::duration<Rep, Period>& duration) {
            return detail::io_handle_until{make_read_fixed_at(offset, data, size), fast_task::deadline_after(duration)};
        }

        template <class Rep, class Period>
        inline auto async_read_fixed_at_for(uint64_t offset, std::span<uint8_t> data, const std::chrono::duration<Rep, Period>& duration) {
            return detail::io_handle_until{make_read_fixed_at(offset, data), fast_task::deadline_after(duration)};
        }

        inline auto safe_async_read(uint8_t* data, uint32_t size) {
            return detail::safe_io_handle{make_read(data, size)};
        }

        inline auto safe_async_read(std::span<uint8_t> data) {
            return detail::safe_io_handle{make_read(data)};
        }

        inline auto safe_async_read_at(uint64_t offset, uint8_t* data, uint32_t size) {
            return detail::safe_io_handle{make_read_at(offset, data, size)};
        }

        inline auto safe_async_read_at(uint64_t offset, std::span<uint8_t> data) {
            return detail::safe_io_handle{make_read_at(offset, data)};
        }

        inline auto safe_async_read_fixed(uint8_t* data, uint32_t size) {
            return detail::safe_io_handle{make_read_fixed(data, size)};
        }

        inline auto safe_async_read_fixed(std::span<uint8_t> data) {
            return detail::safe_io_handle{make_read_fixed(data)};
        }

        inline auto safe_async_read_fixed_at(uint64_t offset, uint8_t* data, uint32_t size) {
            return detail::safe_io_handle{make_read_fixed_at(offset, data, size)};
        }

        inline auto safe_async_read_fixed_at(uint64_t offset, std::span<uint8_t> data) {
            return detail::safe_io_handle{make_read_fixed_at(offset, data)};
        }

        inline auto safe_async_read_until(uint8_t* data, uint32_t size, fast_task::time_point time_point) {
            return detail::safe_io_handle_until{make_read(data, size), time_point};
        }

        inline auto safe_async_read_until(std::span<uint8_t> data, fast_task::time_point time_point) {
            return detail::safe_io_handle_until{make_read(data), time_point};
        }

        inline auto safe_async_read_at_until(uint64_t offset, uint8_t* data, uint32_t size, fast_task::time_point time_point) {
            return detail::safe_io_handle_until{make_read_at(offset, data, size), time_point};
        }

        inline auto safe_async_read_at_until(uint64_t offset, std::span<uint8_t> data, fast_task::time_point time_point) {
            return detail::safe_io_handle_until{make_read_at(offset, data), time_point};
        }

        inline auto safe_async_read_fixed_until(uint8_t* data, uint32_t size, fast_task::time_point time_point) {
            return detail::safe_io_handle_until{make_read_fixed(data, size), time_point};
        }

        inline auto safe_async_read_fixed_until(std::span<uint8_t> data, fast_task::time_point time_point) {
            return detail::safe_io_handle_until{make_read_fixed(data), time_point};
        }

        inline auto safe_async_read_fixed_at_until(uint64_t offset, uint8_t* data, uint32_t size, fast_task::time_point time_point) {
            return detail::safe_io_handle_until{make_read_fixed_at(offset, data, size), time_point};
        }

        inline auto safe_async_read_fixed_at_until(uint64_t offset, std::span<uint8_t> data, fast_task::time_point time_point) {
            return detail::safe_io_handle_until{make_read_fixed_at(offset, data), time_point};
        }

        template <class Rep, class Period>
        inline auto safe_async_read_for(uint8_t* data, uint32_t size, std::chrono::duration<Rep, Period> timeout) {
            return detail::safe_io_handle_until{make_read(data, size), fast_task::deadline_after(timeout)};
        }

        template <class Rep, class Period>
        inline auto safe_async_read_for(std::span<uint8_t> data, std::chrono::duration<Rep, Period> timeout) {
            return detail::safe_io_handle_until{make_read(data), fast_task::deadline_after(timeout)};
        }

        template <class Rep, class Period>
        inline auto safe_async_read_at_for(uint64_t offset, uint8_t* data, uint32_t size, std::chrono::duration<Rep, Period> timeout) {
            return detail::safe_io_handle_until{make_read_at(offset, data, size), fast_task::deadline_after(timeout)};
        }

        template <class Rep, class Period>
        inline auto safe_async_read_at_for(uint64_t offset, std::span<uint8_t> data, std::chrono::duration<Rep, Period> timeout) {
            return detail::safe_io_handle_until{make_read_at(offset, data), fast_task::deadline_after(timeout)};
        }

        template <class Rep, class Period>
        inline auto safe_async_read_fixed_for(uint8_t* data, uint32_t size, std::chrono::duration<Rep, Period> timeout) {
            return detail::safe_io_handle_until{make_read_fixed(data, size), fast_task::deadline_after(timeout)};
        }

        template <class Rep, class Period>
        inline auto safe_async_read_fixed_for(std::span<uint8_t> data, std::chrono::duration<Rep, Period> timeout) {
            return detail::safe_io_handle_until{make_read_fixed(data), fast_task::deadline_after(timeout)};
        }

        template <class Rep, class Period>
        inline auto safe_async_read_fixed_at_for(uint64_t offset, uint8_t* data, uint32_t size, std::chrono::duration<Rep, Period> timeout) {
            return detail::safe_io_handle_until{make_read_fixed_at(offset, data, size), fast_task::deadline_after(timeout)};
        }

        template <class Rep, class Period>
        inline auto safe_async_read_fixed_at_for(uint64_t offset, std::span<uint8_t> data, std::chrono::duration<Rep, Period> timeout) {
            return detail::safe_io_handle_until{make_read_fixed_at(offset, data), fast_task::deadline_after(timeout)};
        }

        // Strict zero-alloc lazy C++20 awaiters (stored inline in the coroutine frame).
        // Unlike eager async_* (pooled in medium_256_allocator, movable), these start only on
        // co_await and allocate zero bytes from both the heap and internal pools.
        inline auto lazy_async_read(uint8_t* data, uint32_t size) {
            return detail::make_file_read_awaiter([this, data, size](const task& t, opaque_file_state& s, uint32_t& out) {
                return enter_read(t, s, data, size, out);
            });
        }

        inline auto lazy_async_read(std::span<uint8_t> data) {
            return lazy_async_read(data.data(), static_cast<uint32_t>(data.size()));
        }

        inline auto lazy_async_read_at(uint64_t offset, uint8_t* data, uint32_t size) {
            return detail::make_file_read_awaiter([this, offset, data, size](const task& t, opaque_file_state& s, uint32_t& out) {
                return enter_read_at(t, s, offset, data, size, out);
            });
        }

        inline auto lazy_async_read_at(uint64_t offset, std::span<uint8_t> data) {
            return lazy_async_read_at(offset, data.data(), static_cast<uint32_t>(data.size()));
        }

        inline auto lazy_async_read_fixed(uint8_t* data, uint32_t size) {
            return detail::make_file_read_awaiter([this, data, size](const task& t, opaque_file_state& s, uint32_t& out) {
                return enter_read_fixed(t, s, data, size, out);
            });
        }

        inline auto lazy_async_read_fixed(std::span<uint8_t> data) {
            return lazy_async_read_fixed(data.data(), static_cast<uint32_t>(data.size()));
        }

        inline auto lazy_async_read_fixed_at(uint64_t offset, uint8_t* data, uint32_t size) {
            return detail::make_file_read_awaiter([this, offset, data, size](const task& t, opaque_file_state& s, uint32_t& out) {
                return enter_read_fixed_at(t, s, offset, data, size, out);
            });
        }

        inline auto lazy_async_read_fixed_at(uint64_t offset, std::span<uint8_t> data) {
            return lazy_async_read_fixed_at(offset, data.data(), static_cast<uint32_t>(data.size()));
        }

        inline auto lazy_async_write(const uint8_t* data, uint32_t size) {
            return detail::make_file_void_awaiter([this, data, size](const task& t, opaque_file_state& s) {
                return enter_write(t, s, data, size);
            });
        }

        inline auto lazy_async_write(std::span<const uint8_t> data) {
            return lazy_async_write(data.data(), static_cast<uint32_t>(data.size()));
        }

        inline auto lazy_async_write_at(uint64_t offset, const uint8_t* data, uint32_t size) {
            return detail::make_file_void_awaiter([this, offset, data, size](const task& t, opaque_file_state& s) {
                return enter_write_at(t, s, offset, data, size);
            });
        }

        inline auto lazy_async_write_at(uint64_t offset, std::span<const uint8_t> data) {
            return lazy_async_write_at(offset, data.data(), static_cast<uint32_t>(data.size()));
        }

        inline auto lazy_async_append(const uint8_t* data, uint32_t size) {
            return detail::make_file_void_awaiter([this, data, size](const task& t, opaque_file_state& s) {
                return enter_append(t, s, data, size);
            });
        }

        inline auto lazy_async_append(std::span<const uint8_t> data) {
            return lazy_async_append(data.data(), static_cast<uint32_t>(data.size()));
        }

        inline auto safe_lazy_async_read(uint8_t* data, uint32_t size) {
            return detail::make_file_safe_read_awaiter([this, data, size](const task& t, opaque_file_state& s, uint32_t& out) {
                return enter_read(t, s, data, size, out);
            });
        }

        inline auto safe_lazy_async_read(std::span<uint8_t> data) {
            return safe_lazy_async_read(data.data(), static_cast<uint32_t>(data.size()));
        }

        inline auto safe_lazy_async_read_at(uint64_t offset, uint8_t* data, uint32_t size) {
            return detail::make_file_safe_read_awaiter([this, offset, data, size](const task& t, opaque_file_state& s, uint32_t& out) {
                return enter_read_at(t, s, offset, data, size, out);
            });
        }

        inline auto safe_lazy_async_read_at(uint64_t offset, std::span<uint8_t> data) {
            return safe_lazy_async_read_at(offset, data.data(), static_cast<uint32_t>(data.size()));
        }

        inline auto safe_lazy_async_read_fixed(uint8_t* data, uint32_t size) {
            return detail::make_file_safe_read_awaiter([this, data, size](const task& t, opaque_file_state& s, uint32_t& out) {
                return enter_read_fixed(t, s, data, size, out);
            });
        }

        inline auto safe_lazy_async_read_fixed(std::span<uint8_t> data) {
            return safe_lazy_async_read_fixed(data.data(), static_cast<uint32_t>(data.size()));
        }

        inline auto safe_lazy_async_read_fixed_at(uint64_t offset, uint8_t* data, uint32_t size) {
            return detail::make_file_safe_read_awaiter([this, offset, data, size](const task& t, opaque_file_state& s, uint32_t& out) {
                return enter_read_fixed_at(t, s, offset, data, size, out);
            });
        }

        inline auto safe_lazy_async_read_fixed_at(uint64_t offset, std::span<uint8_t> data) {
            return safe_lazy_async_read_fixed_at(offset, data.data(), static_cast<uint32_t>(data.size()));
        }

        inline auto safe_lazy_async_write(const uint8_t* data, uint32_t size) {
            return detail::make_file_safe_void_awaiter([this, data, size](const task& t, opaque_file_state& s) {
                return enter_write(t, s, data, size);
            });
        }

        inline auto safe_lazy_async_write(std::span<const uint8_t> data) {
            return safe_lazy_async_write(data.data(), static_cast<uint32_t>(data.size()));
        }

        inline auto safe_lazy_async_write_at(uint64_t offset, const uint8_t* data, uint32_t size) {
            return detail::make_file_safe_void_awaiter([this, offset, data, size](const task& t, opaque_file_state& s) {
                return enter_write_at(t, s, offset, data, size);
            });
        }

        inline auto safe_lazy_async_write_at(uint64_t offset, std::span<const uint8_t> data) {
            return safe_lazy_async_write_at(offset, data.data(), static_cast<uint32_t>(data.size()));
        }

        inline auto safe_lazy_async_append(const uint8_t* data, uint32_t size) {
            return detail::make_file_safe_void_awaiter([this, data, size](const task& t, opaque_file_state& s) {
                return enter_append(t, s, data, size);
            });
        }

        inline auto safe_lazy_async_append(std::span<const uint8_t> data) {
            return safe_lazy_async_append(data.data(), static_cast<uint32_t>(data.size()));
        }

        inline auto async_read(uint32_t size) {
            return detail::io_handle{make_read(size)};
        }

        inline auto async_read_at(uint64_t offset, uint32_t size) {
            return detail::io_handle{make_read_at(offset, size)};
        }

        inline auto async_read_fixed(uint32_t size) {
            return detail::io_handle{make_read_fixed(size)};
        }

        inline auto async_read_fixed_at(uint64_t offset, uint32_t size) {
            return detail::io_handle{make_read_fixed_at(offset, size)};
        }

        inline auto async_write(const uint8_t* data, uint32_t size) {
            return detail::io_handle{make_write(data, size)};
        }

        inline auto async_write_at(uint64_t offset, const uint8_t* data, uint32_t size) {
            return detail::io_handle{make_write_at(offset, data, size)};
        }

        inline auto async_append(const uint8_t* data, uint32_t size) {
            return detail::io_handle{make_append(data, size)};
        }

        inline auto async_read_until(uint32_t size, fast_task::time_point time_point) {
            return detail::io_handle_until{make_read(size), time_point};
        }

        inline auto async_read_at_until(uint64_t offset, uint32_t size, fast_task::time_point time_point) {
            return detail::io_handle_until{make_read_at(offset, size), time_point};
        }

        inline auto async_read_fixed_until(uint32_t size, fast_task::time_point time_point) {
            return detail::io_handle_until{make_read_fixed(size), time_point};
        }

        inline auto async_read_fixed_at_until(uint64_t offset, uint32_t size, fast_task::time_point time_point) {
            return detail::io_handle_until{make_read_fixed_at(offset, size), time_point};
        }

        inline auto async_write_until(const uint8_t* data, uint32_t size, fast_task::time_point time_point) {
            return detail::io_handle_until{make_write(data, size), time_point};
        }

        inline auto async_write_at_until(uint64_t offset, const uint8_t* data, uint32_t size, fast_task::time_point time_point) {
            return detail::io_handle_until{make_write_at(offset, data, size), time_point};
        }

        inline auto async_append_until(const uint8_t* data, uint32_t size, fast_task::time_point time_point) {
            return detail::io_handle_until{make_append(data, size), time_point};
        }

        template <class Rep, class Period>
        inline auto async_read_for(uint32_t size, const std::chrono::duration<Rep, Period>& duration) {
            return detail::io_handle_until{make_read(size), fast_task::deadline_after(duration)};
        }

        template <class Rep, class Period>
        inline auto async_read_at_for(uint64_t offset, uint32_t size, const std::chrono::duration<Rep, Period>& duration) {
            return detail::io_handle_until{make_read_at(offset, size), fast_task::deadline_after(duration)};
        }

        template <class Rep, class Period>
        inline auto async_read_fixed_for(uint32_t size, const std::chrono::duration<Rep, Period>& duration) {
            return detail::io_handle_until{make_read_fixed(size), fast_task::deadline_after(duration)};
        }

        template <class Rep, class Period>
        inline auto async_read_fixed_at_for(uint64_t offset, uint32_t size, const std::chrono::duration<Rep, Period>& duration) {
            return detail::io_handle_until{make_read_fixed_at(offset, size), fast_task::deadline_after(duration)};
        }

        template <class Rep, class Period>
        inline auto async_write_for(const uint8_t* data, uint32_t size, const std::chrono::duration<Rep, Period>& duration) {
            return detail::io_handle_until{make_write(data, size), fast_task::deadline_after(duration)};
        }

        template <class Rep, class Period>
        inline auto async_write_at_for(uint64_t offset, const uint8_t* data, uint32_t size, const std::chrono::duration<Rep, Period>& duration) {
            return detail::io_handle_until{make_write_at(offset, data, size), fast_task::deadline_after(duration)};
        }

        template <class Rep, class Period>
        inline auto async_append_for(const uint8_t* data, uint32_t size, const std::chrono::duration<Rep, Period>& duration) {
            return detail::io_handle_until{make_append(data, size), fast_task::deadline_after(duration)};
        }

        inline auto safe_async_read(uint32_t size) {
            return detail::safe_io_handle{make_read(size)};
        }

        inline auto safe_async_read_at(uint64_t offset, uint32_t size) {
            return detail::safe_io_handle{make_read_at(offset, size)};
        }

        inline auto safe_async_read_fixed(uint32_t size) {
            return detail::safe_io_handle{make_read_fixed(size)};
        }

        inline auto safe_async_read_fixed_at(uint64_t offset, uint32_t size) {
            return detail::safe_io_handle{make_read_fixed_at(offset, size)};
        }

        inline auto safe_async_write(const uint8_t* data, uint32_t size) {
            return detail::safe_io_handle{make_write(data, size)};
        }

        inline auto safe_async_write_at(uint64_t offset, const uint8_t* data, uint32_t size) {
            return detail::safe_io_handle{make_write_at(offset, data, size)};
        }

        inline auto safe_async_append(const uint8_t* data, uint32_t size) {
            return detail::safe_io_handle{make_append(data, size)};
        }

        inline auto safe_async_read_until(uint32_t size, fast_task::time_point time_point) {
            return detail::safe_io_handle_until{make_read(size), time_point};
        }

        inline auto safe_async_read_at_until(uint64_t offset, uint32_t size, fast_task::time_point time_point) {
            return detail::safe_io_handle_until{make_read_at(offset, size), time_point};
        }

        inline auto safe_async_read_fixed_until(uint32_t size, fast_task::time_point time_point) {
            return detail::safe_io_handle_until{make_read_fixed(size), time_point};
        }

        inline auto safe_async_read_fixed_at_until(uint64_t offset, uint32_t size, fast_task::time_point time_point) {
            return detail::safe_io_handle_until{make_read_fixed_at(offset, size), time_point};
        }

        inline auto safe_async_write_until(const uint8_t* data, uint32_t size, fast_task::time_point time_point) {
            return detail::safe_io_handle_until{make_write(data, size), time_point};
        }

        inline auto safe_async_write_at_until(uint64_t offset, const uint8_t* data, uint32_t size, fast_task::time_point time_point) {
            return detail::safe_io_handle_until{make_write_at(offset, data, size), time_point};
        }

        inline auto safe_async_append_until(const uint8_t* data, uint32_t size, fast_task::time_point time_point) {
            return detail::safe_io_handle_until{make_append(data, size), time_point};
        }

        template <class Rep, class Period>
        inline auto safe_async_read_for(uint32_t size, std::chrono::duration<Rep, Period> timeout) {
            return detail::safe_io_handle_until{make_read(size), fast_task::deadline_after(timeout)};
        }

        template <class Rep, class Period>
        inline auto safe_async_read_at_for(uint64_t offset, uint32_t size, std::chrono::duration<Rep, Period> timeout) {
            return detail::safe_io_handle_until{make_read_at(offset, size), fast_task::deadline_after(timeout)};
        }

        template <class Rep, class Period>
        inline auto safe_async_read_fixed_for(uint32_t size, std::chrono::duration<Rep, Period> timeout) {
            return detail::safe_io_handle_until{make_read_fixed(size), fast_task::deadline_after(timeout)};
        }

        template <class Rep, class Period>
        inline auto safe_async_read_fixed_at_for(uint64_t offset, uint32_t size, std::chrono::duration<Rep, Period> timeout) {
            return detail::safe_io_handle_until{make_read_fixed_at(offset, size), fast_task::deadline_after(timeout)};
        }

        template <class Rep, class Period>
        inline auto safe_async_write_for(const uint8_t* data, uint32_t size, std::chrono::duration<Rep, Period> timeout) {
            return detail::safe_io_handle_until{make_write(data, size), fast_task::deadline_after(timeout)};
        }

        template <class Rep, class Period>
        inline auto safe_async_write_at_for(uint64_t offset, const uint8_t* data, uint32_t size, std::chrono::duration<Rep, Period> timeout) {
            return detail::safe_io_handle_until{make_write_at(offset, data, size), fast_task::deadline_after(timeout)};
        }

        template <class Rep, class Period>
        inline auto safe_async_append_for(const uint8_t* data, uint32_t size, std::chrono::duration<Rep, Period> timeout) {
            return detail::safe_io_handle_until{make_append(data, size), fast_task::deadline_after(timeout)};
        }
#endif
    };

    namespace detail {
        template <bool _mock>
        struct force_static_iofstream {
            inline static open_mode to_open_mode(std::ios_base::openmode mode) {
                if ((mode & std::ios_base::in) && (mode & std::ios_base::out)) {
                    return open_mode::read_write;
                } else if (mode & std::ios_base::app) {
                    return open_mode::append;
                } else if (mode & std::ios_base::in) {
                    return open_mode::read;
                } else if (mode & std::ios_base::out) {
                    return open_mode::write;
                } else {
                    return open_mode::read_write;
                }
            }

            inline static on_open_action to_open_action(std::ios_base::openmode mode) {
#ifdef _MSC_VER
                if ((mode & std::ios_base::trunc) && (mode & std::ios_base::_Nocreate)) {
                    return on_open_action::truncate_exists;
                } else
#endif
                if (mode & std::ios_base::trunc) {
                    return on_open_action::always_new;
                } else if (mode & std::ios_base::app) {
                    return on_open_action::open;
#if ((defined(_MSVC_LANG) && _MSVC_LANG >= 202302L) || __cplusplus >= 202302L)
                } else if (mode & std::ios_base::noreplace) {
                    return on_open_action::create_new;
#endif
                } else if (mode & std::ios_base::ate) {
                    return on_open_action::open_exists;
                } else {
                    return on_open_action::open;
                }
            }

#ifdef _WIN32
            inline static share_mode to_protection_mode(std::ios_base::openmode op_mod, int mode) {
                share_mode protection_mode;
                if (mode & _SH_DENYRW) {
                    protection_mode.read = false;
                    protection_mode.write = false;
                } else if (mode & _SH_DENYWR) {
                    protection_mode.read = true;
                    protection_mode.write = false;
                } else if (mode & _SH_DENYRD) {
                    protection_mode.read = false;
                    protection_mode.write = true;
                } else if (mode & _SH_DENYNO) {
                    protection_mode.read = true;
                    protection_mode.write = true;
                } else if (mode & _SH_SECURE) {
                    if (op_mod & std::ios_base::in)
                        protection_mode.read = true;
                    else
                        protection_mode.read = false;
                    protection_mode.write = false;
                } else {
                    protection_mode.read = true;
                    protection_mode.write = true;
                }
                return protection_mode;
            }

            static constexpr inline auto default_prot = std::ios_base::_Default_open_prot;
#else
            inline static share_mode to_protection_mode(std::ios_base::openmode op_mod, [[maybe_unused]] int mode) {
                share_mode protection_mode;
                protection_mode.read = bool(op_mod & std::ios_base::in);
                protection_mode.write = false;
                return protection_mode;
            }

            static constexpr inline auto default_prot = 0;
#endif
            inline static file_flags to_flags(std::ios_base::openmode op_mod) {
                file_flags flags{};
                if (op_mod & std::ios_base::ate)
                    flags.at_end = true;

                return flags;
            }

            class async_filebuf : public std::streambuf {
            private:
                static constexpr size_t buffer_size = 4096;
                file_handle& _handle;
                char read_buffer[buffer_size];
                char write_buffer[buffer_size];

            protected:
                std::streamsize xsgetn(char* s, std::streamsize n) override {
                    std::streamsize total_read = 0;
                    while (total_read < n) {
                        if (gptr() == egptr()) {
                            uint32_t bytes_read = _handle.read(reinterpret_cast<uint8_t*>(read_buffer), buffer_size);
                            if (bytes_read == 0)
                                break;
                            setg(read_buffer, read_buffer, read_buffer + bytes_read);
                        }
                        size_t bytes_to_copy = std::min(static_cast<size_t>(n - total_read), static_cast<size_t>(egptr() - gptr()));
                        traits_type::copy(s + total_read, gptr(), bytes_to_copy);
                        gbump(static_cast<int>(bytes_to_copy));
                        total_read += static_cast<std::streamsize>(bytes_to_copy);
                    }
                    return total_read;
                }

                std::streamsize xsputn(const char* s, std::streamsize n) override {
                    std::streamsize total_written = 0;
                    while (total_written < n) {
                        size_t available_space = pptr() < epptr() ? static_cast<size_t>(epptr() - pptr()) : 0;
                        if (available_space == 0) {
                            if (flush_buffer() == traits_type::eof())
                                return total_written;
                            available_space = static_cast<size_t>(epptr() - pptr());
                        }
                        size_t bytes_to_write = std::min(static_cast<size_t>(n - total_written), available_space);
                        traits_type::copy(pptr(), s + total_written, bytes_to_write);
                        pbump(static_cast<int>(bytes_to_write));
                        if (pptr() == epptr()) {
                            if (flush_buffer() == traits_type::eof())
                                return total_written;
                        }
                        total_written += static_cast<std::streamsize>(bytes_to_write);
                    }
                    return total_written;
                }

                int_type underflow() override {
                    if (gptr() == egptr()) {
                        uint32_t bytes_read = _handle.read(reinterpret_cast<uint8_t*>(read_buffer), buffer_size);
                        if (bytes_read == 0)
                            return traits_type::eof();
                        setg(read_buffer, read_buffer, read_buffer + bytes_read);
                    }
                    return traits_type::to_int_type(*gptr());
                }

                int_type overflow(int_type ch) override {
                    if (flush_buffer() == traits_type::eof())
                        return traits_type::eof();
                    if (ch != traits_type::eof()) {
                        *pptr() = traits_type::to_char_type(ch);
                        pbump(1);
                    }
                    return traits_type::not_eof(ch);
                }

                int flush_buffer() {
                    size_t size = static_cast<size_t>(pptr() - pbase());
                    if (size > 0) {
                        _handle.write(reinterpret_cast<const uint8_t*>(pbase()), static_cast<uint32_t>(size));
                        setp(write_buffer, write_buffer + buffer_size);
                    }
                    return 0;
                }

                int sync() override {
                    return flush_buffer() == traits_type::eof() ? -1 : 0;
                }

                std::streampos seekoff(std::streamoff off, std::ios_base::seekdir dir, std::ios_base::openmode which) override {
                    if (flush_buffer() == traits_type::eof())
                        return std::streampos(std::streamoff(-1));

                    pointer_offset offset_mode;
                    switch (dir) {
                    case std::ios_base::beg:
                        offset_mode = pointer_offset::begin;
                        break;
                    case std::ios_base::cur:
                        offset_mode = pointer_offset::current;
                        break;
                    case std::ios_base::end:
                        offset_mode = pointer_offset::end;
                        break;
                    default:
                        return std::streampos(std::streamoff(-1));
                    }

                    pointer pointer_type = (which & std::ios_base::out) ? pointer::write : pointer::read;

                    if (dir == std::ios_base::cur && pointer_type == pointer::read)
                        off -= static_cast<std::streamoff>(egptr() - gptr());

                    if (!_handle.seek_pos(static_cast<int64_t>(off), offset_mode, pointer_type))
                        return std::streampos(std::streamoff(-1));

                    setg(read_buffer, read_buffer, read_buffer);
                    return std::streampos(static_cast<std::streamoff>(_handle.tell_pos(pointer_type)));
                }

                std::streampos seekpos(std::streampos pos, std::ios_base::openmode which) override {
                    return seekoff(static_cast<std::streamoff>(pos), std::ios_base::beg, which);
                }

            public:
                explicit async_filebuf(file_handle& fh)
                    : _handle(fh) {
                    setg(read_buffer, read_buffer, read_buffer);
                    setp(write_buffer, write_buffer + buffer_size);
                }

                ~async_filebuf() {
                    try {
                        flush_buffer();
                    } catch (...) {
                    }
                }
            };

            class async_iofstream : public std::iostream {
                file_handle handle;
                std::unique_ptr<async_filebuf> buf;

            public:
                explicit async_iofstream(
                    const char* str,
                    ios_base::openmode mode = ios_base::in,
                    int prot = default_prot
                )
                    : async_iofstream(std::filesystem::path(str), mode, prot) {}

                explicit async_iofstream(
                    const std::string& str,
                    ios_base::openmode mode = ios_base::in,
                    int prot = default_prot
                )
                    : async_iofstream(std::filesystem::path(str), mode, prot) {}

                explicit async_iofstream(
                    const wchar_t* str,
                    ios_base::openmode mode = ios_base::in,
                    int prot = default_prot
                )
                    : async_iofstream(std::filesystem::path(str), mode, prot) {}

                explicit async_iofstream(
                    const std::wstring& str,
                    ios_base::openmode mode = ios_base::in,
                    int prot = default_prot
                )
                    : async_iofstream(std::filesystem::path(str), mode, prot) {}

                explicit async_iofstream(
                    const std::filesystem::path& path,
                    ios_base::openmode mode = ios_base::in | ios_base::out,
                    int prot = default_prot
                ) : std::iostream(nullptr), handle(file_handle::open(path.string(), to_open_mode(mode), to_open_action(mode), to_flags(mode), to_protection_mode(mode, prot))) {
                    if (handle.is_open()) {
                        buf = std::make_unique<async_filebuf>(handle);
                        set_rdbuf(buf.get());
                        clear();
                    } else
                        setstate(std::ios_base::badbit);
                }

                explicit async_iofstream(
                    const std::filesystem::path& path,
                    open_mode open,
                    on_open_action action,
                    file_flags flags = {},
                    share_mode share = {},
                    pointer_mode pointer_mode = pointer_mode::combined
                ) : std::iostream(nullptr), handle(file_handle::open(path.string(), open, action, flags, share, pointer_mode)) {
                    if (handle.is_open()) {
                        buf = std::make_unique<async_filebuf>(handle);
                        set_rdbuf(buf.get());
                        clear();
                    } else
                        setstate(std::ios_base::badbit);
                }

                ~async_iofstream() {
                    if (buf) {
                        try {
                            if (handle.is_open())
                                flush();
                        } catch (...) {
                        }
                        set_rdbuf(nullptr);
                        buf.reset();
                    }
                }

                bool is_open() const {
                    return handle.is_open();
                }
            };

            class atomic_async_ofstream : public std::iostream {
                file_handle handle;
                std::filesystem::path real_path;
                std::unique_ptr<async_filebuf> buf;

            public:
                explicit atomic_async_ofstream(const char* str)
                    : atomic_async_ofstream(std::filesystem::path(str)) {}

                explicit atomic_async_ofstream(const std::string& str)
                    : atomic_async_ofstream(std::filesystem::path(str)) {}

                explicit atomic_async_ofstream(const wchar_t* str)
                    : atomic_async_ofstream(std::filesystem::path(str)) {}

                explicit atomic_async_ofstream(const std::wstring& str)
                    : atomic_async_ofstream(std::filesystem::path(str)) {}

                explicit atomic_async_ofstream(const std::filesystem::path& path)
                    : std::iostream(nullptr),
                      handle(
                          file_handle::open(
                              path.string() + ".atomic.tmp",
                              open_mode::write,
                              on_open_action::always_new,
                              file_flags{},
                              share_mode{true, false, false}
                          )
                      ),
                      real_path(path) {
                    if (handle.is_open()) {
                        buf = std::make_unique<async_filebuf>(handle);
                        set_rdbuf(buf.get());
                        clear();
                    } else
                        setstate(std::ios_base::badbit);
                }

                ~atomic_async_ofstream() {
                    if (buf) {
                        try {
                            if (handle.is_open())
                                flush();
                        } catch (...) {
                        }
                        set_rdbuf(nullptr);
                        buf.reset();
                    }
                    if (handle.is_open()) {
                        try {
                            handle.close();
                            std::filesystem::rename(real_path.string() + ".atomic.tmp", real_path);
                        } catch (...) {
                        }
                    }
                }

                bool is_open() const {
                    return handle.is_open();
                }
            };
        };
    }

    using async_filebuf = detail::force_static_iofstream<true>::async_filebuf;
    using async_iofstream = detail::force_static_iofstream<true>::async_iofstream;
    using atomic_async_ofstream = detail::force_static_iofstream<true>::atomic_async_ofstream; //the writes done to temporary file and replaces the temporary with real one atomically without corrupting the data
}

#endif