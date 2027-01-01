// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_FILE
#define FAST_TASK_INCLUDE_FILE
#include "clock.hpp"
#include "shared.hpp"
#include "task/enter_state.hpp"
#include "task/future.hpp"
#include "task/task.hpp"
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#if __cplusplus >= 202002 || (defined(_MSVC_LANG) && _MSVC_LANG >= 202002)
    #include "coroutine/core.hpp"
    #include "polyfill/expected.hpp"
    #include <span>
#endif

namespace fast_task::file {
    enum class open_mode : uint8_t {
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
        bool no_buffering : 1 = false;    //hint to cache manager, affects seek and read/write alignment (e.g. disk page size)
        bool write_through : 1 = false;   //hint to cache manager
        bool at_end : 1 = false;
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

    struct alignas(std::max_align_t) FT_API opaque_file_state {
        std::byte data[248]{};
        void (*destruct)(void*) = nullptr;

        template <class T, class... Args>
        T* use(Args&&... args) {
            static_assert(sizeof(opaque_file_state::data) >= sizeof(T), "opaque_file_state inline storage too small for this type");
            static_assert(alignof(opaque_file_state) >= alignof(T), "opaque_file_state alignment too small for this type");
            release();
            T* ptr = new (data) T(std::forward<Args>(args)...);
            destruct = [](void* self) { std::launder(reinterpret_cast<T*>(self))->~T(); };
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
}

#if __cplusplus >= 202002 || (defined(_MSVC_LANG) && _MSVC_LANG >= 202002)
    #include "file/detail/awaiters.hpp"
#else
namespace fast_task::file::detail {
    FT_API void io_operation_release(void* slot) noexcept;
    FT_API void io_operation_cancel(void* slot) noexcept;
    FT_API void throw_io_error(io_errors error);
}
#endif

namespace fast_task::file {
    // Eager, movable, cancellable file I/O handle returned by file_handle::make_*.
    // Begins I/O immediately on construction so multiple operations can be pipelined;
    // directly co_await-able (with .as_expected() / .with_timeout() modifiers) in C++20.
    template <class T>
    class [[nodiscard("I/O operations must be awaited or canceled")]] io_operation {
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
        bool enter_wait_until(const task& t, enter_state& state, enter_state& timer_state, fast_task::time_point tp);

        bool enter_cancel(const task& t, enter_state& state);

        void cancel() noexcept {
            detail::io_operation_cancel(slot_);
        }

#if __cplusplus >= 202002 || (defined(_MSVC_LANG) && _MSVC_LANG >= 202002)
        auto operator co_await() & noexcept {
            return detail::io_op_awaiter<T, false, false, false>(this);
        }

        auto operator co_await() && noexcept {
            return detail::io_op_awaiter<T, true, false, false>(std::move(*this));
        }

        [[nodiscard]] auto as_expected() & noexcept {
            return detail::io_op_awaiter<T, false, true, false>(this);
        }

        [[nodiscard]] auto as_expected() && noexcept {
            return detail::io_op_awaiter<T, true, true, false>(std::move(*this));
        }

        [[nodiscard]] auto with_deadline(fast_task::time_point tp) & noexcept {
            return detail::io_op_awaiter<T, false, false, true>(this, tp);
        }

        [[nodiscard]] auto with_deadline(fast_task::time_point tp) && noexcept {
            return detail::io_op_awaiter<T, true, false, true>(std::move(*this), tp);
        }

        template <class Rep, class Period>
        [[nodiscard]] auto with_timeout(const std::chrono::duration<Rep, Period>& dur) & noexcept {
            return with_deadline(fast_task::deadline_after(dur));
        }

        template <class Rep, class Period>
        [[nodiscard]] auto with_timeout(const std::chrono::duration<Rep, Period>& dur) && noexcept {
            return std::move(*this).with_deadline(fast_task::deadline_after(dur));
        }

        [[nodiscard]] auto async_cancel() noexcept {
            return detail::io_op_cancel_awaiter<T>{{}, *this};
        }
#endif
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
    FT_API bool io_operation<std::vector<uint8_t>>::enter_wait_until(const task& t, enter_state& state, enter_state& timer_state, fast_task::time_point tp);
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
    FT_API bool io_operation<uint32_t>::enter_wait_until(const task& t, enter_state& state, enter_state& timer_state, fast_task::time_point tp);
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
    FT_API bool io_operation<void>::enter_wait_until(const task& t, enter_state& state, enter_state& timer_state, fast_task::time_point tp);
    template <>
    FT_API bool io_operation<void>::enter_cancel(const task& t, enter_state& state);

    namespace detail {
        struct file_handle_access;
        struct vec_read_starter;
    }

    // Async/sync file handle supporting:
    //  - Blocking ops (read/write/append) for stackful tasks and OS threads
    //  - Lazy zero-alloc C++20 coroutine ops (async_*) with .as_expected() and .with_timeout()
    //  - Eager movable ops (make_*) for pipelining and cancellation
    //  - C++17 futures (fut_*) and low-level zero-alloc enter_* for foreign coroutines
    class FT_API file_handle {
        friend struct detail::file_handle_access;
        friend struct detail::vec_read_starter;
        class file_manager* handle;

        bool enter_read_until(const task& t, opaque_file_state& state, uint64_t offset, bool use_cursor, uint8_t* data, uint32_t size, bool require_all, uint32_t& out_bytes, fast_task::time_point deadline);
        bool enter_write_until(const task& t, opaque_file_state& state, uint64_t offset, bool use_cursor, bool append, const uint8_t* data, uint32_t size, fast_task::time_point deadline);

    public:
        static file_handle open(const std::filesystem::path& path, open_mode open, on_open_action action, file_flags flags = {}, share_mode share = {}, pointer_mode pointer_mode = pointer_mode::combined);
#if __cplusplus >= 202002 || (defined(_MSVC_LANG) && _MSVC_LANG >= 202002)
        static polyfill::expected<file_handle, io_errors> open(as_expected_t, const std::filesystem::path& path, open_mode open, on_open_action action, file_flags flags = {}, share_mode share = {}, pointer_mode pointer_mode = pointer_mode::combined);
#endif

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

        // All asynchronous operations using caller-provided buffers (fut_write*,
        // fut_append, make_write*, make_append, async_write*, async_append*, enter_*,
        // and borrowed async_read*/make_read*/fut_read*) BORROW the caller's buffer without
        // copying it. The buffer MUST remain valid and unmodified until completion/cancellation.
        [[nodiscard]] future_ptr<std::vector<uint8_t>> fut_read(uint32_t size);
        [[nodiscard]] future_ptr<std::vector<uint8_t>> fut_read_at(uint64_t offset, uint32_t size);
        [[nodiscard]] future_ptr<std::vector<uint8_t>> fut_read_fixed(uint32_t size);
        [[nodiscard]] future_ptr<std::vector<uint8_t>> fut_read_fixed_at(uint64_t offset, uint32_t size);
        [[nodiscard]] future_ptr<uint32_t> fut_read(uint8_t* data, uint32_t size);
        [[nodiscard]] future_ptr<uint32_t> fut_read_at(uint64_t offset, uint8_t* data, uint32_t size);
        [[nodiscard]] future_ptr<uint32_t> fut_read_fixed(uint8_t* data, uint32_t size);
        [[nodiscard]] future_ptr<uint32_t> fut_read_fixed_at(uint64_t offset, uint8_t* data, uint32_t size);
        [[nodiscard]] future_ptr<void> fut_write(const uint8_t* data, uint32_t size);
        [[nodiscard]] future_ptr<void> fut_write_at(uint64_t offset, const uint8_t* data, uint32_t size);
        [[nodiscard]] future_ptr<void> fut_append(const uint8_t* data, uint32_t size);

        [[nodiscard]] io_operation<std::vector<uint8_t>> make_read(uint32_t size);
        [[nodiscard]] io_operation<std::vector<uint8_t>> make_read_at(uint64_t offset, uint32_t size);
        [[nodiscard]] io_operation<std::vector<uint8_t>> make_read_fixed(uint32_t size);
        [[nodiscard]] io_operation<std::vector<uint8_t>> make_read_fixed_at(uint64_t offset, uint32_t size);
        [[nodiscard]] io_operation<uint32_t> make_read(uint8_t* data, uint32_t size);
        [[nodiscard]] io_operation<uint32_t> make_read_at(uint64_t offset, uint8_t* data, uint32_t size);
        [[nodiscard]] io_operation<uint32_t> make_read_fixed(uint8_t* data, uint32_t size);
        [[nodiscard]] io_operation<uint32_t> make_read_fixed_at(uint64_t offset, uint8_t* data, uint32_t size);

        [[nodiscard]] io_operation<void> make_write(const uint8_t* data, uint32_t size);
        [[nodiscard]] io_operation<void> make_write_at(uint64_t offset, const uint8_t* data, uint32_t size);
        [[nodiscard]] io_operation<void> make_append(const uint8_t* data, uint32_t size);

        bool enter_read(const task& t, opaque_file_state& state, uint8_t* data, uint32_t size, uint32_t& out_bytes);
        bool enter_read_at(const task& t, opaque_file_state& state, uint64_t offset, uint8_t* data, uint32_t size, uint32_t& out_bytes);
        bool enter_read_fixed(const task& t, opaque_file_state& state, uint8_t* data, uint32_t size, uint32_t& out_bytes);
        bool enter_read_fixed_at(const task& t, opaque_file_state& state, uint64_t offset, uint8_t* data, uint32_t size, uint32_t& out_bytes);
        bool enter_write(const task& t, opaque_file_state& state, const uint8_t* data, uint32_t size);
        bool enter_write_at(const task& t, opaque_file_state& state, uint64_t offset, const uint8_t* data, uint32_t size);
        bool enter_append(const task& t, opaque_file_state& state, const uint8_t* data, uint32_t size);

#ifdef _WIN32
        using native_file_handle = void*;
#else
        using native_file_handle = int;
#endif

        native_file_handle internal_get_handle() const noexcept;
        std::string get_path() const;

#if __cplusplus >= 202002 || (defined(_MSVC_LANG) && _MSVC_LANG >= 202002)
        [[nodiscard]] inline future_ptr<uint32_t> fut_read(std::span<uint8_t> data) {
            return fut_read(data.data(), static_cast<uint32_t>(data.size()));
        }

        [[nodiscard]] inline future_ptr<uint32_t> fut_read_at(uint64_t offset, std::span<uint8_t> data) {
            return fut_read_at(offset, data.data(), static_cast<uint32_t>(data.size()));
        }

        [[nodiscard]] inline future_ptr<uint32_t> fut_read_fixed(std::span<uint8_t> data) {
            return fut_read_fixed(data.data(), static_cast<uint32_t>(data.size()));
        }

        [[nodiscard]] inline future_ptr<uint32_t> fut_read_fixed_at(uint64_t offset, std::span<uint8_t> data) {
            return fut_read_fixed_at(offset, data.data(), static_cast<uint32_t>(data.size()));
        }

        [[nodiscard]] inline future_ptr<void> fut_write(std::span<const uint8_t> data) {
            return fut_write(data.data(), static_cast<uint32_t>(data.size()));
        }

        [[nodiscard]] inline future_ptr<void> fut_write_at(uint64_t offset, std::span<const uint8_t> data) {
            return fut_write_at(offset, data.data(), static_cast<uint32_t>(data.size()));
        }

        [[nodiscard]] inline future_ptr<void> fut_append(std::span<const uint8_t> data) {
            return fut_append(data.data(), static_cast<uint32_t>(data.size()));
        }

        [[nodiscard]] inline io_operation<uint32_t> make_read(std::span<uint8_t> data) {
            return make_read(data.data(), static_cast<uint32_t>(data.size()));
        }

        [[nodiscard]] inline io_operation<uint32_t> make_read_at(uint64_t offset, std::span<uint8_t> data) {
            return make_read_at(offset, data.data(), static_cast<uint32_t>(data.size()));
        }

        [[nodiscard]] inline io_operation<uint32_t> make_read_fixed(std::span<uint8_t> data) {
            return make_read_fixed(data.data(), static_cast<uint32_t>(data.size()));
        }

        [[nodiscard]] inline io_operation<uint32_t> make_read_fixed_at(uint64_t offset, std::span<uint8_t> data) {
            return make_read_fixed_at(offset, data.data(), static_cast<uint32_t>(data.size()));
        }

        [[nodiscard]] inline io_operation<void> make_write(std::span<const uint8_t> data) {
            return make_write(data.data(), static_cast<uint32_t>(data.size()));
        }

        [[nodiscard]] inline io_operation<void> make_write_at(uint64_t offset, std::span<const uint8_t> data) {
            return make_write_at(offset, data.data(), static_cast<uint32_t>(data.size()));
        }

        [[nodiscard]] inline io_operation<void> make_append(std::span<const uint8_t> data) {
            return make_append(data.data(), static_cast<uint32_t>(data.size()));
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

        // Lazy zero-allocation C++20 coroutine awaiters (inlined inside the coroutine frame).
        // Chain .as_expected() and/or .with_timeout(dur) / .with_deadline(tp) cleanly in any order.
        template <class Fn>
        static auto make_lazy_read(Fn&& fn) {
            detail::borrowed_read_starter<std::decay_t<Fn>> s{std::forward<Fn>(fn)};
            return detail::file_lazy_awaiter<uint32_t, false, false, decltype(s)>(std::move(s));
        }

        template <class Fn>
        static auto make_lazy_void(Fn&& fn) {
            detail::void_starter<std::decay_t<Fn>> s{std::forward<Fn>(fn)};
            return detail::file_lazy_awaiter<void, false, false, decltype(s)>(std::move(s));
        }

        inline auto async_read(uint8_t* data, uint32_t size) {
            return make_lazy_read([this, data, size](const task& t, opaque_file_state& s, uint32_t& out, fast_task::time_point dl) {
                return enter_read_until(t, s, 0, true, data, size, false, out, dl);
            });
        }

        inline auto async_read(std::span<uint8_t> data) {
            return async_read(data.data(), static_cast<uint32_t>(data.size()));
        }

        inline auto async_read_at(uint64_t offset, uint8_t* data, uint32_t size) {
            return make_lazy_read([this, offset, data, size](const task& t, opaque_file_state& s, uint32_t& out, fast_task::time_point dl) {
                return enter_read_until(t, s, offset, false, data, size, false, out, dl);
            });
        }

        inline auto async_read_at(uint64_t offset, std::span<uint8_t> data) {
            return async_read_at(offset, data.data(), static_cast<uint32_t>(data.size()));
        }

        inline auto async_read_fixed(uint8_t* data, uint32_t size) {
            return make_lazy_read([this, data, size](const task& t, opaque_file_state& s, uint32_t& out, fast_task::time_point dl) {
                return enter_read_until(t, s, 0, true, data, size, true, out, dl);
            });
        }

        inline auto async_read_fixed(std::span<uint8_t> data) {
            return async_read_fixed(data.data(), static_cast<uint32_t>(data.size()));
        }

        inline auto async_read_fixed_at(uint64_t offset, uint8_t* data, uint32_t size) {
            return make_lazy_read([this, offset, data, size](const task& t, opaque_file_state& s, uint32_t& out, fast_task::time_point dl) {
                return enter_read_until(t, s, offset, false, data, size, true, out, dl);
            });
        }

        inline auto async_read_fixed_at(uint64_t offset, std::span<uint8_t> data) {
            return async_read_fixed_at(offset, data.data(), static_cast<uint32_t>(data.size()));
        }

        inline auto async_read(uint32_t size) {
            detail::vec_read_starter s{this, 0, size, false, false};
            return detail::file_lazy_awaiter<std::vector<uint8_t>, false, false, detail::vec_read_starter>(std::move(s));
        }

        inline auto async_read_at(uint64_t offset, uint32_t size) {
            detail::vec_read_starter s{this, offset, size, true, false};
            return detail::file_lazy_awaiter<std::vector<uint8_t>, false, false, detail::vec_read_starter>(std::move(s));
        }

        inline auto async_read_fixed(uint32_t size) {
            detail::vec_read_starter s{this, 0, size, false, true};
            return detail::file_lazy_awaiter<std::vector<uint8_t>, false, false, detail::vec_read_starter>(std::move(s));
        }

        inline auto async_read_fixed_at(uint64_t offset, uint32_t size) {
            detail::vec_read_starter s{this, offset, size, true, true};
            return detail::file_lazy_awaiter<std::vector<uint8_t>, false, false, detail::vec_read_starter>(std::move(s));
        }

        inline auto async_write(const uint8_t* data, uint32_t size) {
            return make_lazy_void([this, data, size](const task& t, opaque_file_state& s, fast_task::time_point dl) {
                return enter_write_until(t, s, 0, true, false, data, size, dl);
            });
        }

        inline auto async_write(std::span<const uint8_t> data) {
            return async_write(data.data(), static_cast<uint32_t>(data.size()));
        }

        inline auto async_write_at(uint64_t offset, const uint8_t* data, uint32_t size) {
            return make_lazy_void([this, offset, data, size](const task& t, opaque_file_state& s, fast_task::time_point dl) {
                return enter_write_until(t, s, offset, false, false, data, size, dl);
            });
        }

        inline auto async_write_at(uint64_t offset, std::span<const uint8_t> data) {
            return async_write_at(offset, data.data(), static_cast<uint32_t>(data.size()));
        }

        inline auto async_append(const uint8_t* data, uint32_t size) {
            return make_lazy_void([this, data, size](const task& t, opaque_file_state& s, fast_task::time_point dl) {
                return enter_write_until(t, s, 0, false, true, data, size, dl);
            });
        }

        inline auto async_append(std::span<const uint8_t> data) {
            return async_append(data.data(), static_cast<uint32_t>(data.size()));
        }
#endif
    };

#if __cplusplus >= 202002 || (defined(_MSVC_LANG) && _MSVC_LANG >= 202002)
    namespace detail {
        inline bool vec_read_starter::start(const task& t, opaque_file_state& st, fast_task::time_point dl) {
            buf.resize(req_size);
            return fh->enter_read_until(t, st, offset, !has_offset, buf.data(), req_size, fixed, bytes, dl);
        }
    }
#endif
}

#endif
