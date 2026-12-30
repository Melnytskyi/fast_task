// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_TASK_MUTEX
#define FAST_TASK_INCLUDE_TASK_MUTEX
#include "enter_state.hpp"
#include "fwd.hpp"


#if FT_HAS_CXX20
    #include "../coroutine/core.hpp"
    #include "../coroutine/detail/lock_misc.hpp"
#endif

namespace fast_task {
    class FT_API mutex {
        friend class recursive_mutex;
        friend struct debug::_debug_collect;
        friend class condition_variable;

        std::atomic_size_t state;

        void transfer_ownership(size_t to_owner);
        void mark_has_wait();
        void set_unlocked(bool has_remaining);

    public:
        mutex();
        ~mutex();

        void lock();
        bool try_lock();
        bool try_lock_until(fast_task::time_point time_point);
        void unlock();
        bool is_locked();
        void lifecycle_lock(task&& task);
        bool is_own();


        bool enter_wait(const task&, enter_state& task);
        bool enter_wait_until(const task&, enter_state& task, enter_state& timer_state, fast_task::time_point);

        template <class Rep, class Period>
        bool try_lock_for(const std::chrono::duration<Rep, Period>& duration) {
            return try_lock_until(fast_task::deadline_after(duration));
        }

#if FT_HAS_CXX20
        [[nodiscard]] auto async_lock() {
            return detail::async_lock(*this);
        }

        [[nodiscard]] auto async_try_lock_until(fast_task::time_point time_point) {
            return detail::async_try_lock_until(*this, time_point);
        }

        template <class Rep, class Period>
        [[nodiscard]] auto async_try_lock_for(const std::chrono::duration<Rep, Period>& duration) {
            return detail::async_try_lock_until(*this, fast_task::deadline_after(duration));
        }

        [[nodiscard]] auto async_scoped_lock() {
            return detail::async_scoped_lock(*this);
        }

        [[nodiscard]] auto async_try_scoped_lock_until(fast_task::time_point time_point) {
            return detail::async_try_scoped_lock_until(*this, time_point);
        }

        template <class Rep, class Period>
        [[nodiscard]] auto async_try_scoped_lock_for(const std::chrono::duration<Rep, Period>& duration) {
            return detail::async_try_scoped_lock_until(*this, fast_task::deadline_after(duration));
        }
#endif
    };

    using timed_mutex = mutex;

    class FT_API slim_mutex {
        std::atomic<uint8_t> state{0};

    public:
        slim_mutex() noexcept = default;
        ~slim_mutex();

        slim_mutex(const slim_mutex&) = delete;
        slim_mutex& operator=(const slim_mutex&) = delete;
        slim_mutex(slim_mutex&&) = delete;
        slim_mutex& operator=(slim_mutex&&) = delete;

        void lock();
        bool try_lock() noexcept;
        bool try_lock_until(fast_task::time_point time_point);
        void unlock() noexcept;
        bool is_locked() const noexcept;

        bool enter_wait(const task& task, enter_state& st);
        bool enter_wait_until(const task& task, enter_state& st, enter_state& timer_state, fast_task::time_point time_point);

        template <class Rep, class Period>
        bool try_lock_for(const std::chrono::duration<Rep, Period>& duration) {
            return try_lock_until(fast_task::deadline_after(duration));
        }

#if FT_HAS_CXX20
        [[nodiscard]] auto async_lock() {
            return detail::async_lock(*this);
        }

        [[nodiscard]] auto async_try_lock_until(fast_task::time_point time_point) {
            return detail::async_try_lock_until(*this, time_point);
        }

        template <class Rep, class Period>
        [[nodiscard]] auto async_try_lock_for(const std::chrono::duration<Rep, Period>& duration) {
            return detail::async_try_lock_until(*this, fast_task::deadline_after(duration));
        }

        [[nodiscard]] auto async_scoped_lock() {
            return detail::async_scoped_lock(*this);
        }

        [[nodiscard]] auto async_try_scoped_lock_until(fast_task::time_point time_point) {
            return detail::async_try_scoped_lock_until(*this, time_point);
        }

        template <class Rep, class Period>
        [[nodiscard]] auto async_try_scoped_lock_for(const std::chrono::duration<Rep, Period>& duration) {
            return detail::async_try_scoped_lock_until(*this, fast_task::deadline_after(duration));
        }
#endif
    };

    class FT_API recursive_mutex {
        friend struct debug::_debug_collect;
        mutex mut;
        std::atomic<uint32_t> recursive_count{0};

    public:
        recursive_mutex();
        ~recursive_mutex();

        void lock();
        bool try_lock();
        bool try_lock_until(fast_task::time_point time_point);
        void unlock();
        bool is_locked();
        void lifecycle_lock(task&& task);
        bool is_own();


        bool enter_wait(const task&, enter_state& task);
        bool enter_wait_until(const task&, enter_state& task, enter_state& timer_state, fast_task::time_point);

        template <class Rep, class Period>
        bool try_lock_for(const std::chrono::duration<Rep, Period>& duration) {
            return try_lock_until(fast_task::deadline_after(duration));
        }

#if FT_HAS_CXX20
        [[nodiscard]] auto async_lock() {
            return detail::async_lock(*this);
        }

        [[nodiscard]] auto async_try_lock_until(fast_task::time_point time_point) {
            return detail::async_try_lock_until(*this, time_point);
        }

        template <class Rep, class Period>
        [[nodiscard]] auto async_try_lock_for(const std::chrono::duration<Rep, Period>& duration) {
            return detail::async_try_lock_until(*this, fast_task::deadline_after(duration));
        }
#endif
    };

#if FT_HAS_CXX20
    namespace detail {
        template <class RwMutex>
        struct rw_read_lock_awaiter {
            enter_state state;
            RwMutex& mutex;

            bool await_ready() noexcept {
                return mutex.try_read_lock();
            }

            template <class Promise>
            bool await_suspend(std::coroutine_handle<Promise> h) {
                return !mutex.enter_read_wait(detail::await_task_for(h), state);
            }

            void await_resume() noexcept {
                state.release();
            }
        };

        template <class RwMutex>
        struct rw_write_lock_awaiter {
            enter_state state;
            RwMutex& mutex;

            bool await_ready() noexcept {
                return mutex.try_write_lock();
            }

            template <class Promise>
            bool await_suspend(std::coroutine_handle<Promise> h) {
                return !mutex.enter_write_wait(detail::await_task_for(h), state);
            }

            void await_resume() noexcept {
                state.release();
            }
        };

        template <class RwMutex>
        struct rw_try_read_lock_until_awaiter {
            enter_state state;
            enter_state timer_state;
            RwMutex& mutex;
            fast_task::time_point time_point;
            fast_task::task task_obj;
            bool successful = false;
            bool suspended = false;

            bool await_ready() noexcept {
                if (mutex.try_read_lock()) {
                    successful = true;
                    return true;
                }
                return false;
            }

            template <class Promise>
            bool await_suspend(std::coroutine_handle<Promise> h) {
                task_obj = detail::await_task_for(h);
                if (mutex.enter_read_wait_until(task_obj, state, timer_state, time_point)) {
                    successful = !task_obj.has_wait_timed_out();
                    return false;
                }
                suspended = true;
                return true;
            }

            bool await_resume() noexcept {
                state.release();
                timer_state.release();
                if (successful)
                    return true;
                if (suspended)
                    successful = !task_obj.has_wait_timed_out();
                return successful;
            }
        };

        template <class RwMutex>
        struct rw_try_write_lock_until_awaiter {
            enter_state state;
            enter_state timer_state;
            RwMutex& mutex;
            fast_task::time_point time_point;
            fast_task::task task_obj;
            bool successful = false;
            bool suspended = false;

            bool await_ready() noexcept {
                if (mutex.try_write_lock()) {
                    successful = true;
                    return true;
                }
                return false;
            }

            template <class Promise>
            bool await_suspend(std::coroutine_handle<Promise> h) {
                task_obj = detail::await_task_for(h);
                if (mutex.enter_write_wait_until(task_obj, state, timer_state, time_point)) {
                    successful = !task_obj.has_wait_timed_out();
                    return false;
                }
                suspended = true;
                return true;
            }

            bool await_resume() noexcept {
                state.release();
                timer_state.release();
                if (successful)
                    return true;
                if (suspended)
                    successful = !task_obj.has_wait_timed_out();
                if (!successful)
                    mutex.cleanup_timed_out_write_waiter();
                return successful;
            }
        };

        template <class RwMutex>
        struct rw_scoped_read_lock_awaiter : rw_read_lock_awaiter<RwMutex> {
            [[nodiscard]] fast_task::shared_lock<RwMutex> await_resume() noexcept {
                this->state.release();
                return fast_task::shared_lock<RwMutex>(this->mutex, adopt_lock);
            }
        };

        template <class RwMutex>
        struct rw_scoped_write_lock_awaiter : rw_write_lock_awaiter<RwMutex> {
            [[nodiscard]] fast_task::unique_lock<RwMutex> await_resume() noexcept {
                this->state.release();
                return fast_task::unique_lock<RwMutex>(this->mutex, adopt_lock);
            }
        };
    }
#endif

    class FT_API rw_mutex {
        friend struct detail::rw_try_write_lock_until_awaiter<rw_mutex>;
        friend struct debug::_debug_collect;

        struct FT_API_LOCAL private_values {
            static constexpr inline uint64_t READER_ONE = 1;
            static constexpr inline uint64_t HAS_READER_WAITERS = uint64_t(1) << 61;
            static constexpr inline uint64_t HAS_WRITER_WAITERS = uint64_t(1) << 62;
            static constexpr inline uint64_t WRITER_LOCKED = uint64_t(1) << 63;
            static constexpr inline uint64_t READER_COUNT_MASK = HAS_READER_WAITERS - 1;
            static constexpr inline uint64_t OWNERSHIP_MASK = WRITER_LOCKED | READER_COUNT_MASK;

            static constexpr inline uint8_t READER_KEY = 1;
            static constexpr inline uint8_t WRITER_KEY = 0;
            static constexpr inline size_t cache_line_size = 64;

            alignas(cache_line_size) std::atomic<uint64_t> state{0};
            std::atomic<size_t> writer_owner{0};
        };

        private_values values;

        inline size_t debug_writer_owner() const noexcept {
            if ((values.state.load(std::memory_order_relaxed) & private_values::WRITER_LOCKED) == 0)
                return 0;
            return values.writer_owner.load(std::memory_order_relaxed);
        }

        inline size_t debug_reader_count() const noexcept {
            return size_t(values.state.load(std::memory_order_relaxed) & private_values::READER_COUNT_MASK);
        }

        static rw_mutex::private_values& values_of(void* state_address) {
            return *reinterpret_cast<rw_mutex::private_values*>(reinterpret_cast<char*>(state_address) - offsetof(rw_mutex::private_values, state));
        }

        static bool reader_can_acquire(uint64_t state) {
            return (state & (private_values::WRITER_LOCKED | private_values::HAS_WRITER_WAITERS)) == 0;
        }

        static bool writer_can_acquire(uint64_t state) {
            return (state & private_values::OWNERSHIP_MASK) == 0;
        }

        static futex::check_result read_probe(void* state_address, void*) noexcept;
        static futex::check_result write_probe(void* state_address, void*) noexcept;

        static size_t wake_writers(private_values& values, size_t count);
        static size_t wake_readers(private_values& values);
        static void reader_left(private_values& values, uint64_t state) noexcept;
        static void read_rollback_cb(void* state_address) noexcept;
        static void write_rollback_cb(void* state_address, size_t task_id) noexcept;
        void cleanup_timed_out_write_waiter() noexcept;


    public:
        using read_write_mutex = void;
        rw_mutex();
        ~rw_mutex();
        void read_lock();
        bool try_read_lock();
        bool try_read_lock_until(fast_task::time_point time_point);
        void read_unlock();
        bool is_read_locked();
        void lifecycle_read_lock(task&& task);

        void write_lock();
        bool try_write_lock();
        bool try_write_lock_until(fast_task::time_point time_point);
        void write_unlock();
        bool is_write_locked();
        void lifecycle_write_lock(task&& task);

        void lock() {
            write_lock();
        }

        void unlock() {
            write_unlock();
        }

        bool try_lock() {
            return try_write_lock();
        }

        void lock_shared() {
            read_lock();
        }

        void unlock_shared() {
            read_unlock();
        }

        bool try_lock_shared() {
            return try_read_lock();
        }

        bool is_own();


        bool enter_read_wait(const task&, enter_state& task);
        bool enter_read_wait_until(const task&, enter_state& task, enter_state& timer_state, fast_task::time_point);

        bool enter_write_wait(const task&, enter_state& task);
        bool enter_write_wait_until(const task&, enter_state& task, enter_state& timer_state, fast_task::time_point);

        template <class Rep, class Period>
        bool try_read_lock_for(const std::chrono::duration<Rep, Period>& duration) {
            return try_read_lock_until(fast_task::deadline_after(duration));
        }

        template <class Rep, class Period>
        bool try_write_lock_for(const std::chrono::duration<Rep, Period>& duration) {
            return try_write_lock_until(fast_task::deadline_after(duration));
        }
#if FT_HAS_CXX20
        [[nodiscard]] auto async_read_lock() {
            return detail::rw_read_lock_awaiter<rw_mutex>{{}, *this};
        }

        [[nodiscard]] auto async_write_lock() {
            return detail::rw_write_lock_awaiter<rw_mutex>{{}, *this};
        }

        [[nodiscard]] auto async_try_read_lock_until(fast_task::time_point time_point) {
            return detail::rw_try_read_lock_until_awaiter<rw_mutex>{{}, {}, *this, time_point, {}};
        }

        template <class Rep, class Period>
        [[nodiscard]] auto async_try_read_lock_for(const std::chrono::duration<Rep, Period>& duration) {
            return async_try_read_lock_until(fast_task::deadline_after(duration));
        }

        [[nodiscard]] auto async_try_write_lock_until(fast_task::time_point time_point) {
            return detail::rw_try_write_lock_until_awaiter<rw_mutex>{{}, {}, *this, time_point, {}};
        }

        template <class Rep, class Period>
        [[nodiscard]] auto async_try_write_lock_for(const std::chrono::duration<Rep, Period>& duration) {
            return async_try_write_lock_until(fast_task::deadline_after(duration));
        }

        [[nodiscard]] auto async_scoped_read_lock() {
            return detail::rw_scoped_read_lock_awaiter<rw_mutex>{{{}, *this}};
        }

        [[nodiscard]] auto async_scoped_write_lock() {
            return detail::rw_scoped_write_lock_awaiter<rw_mutex>{{{}, *this}};
        }
#endif
    };

    class FT_API slim_rw_mutex {
        friend struct detail::rw_try_write_lock_until_awaiter<slim_rw_mutex>;

        static constexpr uint64_t READER_ONE = 1;
        static constexpr uint64_t HAS_READER_WAITERS = uint64_t(1) << 61;
        static constexpr uint64_t HAS_WRITER_WAITERS = uint64_t(1) << 62;
        static constexpr uint64_t WRITER_LOCKED = uint64_t(1) << 63;
        static constexpr uint64_t READER_COUNT_MASK = HAS_READER_WAITERS - 1;
        static constexpr uint64_t OWNERSHIP_MASK = WRITER_LOCKED | READER_COUNT_MASK;

        alignas(64) std::atomic<uint64_t> state{0};

        void cleanup_timed_out_write_waiter() noexcept;

    public:
        using read_write_mutex = void;
        slim_rw_mutex() noexcept = default;
        ~slim_rw_mutex();

        slim_rw_mutex(const slim_rw_mutex&) = delete;
        slim_rw_mutex& operator=(const slim_rw_mutex&) = delete;
        slim_rw_mutex(slim_rw_mutex&&) = delete;
        slim_rw_mutex& operator=(slim_rw_mutex&&) = delete;

        void read_lock();
        bool try_read_lock() noexcept;
        bool try_read_lock_until(fast_task::time_point time_point);
        void read_unlock() noexcept;
        bool is_read_locked() const noexcept;

        void write_lock();
        bool try_write_lock() noexcept;
        bool try_write_lock_until(fast_task::time_point time_point);
        void write_unlock() noexcept;
        bool is_write_locked() const noexcept;

        void lock() {
            write_lock();
        }

        void unlock() noexcept {
            write_unlock();
        }

        bool try_lock() noexcept {
            return try_write_lock();
        }

        void lock_shared() {
            read_lock();
        }

        void unlock_shared() noexcept {
            read_unlock();
        }

        bool try_lock_shared() noexcept {
            return try_read_lock();
        }

        bool enter_read_wait(const task& task_obj, enter_state& st);
        bool enter_read_wait_until(const task& task_obj, enter_state& st, enter_state& timer_state, fast_task::time_point time_point);

        bool enter_write_wait(const task& task_obj, enter_state& st);
        bool enter_write_wait_until(const task& task_obj, enter_state& st, enter_state& timer_state, fast_task::time_point time_point);

        template <class Rep, class Period>
        bool try_read_lock_for(const std::chrono::duration<Rep, Period>& duration) {
            return try_read_lock_until(fast_task::deadline_after(duration));
        }

        template <class Rep, class Period>
        bool try_write_lock_for(const std::chrono::duration<Rep, Period>& duration) {
            return try_write_lock_until(fast_task::deadline_after(duration));
        }

#if FT_HAS_CXX20
        [[nodiscard]] auto async_read_lock() {
            return detail::rw_read_lock_awaiter<slim_rw_mutex>{{}, *this};
        }

        [[nodiscard]] auto async_write_lock() {
            return detail::rw_write_lock_awaiter<slim_rw_mutex>{{}, *this};
        }

        [[nodiscard]] auto async_try_read_lock_until(fast_task::time_point time_point) {
            return detail::rw_try_read_lock_until_awaiter<slim_rw_mutex>{{}, {}, *this, time_point, {}};
        }

        template <class Rep, class Period>
        [[nodiscard]] auto async_try_read_lock_for(const std::chrono::duration<Rep, Period>& duration) {
            return async_try_read_lock_until(fast_task::deadline_after(duration));
        }

        [[nodiscard]] auto async_try_write_lock_until(fast_task::time_point time_point) {
            return detail::rw_try_write_lock_until_awaiter<slim_rw_mutex>{{}, {}, *this, time_point, {}};
        }

        template <class Rep, class Period>
        [[nodiscard]] auto async_try_write_lock_for(const std::chrono::duration<Rep, Period>& duration) {
            return async_try_write_lock_until(fast_task::deadline_after(duration));
        }

        [[nodiscard]] auto async_scoped_read_lock() {
            return detail::rw_scoped_read_lock_awaiter<slim_rw_mutex>{{{}, *this}};
        }

        [[nodiscard]] auto async_scoped_write_lock() {
            return detail::rw_scoped_write_lock_awaiter<slim_rw_mutex>{{{}, *this}};
        }
#endif
    };

    class FT_API read_lock {
        rw_mutex& mutex;

    public:
        explicit read_lock(rw_mutex& mutex)
            : mutex(mutex) {
            mutex.read_lock();
        }

        read_lock(const read_lock&) = delete;
        read_lock& operator=(const read_lock&) = delete;
        read_lock(read_lock&&) = delete;
        read_lock& operator=(read_lock&&) = delete;

        ~read_lock() {
            mutex.read_unlock();
        }
    };

    class FT_API write_lock {
        rw_mutex& mutex;

    public:
        explicit write_lock(rw_mutex& mutex)
            : mutex(mutex) {
            mutex.write_lock();
        }

        write_lock(const write_lock&) = delete;
        write_lock& operator=(const write_lock&) = delete;
        write_lock(write_lock&&) = delete;
        write_lock& operator=(write_lock&&) = delete;

        ~write_lock() {
            mutex.write_unlock();
        }
    };

    //stackfull or native tasks only
    template <class T, class mutex_t = rw_mutex>
    class protected_value {
        T value;

    public:
        mutable mutex_t mutex;

        template <class... Args>
        protected_value(Args&&... args)
            : value(std::forward<Args>(args)...) {}

        protected_value(protected_value&& move)
            : value(std::move(move.value)) {}

        protected_value& operator=(protected_value&& move) = delete;

        template <class _Accessor>
        decltype(auto) get(_Accessor&& accessor) const {
            if constexpr (requires(mutex_t& m) { m.lock_shared(); m.unlock_shared(); }) {
                shared_lock lock(mutex);
                return accessor(value);
            } else {
                lock_guard lock(mutex);
                return accessor(value);
            }
        }

        template <class _Accessor>
        decltype(auto) set(_Accessor&& accessor) {
            unique_lock lock(mutex);
            return accessor(value);
        }
    };
}


#endif /* FAST_TASK_INCLUDE_TASK_MUTEX */
