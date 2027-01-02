// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <fast_task/native/condition_variable.hpp>
#include <fast_task/native/mutex.hpp>
#include <tasks/util/cpu_relax.hpp>
#include <tasks/util/interrupt.hpp>
#include <tasks/util/log.hpp>
#include <tasks/util/os_futex.hpp>

#include <cassert>
#include <stdexcept>
#include <system_error>

#ifdef _WIN32
    #ifndef NOMINMAX
        #define NOMINMAX
    #endif
    #include <Windows.h>
#endif

namespace fast_task::native {
    struct condition_variable::recursive_cv_wait_guard {
        recursive_mutex& m;
        unsigned long self;
        recursive_mutex::relock_state state;

        explicit recursive_cv_wait_guard(recursive_mutex& rm) noexcept
            : m(rm), self(static_cast<unsigned long>(static_cast<size_t>(this_thread::get_id()))), state(rm.relock_begin()) {
            m.count = 0;
            m.owner.store(0, std::memory_order_release);
        }

        ~recursive_cv_wait_guard() noexcept {
            m.owner.store(self, std::memory_order_release);
            m.relock_end(state);
        }
    };

    namespace {
        // Shared 3-state OS-futex mutex used by timed_mutex on all platforms
        // and by mutex on non-Windows platforms.
        // 0 = unlocked, 1 = locked (no waiters), 2 = locked (contended / waiters).
        void futex_mutex_lock(std::atomic<uint32_t>& state) noexcept {
            fast_task::detail::ir_lock();
            uint32_t c = 0;
            if (state.compare_exchange_strong(c, 1, std::memory_order_acquire, std::memory_order_relaxed))
                return;
            if (c != 2)
                c = state.exchange(2, std::memory_order_acquire);
            while (c != 0) {
                fast_task::native_futex_wait(&state, 2);
                c = state.exchange(2, std::memory_order_acquire);
            }
        }

        bool futex_mutex_try_lock(std::atomic<uint32_t>& state) noexcept {
            fast_task::detail::ir_lock();
            uint32_t expected = 0;
            if (state.compare_exchange_strong(expected, 1, std::memory_order_acquire, std::memory_order_relaxed))
                return true;
            fast_task::detail::ir_unlock();
            return false;
        }

        void futex_mutex_unlock(std::atomic<uint32_t>& state) {
            if (state.load(std::memory_order_relaxed) == 0)
                throw std::logic_error("Thread tried to unlock non-owned mutex");
            if (state.exchange(0, std::memory_order_release) == 2)
                fast_task::native_futex_wake(&state, 1);
            fast_task::detail::ir_unlock();
        }

        bool futex_mutex_try_lock_until(std::atomic<uint32_t>& state, fast_task::time_point time) noexcept {
            if (fast_task::is_no_deadline(time)) {
                futex_mutex_lock(state);
                return true;
            }
            fast_task::detail::ir_lock();
            uint32_t c = 0;
            if (state.compare_exchange_strong(c, 1, std::memory_order_acquire, std::memory_order_relaxed))
                return true;
            if (fast_task::clock::now() >= time) {
                fast_task::detail::ir_unlock();
                return false;
            }
            if (c != 2)
                c = state.exchange(2, std::memory_order_acquire);
            while (c != 0) {
                if (!fast_task::native_futex_wait_until(&state, 2, time)) {
                    c = state.exchange(2, std::memory_order_acquire);
                    if (c == 0)
                        return true;
                    fast_task::detail::ir_unlock();
                    return false;
                }
                c = state.exchange(2, std::memory_order_acquire);
            }
            return true;
        }
    }

#ifdef _WIN32
    static_assert(sizeof(SRWLOCK) == sizeof(void*), "SRWLOCK must fit inline in mutex/rw_mutex");
    static_assert(sizeof(CONDITION_VARIABLE) == sizeof(void*), "CONDITION_VARIABLE must fit inline in condition_variable");

    namespace {
        cv_status win32_wait_until_srw(void* cond, void* srw, fast_task::time_point time) {
            if (fast_task::is_no_deadline(time)) {
                if (!SleepConditionVariableSRW(reinterpret_cast<PCONDITION_VARIABLE>(cond), reinterpret_cast<PSRWLOCK>(srw), INFINITE, 0))
                    throw std::system_error(static_cast<int>(GetLastError()), std::system_category());
                return cv_status::no_timeout;
            }
            for (;;) {
                const auto now = fast_task::clock::now();
                if (now >= time)
                    return cv_status::timeout;
                const auto ms = std::chrono::ceil<std::chrono::milliseconds>(time - now);
                DWORD wait_ms = 0;
                bool clamped = false;
                if (ms.count() > 0x7FFFFFFF) {
                    wait_ms = 0x7FFFFFFF;
                    clamped = true;
                } else if (ms.count() > 0) {
                    wait_ms = static_cast<DWORD>(ms.count());
                }
                if (!SleepConditionVariableSRW(reinterpret_cast<PCONDITION_VARIABLE>(cond), reinterpret_cast<PSRWLOCK>(srw), wait_ms, 0)) {
                    const DWORD err = GetLastError();
                    if (err == ERROR_TIMEOUT) {
                        if (clamped && fast_task::clock::now() < time)
                            continue;
                        return cv_status::timeout;
                    }
                    throw std::system_error(static_cast<int>(err), std::system_category());
                }
                return cv_status::no_timeout;
            }
        }
    }

    mutex::mutex() noexcept {
        InitializeSRWLock(reinterpret_cast<PSRWLOCK>(&_mutex));
    }

    mutex::~mutex() noexcept = default;

    void mutex::lock() {
        fast_task::detail::ir_lock();
        AcquireSRWLockExclusive(reinterpret_cast<PSRWLOCK>(&_mutex));
    }

    void mutex::unlock() {
        ReleaseSRWLockExclusive(reinterpret_cast<PSRWLOCK>(&_mutex));
        fast_task::detail::ir_unlock();
    }

    bool mutex::try_lock() noexcept {
        fast_task::detail::ir_lock();
        if (TryAcquireSRWLockExclusive(reinterpret_cast<PSRWLOCK>(&_mutex)))
            return true;
        fast_task::detail::ir_unlock();
        return false;
    }

    rw_mutex::rw_mutex() noexcept {
        InitializeSRWLock(reinterpret_cast<PSRWLOCK>(&_mutex));
    }

    rw_mutex::~rw_mutex() noexcept = default;

    void rw_mutex::lock() {
        fast_task::detail::ir_lock();
        AcquireSRWLockExclusive(reinterpret_cast<PSRWLOCK>(&_mutex));
    }

    void rw_mutex::unlock() {
        ReleaseSRWLockExclusive(reinterpret_cast<PSRWLOCK>(&_mutex));
        fast_task::detail::ir_unlock();
    }

    bool rw_mutex::try_lock() noexcept {
        fast_task::detail::ir_lock();
        if (TryAcquireSRWLockExclusive(reinterpret_cast<PSRWLOCK>(&_mutex)))
            return true;
        fast_task::detail::ir_unlock();
        return false;
    }

    void rw_mutex::lock_shared() {
        fast_task::detail::ir_lock();
        AcquireSRWLockShared(reinterpret_cast<PSRWLOCK>(&_mutex));
    }

    void rw_mutex::unlock_shared() {
        ReleaseSRWLockShared(reinterpret_cast<PSRWLOCK>(&_mutex));
        fast_task::detail::ir_unlock();
    }

    bool rw_mutex::try_lock_shared() noexcept {
        fast_task::detail::ir_lock();
        if (TryAcquireSRWLockShared(reinterpret_cast<PSRWLOCK>(&_mutex)))
            return true;
        fast_task::detail::ir_unlock();
        return false;
    }

    condition_variable::condition_variable() noexcept {
        InitializeConditionVariable(reinterpret_cast<PCONDITION_VARIABLE>(&_cond));
    }

    condition_variable::~condition_variable() noexcept = default;

    void condition_variable::notify_one() noexcept {
        WakeConditionVariable(reinterpret_cast<PCONDITION_VARIABLE>(&_cond));
    }

    void condition_variable::notify_all() noexcept {
        WakeAllConditionVariable(reinterpret_cast<PCONDITION_VARIABLE>(&_cond));
    }

    void condition_variable::wait(mutex& mtx) {
        if (!SleepConditionVariableSRW(reinterpret_cast<PCONDITION_VARIABLE>(&_cond), reinterpret_cast<PSRWLOCK>(&mtx._mutex), INFINITE, 0))
            throw std::system_error(static_cast<int>(GetLastError()), std::system_category());
    }

    cv_status condition_variable::wait_until(mutex& mtx, fast_task::time_point time) {
        return win32_wait_until_srw(&_cond, &mtx._mutex, time);
    }

    void condition_variable::wait(recursive_mutex& mtx) {
        recursive_cv_wait_guard guard(mtx);
        if (!SleepConditionVariableSRW(reinterpret_cast<PCONDITION_VARIABLE>(&_cond), reinterpret_cast<PSRWLOCK>(&mtx.actual_mutex._mutex), INFINITE, 0))
            throw std::system_error(static_cast<int>(GetLastError()), std::system_category());
    }

    cv_status condition_variable::wait_until(recursive_mutex& mtx, fast_task::time_point time) {
        recursive_cv_wait_guard guard(mtx);
        return win32_wait_until_srw(&_cond, &mtx.actual_mutex._mutex, time);
    }
#else
    namespace {
        constexpr uint32_t RW_WRITER_LOCKED = 1u << 31;
        constexpr uint32_t RW_WRITER_WAITING = 1u << 30;
        constexpr uint32_t RW_READER_MASK = (1u << 30) - 1u;
    }

    mutex::mutex() noexcept = default;
    mutex::~mutex() noexcept {
        assert(_state.load(std::memory_order_relaxed) == 0 && "native::mutex destroyed while locked");
    }

    void mutex::lock() {
        futex_mutex_lock(_state);
    }

    void mutex::unlock() {
        futex_mutex_unlock(_state);
    }

    bool mutex::try_lock() noexcept {
        return futex_mutex_try_lock(_state);
    }

    rw_mutex::rw_mutex() noexcept = default;
    rw_mutex::~rw_mutex() noexcept {
        assert(_state.load(std::memory_order_relaxed) == 0 && "native::rw_mutex destroyed while locked");
    }

    void rw_mutex::lock() {
        fast_task::detail::ir_lock();
        uint32_t cur = _state.load(std::memory_order_relaxed);
        for (;;) {
            if ((cur & (RW_WRITER_LOCKED | RW_READER_MASK)) == 0) {
                if (_state.compare_exchange_weak(cur, RW_WRITER_LOCKED, std::memory_order_acquire, std::memory_order_relaxed))
                    return;
                continue;
            }
            if ((cur & RW_WRITER_WAITING) == 0)
                _state.fetch_or(RW_WRITER_WAITING, std::memory_order_seq_cst);
            const uint32_t seq = _writer_wake.load(std::memory_order_acquire);
            cur = _state.load(std::memory_order_seq_cst);
            if ((cur & (RW_WRITER_LOCKED | RW_READER_MASK)) == 0)
                continue;
            fast_task::native_futex_wait(&_writer_wake, seq);
            cur = _state.load(std::memory_order_relaxed);
        }
    }

    bool rw_mutex::try_lock() noexcept {
        fast_task::detail::ir_lock();
        uint32_t cur = _state.load(std::memory_order_relaxed);
        while ((cur & (RW_WRITER_LOCKED | RW_READER_MASK)) == 0) {
            if (_state.compare_exchange_weak(cur, RW_WRITER_LOCKED, std::memory_order_acquire, std::memory_order_relaxed))
                return true;
        }
        fast_task::detail::ir_unlock();
        return false;
    }

    void rw_mutex::unlock() {
        const uint32_t cur = _state.load(std::memory_order_relaxed);
        if ((cur & RW_WRITER_LOCKED) != 0) {
            _state.store(0, std::memory_order_seq_cst);
            _writer_wake.fetch_add(1, std::memory_order_seq_cst);
            fast_task::native_futex_wake(&_writer_wake, UINT32_MAX);
            fast_task::detail::ir_unlock();
            return;
        }
        unlock_shared();
    }

    void rw_mutex::lock_shared() {
        fast_task::detail::ir_lock();
        uint32_t cur = _state.load(std::memory_order_relaxed);
        for (;;) {
            if ((cur & (RW_WRITER_LOCKED | RW_WRITER_WAITING)) == 0 && (cur & RW_READER_MASK) < RW_READER_MASK) {
                if (_state.compare_exchange_weak(cur, cur + 1u, std::memory_order_acquire, std::memory_order_relaxed))
                    return;
                continue;
            }
            const uint32_t seq = _writer_wake.load(std::memory_order_acquire);
            cur = _state.load(std::memory_order_seq_cst);
            if ((cur & (RW_WRITER_LOCKED | RW_WRITER_WAITING)) == 0)
                continue;
            fast_task::native_futex_wait(&_writer_wake, seq);
            cur = _state.load(std::memory_order_relaxed);
        }
    }

    bool rw_mutex::try_lock_shared() noexcept {
        fast_task::detail::ir_lock();
        uint32_t cur = _state.load(std::memory_order_relaxed);
        while ((cur & (RW_WRITER_LOCKED | RW_WRITER_WAITING)) == 0 && (cur & RW_READER_MASK) < RW_READER_MASK) {
            if (_state.compare_exchange_weak(cur, cur + 1u, std::memory_order_acquire, std::memory_order_relaxed))
                return true;
        }
        fast_task::detail::ir_unlock();
        return false;
    }

    void rw_mutex::unlock_shared() {
        const uint32_t cur = _state.load(std::memory_order_relaxed);
        if ((cur & RW_READER_MASK) == 0)
            throw std::logic_error("Thread tried to unlock non-owned rw_mutex");
        const uint32_t prev = _state.fetch_sub(1u, std::memory_order_seq_cst);
        if ((prev & RW_READER_MASK) == 1u && (prev & RW_WRITER_WAITING) != 0) {
            _writer_wake.fetch_add(1u, std::memory_order_seq_cst);
            fast_task::native_futex_wake(&_writer_wake, UINT32_MAX);
        }
        fast_task::detail::ir_unlock();
    }

    condition_variable::condition_variable() noexcept = default;
    condition_variable::~condition_variable() noexcept {
        assert(_waiters.load(std::memory_order_relaxed) == 0 && "native::condition_variable destroyed while waited");
    }

    void condition_variable::notify_one() noexcept {
        if (_waiters.load(std::memory_order_seq_cst) == 0)
            return;
        _seq.fetch_add(1u, std::memory_order_seq_cst);
        fast_task::native_futex_wake(&_seq, 1);
    }

    void condition_variable::notify_all() noexcept {
        if (_waiters.load(std::memory_order_seq_cst) == 0)
            return;
        _seq.fetch_add(1u, std::memory_order_seq_cst);
        fast_task::native_futex_wake(&_seq, UINT32_MAX);
    }

    void condition_variable::wait(mutex& mtx) {
        const uint32_t seq = _seq.load(std::memory_order_acquire);
        _waiters.fetch_add(1u, std::memory_order_seq_cst);
        mtx.unlock();
        fast_task::native_futex_wait(&_seq, seq);
        _waiters.fetch_sub(1u, std::memory_order_relaxed);
        mtx.lock();
    }

    cv_status condition_variable::wait_until(mutex& mtx, fast_task::time_point time) {
        if (fast_task::is_no_deadline(time)) {
            wait(mtx);
            return cv_status::no_timeout;
        }
        if (fast_task::clock::now() >= time)
            return cv_status::timeout;
        const uint32_t seq = _seq.load(std::memory_order_acquire);
        _waiters.fetch_add(1u, std::memory_order_seq_cst);
        mtx.unlock();
        const bool ok = fast_task::native_futex_wait_until(&_seq, seq, time);
        _waiters.fetch_sub(1u, std::memory_order_relaxed);
        mtx.lock();
        return ok ? cv_status::no_timeout : cv_status::timeout;
    }

    void condition_variable::wait(recursive_mutex& mtx) {
        recursive_cv_wait_guard guard(mtx);
        wait(mtx.actual_mutex);
    }

    cv_status condition_variable::wait_until(recursive_mutex& mtx, fast_task::time_point time) {
        recursive_cv_wait_guard guard(mtx);
        return wait_until(mtx.actual_mutex, time);
    }
#endif

    // Shared timed_mutex implementation (OS futex on all platforms).
    timed_mutex::timed_mutex() noexcept = default;
    timed_mutex::~timed_mutex() noexcept {
        assert(_state.load(std::memory_order_relaxed) == 0 && "native::timed_mutex destroyed while locked");
    }

    void timed_mutex::lock() {
        futex_mutex_lock(_state);
    }

    void timed_mutex::unlock() {
        futex_mutex_unlock(_state);
    }

    bool timed_mutex::try_lock() noexcept {
        return futex_mutex_try_lock(_state);
    }

    bool timed_mutex::try_lock_until(fast_task::time_point time) {
        return futex_mutex_try_lock_until(_state, time);
    }

    // Shared recursive_mutex implementation.
    recursive_mutex::recursive_mutex() noexcept = default;
    recursive_mutex::~recursive_mutex() noexcept = default;

    recursive_mutex::relock_state recursive_mutex::relock_begin() noexcept {
        return relock_state{count};
    }

    void recursive_mutex::relock_end(relock_state state) noexcept {
        count = state._state;
    }

    void recursive_mutex::lock() {
        const unsigned long self = static_cast<unsigned long>(static_cast<size_t>(this_thread::get_id()));
        if (owner.load(std::memory_order_acquire) == self) {
            ++count;
            return;
        }
        actual_mutex.lock();
        owner.store(self, std::memory_order_release);
        count = 1;
    }

    void recursive_mutex::unlock() {
        const unsigned long self = static_cast<unsigned long>(static_cast<size_t>(this_thread::get_id()));
        if (owner.load(std::memory_order_acquire) != self)
            throw std::logic_error("Thread tried to unlock non-owned recursive_mutex");
        if (--count == 0) {
            owner.store(0, std::memory_order_release);
            actual_mutex.unlock();
        }
    }

    bool recursive_mutex::try_lock() noexcept {
        const unsigned long self = static_cast<unsigned long>(static_cast<size_t>(this_thread::get_id()));
        if (owner.load(std::memory_order_acquire) == self) {
            ++count;
            return true;
        }
        if (actual_mutex.try_lock()) {
            owner.store(self, std::memory_order_release);
            count = 1;
            return true;
        }
        return false;
    }

    // Shared condition_variable_any implementation.
    void condition_variable_any::notify_one() noexcept {
        fast_task::lock_guard<mutex> lk(_mutex);
        _cond.notify_one();
    }

    void condition_variable_any::notify_all() noexcept {
        fast_task::lock_guard<mutex> lk(_mutex);
        _cond.notify_all();
    }

    void condition_variable_any::unsafe_notify_one() noexcept {
        _cond.notify_one();
    }

    void condition_variable_any::unsafe_notify_all() noexcept {
        _cond.notify_all();
    }
}
