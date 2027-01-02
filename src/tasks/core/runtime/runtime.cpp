// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <tasks/core/pool/pool_storage.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/util/cpu_relax.hpp>
#include <tasks/util/light_stack.hpp>
#include <tasks/util/macro.hpp>

#if PLATFORM_WINDOWS
    #ifndef NOMINMAX
        #define NOMINMAX
    #endif
    #include <Windows.h>
    #include <intrin.h>
    #include <locale>
    #include <vector>
#elif PLATFORM_LINUX
    #include <fstream>
    #include <iostream>
#elif PLATFORM_APPLE || PLATFORM_BSD
    #if PLATFORM_FREEBSD || PLATFORM_OPENBSD
        #include <pthread_np.h>
    #endif
    #include <sys/sysctl.h>
    #include <sys/types.h>
    #if PLATFORM_FREEBSD
        #include <sys/user.h>
    #endif
#endif

namespace fast_task {
    executors_local*& _get_loc() noexcept {
        static thread_local executors_local* loc;
        return loc;
    }

    NOINLINE executors_local* get_loc() noexcept {
        executors_local* p = _get_loc();
#if defined(_MSC_VER)
        _ReadWriteBarrier();
#elif defined(__GNUC__) || defined(__clang__)
        asm volatile("" : "+r"(p) : : "memory");
#endif
        return p;
    }

    void set_loc(executors_local* loc) noexcept {
        _get_loc() = loc;
    }

    NOINLINE allocators_local_t& get_alloc_loc() noexcept {
        static thread_local allocators_local_t loc;
        allocators_local_t* p = &loc;
#if defined(_MSC_VER)
        _ReadWriteBarrier();
#elif defined(__GNUC__) || defined(__clang__)
        asm volatile("" : "+r"(p) : : "memory");
#endif
        return *p;
    }

    scheduler_runtime glob;

    std::atomic<bool> alloc_globals_alive{true};

    namespace {
        constexpr uint32_t ALLOC_GLOBALS_DEAD_BIT = 1u << 31;
        std::atomic<uint32_t> alloc_globals_state{0};

        bool try_enter_alloc_release() noexcept {
            uint32_t cur = alloc_globals_state.load(std::memory_order_acquire);
            while (true) {
                if (cur & ALLOC_GLOBALS_DEAD_BIT)
                    return false;
                if (alloc_globals_state.compare_exchange_weak(cur, cur + 1, std::memory_order_acq_rel, std::memory_order_acquire))
                    return true;
            }
        }

        void leave_alloc_release() noexcept {
            const uint32_t prev = alloc_globals_state.fetch_sub(1, std::memory_order_acq_rel);
            if ((prev & ALLOC_GLOBALS_DEAD_BIT) != 0 && (prev & ~ALLOC_GLOBALS_DEAD_BIT) == 1u)
                native_futex_wake(&alloc_globals_state, UINT32_MAX);
        }
    }

    void* alloc_pool_64() {
        return get_alloc_loc().small_64_cache.allocate(glob.allocators.small_64);
    }

    void free_pool_64(void* p) noexcept {
        if (!try_enter_alloc_release())
            return;
        get_alloc_loc().small_64_cache.deallocate(glob.allocators.small_64, p);
        leave_alloc_release();
    }

    void* alloc_pool_128() {
        return get_alloc_loc().exec_128_cache.allocate(glob.allocators.exec_128);
    }

    void free_pool_128(void* p) noexcept {
        if (!try_enter_alloc_release())
            return;
        get_alloc_loc().exec_128_cache.deallocate(glob.allocators.exec_128, p);
        leave_alloc_release();
    }

    void* alloc_pool_256() {
        return get_alloc_loc().medium_256_cache.allocate(glob.allocators.medium_256);
    }

    void free_pool_256(void* p) noexcept {
        if (!try_enter_alloc_release())
            return;
        get_alloc_loc().medium_256_cache.deallocate(glob.allocators.medium_256, p);
        leave_alloc_release();
    }

    allocators_local_t::allocators_local_t() {
        const uintptr_t addr = reinterpret_cast<uintptr_t>(this);
        uint64_t h = (static_cast<uint64_t>(addr) >> 6) * 0x9E3779B97F4A7C15ULL;
        h ^= h >> 32;
        shard_hint = static_cast<size_t>(h);
        task_cache.cache.shard_hint = shard_hint;
        small_64_cache.shard_hint = shard_hint;
        exec_128_cache.shard_hint = shard_hint;
        medium_256_cache.shard_hint = shard_hint;
    }

    void allocators_local_t::drain_all() {
        if (!try_enter_alloc_release())
            return;
        auto& local = get_alloc_loc();
        local.task_cache.release();
        local.small_64_cache.release(glob.allocators.small_64);
        local.exec_128_cache.release(glob.allocators.exec_128);
        local.medium_256_cache.release(glob.allocators.medium_256);
        leave_alloc_release();
    }

    void allocators_local_t::reset() {
        if (!try_enter_alloc_release()) {
            task_cache.cache.discard_local();
            small_64_cache.discard_local();
            exec_128_cache.discard_local();
            medium_256_cache.discard_local();
            return;
        }
        task_cache.release();
        small_64_cache.release(glob.allocators.small_64);
        exec_128_cache.release(glob.allocators.exec_128);
        medium_256_cache.release(glob.allocators.medium_256);
        leave_alloc_release();
    }

    allocators_local_t::~allocators_local_t() {
        reset();
    }

    pool_manager::pool_manager() noexcept {
        for (auto& slot : slots)
            slot.store(nullptr, std::memory_order_relaxed);
    }

    scheduler_runtime::scheduler_runtime() {
        auto* storage = construct_global_pool_storage(pools.global_storage_buffer, scheduler::worker_pool_options{});
        storage->pool_index = global_pool_index;
        storage->is_global = true;
        storage->started = true;
        storage->explicitly_configured = false;
        storage->config.name = "global";
        storage->config.allow_driver_polling = true;
        pools.slots[global_pool_index].store(storage, std::memory_order_release);
        pools.mark_pool_active(global_pool_index);
        driver.register_driver_pool(global_pool_index);
    }

    scheduler_runtime::~scheduler_runtime() {
        if (threads_manager::thread_count() != 0)
            scheduler::shut_down();
        io::io_reactor::shutdown(io);
        allocators_local_t::drain_all();
        light_stack::drain_pool();
        uint32_t alloc_cur = alloc_globals_state.fetch_or(ALLOC_GLOBALS_DEAD_BIT, std::memory_order_acq_rel) | ALLOC_GLOBALS_DEAD_BIT;
        while ((alloc_cur & ~ALLOC_GLOBALS_DEAD_BIT) != 0) {
            native_futex_wait(&alloc_globals_state, alloc_cur);
            alloc_cur = alloc_globals_state.load(std::memory_order_acquire);
        }
        alloc_globals_alive.store(false, std::memory_order_release);

        driver.unregister_driver_pool(global_pool_index);
        pools.mark_pool_inactive(global_pool_index);
        if (auto* storage = pools.slots[global_pool_index].exchange(nullptr, std::memory_order_acq_rel))
            storage->ops.queue.destroy(*storage);
    }

#if PLATFORM_WINDOWS
    std::wstring s2ws(const std::string& str) {
        int len = MultiByteToWideChar(CP_UTF8, 0, str.c_str(), -1, NULL, 0);
        if (len == 0)
            return L"";

        std::vector<wchar_t> wstr(len);
        MultiByteToWideChar(CP_UTF8, 0, str.c_str(), -1, &wstr[0], len);
        return std::wstring(wstr.begin(), wstr.end() - 1);
    }

    std::string ws2s(const std::wstring& wstr) {
        int len = WideCharToMultiByte(CP_UTF8, 0, wstr.c_str(), -1, NULL, 0, nullptr, nullptr);
        if (len == 0)
            return "";

        std::vector<char> str(len);
        WideCharToMultiByte(CP_UTF8, 0, wstr.c_str(), -1, str.data(), len, nullptr, nullptr);
        return std::string(str.begin(), str.end() - 1);
    }

    bool _set_name_thread_dbg(const std::string& name, unsigned long thread_id) {
        std::wstring wname = s2ws(name);
        HANDLE thread = OpenThread(THREAD_SET_LIMITED_INFORMATION, false, thread_id);
        if (!thread)
            return false;
        bool result = SUCCEEDED(SetThreadDescription(thread, wname.c_str()));
        CloseHandle(thread);
        return result;
    }

    bool _set_name_thread_dbg(const std::string& name) {
        std::wstring wname = s2ws(name);
        return SUCCEEDED(SetThreadDescription(GetCurrentThread(), wname.c_str()));
    }

    std::string _get_name_thread_dbg(unsigned long thread_id) {
        HANDLE thread = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, false, thread_id);
        if (!thread)
            return "";
        WCHAR* res;
        if (SUCCEEDED(GetThreadDescription(thread, &res))) {
            std::string result = ws2s(res);
            LocalFree(res);
            CloseHandle(thread);
            return result;
        } else {
            CloseHandle(thread);
            return "";
        }
    }

    unsigned long _thread_id() {
        return GetCurrentThreadId();
    }

    bool is_debugger_attached() {
        return IsDebuggerPresent();
    }

#elif PLATFORM_LINUX
    bool _set_name_thread_dbg(const std::string& name) {
        if (name.size() > 15)
            return false;
        return pthread_setname_np(pthread_self(), name.c_str()) == 0;
    }

    bool _set_name_thread_dbg(const std::string& name, unsigned long id) {
        if (name.size() > 15)
            return false;
        return pthread_setname_np(id, name.c_str()) == 0;
    }

    std::string _get_name_thread_dbg(unsigned long thread_id) {
        char name[16];
        if (pthread_getname_np(pthread_t(thread_id), name, 16) != 0)
            return "";
        return name;
    }

    unsigned long _thread_id() {
        return pthread_self();
    }

    bool is_debugger_attached() {
        std::ifstream status_file("/proc/self/status");
        if (!status_file.is_open())
            return false;
        std::string line;
        while (std::getline(status_file, line))
            if (line.rfind("TracerPid:", 0) == 0)
                return std::stoi(line.substr(10)) != 0;
        return false;
    }
#elif PLATFORM_APPLE || PLATFORM_BSD
    bool _set_name_thread_dbg(const std::string& name) {
        if (name.size() > 15)
            return false;
    #if PLATFORM_APPLE
        return pthread_setname_np(name.c_str()) == 0;
    #elif PLATFORM_FREEBSD || PLATFORM_OPENBSD
        pthread_set_name_np(pthread_self(), name.c_str());
        return true;
    #elif PLATFORM_NETBSD
        return pthread_setname_np(pthread_self(), "%s", const_cast<char*>(name.c_str())) == 0;
    #else
        return false;
    #endif
    }

    bool _set_name_thread_dbg(const std::string& name, unsigned long id) {
        if (name.size() > 15)
            return false;
    #if PLATFORM_APPLE
        (void)id;
        return false; // macOS/iOS only allow naming the calling thread.
    #elif PLATFORM_FREEBSD || PLATFORM_OPENBSD
        pthread_set_name_np(reinterpret_cast<pthread_t>(static_cast<uintptr_t>(id)), name.c_str());
        return true;
    #elif PLATFORM_NETBSD
        return pthread_setname_np(reinterpret_cast<pthread_t>(static_cast<uintptr_t>(id)), "%s", const_cast<char*>(name.c_str())) == 0;
    #else
        (void)id;
        return false;
    #endif
    }

    std::string _get_name_thread_dbg(unsigned long thread_id) {
        char name[64]{};
    #if PLATFORM_APPLE || PLATFORM_NETBSD
        if (pthread_getname_np(reinterpret_cast<pthread_t>(static_cast<uintptr_t>(thread_id)), name, sizeof(name)) != 0)
            return "";
        return name;
    #elif PLATFORM_FREEBSD || PLATFORM_OPENBSD
        pthread_get_name_np(reinterpret_cast<pthread_t>(static_cast<uintptr_t>(thread_id)), name, sizeof(name));
        return name;
    #else
        (void)thread_id;
        return "";
    #endif
    }

    unsigned long _thread_id() {
        return static_cast<unsigned long>(reinterpret_cast<uintptr_t>(pthread_self()));
    }

    bool is_debugger_attached() {
        struct kinfo_proc info{};
        int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()};
        size_t size = sizeof(info);
        if (sysctl(mib, 4, &info, &size, nullptr, 0) != 0)
            return false;
    #if PLATFORM_FREEBSD
        return (info.ki_flag & P_TRACED) != 0;
    #else
        return (info.kp_proc.p_flag & P_TRACED) != 0;
    #endif
    }
#endif
}
