// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <algorithm>
#include <atomic>
#include <cassert>
#include <concurrentqueue/moodycamel/concurrentqueue.h>
#include <mutex>
#include <string.h>
#include <vector>

#include <tasks/util/light_stack.hpp>
#include <tasks/util/macro.hpp>

namespace fast_task {
    typedef boost::context::stack_context stack_context;

    std::atomic<bool> stack_pool_alive{true};
    std::atomic<moodycamel::ConcurrentQueue<light_stack::stack_context>*> stack_pool_ptr{nullptr};
    std::mutex stack_pool_mtx;
    std::atomic_size_t stack_allocations_buffer = 0;
    bool light_stack::flush_used_stacks = 0;
    size_t light_stack::max_buffer_size = 0;

    static constexpr size_t kTlsStackCacheCap = 4;

    struct tls_stack_cache {
        stack_context slots[kTlsStackCacheCap]{};
        size_t count = 0;

        bool pop(size_t min_size, stack_context& out) noexcept;
        bool push(const stack_context& sctx) noexcept;
        void drain() noexcept;
        ~tls_stack_cache() noexcept;
    };

    static void destroy_stack(stack_context& sctx);
    static void cache_stack(stack_context& sctx, bool limited);

    static thread_local tls_stack_cache g_tls_stacks;

    bool tls_stack_cache::pop(size_t min_size, stack_context& out) noexcept {
        for (size_t i = count; i > 0; --i) {
            if (slots[i - 1].size >= min_size) {
                out = slots[i - 1];
                slots[i - 1] = slots[--count];
                slots[count] = {};
                return true;
            }
        }
        return false;
    }

    bool tls_stack_cache::push(const stack_context& sctx) noexcept {
        if (count >= kTlsStackCacheCap)
            return false;
        slots[count++] = sctx;
        return true;
    }

    void tls_stack_cache::drain() noexcept {
        while (count > 0) {
            stack_context s = slots[--count];
            slots[count] = {};
            destroy_stack(s);
        }
    }

    tls_stack_cache::~tls_stack_cache() noexcept {
        drain();
    }

    static moodycamel::ConcurrentQueue<stack_context>* get_stack_pool(bool create) {
        if (!stack_pool_alive.load(std::memory_order_acquire))
            return nullptr;
        auto* q = stack_pool_ptr.load(std::memory_order_acquire);
        if (q || !create)
            return q;
        std::lock_guard<std::mutex> lk(stack_pool_mtx);
        if (!stack_pool_alive.load(std::memory_order_acquire))
            return nullptr;
        q = stack_pool_ptr.load(std::memory_order_relaxed);
        if (!q) {
            q = new moodycamel::ConcurrentQueue<stack_context>(10000);
            stack_pool_ptr.store(q, std::memory_order_release);
        }
        return q;
    }
}
#if PLATFORM_WINDOWS
    #define WIN32_LEAN_AND_MEAN
    #ifndef NOMINMAX
        #define NOMINMAX
    #endif
    #include <Windows.h>

    #ifndef FT_GUARD_PAGE_COUNT
        #define FT_GUARD_PAGE_COUNT 1
    #endif

size_t page_size = []() {
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    return si.dwPageSize;
}();

namespace fast_task {
    stack_context create_stack(size_t size) {
        const size_t guard_page_size = page_size * FT_GUARD_PAGE_COUNT;
        const size_t min_stack_size = page_size * 3 + guard_page_size;
        size = std::max(size, min_stack_size);
        const size_t init_commit_size = std::min(size - guard_page_size, page_size * 16);

        void* vp = ::VirtualAlloc(0, size, MEM_RESERVE, PAGE_READWRITE);
        if (!vp)
            throw std::bad_alloc();

        auto pPtr = static_cast<PBYTE>(vp) + size;
        pPtr -= init_commit_size;
        if (!VirtualAlloc(pPtr, init_commit_size, MEM_COMMIT, PAGE_READWRITE)) {
            VirtualFree(vp, 0, MEM_RELEASE);
            throw std::bad_alloc();
        }

    #if FT_GUARD_PAGE_COUNT > 0
        pPtr -= guard_page_size;
        if (!VirtualAlloc(pPtr, guard_page_size, MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD)) {
            VirtualFree(vp, 0, MEM_RELEASE);
            throw std::bad_alloc();
        }
    #endif

        stack_context sctx;
        sctx.size = size;
        sctx.sp = static_cast<char*>(vp) + sctx.size;
        return sctx;
    }

    static void destroy_stack(stack_context& sctx) {
        if (!sctx.sp)
            return;
        ::VirtualFree(static_cast<char*>(sctx.sp) - sctx.size, 0, MEM_RELEASE);
        sctx.sp = nullptr;
        sctx.size = 0;
    }

    light_stack::light_stack(size_t size) BOOST_NOEXCEPT_OR_NOTHROW : size(size) {}

    stack_context light_stack::allocate() {
        const size_t guard_page_size = page_size * FT_GUARD_PAGE_COUNT;
        const size_t min_stack_size = page_size * (3 + FT_GUARD_PAGE_COUNT);
        const size_t size__ = std::max(((size + guard_page_size + page_size - 1) / page_size) * page_size, min_stack_size);

        stack_context result;
        if (g_tls_stacks.pop(size__, result)) {
            if (flush_used_stacks) {
                const size_t max_clear = result.size > guard_page_size ? result.size - guard_page_size : 0;
                const size_t clear_size = std::min(page_size * 3, max_clear);
                if (clear_size > 0)
                    memset(static_cast<char*>(result.sp) - clear_size, 0xCC, clear_size);
            }
            return result;
        }
        if (auto* pool = get_stack_pool(false)) {
            while (pool->try_dequeue(result)) {
                stack_allocations_buffer--;
                if (result.size < size__) {
                    destroy_stack(result);
                    continue;
                }
                if (flush_used_stacks) {
                    const size_t max_clear = result.size > guard_page_size ? result.size - guard_page_size : 0;
                    const size_t clear_size = std::min(page_size * 3, max_clear);
                    if (clear_size > 0)
                        memset(static_cast<char*>(result.sp) - clear_size, 0xCC, clear_size);
                }
                return result;
            }
        }
        return create_stack(size__);
    }
}
#elif PLATFORM_POSIX
    #include <sys/mman.h>
    #include <sys/stat.h>
    #include <unistd.h>
    #include <unordered_map>
    #if __has_include(<valgrind/memcheck.h>) && __has_include(<valgrind/valgrind.h>)
        #include <valgrind/memcheck.h>
        #include <valgrind/valgrind.h>
        #define FT_LS_VALGRIND 1
    #else
        #define FT_LS_VALGRIND 0
    #endif
    #ifndef MAP_ANONYMOUS
        #define MAP_ANONYMOUS MAP_ANON
    #endif

    #if defined(__SANITIZE_ADDRESS__)
        #define FT_LS_ASAN 1
    #elif defined(__has_feature)
        #if __has_feature(address_sanitizer)
            #define FT_LS_ASAN 1
        #endif
    #endif
    #ifdef FT_LS_ASAN
        #include <sanitizer/asan_interface.h>
    #endif

    #ifndef FT_GUARD_PAGE_COUNT
        #define FT_GUARD_PAGE_COUNT 1
    #endif

namespace fast_task {
    static const size_t page_size = boost::context::stack_traits::page_size();
    static const size_t guard_page_size = page_size * FT_GUARD_PAGE_COUNT;

    #if FT_LS_VALGRIND
    struct valgrind_stack_registry {
        std::mutex mtx;
        std::unordered_map<void*, unsigned> ids;
    };
    static valgrind_stack_registry valgrind_registry;
    #endif

    stack_context create_stack(size_t size) {
        const size_t min_stack_size = page_size * (3 + FT_GUARD_PAGE_COUNT);
        size_t total_size = std::max(size, min_stack_size);
        int mmap_flags = MAP_PRIVATE | MAP_ANONYMOUS;
    #if PLATFORM_OPENBSD
        mmap_flags |= MAP_STACK;
    #endif
        void* vp = mmap(nullptr, total_size, PROT_READ | PROT_WRITE, mmap_flags, -1, 0);
        if (vp == MAP_FAILED)
            throw std::bad_alloc();

    #if FT_GUARD_PAGE_COUNT > 0
        if (mprotect(vp, guard_page_size, PROT_NONE) == -1) {
            munmap(vp, total_size);
            throw std::bad_alloc();
        }
    #endif

    #if FT_LS_VALGRIND
        if (RUNNING_ON_VALGRIND) {
            [[maybe_unused]] void* stack_bottom = static_cast<uint8_t*>(vp) + guard_page_size;
            [[maybe_unused]] void* stack_top = static_cast<uint8_t*>(vp) + total_size;
            unsigned id = VALGRIND_STACK_REGISTER(stack_bottom, stack_top);
            std::lock_guard<std::mutex> lock(valgrind_registry.mtx);
            valgrind_registry.ids[vp] = id;
        }
    #endif

        stack_context sctx;
        sctx.size = total_size;
        sctx.sp = static_cast<char*>(vp) + sctx.size;
        return sctx;
    }

    void destroy_stack(stack_context& sctx) {
        if (!sctx.sp)
            return;

        void* vp = static_cast<char*>(sctx.sp) - sctx.size;
    #if FT_LS_VALGRIND
        if (RUNNING_ON_VALGRIND) {
            std::lock_guard<std::mutex> lock(valgrind_registry.mtx);
            auto it = valgrind_registry.ids.find(vp);
            if (it != valgrind_registry.ids.end()) {
                VALGRIND_STACK_DEREGISTER(it->second);
                valgrind_registry.ids.erase(it);
            }
        }
    #endif

        munmap(vp, sctx.size);
        sctx.sp = nullptr;
        sctx.size = 0;
    }

    light_stack::light_stack(size_t size) BOOST_NOEXCEPT_OR_NOTHROW : size(size) {}

    stack_context light_stack::allocate() {
        const size_t min_stack_size = page_size * (3 + FT_GUARD_PAGE_COUNT);
        const size_t size__ = std::max(((size + guard_page_size + page_size - 1) / page_size) * page_size, min_stack_size);

        stack_context result;
        if (g_tls_stacks.pop(size__, result)) {
            if (flush_used_stacks) {
                auto* stack_base = static_cast<char*>(result.sp) - result.size;
                const size_t clear_offset = std::min(guard_page_size, result.size);
                if (clear_offset < result.size)
                    memset(stack_base + clear_offset, 0xCC, result.size - clear_offset);
            }
    #ifdef FT_LS_ASAN
            {
                auto* stack_base = static_cast<char*>(result.sp) - result.size;
                const size_t clear_offset = std::min(guard_page_size, result.size);
                if (clear_offset < result.size)
                    __asan_unpoison_memory_region(stack_base + clear_offset, result.size - clear_offset);
            }
    #endif
            return result;
        }
        if (auto* pool = get_stack_pool(false)) {
            while (pool->try_dequeue(result)) {
                stack_allocations_buffer--;
                if (result.size < size__) {
                    destroy_stack(result);
                    continue;
                }
                if (flush_used_stacks) {
                    auto* stack_base = static_cast<char*>(result.sp) - result.size;
                    const size_t clear_offset = std::min(guard_page_size, result.size);
                    if (clear_offset < result.size)
                        memset(stack_base + clear_offset, 0xCC, result.size - clear_offset);
                }
    #ifdef FT_LS_ASAN
                {
                    auto* stack_base = static_cast<char*>(result.sp) - result.size;
                    const size_t clear_offset = std::min(guard_page_size, result.size);
                    if (clear_offset < result.size)
                        __asan_unpoison_memory_region(stack_base + clear_offset, result.size - clear_offset);
                }
    #endif
                return result;
            }
        }
        return create_stack(size__);
    }
}

#else
    #error Unsupported platform
#endif

namespace fast_task {
    static void cache_stack(stack_context& sctx, bool limited) {
        auto* pool = get_stack_pool(true);
        if (!pool) {
            destroy_stack(sctx);
            return;
        }
        if (limited) {
            if (++stack_allocations_buffer <= light_stack::max_buffer_size) {
                if (pool->enqueue(sctx))
                    return;
            }
            stack_allocations_buffer--;
            destroy_stack(sctx);
            return;
        }
        stack_allocations_buffer++;
        if (!pool->enqueue(sctx)) {
            stack_allocations_buffer--;
            destroy_stack(sctx);
        }
    }

    void light_stack::deallocate(stack_context& sctx) {
        assert(sctx.sp);
        if (!stack_pool_alive.load(std::memory_order_acquire)) {
            destroy_stack(sctx);
            return;
        }
        if (max_buffer_size == SIZE_MAX) {
            destroy_stack(sctx);
            return;
        }
        if (max_buffer_size == 0 && g_tls_stacks.push(sctx))
            return;
        if (!max_buffer_size)
            cache_stack(sctx, false);
        else
            cache_stack(sctx, true);
    }

    void light_stack::drain_pool() noexcept {
        stack_pool_alive.store(false, std::memory_order_seq_cst);
        g_tls_stacks.drain();
        std::lock_guard<std::mutex> lk(stack_pool_mtx);
        auto* pool = stack_pool_ptr.exchange(nullptr, std::memory_order_acq_rel);
        if (!pool)
            return;
        stack_context sctx;
        while (pool->try_dequeue(sctx)) {
            stack_allocations_buffer--;
            destroy_stack(sctx);
        }
        delete pool;
    }
}
