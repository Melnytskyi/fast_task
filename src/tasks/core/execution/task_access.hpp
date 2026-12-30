// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_CORE_TASK_ACCESS
#define FAST_TASK_CORE_TASK_ACCESS

#include <atomic>
#include <chrono>
#include <cstddef>
#include <exception>

#include <boost/context/continuation.hpp>

#include <tasks/core/task_object.hpp>
#include <fast_task/shared.hpp>
#include <fast_task/task.hpp>
#include <tasks/core/execution/preemption.hpp>
#include <tasks/util/macro.hpp>

#if defined(__SANITIZE_THREAD__)
    #define FT_TSAN_ENABLED 1
#elif defined(__has_feature)
    #if __has_feature(thread_sanitizer)
        #define FT_TSAN_ENABLED 1
    #endif
#endif
#ifdef FT_TSAN_ENABLED
    #include <sanitizer/tsan_interface.h>
#endif

#if defined(__SANITIZE_ADDRESS__)
    #define FT_ASAN_ENABLED 1
#elif defined(__has_feature)
    #if __has_feature(address_sanitizer)
        #define FT_ASAN_ENABLED 1
    #endif
#endif
#ifdef FT_ASAN_ENABLED
    #include <sanitizer/common_interface_defs.h>
    #ifndef BOOST_USE_WINFIB
        #define FT_ASAN_FIBER_SWITCH 1
    #endif
#endif

namespace fast_task {
    // Per-fiber metadata carved from the top of the light_stack allocation on
    // Linux/non-WinFib (zero pool allocation per stackful fiber). On WinFib,
    // allocated from small_64.
    struct alignas(64) FT_API_LOCAL task_object::fiber_stack_header {
        boost::context::continuation context;
#ifdef FT_ENABLE_PREEMPTIVE_SCHEDULER
        std::chrono::nanoseconds current_available_quantum = std::chrono::nanoseconds(0);
        task_priority priority = task_priority::high;
        size_t interrupt_data = 0;
#endif
#if PLATFORM_LINUX || defined(FT_ASAN_FIBER_SWITCH)
        void* stack_ptr = nullptr;
        size_t stack_size = 0;
#endif
#ifdef FT_ASAN_FIBER_SWITCH
        void* asan_fake_stack = nullptr;
        const void* asan_caller_stack_bottom = nullptr;
        size_t asan_caller_stack_size = 0;
#endif
#ifdef FT_TSAN_ENABLED
        void* tsan_fiber = nullptr;
#endif
    };

    inline auto FT_API_LOCAL get_data(const class task& task) -> task_object& {
        return *task.obj;
    }

    inline auto FT_API_LOCAL get_data(class task* task) -> task_object& {
        return *task->obj;
    }

    inline task_object::fiber_stack_header* FT_API_LOCAL get_fiber_header(const task_object* obj) noexcept {
        return obj ? obj->fiber_hdr.load(std::memory_order_acquire) : nullptr;
    }

    inline task_object::fiber_stack_header* FT_API_LOCAL get_fiber_header(const class task& t) noexcept {
        return t ? get_fiber_header(&get_data(t)) : nullptr;
    }

#ifdef BOOST_USE_WINFIB
    FT_API_LOCAL task_object::fiber_stack_header* acquire_winfib_header() noexcept;
    void FT_API_LOCAL release_winfib_header(task_object::fiber_stack_header* hdr) noexcept;
#endif

    inline void FT_API_LOCAL release_fiber_header(task_object& obj) noexcept {
        auto* hdr = obj.fiber_hdr.exchange(nullptr, std::memory_order_acq_rel);
        if (!hdr)
            return;
#ifdef FT_TSAN_ENABLED
        void* tsan_fiber = hdr->tsan_fiber;
        hdr->tsan_fiber = nullptr;
        boost::context::continuation tmp = std::move(hdr->context);
        if (tsan_fiber) {
            if (tmp) {
                void* caller_fiber = __tsan_get_current_fiber();
                __tsan_switch_to_fiber(tsan_fiber, 0);
                tmp = boost::context::continuation{};
                __tsan_switch_to_fiber(caller_fiber, 0);
            }
            __tsan_destroy_fiber(tsan_fiber);
        } else {
            tmp = boost::context::continuation{};
        }
#else
        boost::context::continuation tmp = std::move(hdr->context);
        tmp = boost::context::continuation{};
#endif
#ifdef BOOST_USE_WINFIB
        release_winfib_header(hdr);
#endif
    }
}

#endif /* FAST_TASK_CORE_TASK_ACCESS */
