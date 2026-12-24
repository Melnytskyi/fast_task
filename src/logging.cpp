// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <fast_task/logging.hpp>
#include <fast_task/native/spin_lock.hpp>
#include <mutex>
#include <tasks/util/interrupt.hpp>
#include <tasks/util/log.hpp>

namespace fast_task {
    namespace {
#ifndef NDEBUG
        void default_stderr_log(log_level level, const char* component, const char* message, void*) noexcept {
            const char* lvl = (level == log_level::error) ? "error" : "warning";
            std::fprintf(
                stderr,
                "fast_task [%s] %s: %s\n",
                lvl,
                component ? component : "core",
                message ? message : ""
            );
        }
#endif

        constexpr log_callback_t default_callback() noexcept {
#ifdef NDEBUG
            return nullptr;
#else
            return &default_stderr_log;
#endif
        }

        constexpr bool default_log_enabled() noexcept {
#ifdef NDEBUG
            return false;
#else
            return true;
#endif
        }

        struct log_sink_storage {
            native::spin_lock lock;
            log_callback_t cb = default_callback();
            void* user_data = nullptr;
        };

        log_sink_storage& global_sink() noexcept {
            static log_sink_storage sink;
            return sink;
        }
    }

    namespace detail {
        std::atomic<bool> log_sink_active{default_log_enabled()};

        void log_emit(log_level level, const char* component, const char* message) noexcept {
            if (!should_log())
                return;
            log_callback_t cb = nullptr;
            void* ud = nullptr;
            {
                internal_interrupt_unsafe_region ir;
                std::lock_guard<native::spin_lock> guard(global_sink().lock);
                cb = global_sink().cb;
                ud = global_sink().user_data;
            }
            if (!cb)
                return;
            cb(level, component ? component : "core", message ? message : "", ud);
        }

        void log_printf(log_level level, const char* component, const char* fmt, ...) noexcept {
            if (!should_log() || !fmt)
                return;
            log_callback_t cb = nullptr;
            void* ud = nullptr;
            {
                internal_interrupt_unsafe_region ir;
                std::lock_guard<native::spin_lock> guard(global_sink().lock);
                cb = global_sink().cb;
                ud = global_sink().user_data;
            }
            if (!cb)
                return;

            char buf[512];
            buf[0] = '\0';
            va_list args;
            va_start(args, fmt);
            const int rc = std::vsnprintf(buf, sizeof(buf), fmt, args);
            va_end(args);
            if (rc < 0)
                buf[0] = '\0';
            else
                buf[sizeof(buf) - 1] = '\0';
            cb(level, component ? component : "core", buf, ud);
        }
    }

    void set_log_callback(log_callback_t cb, void* user_data) noexcept {
        detail::internal_interrupt_unsafe_region ir;
        std::lock_guard<native::spin_lock> guard(global_sink().lock);
        global_sink().cb = cb;
        global_sink().user_data = cb ? user_data : nullptr;
        detail::log_sink_active.store(cb != nullptr, std::memory_order_release);
    }

    void reset_log_callback() noexcept {
        set_log_callback(default_callback(), nullptr);
    }
}
