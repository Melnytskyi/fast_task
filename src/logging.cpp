// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <cstdarg>
#include <cstdio>
#include <fast_task/logging.hpp>
#include <fast_task/native/spin_lock.hpp>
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

        struct log_sink_state {
            native::spin_lock lock;
            log_callback_t cb = default_callback();
            void* user_data = nullptr;
        };

        log_sink_state& get_sink_state() noexcept {
            static log_sink_state state;
            return state;
        }
    }

    namespace detail {
        std::atomic<bool> log_sink_active{default_log_enabled()};

        void log_emit(log_level level, const char* component, const char* message) noexcept {
            if (!should_log())
                return;
            log_callback_t cb = nullptr;
            void* udata = nullptr;
            {
                auto& s = get_sink_state();
                fast_task::lock_guard guard(s.lock);
                cb = s.cb;
                udata = s.user_data;
            }
            if (cb)
                cb(level, component ? component : "core", message ? message : "", udata);
        }

        void log_printf(log_level level, const char* component, const char* fmt, ...) noexcept {
            if (!should_log())
                return;
            log_callback_t cb = nullptr;
            void* udata = nullptr;
            {
                auto& s = get_sink_state();
                fast_task::lock_guard guard(s.lock);
                cb = s.cb;
                udata = s.user_data;
            }
            if (!cb || !fmt)
                return;

            char buf[512];
            va_list args;
            va_start(args, fmt);
            std::vsnprintf(buf, sizeof(buf), fmt, args);
            va_end(args);
            buf[sizeof(buf) - 1] = '\0';
            cb(level, component ? component : "core", buf, udata);
        }
    }

    void set_log_callback(log_callback_t cb, void* user_data) noexcept {
        auto& s = get_sink_state();
        fast_task::lock_guard guard(s.lock);
        s.cb = cb;
        s.user_data = cb ? user_data : nullptr;
        detail::log_sink_active.store(cb != nullptr, std::memory_order_release);
    }

    void reset_log_callback() noexcept {
        set_log_callback(default_callback(), nullptr);
    }
}
