// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <fast_task/logging.hpp>
#include <tasks/util/log.hpp>

namespace fast_task {
    namespace {
#ifndef NDEBUG
        struct stderr_log_sink final : log_sink {
            void operator()(log_level level, const char* component, const char* message) noexcept override {
                const char* lvl = (level == log_level::error) ? "error" : "warning";
                std::fprintf(
                    stderr,
                    "fast_task [%s] %s: %s\n",
                    lvl,
                    component ? component : "core",
                    message ? message : ""
                );
            }
        };

        log_sink* default_sink() noexcept {
            static stderr_log_sink sink;
            return &sink;
        }
#else
        constexpr log_sink* default_sink() noexcept {
            return nullptr;
        }
#endif
    }

    namespace detail {
        std::atomic<log_sink*> active_log_sink{default_sink()};

        void log_emit(log_level level, const char* component, const char* message) noexcept {
            log_sink* s = active_log_sink.load(std::memory_order_acquire);
            if (!s)
                return;
            (*s)(level, component ? component : "core", message ? message : "");
        }

        void log_printf(log_level level, const char* component, const char* fmt, ...) noexcept {
            log_sink* s = active_log_sink.load(std::memory_order_acquire);
            if (!s || !fmt)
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
            (*s)(level, component ? component : "core", buf);
        }
    }

    void set_log_sink(log_sink* sink) noexcept {
        detail::active_log_sink.store(sink, std::memory_order_release);
    }

    void reset_log_sink() noexcept {
        set_log_sink(default_sink());
    }
}
