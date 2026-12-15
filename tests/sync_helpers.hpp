// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#pragma once

#include <chrono>
#include <fast_task.hpp>
#include <gtest/gtest.h>
#include <sstream>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>

namespace fast_task::test_sync {
    inline std::string format_runtime_diagnostics() {
        const auto rt = fast_task::scheduler::get_runtime_stats();
        std::ostringstream oss;
        oss << "runtime{active_pools=" << rt.active_pools
            << ", active_workers=" << rt.total_active_workers
            << ", dormant_workers=" << rt.total_dormant_workers
            << ", live_threads=" << rt.total_live_threads
            << ", executing_tasks=" << rt.executing_tasks
            << ", in_run_tasks=" << rt.in_run_tasks
            << ", timers_pending=" << rt.timers_pending
            << ", shutting_down=" << (rt.shutting_down ? "true" : "false")
            << ", pools=[";
        for (size_t i = 0; i < rt.pools.size(); ++i) {
            const auto& p = rt.pools[i];
            if (i != 0)
                oss << ", ";
            oss << "{name=\"" << p.name << "\""
                << ", ord=" << p.ordinal
                << (p.is_global ? ", global" : "")
                << ", target=" << p.target_workers
                << ", active=" << p.active_workers
                << ", dormant=" << p.dormant_workers
                << ", queued=" << p.queued_tasks_approx
                << ", exec=" << p.executing_tasks
                << ", in_run=" << p.in_run_tasks
                << ", completed=" << p.completed_tasks
                << (p.paused ? ", paused" : "")
                << (p.shutting_down ? ", stopping" : "")
                << "}";
        }
        oss << "]}";
        return oss.str();
    }

    struct no_dump_t {
        void operator()() const noexcept {}
    };

    template <class Pred, class DumpFn = no_dump_t>
    inline ::testing::AssertionResult wait_until_with_diagnostics(
        Pred&& pred,
        fast_task::time_point deadline,
        const char* desc = "condition",
        DumpFn&& dump_fn = no_dump_t{}
    ) {
        if (pred())
            return ::testing::AssertionSuccess();
        for (int spin = 0; spin < 32 && fast_task::clock::now() < deadline; ++spin) {
            std::this_thread::yield();
            if (pred())
                return ::testing::AssertionSuccess();
        }
        auto backoff = std::chrono::microseconds(50);
        while (fast_task::clock::now() < deadline) {
            const auto now = fast_task::clock::now();
            const auto rem = deadline - now;
            const auto rem_us = std::chrono::duration_cast<std::chrono::microseconds>(rem);
            const auto step = rem_us < backoff ? rem_us : backoff;
            if (step.count() > 0)
                std::this_thread::sleep_for(step);
            if (pred())
                return ::testing::AssertionSuccess();
            if (backoff < std::chrono::microseconds(1000)) {
                const auto doubled = backoff * 2;
                backoff = doubled < std::chrono::microseconds(1000) ? doubled : std::chrono::microseconds(1000);
            }
        }
        if (pred())
            return ::testing::AssertionSuccess();

        auto failure = ::testing::AssertionFailure()
                       << "Timed out waiting for " << (desc ? desc : "condition")
                       << "; " << format_runtime_diagnostics();
        if constexpr (!std::is_same_v<std::decay_t<DumpFn>, no_dump_t>) {
            if constexpr (std::is_void_v<std::invoke_result_t<DumpFn&>>) {
                dump_fn();
            } else {
                failure << "; extra=" << dump_fn();
            }
        }
        return failure;
    }

    template <class Pred, class DumpFn = no_dump_t>
    inline ::testing::AssertionResult wait_until_with_diagnostics(
        Pred&& pred,
        std::chrono::milliseconds limit = std::chrono::seconds(5),
        const char* desc = "condition",
        DumpFn&& dump_fn = no_dump_t{}
    ) {
        return wait_until_with_diagnostics(
            std::forward<Pred>(pred),
            fast_task::deadline_after(limit),
            desc,
            std::forward<DumpFn>(dump_fn)
        );
    }

    template <class Pred>
    inline ::testing::AssertionResult eventually(
        Pred&& pred,
        std::chrono::milliseconds limit = std::chrono::seconds(5),
        const char* desc = "eventually predicate"
    ) {
        return wait_until_with_diagnostics(std::forward<Pred>(pred), limit, desc);
    }

    inline ::testing::AssertionResult bounded_join(
        std::thread& t,
        fast_task::manual_reset_event& finished,
        std::chrono::milliseconds timeout = std::chrono::seconds(5),
        const char* desc = "thread exit"
    ) {
        if (!t.joinable())
            return ::testing::AssertionSuccess();
        if (!finished.wait_for(timeout)) {
            t.detach();
            return ::testing::AssertionFailure()
                   << "Timed out waiting to join thread (" << (desc ? desc : "thread")
                   << "); " << format_runtime_diagnostics();
        }
        t.join();
        return ::testing::AssertionSuccess();
    }

    inline void bounded_join(std::thread& t) {
        if (t.joinable())
            t.join();
    }
} // namespace fast_task::test_sync
