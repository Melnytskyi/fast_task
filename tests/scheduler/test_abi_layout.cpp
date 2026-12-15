// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <gtest/gtest.h>
#include <fast_task.hpp>
#include <type_traits>

namespace {
    // Public ABI layout invariants (Appendix A §6)
    static_assert(sizeof(fast_task::scheduler::worker_context) == 1024, "worker_context layout changed");
    static_assert(alignof(fast_task::scheduler::worker_context) == 64, "worker_context alignment changed");
    static_assert(sizeof(fast_task::scheduler::worker_pool) == 12288 + 64, "worker_pool layout changed");
    static_assert(alignof(fast_task::scheduler::worker_pool) == 64, "worker_pool alignment changed");
    static_assert(sizeof(fast_task::task_object) == 128, "task_object layout changed");
    static_assert(alignof(fast_task::task_object) == 64, "task_object alignment changed");
    static_assert(sizeof(fast_task::enter_state) >= 128, "enter_state layout shrank");
    static_assert(sizeof(fast_task::net::opaque_network_state) >= 384 + sizeof(void*), "opaque_network_state layout shrank");
    static_assert(sizeof(fast_task::net::address) == 128, "net::address layout changed");
    static_assert(sizeof(fast_task::task_vtable) == 6 * sizeof(void*), "task_vtable layout changed");
    static_assert(fast_task::task::sbo_size == 64, "task SBO size changed");
    static_assert(!std::is_base_of_v<std::exception, fast_task::task_cancellation>, "task_cancellation must not derive from std::exception");
}

TEST(AbiLayoutTest, VersionAndConfigMacrosMatchRuntime) {
    EXPECT_EQ(fast_task::abi_version(), static_cast<uint32_t>(FAST_TASK_ABI_VERSION));
    EXPECT_GE(FAST_TASK_VERSION_MAJOR, 0);
    EXPECT_GE(FAST_TASK_VERSION_MINOR, 0);
    EXPECT_GE(FAST_TASK_VERSION_PATCH, 0);
    EXPECT_GE(FAST_TASK_ABI_VERSION, 1);
    const std::string expected_version =
        std::to_string(FAST_TASK_VERSION_MAJOR) + "." +
        std::to_string(FAST_TASK_VERSION_MINOR) + "." +
        std::to_string(FAST_TASK_VERSION_PATCH);
    EXPECT_STREQ(FAST_TASK_VERSION_STRING, expected_version.c_str());
    bool caught_as_std_exception = false;
    bool caught_as_cancellation = false;
    try {
        try {
            throw fast_task::task_cancellation();
        } catch (const std::exception&) {
            caught_as_std_exception = true;
        }
    } catch (const fast_task::task_cancellation&) {
        caught_as_cancellation = true;
    }
    EXPECT_FALSE(caught_as_std_exception);
    EXPECT_TRUE(caught_as_cancellation);
}

TEST(AbiLayoutTest, LogCallbackRoutesAndResets) {
    struct log_capture {
        fast_task::log_level lvl = fast_task::log_level::warning;
        std::string comp;
        std::string msg;
        int count = 0;
    } cap;

    auto cb = +[](fast_task::log_level lvl, const char* comp, const char* msg, void* udata) noexcept {
        auto* c = static_cast<log_capture*>(udata);
        c->lvl = lvl;
        c->comp = comp ? comp : "";
        c->msg = msg ? msg : "";
        ++c->count;
    };

    fast_task::set_log_callback(cb, &cap);
    fast_task::set_log_callback(nullptr);
    fast_task::reset_log_callback();
    EXPECT_EQ(cap.count, 0);
}
