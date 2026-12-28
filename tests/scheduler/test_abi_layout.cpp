// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <gtest/gtest.h>
#include <fast_task.hpp>
#include <fast_task/c_api.h>
#include <fast_task/internal/task_object.hpp>
#include <chrono>
#include <stdexcept>
#include <thread>
#include <type_traits>

namespace {
    // Public ABI layout invariants (Appendix A §6, G-15)
    static_assert(sizeof(fast_task::scheduler::worker_context) == 1024, "worker_context layout changed");
    static_assert(alignof(fast_task::scheduler::worker_context) == 64, "worker_context alignment changed");
    static_assert(sizeof(fast_task::scheduler::worker_pool) == 12288 + 64, "worker_pool layout changed");
    static_assert(alignof(fast_task::scheduler::worker_pool) == 64, "worker_pool alignment changed");
    static_assert(sizeof(fast_task::task_object) == 128, "task_object layout changed");
    static_assert(alignof(fast_task::task_object) == 64, "task_object alignment changed");
    static_assert(sizeof(fast_task::enter_state) == 128, "enter_state layout changed");
    static_assert(alignof(fast_task::enter_state) == alignof(std::max_align_t), "enter_state alignment changed");
    static_assert(offsetof(fast_task::enter_state, data) == 0, "enter_state::data offset changed");
    static_assert(offsetof(fast_task::enter_state, destruct) == 120, "enter_state::destruct offset changed");
    static_assert(sizeof(fast_task::file::opaque_file_state) == 256 + alignof(std::max_align_t), "opaque_file_state layout changed");
    static_assert(alignof(fast_task::file::opaque_file_state) == alignof(std::max_align_t), "opaque_file_state alignment changed");
    static_assert(offsetof(fast_task::file::opaque_file_state, data) == 0, "opaque_file_state::data offset changed");
    static_assert(offsetof(fast_task::file::opaque_file_state, destruct) == 256, "opaque_file_state::destruct offset changed");
    static_assert(sizeof(fast_task::net::opaque_network_state) == 384 + alignof(std::max_align_t), "opaque_network_state layout changed");
    static_assert(alignof(fast_task::net::opaque_network_state) == alignof(std::max_align_t), "opaque_network_state alignment changed");
    static_assert(offsetof(fast_task::net::opaque_network_state, data) == 0, "opaque_network_state::data offset changed");
    static_assert(offsetof(fast_task::net::opaque_network_state, destruct) == 384, "opaque_network_state::destruct offset changed");
    static_assert(sizeof(fast_task::net::address) == 128, "net::address layout changed");
    static_assert(alignof(fast_task::net::address) == 1, "net::address alignment changed");
    static_assert(sizeof(fast_task::task_vtable) == 6 * sizeof(void*), "task_vtable layout changed");
    static_assert(offsetof(fast_task::task_vtable, on_await) == 0 * sizeof(void*), "task_vtable::on_await offset changed");
    static_assert(offsetof(fast_task::task_vtable, on_cancel) == 1 * sizeof(void*), "task_vtable::on_cancel offset changed");
    static_assert(offsetof(fast_task::task_vtable, on_start) == 2 * sizeof(void*), "task_vtable::on_start offset changed");
    static_assert(offsetof(fast_task::task_vtable, on_exception) == 3 * sizeof(void*), "task_vtable::on_exception offset changed");
    static_assert(offsetof(fast_task::task_vtable, on_destruct) == 4 * sizeof(void*), "task_vtable::on_destruct offset changed");
    static_assert(offsetof(fast_task::task_vtable, heap_allocated) == 5 * sizeof(void*), "task_vtable::heap_allocated offset changed");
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

TEST(AbiLayoutTest, TaskInplaceVtableAndSboLifecycle) {
    struct small_state {
        std::atomic<int>* started;
        std::atomic<int>* awaited;
        std::atomic<int>* cancelled;
        std::atomic<int>* destructed;
        int tag;
    };
    static_assert(sizeof(small_state) <= fast_task::task::sbo_size);

    static const fast_task::task_vtable vtable{
        .on_await = [](void* raw) noexcept {
            static_cast<small_state*>(raw)->awaited->fetch_add(1, std::memory_order_relaxed);
        },
        .on_cancel = [](void* raw) noexcept {
            static_cast<small_state*>(raw)->cancelled->fetch_add(1, std::memory_order_relaxed);
        },
        .on_start = [](void* raw) {
            auto* s = static_cast<small_state*>(raw);
            s->started->fetch_add(s->tag, std::memory_order_relaxed);
        },
        .on_exception = nullptr,
        .on_destruct = [](void* raw) noexcept {
            auto* s = static_cast<small_state*>(raw);
            s->destructed->fetch_add(1, std::memory_order_relaxed);
            s->~small_state();
        },
        .heap_allocated = false
    };

    std::atomic<int> started{0};
    std::atomic<int> awaited{0};
    std::atomic<int> cancelled{0};
    std::atomic<int> destructed{0};

    // await_task()/await_notify_cancel() wakes before the worker drops its final execution ref.
    auto wait_destructed = [&](int expected) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (destructed.load(std::memory_order_acquire) < expected && std::chrono::steady_clock::now() < deadline)
            std::this_thread::yield();
        EXPECT_EQ(destructed.load(std::memory_order_acquire), expected);
    };

    {
        auto [t, st] = fast_task::task::create_inplace<small_state>(&vtable, false, false, &started, &awaited, &cancelled, &destructed, 5);
        ASSERT_NE(st, nullptr);
        fast_task::scheduler::start(t);
        t.await_task();
    }
    EXPECT_EQ(started.load(), 5);
    EXPECT_GE(awaited.load(), 1);
    EXPECT_EQ(cancelled.load(), 0);
    wait_destructed(1);

    // Cancel unstarted queued inplace task triggers on_cancel and on_destruct without running on_start
    {
        fast_task::scheduler::worker_pool_options po;
        po.initial_workers = 1;
        po.min_workers = 1;
        po.max_workers = 1;
        po.start_with_worker_per_core = false;
        auto pool = fast_task::scheduler::worker_pool::create(po);
        pool.pause();
        auto [t, st] = fast_task::task::create_inplace<small_state>(&vtable, false, false, &started, &awaited, &cancelled, &destructed, 9);
        ASSERT_NE(st, nullptr);
        pool.post(t);
        t.await_notify_cancel();
        pool.resume();
    }
    EXPECT_EQ(started.load(), 5);
    EXPECT_EQ(cancelled.load(), 1);
    wait_destructed(2);
    fast_task::scheduler::shut_down();

    // Designated initializer compatibility check for worker_pool_options (M-13)
    fast_task::scheduler::worker_pool_options grouped{
        .min_workers = 1,
        .max_workers = 2,
        .initial_workers = 1,
        .start_with_worker_per_core = false,
        .queue = fast_task::scheduler::queue_policy::work_stealing_lifo,
        .idle = fast_task::scheduler::idle_policy::wait,
        .enable_counters = true,
    };
    EXPECT_EQ(grouped.min_workers, 1u);
    EXPECT_EQ(grouped.max_workers, 2u);
    EXPECT_EQ(grouped.initial_workers, 1u);
    EXPECT_FALSE(grouped.start_with_worker_per_core);
    EXPECT_EQ(grouped.queue, fast_task::scheduler::queue_policy::work_stealing_lifo);
    EXPECT_EQ(grouped.idle, fast_task::scheduler::idle_policy::wait);
    EXPECT_TRUE(grouped.enable_counters);
}

TEST(AbiLayoutTest, CApiVtableForwardsOnExceptionAndDestruct) {
    struct c_ex_state {
        std::atomic<int>* caught;
        std::atomic<int>* destructed;
        std::string* msg_out;
    };
    static_assert(sizeof(c_ex_state) <= FT_TASK_SBO_SIZE);

    ft_task_vtable_t vt{};
    vt.on_start = [](void*) {
        throw std::runtime_error("c_vtable_boom");
    };
    vt.on_exception = [](void* raw, const char* what) {
        auto* s = static_cast<c_ex_state*>(raw);
        if (s->msg_out && what)
            *s->msg_out = what;
        s->caught->fetch_add(1, std::memory_order_acq_rel);
    };
    vt.on_destruct = [](void* raw) {
        static_cast<c_ex_state*>(raw)->destructed->fetch_add(1, std::memory_order_acq_rel);
    };

    std::atomic<int> caught1{0};
    std::atomic<int> destructed1{0};
    std::string msg1;
    c_ex_state st1{&caught1, &destructed1, &msg1};
    {
        ft_task_t* t = ft_task_create_with_vtable(&vt, &st1, false, false);
        ASSERT_NE(t, nullptr);
        ASSERT_EQ(ft_scheduler_start(t), FT_STATUS_OK);
        ASSERT_EQ(ft_task_await(t), FT_STATUS_OK);
        ft_task_release(t);
    }

    std::atomic<int> caught2{0};
    std::atomic<int> destructed2{0};
    std::string msg2;
    {
        c_ex_state init{&caught2, &destructed2, &msg2};
        void* out_ptr = nullptr;
        ft_task_t* t = ft_task_create_inplace(&vt, &init, sizeof(init), false, false, &out_ptr);
        ASSERT_NE(t, nullptr);
        ASSERT_NE(out_ptr, nullptr);
        ASSERT_EQ(ft_scheduler_start(t), FT_STATUS_OK);
        ASSERT_EQ(ft_task_await(t), FT_STATUS_OK);
        ft_task_release(t);
    }
    ft_scheduler_shut_down();
    EXPECT_EQ(caught1.load(), 1);
    EXPECT_EQ(destructed1.load(), 1);
    EXPECT_EQ(msg1, "c_vtable_boom");
    EXPECT_EQ(caught2.load(), 1);
    EXPECT_EQ(destructed2.load(), 1);
    EXPECT_EQ(msg2, "c_vtable_boom");
}
