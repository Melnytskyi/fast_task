// Copyright Danyil Melnytskyi 2025-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <helpers.hpp>
#include <atomic>

class TaskTimeoutTest : public SchedulerFixture {};

TEST_F(TaskTimeoutTest, CancellationSourceChildTreeAndTimeout) {
    fast_task::cancellation_source root;
    auto child = root.create_child();
    auto timed = fast_task::cancellation_source::with_timeout(std::chrono::milliseconds(40));

    std::atomic<bool> child_canceled{false};
    std::atomic<bool> timed_canceled{false};
    auto tok_child = child.token();
    auto tok_timed = timed.token();

    auto t1 = fast_task::task::run([&] {
        tok_child.wait();
        child_canceled.store(true, std::memory_order_release);
    });
    auto t2 = fast_task::task::run([&] {
        tok_timed.wait();
        timed_canceled.store(true, std::memory_order_release);
    });

    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    EXPECT_FALSE(tok_child.is_canceled());
    root.cancel();
    EXPECT_TRUE(tok_child.is_canceled());
    t1.await_task();
    t2.await_task();
    EXPECT_TRUE(child_canceled.load());
    EXPECT_TRUE(timed_canceled.load());
}

TEST_F(TaskTimeoutTest, TaskLocalKeyScopedInlineRefAndOutOfOrderPop) {
    static fast_task::task_local_key<int> k_int;
    static fast_task::task_local_key<int> k_other;
    static fast_task::task_local_key<std::string> k_str;

    std::atomic<bool> ok{false};
    auto t = fast_task::task::run([&] {
        EXPECT_EQ(k_int.get(), nullptr);
        k_int.set(42);
        k_other.set(77);
        k_str.set("hello");
        int* stable_other_ptr = k_other.get();
        ASSERT_NE(stable_other_ptr, nullptr);
        EXPECT_EQ(*k_int.get(), 42);
        EXPECT_EQ(*k_str.get(), "hello");
        {
            // Inline value binding accepts rvalues safely.
            fast_task::scoped_task_local<int> g(k_int, 99);
            EXPECT_EQ(*k_int.get(), 99);
            fast_task::this_task::yield();
            EXPECT_EQ(*k_int.get(), 99);
            // Non-owning reference binding for caller-owned objects.
            int ext = 123;
            fast_task::scoped_task_local_ref<int> gr(k_int, ext);
            EXPECT_EQ(*k_int.get(), 123);
            ext = 456;
            EXPECT_EQ(*k_int.get(), 456);
        }
        EXPECT_EQ(*k_int.get(), 42);
        // Erasing k_int must NOT invalidate unrelated inline k_other pointer (no swap-with-last).
        EXPECT_TRUE(k_int.erase());
        EXPECT_EQ(k_int.get(), nullptr);
        EXPECT_EQ(*stable_other_ptr, 77);
        EXPECT_EQ(*k_other.get(), 77);

        // Out-of-order destruction of scoped guards must unlink cleanly.
        {
            auto g1 = std::make_unique<fast_task::scoped_task_local<int>>(k_int, 1);
            auto g2 = std::make_unique<fast_task::scoped_task_local<int>>(k_int, 2);
            EXPECT_EQ(*k_int.get(), 2);
            g1.reset(); // destroyed while g2 is still at head
            EXPECT_EQ(*k_int.get(), 2);
            g2.reset();
            EXPECT_EQ(k_int.get(), nullptr);
        }
        ok.store(true, std::memory_order_release);
    });
    t.await_task();
    EXPECT_TRUE(ok.load());
}

TEST_F(TaskTimeoutTest, TaskLocalKeyOverflowAndDtorOnExit) {
    struct tracked_val {
        int id = 0;
        std::atomic<int>* dtor_count = nullptr;

        tracked_val(int i, std::atomic<int>* dc) noexcept : id(i), dtor_count(dc) {}
        tracked_val(const tracked_val&) = delete;
        tracked_val& operator=(const tracked_val&) = delete;
        tracked_val(tracked_val&& other) noexcept
            : id(other.id), dtor_count(std::exchange(other.dtor_count, nullptr)) {}
        tracked_val& operator=(tracked_val&& other) noexcept {
            if (this != &other) {
                if (dtor_count)
                    dtor_count->fetch_add(1, std::memory_order_relaxed);
                id = other.id;
                dtor_count = std::exchange(other.dtor_count, nullptr);
            }
            return *this;
        }
        ~tracked_val() {
            if (dtor_count)
                dtor_count->fetch_add(1, std::memory_order_relaxed);
        }
    };

    constexpr int kKeys = 12; // Exceeds inline slab capacity (6) -> exercises overflow hash map.
    static fast_task::task_local_key<tracked_val> keys[kKeys];
    std::atomic<int> dtors{0};

    auto t = fast_task::task::run([&] {
        for (int i = 0; i < kKeys; ++i)
            keys[i].set(tracked_val{i + 100, &dtors});
        for (int i = 0; i < kKeys; ++i) {
            auto* p = keys[i].get();
            ASSERT_NE(p, nullptr);
            EXPECT_EQ(p->id, i + 100);
        }
        // Erase one inline key and one overflow key early.
        EXPECT_TRUE(keys[2].erase());
        EXPECT_TRUE(keys[9].erase());
        EXPECT_EQ(keys[2].get(), nullptr);
        EXPECT_EQ(keys[9].get(), nullptr);
        EXPECT_FALSE(keys[2].erase());
        EXPECT_EQ(dtors.load(std::memory_order_relaxed), 2);
        // Remaining 10 entries (both inline and overflow) must be destroyed on task exit.
    });
    t.await_task();
    t = fast_task::task{};
    fast_task::scheduler::clean_up();
    EXPECT_EQ(dtors.load(std::memory_order_acquire), kKeys);
}

TEST_F(TaskTimeoutTest, TaskLocalOwningHelperLazyPlacementNewAndInvalidContext) {
    struct pinned_state {
        int value = 0;
        std::atomic<int>* init_count = nullptr;
        std::atomic<int>* dtor_count = nullptr;

        pinned_state() = default;
        explicit pinned_state(int v, std::atomic<int>* ic = nullptr, std::atomic<int>* dc = nullptr) noexcept
            : value(v), init_count(ic), dtor_count(dc) {
            if (init_count)
                init_count->fetch_add(1, std::memory_order_relaxed);
        }
        pinned_state(const pinned_state&) = delete;
        pinned_state& operator=(const pinned_state&) = delete;
        pinned_state(pinned_state&&) = delete;
        pinned_state& operator=(pinned_state&&) = delete;
        ~pinned_state() {
            if (dtor_count)
                dtor_count->fetch_add(1, std::memory_order_relaxed);
        }
    };

    static fast_task::task_local<pinned_state> tl_default;
    static fast_task::task_local<pinned_state> tl_factory([](pinned_state* mem) {
        new (mem) pinned_state(777);
    });
    static fast_task::task_local<int> tl_inline([](int* mem) {
        new (mem) int(55);
    });

    // Outside a task thread: try_get() returns nullptr, get()/operator->() throw invalid_context.
    EXPECT_EQ(tl_default.try_get(), nullptr);
    EXPECT_FALSE(tl_default.has_value());
    EXPECT_THROW((void)tl_default.get(), fast_task::invalid_context);
    EXPECT_THROW((void)(tl_default->value), fast_task::invalid_context);
    EXPECT_THROW((void)(*tl_inline), fast_task::invalid_context);

    std::atomic<int> inits{0};
    std::atomic<int> dtors{0};
    static fast_task::task_local<pinned_state> tl_custom;

    auto t = fast_task::task::run([&] {
        // Default-constructed lazily on first operator-> access.
        EXPECT_EQ(tl_default.try_get(), nullptr);
        tl_default->value = 42;
        EXPECT_TRUE(tl_default.has_value());
        EXPECT_EQ((*tl_default).value, 42);

        // Placement-new factory constructs non-movable type with zero copy/move.
        EXPECT_EQ(tl_factory->value, 777);

        // Inline trivially-copyable type (<= sizeof(void*)).
        EXPECT_EQ(*tl_inline, 55);
        *tl_inline = 99;
        EXPECT_EQ(*tl_inline.try_get(), 99);

        // scoped_task_local binds via implicit conversion to const task_local_key<T>&
        // and shadows without allocating the persistent slot.
        {
            fast_task::scoped_task_local<int> guard(tl_inline, 123);
            EXPECT_EQ(*tl_inline, 123);
        }
        EXPECT_EQ(*tl_inline, 99);

        // Capturing one-shot get_or_init constructs exactly once.
        auto& ref1 = tl_custom.get_or_init([&](pinned_state* mem) {
            new (mem) pinned_state(321, &inits, &dtors);
        });
        auto& ref2 = tl_custom.get_or_init([&](pinned_state* mem) {
            new (mem) pinned_state(999, &inits, &dtors);
        });
        EXPECT_EQ(&ref1, &ref2);
        EXPECT_EQ(ref1.value, 321);
        EXPECT_EQ(inits.load(std::memory_order_relaxed), 1);

        // Erase & re-initialize cleanly.
        EXPECT_TRUE(tl_custom.erase());
        EXPECT_FALSE(tl_custom.has_value());
        EXPECT_EQ(dtors.load(std::memory_order_relaxed), 1);
        EXPECT_EQ(tl_custom.get_or_init([&](pinned_state* mem) {
            new (mem) pinned_state(654, &inits, &dtors);
        }).value, 654);
        EXPECT_EQ(inits.load(std::memory_order_relaxed), 2);
    });
    t.await_task();
    t = fast_task::task{};
    fast_task::scheduler::clean_up();
    EXPECT_EQ(dtors.load(std::memory_order_acquire), 2);
}

TEST_F(TaskTimeoutTest, MaxDurationSaturatesCleanlyWithoutEarlyTimeout) {
    fast_task::mutex m;
    fast_task::condition_variable cv;
    bool ready = false;
    std::atomic<bool> task_ok{false};

    auto t = fast_task::task::create([&] {
        // Native/cooperative primitives must saturate max durations instead of wrapping negative.
        fast_task::native::mutex nm;
        EXPECT_TRUE(nm.try_lock());
        nm.unlock();

        fast_task::unique_lock<fast_task::mutex> lk(m);
        const auto dmax = fast_task::deadline_after(std::chrono::nanoseconds::max());
        EXPECT_EQ(dmax, fast_task::time_point::max());

        bool waited = cv.wait_for(lk, std::chrono::nanoseconds::max(), [&] { return ready; });
        EXPECT_TRUE(waited);
        task_ok.store(true, std::memory_order_release);
    });

    fast_task::scheduler::start(t);
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    {
        fast_task::unique_lock<fast_task::mutex> lk(m);
        ready = true;
        cv.notify_one();
    }
    t.await_task();
    EXPECT_TRUE(task_ok.load(std::memory_order_acquire));
}

TEST_F(TaskTimeoutTest, AliasedEnterStateThrowsInsteadOfDeadlocking) {
    fast_task::manual_reset_event ev(false);
    fast_task::enter_state st;
    fast_task::task waiter = fast_task::task::create(nullptr);
    EXPECT_THROW(
        ev.enter_wait_until(waiter, st, st, fast_task::deadline_after(std::chrono::milliseconds(50))),
        std::invalid_argument
    );
}

TEST_F(TaskTimeoutTest, SelfDestroyingCancellationCallbackNoUaf) {
    fast_task::cancellation_source src;
    auto tok = src.token();
    std::atomic<bool> fired{false};
    using cb_t = fast_task::cancellation_callback<std::function<void()>>;
    std::unique_ptr<cb_t> cb;
    cb = std::make_unique<cb_t>(tok, [&] {
        fired.store(true, std::memory_order_release);
        cb.reset(); // destroys owning cancellation_callback on the same thread inside request_cancel()
    });
    EXPECT_TRUE(src.cancel());
    EXPECT_TRUE(fired.load(std::memory_order_acquire));
    EXPECT_EQ(cb.get(), nullptr);
}

TEST_F(TaskTimeoutTest, CancellationTokenEnterWaitUntilResetsStaleTimeoutAndNoneReturnsFalse) {
    fast_task::cancellation_source src;
    src.cancel();
    auto canceled_tok = src.token();
    auto none_tok = fast_task::cancellation_token::none();

    std::atomic<bool> ok{false};
    auto coro = [&]() -> fast_task::task_coro<void> {
        // Trigger a timeout first to set task_object::time_end_flag = true.
        fast_task::manual_reset_event never_set(false);
        EXPECT_FALSE(co_await never_set.async_wait_for(std::chrono::milliseconds(5)));
        // Already-canceled token must reset stale time_end and return true.
        EXPECT_TRUE(co_await canceled_tok.async_wait_for(std::chrono::milliseconds(50)));
        // cancellation_token::none() must return false consistently with wait_until().
        EXPECT_FALSE(co_await none_tok.async_wait_for(std::chrono::milliseconds(50)));
        ok.store(true, std::memory_order_release);
    };
    auto c = coro();
    fast_task::scheduler::start(c.get_task());
    c->await_task();
    EXPECT_TRUE(ok.load(std::memory_order_acquire));
}
