// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_TASK_LOCAL
#define FAST_TASK_INCLUDE_TASK_LOCAL

#include "../exceptions.hpp"
#include "../shared.hpp"
#include "task.hpp"
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <new>
#include <type_traits>
#include <utility>

namespace fast_task {
    namespace detail {
        using task_local_dtor_fn = void (*)(void*);
        using task_local_raw_init_fn = void (*)(void* storage, void* ctx);
        using task_local_raw_alloc_fn = void* (*)(void* ctx);

        struct task_local_scoped_node {
            uint64_t key_id = 0; // 0 = inactive (never pushed or popped)
            void* value = nullptr;
            task_local_scoped_node* prev = nullptr;
            void* owner = nullptr;
        };

        FT_API uint64_t alloc_task_local_id() noexcept;

        FT_API void* task_local_get(const task& t, uint64_t key_id, bool is_inline) noexcept;
        FT_API void* task_local_get_current(uint64_t key_id, bool is_inline) noexcept;
        FT_API bool task_local_set(const task& t, uint64_t key_id, void* val, task_local_dtor_fn dtor, bool is_inline);
        FT_API bool task_local_set_current(uint64_t key_id, void* val, task_local_dtor_fn dtor, bool is_inline);
        FT_API void* task_local_get_or_emplace(const task& t, uint64_t key_id, bool is_inline,
                                               void* init_ctx, task_local_raw_alloc_fn alloc_fn,
                                               task_local_raw_init_fn inline_init_fn,
                                               task_local_dtor_fn dtor, bool* out_has_task);
        FT_API void* task_local_get_or_emplace_current(uint64_t key_id, bool is_inline,
                                                       void* init_ctx, task_local_raw_alloc_fn alloc_fn,
                                                       task_local_raw_init_fn inline_init_fn,
                                                       task_local_dtor_fn dtor, bool* out_has_task);
        FT_API bool task_local_erase(const task& t, uint64_t key_id) noexcept;
        FT_API bool task_local_erase_current(uint64_t key_id) noexcept;

        FT_API bool task_local_push_scoped_current(task_local_scoped_node* node) noexcept;
        FT_API void task_local_pop_scoped_current(task_local_scoped_node* node) noexcept;
    } // namespace detail

    // Conflict-free, typed task-local key backed by process-wide monotonic 64-bit IDs.
    // Single source of truth: share the declared task_local_key<T> instance directly.
    // Ownership contract: task-local storage is owned strictly by the task itself (or
    // accessed via the `task&` overloads strictly before `task::start()`). Cross-worker
    // migration is made coherent by the scheduler's queue/transfer release-acquire edges,
    // so no internal locking or atomics are required inside the table.
    // - Values <= sizeof(void*) that are trivially copyable are stored inline with zero
    //   secondary allocation. Larger or non-trivial types are heap-allocated and destroyed
    //   automatically when the task finishes/is freed.
    template <class T>
    class task_local_key {
        static_assert(!std::is_reference_v<T> && !std::is_void_v<T> && !std::is_array_v<T>,
                      "task_local_key<T> requires a non-reference, non-void, non-array type");

        uint64_t id_;

        static constexpr bool store_inline =
            (sizeof(T) <= sizeof(void*)) &&
            (alignof(T) <= alignof(void*)) &&
            std::is_trivially_copyable_v<T>;

        static void destroy_heap(void* p) noexcept {
            delete static_cast<T*>(p);
        }

    public:
        task_local_key() noexcept
            : id_(detail::alloc_task_local_id()) {}

        task_local_key(const task_local_key&) = delete;
        task_local_key& operator=(const task_local_key&) = delete;

        uint64_t id() const noexcept {
            return id_;
        }

        // Lookup on the currently running task (checks active scoped bindings first).
        T* get() const noexcept {
            return static_cast<T*>(detail::task_local_get_current(id_, store_inline));
        }

        // Lookup on a specific task (only safe before start() or while owning the task).
        T* get(const task& t) const noexcept {
            return static_cast<T*>(detail::task_local_get(t, id_, store_inline));
        }

        // Set persistent value on the currently running task.
        // Pointers returned by get() remain valid across unrelated set()/erase() calls
        // on inline slab slots (no swap-with-last compaction).
        void set(T value) const {
            if constexpr (store_inline) {
                void* raw = nullptr;
                std::memcpy(&raw, &value, sizeof(T));
                (void)detail::task_local_set_current(id_, raw, nullptr, true);
            } else {
                T* ptr = new T(std::move(value));
                try {
                    if (!detail::task_local_set_current(id_, ptr, &destroy_heap, false))
                        delete ptr;
                } catch (...) {
                    delete ptr;
                    throw;
                }
            }
        }

        // Set persistent value on a specific task (only safe before task::start()).
        void set(const task& t, T value) const {
            if constexpr (store_inline) {
                void* raw = nullptr;
                std::memcpy(&raw, &value, sizeof(T));
                (void)detail::task_local_set(t, id_, raw, nullptr, true);
            } else {
                T* ptr = new T(std::move(value));
                try {
                    if (!detail::task_local_set(t, id_, ptr, &destroy_heap, false))
                        delete ptr;
                } catch (...) {
                    delete ptr;
                    throw;
                }
            }
        }

        bool erase() const noexcept {
            return detail::task_local_erase_current(id_);
        }

        bool erase(const task& t) const noexcept {
            return detail::task_local_erase(t, id_);
        }
    };

    // Zero-allocation RAII scoped binding storing T inline (lifetime-safe, supports rvalues).
    // Lives on the caller's stack or coroutine frame; restores the previous binding on
    // destruction (even if destroyed out of LIFO order) and is immune to dlclose.
    template <class T>
    class scoped_task_local {
        static_assert(!std::is_reference_v<T> && !std::is_void_v<T> && !std::is_array_v<T>,
                      "scoped_task_local<T> requires a non-reference, non-void, non-array type");

        detail::task_local_scoped_node node_{};
        T value_;

        void push(uint64_t id) noexcept {
            node_.key_id = id;
            node_.value = const_cast<void*>(static_cast<const void*>(std::addressof(value_)));
            if (!detail::task_local_push_scoped_current(&node_))
                node_.key_id = 0;
        }

    public:
        scoped_task_local(const task_local_key<T>& key, const T& value)
            noexcept(std::is_nothrow_copy_constructible_v<T>)
            : value_(value) {
            push(key.id());
        }

        scoped_task_local(const task_local_key<T>& key, T&& value)
            noexcept(std::is_nothrow_move_constructible_v<T>)
            : value_(std::move(value)) {
            push(key.id());
        }

        template <class... Args>
        explicit scoped_task_local(const task_local_key<T>& key, std::in_place_t, Args&&... args)
            noexcept(std::is_nothrow_constructible_v<T, Args...>)
            : value_(std::forward<Args>(args)...) {
            push(key.id());
        }

        scoped_task_local(const scoped_task_local&) = delete;
        scoped_task_local& operator=(const scoped_task_local&) = delete;
        scoped_task_local(scoped_task_local&&) = delete;
        scoped_task_local& operator=(scoped_task_local&&) = delete;

        ~scoped_task_local() noexcept {
            if (node_.key_id != 0)
                detail::task_local_pop_scoped_current(&node_);
        }
    };

    // Zero-allocation non-owning RAII scoped binding for non-movable or caller-owned objects.
    // The referenced object must outlive this guard.
    template <class T>
    class scoped_task_local_ref {
        static_assert(!std::is_reference_v<T> && !std::is_void_v<T> && !std::is_array_v<T>,
                      "scoped_task_local_ref<T> requires a non-reference, non-void, non-array type");

        detail::task_local_scoped_node node_{};

    public:
        scoped_task_local_ref(const task_local_key<T>& key, T& value) noexcept {
            node_.key_id = key.id();
            node_.value = const_cast<void*>(static_cast<const void*>(std::addressof(value)));
            if (!detail::task_local_push_scoped_current(&node_))
                node_.key_id = 0;
        }

        scoped_task_local_ref(const scoped_task_local_ref&) = delete;
        scoped_task_local_ref& operator=(const scoped_task_local_ref&) = delete;
        scoped_task_local_ref(scoped_task_local_ref&&) = delete;
        scoped_task_local_ref& operator=(scoped_task_local_ref&&) = delete;

        ~scoped_task_local_ref() noexcept {
            if (node_.key_id != 0)
                detail::task_local_pop_scoped_current(&node_);
        }
    };

    // Owning lazily-initialized task-local variable wrapping a task_local_key<T>.
    // - Uses in-place placement-new (void(*)(T* storage)) for zero copy/move and
    //   supports non-movable types while remaining trivially destructible as a static.
    // - Calling get()/operator->()/operator*() outside a task throws invalid_context;
    //   try_get() is noexcept and never allocates.
    // - Pointer stability: non-inline (heap) T* values stay stable across unrelated
    //   inserts/erases; inline T (<= sizeof(void*), trivially copyable) is stable in
    //   slots 0..5, but overflow slots (> 6 keys) may move on rehash/backward-shift.
    template <class T>
    class task_local {
        static_assert(!std::is_reference_v<T> && !std::is_void_v<T> && !std::is_array_v<T>,
                      "task_local<T> requires a non-reference, non-void, non-array type");

    public:
        using init_fn = void (*)(T* storage, void* ctx);

    private:
        static constexpr bool store_inline =
            (sizeof(T) <= sizeof(void*)) &&
            (alignof(T) <= alignof(void*)) &&
            std::is_trivially_copyable_v<T>;

        task_local_key<T> key_;
        init_fn factory_ = nullptr;
        void* factory_ctx_ = nullptr;

        static void invoke_stateless(T* storage, void* ctx) {
            reinterpret_cast<void (*)(T*)>(ctx)(storage);
        }

        static void destroy_heap(void* p) noexcept {
            delete static_cast<T*>(p);
        }

        static void* alloc_default(void*) {
            if constexpr (std::is_default_constructible_v<T>) {
                return new T();
            } else {
                throw invalid_context();
            }
        }

        static void inline_init_default(void* storage, void*) {
            if constexpr (std::is_default_constructible_v<T>) {
                ::new (storage) T();
            } else {
                throw invalid_context();
            }
        }

        struct factory_pack {
            init_fn fn;
            void* ctx;
        };

        static void* alloc_with_factory(void* raw_pack) {
            auto* pack = static_cast<factory_pack*>(raw_pack);
            constexpr size_t align = alignof(T);
            void* mem = (align > __STDCPP_DEFAULT_NEW_ALIGNMENT__)
                            ? ::operator new(sizeof(T), std::align_val_t{align})
                            : ::operator new(sizeof(T));
            try {
                pack->fn(static_cast<T*>(mem), pack->ctx);
            } catch (...) {
                if constexpr (align > __STDCPP_DEFAULT_NEW_ALIGNMENT__)
                    ::operator delete(mem, std::align_val_t{align});
                else
                    ::operator delete(mem);
                throw;
            }
            return mem;
        }

        static void inline_init_with_factory(void* storage, void* raw_pack) {
            auto* pack = static_cast<factory_pack*>(raw_pack);
            pack->fn(static_cast<T*>(storage), pack->ctx);
        }

        template <class InitFn>
        static void* alloc_with_callable(void* raw_fn) {
            auto* fn = static_cast<InitFn*>(raw_fn);
            constexpr size_t align = alignof(T);
            void* mem = (align > __STDCPP_DEFAULT_NEW_ALIGNMENT__)
                            ? ::operator new(sizeof(T), std::align_val_t{align})
                            : ::operator new(sizeof(T));
            try {
                (*fn)(static_cast<T*>(mem));
            } catch (...) {
                if constexpr (align > __STDCPP_DEFAULT_NEW_ALIGNMENT__)
                    ::operator delete(mem, std::align_val_t{align});
                else
                    ::operator delete(mem);
                throw;
            }
            return mem;
        }

        template <class InitFn>
        static void inline_init_with_callable(void* storage, void* raw_fn) {
            auto* fn = static_cast<InitFn*>(raw_fn);
            (*fn)(static_cast<T*>(storage));
        }

        T& get_current_impl(void* init_ctx,
                            detail::task_local_raw_alloc_fn alloc_fn,
                            detail::task_local_raw_init_fn inline_init_fn) const {
            bool has_task = false;
            void* p = detail::task_local_get_or_emplace_current(
                key_.id(), store_inline, init_ctx,
                store_inline ? nullptr : alloc_fn,
                store_inline ? inline_init_fn : nullptr,
                store_inline ? nullptr : &destroy_heap,
                &has_task);
            if (!has_task || !p)
                throw invalid_context();
            return *static_cast<T*>(p);
        }

        T& get_task_impl(const task& t,
                         void* init_ctx,
                         detail::task_local_raw_alloc_fn alloc_fn,
                         detail::task_local_raw_init_fn inline_init_fn) const {
            bool has_task = false;
            void* p = detail::task_local_get_or_emplace(
                t, key_.id(), store_inline, init_ctx,
                store_inline ? nullptr : alloc_fn,
                store_inline ? inline_init_fn : nullptr,
                store_inline ? nullptr : &destroy_heap,
                &has_task);
            if (!has_task || !p)
                throw invalid_context();
            return *static_cast<T*>(p);
        }

    public:
        task_local() noexcept = default;

        explicit task_local(void (*factory)(T* storage)) noexcept
            : factory_(factory ? &invoke_stateless : nullptr),
              factory_ctx_(reinterpret_cast<void*>(factory)) {}

        task_local(init_fn factory, void* ctx) noexcept
            : factory_(factory), factory_ctx_(ctx) {}

        task_local(const task_local&) = delete;
        task_local& operator=(const task_local&) = delete;

        T& get() const {
            if (factory_) {
                factory_pack pack{factory_, factory_ctx_};
                return get_current_impl(&pack, &alloc_with_factory, &inline_init_with_factory);
            }
            return get_current_impl(nullptr, &alloc_default, &inline_init_default);
        }

        T& get(const task& t) const {
            if (factory_) {
                factory_pack pack{factory_, factory_ctx_};
                return get_task_impl(t, &pack, &alloc_with_factory, &inline_init_with_factory);
            }
            return get_task_impl(t, nullptr, &alloc_default, &inline_init_default);
        }

        template <class InitFn>
        T& get_or_init(InitFn&& init) const {
            using decayed_t = std::remove_reference_t<InitFn>;
            decayed_t* fn_ptr = std::addressof(init);
            return get_current_impl(fn_ptr, &alloc_with_callable<decayed_t>, &inline_init_with_callable<decayed_t>);
        }

        template <class InitFn>
        T& get_or_init(const task& t, InitFn&& init) const {
            using decayed_t = std::remove_reference_t<InitFn>;
            decayed_t* fn_ptr = std::addressof(init);
            return get_task_impl(t, fn_ptr, &alloc_with_callable<decayed_t>, &inline_init_with_callable<decayed_t>);
        }

        T* operator->() const { return std::addressof(get()); }
        T& operator*() const { return get(); }

        T* try_get() const noexcept { return key_.get(); }
        T* try_get(const task& t) const noexcept { return key_.get(t); }

        void set(T value) const { key_.set(std::move(value)); }
        void set(const task& t, T value) const { key_.set(t, std::move(value)); }

        bool has_value() const noexcept { return key_.get() != nullptr; }
        bool has_value(const task& t) const noexcept { return key_.get(t) != nullptr; }

        bool erase() const noexcept { return key_.erase(); }
        bool erase(const task& t) const noexcept { return key_.erase(t); }

        const task_local_key<T>& key() const noexcept { return key_; }
        operator const task_local_key<T>&() const noexcept { return key_; }
    };
} // namespace fast_task

#endif /* FAST_TASK_INCLUDE_TASK_LOCAL */
