// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_TASK_LOCAL
#define FAST_TASK_INCLUDE_TASK_LOCAL

#include "../shared.hpp"
#include "task.hpp"
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <new>
#include <string_view>
#include <type_traits>
#include <utility>

namespace fast_task {
    namespace detail {
        using task_local_dtor_fn = void (*)(void*) noexcept;

        struct task_local_scoped_node {
            uint64_t key_id = 0;
            void* value = nullptr;
            task_local_scoped_node* prev = nullptr;
        };

        FT_API uint64_t alloc_task_local_id() noexcept;
        FT_API uint64_t intern_task_local_id(const char* name, size_t len);

        FT_API void* task_local_get(const task& t, uint64_t key_id, bool is_inline) noexcept;
        FT_API void* task_local_get_current(uint64_t key_id, bool is_inline) noexcept;
        FT_API void task_local_set(const task& t, uint64_t key_id, void* val, task_local_dtor_fn dtor, bool is_inline);
        FT_API void task_local_set_current(uint64_t key_id, void* val, task_local_dtor_fn dtor, bool is_inline);
        FT_API bool task_local_erase(const task& t, uint64_t key_id) noexcept;
        FT_API bool task_local_erase_current(uint64_t key_id) noexcept;

        FT_API bool task_local_push_scoped_current(task_local_scoped_node* node) noexcept;
        FT_API void task_local_pop_scoped_current(task_local_scoped_node* node) noexcept;
    } // namespace detail

    // Conflict-free, typed task-local key backed by process-wide monotonic 64-bit IDs.
    // - Unnamed keys are ideal for exported/TU-static keys (1 atomic fetch_add).
    // - Named keys intern the name process-wide inside the runtime library so plugins
    //   loaded via dlopen/LoadLibrary (even with -fvisibility=hidden) share one identity.
    // - Values <= sizeof(void*) that are trivially copyable are stored inline with zero
    //   secondary allocation. Larger or non-trivial types are heap-allocated and destroyed
    //   automatically when the task finishes/is freed.
    template <class T>
    class task_local_key {
        uint64_t id_;

        static constexpr bool store_inline =
            (sizeof(T) <= sizeof(void*)) &&
            (alignof(T) <= alignof(void*)) &&
            std::is_trivially_copyable_v<T>;

        static void destroy_heap(void* p) noexcept {
            delete static_cast<T*>(p);
        }

        static T* slot_ptr(void** raw_slot) noexcept {
            if (!raw_slot)
                return nullptr;
            if constexpr (store_inline)
                return reinterpret_cast<T*>(raw_slot);
            else
                return static_cast<T*>(*raw_slot);
        }

    public:
        task_local_key() noexcept
            : id_(detail::alloc_task_local_id()) {}

        explicit task_local_key(std::string_view name)
            : id_(detail::intern_task_local_id(name.data(), name.size())) {}

        task_local_key(const task_local_key&) = delete;
        task_local_key& operator=(const task_local_key&) = delete;

        uint64_t id() const noexcept {
            return id_;
        }

        // Lookup on the currently running task (checks active scoped bindings first).
        T* get() const noexcept {
            return static_cast<T*>(detail::task_local_get_current(id_, store_inline));
        }

        // Lookup on a specific task.
        T* get(const task& t) const noexcept {
            return static_cast<T*>(detail::task_local_get(t, id_, store_inline));
        }

        // Set persistent value on the currently running task.
        // Note: For inline scalar/pointer types, pointers returned by previous get()
        // remain valid until the next set()/erase() on the same task.
        void set(T value) const {
            if constexpr (store_inline) {
                void* raw = nullptr;
                std::memcpy(&raw, &value, sizeof(T));
                detail::task_local_set_current(id_, raw, nullptr, true);
            } else {
                T* ptr = new T(std::move(value));
                try {
                    detail::task_local_set_current(id_, ptr, &destroy_heap, false);
                } catch (...) {
                    delete ptr;
                    throw;
                }
            }
        }

        // Set persistent value on a specific task (e.g., before task::start()).
        void set(const task& t, T value) const {
            if constexpr (store_inline) {
                void* raw = nullptr;
                std::memcpy(&raw, &value, sizeof(T));
                detail::task_local_set(t, id_, raw, nullptr, true);
            } else {
                T* ptr = new T(std::move(value));
                try {
                    detail::task_local_set(t, id_, ptr, &destroy_heap, false);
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

    // Zero-allocation RAII scoped binding (Java ScopedValue / tokio::task_local! style).
    // Lives on the caller's stack or coroutine frame; automatically restores previous
    // binding on destruction and is immune to dlclose.
    template <class T>
    class scoped_task_local {
        detail::task_local_scoped_node node_;
        bool active_ = false;

    public:
        scoped_task_local(const task_local_key<T>& key, T& value) noexcept {
            node_.key_id = key.id();
            node_.value = std::addressof(value);
            if (detail::task_local_push_scoped_current(&node_))
                active_ = true;
        }

        scoped_task_local(const scoped_task_local&) = delete;
        scoped_task_local& operator=(const scoped_task_local&) = delete;
        scoped_task_local(scoped_task_local&&) = delete;
        scoped_task_local& operator=(scoped_task_local&&) = delete;

        ~scoped_task_local() noexcept {
            if (active_)
                detail::task_local_pop_scoped_current(&node_);
        }
    };
} // namespace fast_task

#endif /* FAST_TASK_INCLUDE_TASK_LOCAL */
