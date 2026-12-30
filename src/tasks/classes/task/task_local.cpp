// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <new>
#include <string>
#include <unordered_map>

#include <fast_task/task/task_local.hpp>
#include <tasks/core/execution/executors_local.hpp>
#include <tasks/core/execution/task_access.hpp>
#include <tasks/core/runtime/allocators.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/core/task_object.hpp>

namespace fast_task {
    namespace {
        inline constexpr uintptr_t tls_table_tag = 1u;
        inline constexpr uint32_t tls_inline_cap = 6;

        struct tls_overflow_entry {
            uint64_t key_id = 0; // 0 = empty, UINT64_MAX = tombstone
            void* val = nullptr;
            detail::task_local_dtor_fn dtor = nullptr;
        };

        struct tls_overflow_map {
            tls_overflow_entry* entries = nullptr;
            uint32_t cap = 0;
            uint32_t count = 0;
            uint32_t tombstones = 0;

            static uint64_t hash_key(uint64_t k) noexcept {
                k ^= k >> 33;
                k *= 0xff51afd7ed558ccdULL;
                k ^= k >> 33;
                k *= 0xc4ceb9fe1a85ec53ULL;
                k ^= k >> 33;
                return k;
            }

            void rehash(uint32_t new_cap) {
                auto* fresh = static_cast<tls_overflow_entry*>(std::calloc(new_cap, sizeof(tls_overflow_entry)));
                if (!fresh)
                    throw std::bad_alloc();
                const uint32_t mask = new_cap - 1u;
                for (uint32_t i = 0; i < cap; ++i) {
                    const uint64_t k = entries[i].key_id;
                    if (k != 0 && k != UINT64_MAX) {
                        uint32_t idx = static_cast<uint32_t>(hash_key(k)) & mask;
                        while (fresh[idx].key_id != 0)
                            idx = (idx + 1u) & mask;
                        fresh[idx] = entries[i];
                    }
                }
                std::free(entries);
                entries = fresh;
                cap = new_cap;
                tombstones = 0;
            }

            tls_overflow_entry* find(uint64_t key_id) noexcept {
                if (!entries || cap == 0)
                    return nullptr;
                const uint32_t mask = cap - 1u;
                uint32_t idx = static_cast<uint32_t>(hash_key(key_id)) & mask;
                for (;;) {
                    const uint64_t k = entries[idx].key_id;
                    if (k == key_id)
                        return &entries[idx];
                    if (k == 0)
                        return nullptr;
                    idx = (idx + 1u) & mask;
                }
            }

            tls_overflow_entry& insert_or_get(uint64_t key_id) {
                if (!entries)
                    rehash(16);
                else if ((count + tombstones + 1u) * 4u >= cap * 3u)
                    rehash(count * 2u >= cap ? cap * 2u : cap);
                const uint32_t mask = cap - 1u;
                uint32_t idx = static_cast<uint32_t>(hash_key(key_id)) & mask;
                tls_overflow_entry* first_tomb = nullptr;
                for (;;) {
                    const uint64_t k = entries[idx].key_id;
                    if (k == key_id)
                        return entries[idx];
                    if (k == 0) {
                        tls_overflow_entry* dst = first_tomb ? first_tomb : &entries[idx];
                        if (first_tomb)
                            --tombstones;
                        dst->key_id = key_id;
                        dst->val = nullptr;
                        dst->dtor = nullptr;
                        ++count;
                        return *dst;
                    }
                    if (k == UINT64_MAX && !first_tomb)
                        first_tomb = &entries[idx];
                    idx = (idx + 1u) & mask;
                }
            }

            void destroy_all() noexcept {
                if (!entries)
                    return;
                for (uint32_t i = 0; i < cap; ++i) {
                    const uint64_t k = entries[i].key_id;
                    if (k != 0 && k != UINT64_MAX && entries[i].dtor)
                        entries[i].dtor(entries[i].val);
                }
                std::free(entries);
                entries = nullptr;
                cap = 0;
                count = 0;
                tombstones = 0;
            }
        };

        // Design D2: Packed cache-line slab table.
        // CL0 (bytes 0..63): scoped_head + count + cap + keys[6] -> 1 cache line for all lookups!
        // Fits comfortably in medium_256_allocator (254 B payload).
        struct alignas(64) task_local_table {
            detail::task_local_scoped_node* scoped_head = nullptr; //  0..7
            uint32_t count = 0;                                    //  8..11
            uint32_t reserved = 0;                                 // 12..15
            uint64_t keys[tls_inline_cap]{};                       // 16..63 (48 B)
            void* vals[tls_inline_cap]{};                          // 64..111 (48 B)
            detail::task_local_dtor_fn dtors[tls_inline_cap]{};    // 112..159 (48 B)
            tls_overflow_map* overflow = nullptr;                  // 160..167 (8 B)
        };
        static_assert(sizeof(task_local_table) <= medium_256_allocator::block_size - sizeof(uint16_t),
                      "task_local_table must fit in medium_256_allocator");

        inline bool is_table(uintptr_t raw) noexcept {
            return (raw & tls_table_tag) != 0;
        }

        inline task_local_table* as_table(uintptr_t raw) noexcept {
            return reinterpret_cast<task_local_table*>(raw & ~tls_table_tag);
        }

        inline detail::task_local_scoped_node* as_scoped(uintptr_t raw) noexcept {
            return reinterpret_cast<detail::task_local_scoped_node*>(raw);
        }

        inline task_object* current_task_obj() noexcept {
            auto* loc = get_loc();
            if (!loc || !loc->is_task_thread || !loc->curr_task)
                return nullptr;
            return &get_data(loc->curr_task);
        }

        inline void* lookup_in_obj(task_object* obj, uint64_t key_id, bool is_inline) noexcept {
            if (!obj || key_id == 0)
                return nullptr;
            const uintptr_t raw = reinterpret_cast<uintptr_t>(obj->tls_slot.load(std::memory_order_acquire));
            if (raw == 0)
                return nullptr;

            const bool has_tbl = is_table(raw);
            detail::task_local_scoped_node* node = has_tbl ? as_table(raw)->scoped_head : as_scoped(raw);
            while (node) {
                if (node->key_id == key_id)
                    return node->value;
                node = node->prev;
            }
            if (!has_tbl)
                return nullptr;

            task_local_table* tbl = as_table(raw);
            const uint32_t n = tbl->count;
            for (uint32_t i = 0; i < n; ++i) {
                if (tbl->keys[i] == key_id)
                    return is_inline ? static_cast<void*>(&tbl->vals[i]) : tbl->vals[i];
            }
            if (tbl->overflow) {
                if (auto* e = tbl->overflow->find(key_id))
                    return is_inline ? static_cast<void*>(&e->val) : e->val;
            }
            return nullptr;
        }

        inline task_local_table* ensure_table(task_object* obj) {
            const uintptr_t raw = reinterpret_cast<uintptr_t>(obj->tls_slot.load(std::memory_order_acquire));
            if (is_table(raw))
                return as_table(raw);
            task_local_table* tbl = pool_new_medium<task_local_table>();
            tbl->scoped_head = as_scoped(raw);
            obj->tls_slot.store(reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(tbl) | tls_table_tag), std::memory_order_release);
            return tbl;
        }

        inline void set_in_obj(task_object* obj, uint64_t key_id, void* val, detail::task_local_dtor_fn dtor) {
            if (!obj || key_id == 0)
                return;
            task_local_table* tbl = ensure_table(obj);
            const uint32_t n = tbl->count;
            for (uint32_t i = 0; i < n; ++i) {
                if (tbl->keys[i] == key_id) {
                    auto old_dtor = tbl->dtors[i];
                    void* old_val = tbl->vals[i];
                    tbl->vals[i] = val;
                    tbl->dtors[i] = dtor;
                    if (old_dtor)
                        old_dtor(old_val);
                    return;
                }
            }
            if (n < tls_inline_cap) {
                tbl->keys[n] = key_id;
                tbl->vals[n] = val;
                tbl->dtors[n] = dtor;
                tbl->count = n + 1u;
                return;
            }
            if (!tbl->overflow)
                tbl->overflow = new tls_overflow_map();
            auto& entry = tbl->overflow->insert_or_get(key_id);
            auto old_dtor = entry.dtor;
            void* old_val = entry.val;
            entry.val = val;
            entry.dtor = dtor;
            if (old_dtor)
                old_dtor(old_val);
        }

        inline bool erase_in_obj(task_object* obj, uint64_t key_id) noexcept {
            if (!obj || key_id == 0)
                return false;
            const uintptr_t raw = reinterpret_cast<uintptr_t>(obj->tls_slot.load(std::memory_order_acquire));
            if (!is_table(raw))
                return false;
            task_local_table* tbl = as_table(raw);
            const uint32_t n = tbl->count;
            for (uint32_t i = 0; i < n; ++i) {
                if (tbl->keys[i] == key_id) {
                    auto old_dtor = tbl->dtors[i];
                    void* old_val = tbl->vals[i];
                    const uint32_t last = n - 1u;
                    if (i != last) {
                        tbl->keys[i] = tbl->keys[last];
                        tbl->vals[i] = tbl->vals[last];
                        tbl->dtors[i] = tbl->dtors[last];
                    }
                    tbl->keys[last] = 0;
                    tbl->vals[last] = nullptr;
                    tbl->dtors[last] = nullptr;
                    tbl->count = last;
                    if (old_dtor)
                        old_dtor(old_val);
                    return true;
                }
            }
            if (tbl->overflow) {
                if (auto* e = tbl->overflow->find(key_id)) {
                    auto old_dtor = e->dtor;
                    void* old_val = e->val;
                    e->key_id = UINT64_MAX;
                    e->val = nullptr;
                    e->dtor = nullptr;
                    --tbl->overflow->count;
                    ++tbl->overflow->tombstones;
                    if (old_dtor)
                        old_dtor(old_val);
                    return true;
                }
            }
            return false;
        }

        std::atomic<uint64_t> g_next_task_local_id{1};

        struct named_key_registry {
            std::mutex mtx;
            std::unordered_map<std::string, uint64_t> ids;
        };

        named_key_registry& get_named_registry() {
            static named_key_registry* reg = new named_key_registry();
            return *reg;
        }
    } // namespace

    void destroy_task_local_storage(task_object& obj) noexcept {
        const uintptr_t raw = reinterpret_cast<uintptr_t>(obj.tls_slot.exchange(nullptr, std::memory_order_acq_rel));
        if (!is_table(raw))
            return;
        task_local_table* tbl = as_table(raw);
        for (uint32_t i = 0; i < tbl->count; ++i) {
            if (tbl->dtors[i]) {
                auto dtor = tbl->dtors[i];
                void* val = tbl->vals[i];
                tbl->dtors[i] = nullptr;
                tbl->vals[i] = nullptr;
                dtor(val);
            }
        }
        if (tbl->overflow) {
            tbl->overflow->destroy_all();
            delete tbl->overflow;
            tbl->overflow = nullptr;
        }
        pool_delete_medium(tbl);
    }

    namespace detail {
        uint64_t alloc_task_local_id() noexcept {
            return g_next_task_local_id.fetch_add(1, std::memory_order_relaxed);
        }

        uint64_t intern_task_local_id(const char* name, size_t len) {
            if (!name || len == 0)
                return alloc_task_local_id();
            auto& reg = get_named_registry();
            std::lock_guard<std::mutex> lk(reg.mtx);
            std::string key(name, len);
            auto it = reg.ids.find(key);
            if (it != reg.ids.end())
                return it->second;
            const uint64_t id = g_next_task_local_id.fetch_add(1, std::memory_order_relaxed);
            reg.ids.emplace(std::move(key), id);
            return id;
        }

        void* task_local_get(const task& t, uint64_t key_id, bool is_inline) noexcept {
            return t ? lookup_in_obj(&get_data(t), key_id, is_inline) : nullptr;
        }

        void* task_local_get_current(uint64_t key_id, bool is_inline) noexcept {
            return lookup_in_obj(current_task_obj(), key_id, is_inline);
        }

        void task_local_set(const task& t, uint64_t key_id, void* val, task_local_dtor_fn dtor, bool /*is_inline*/) {
            if (!t)
                return;
            set_in_obj(&get_data(t), key_id, val, dtor);
        }

        void task_local_set_current(uint64_t key_id, void* val, task_local_dtor_fn dtor, bool /*is_inline*/) {
            if (auto* obj = current_task_obj())
                set_in_obj(obj, key_id, val, dtor);
        }

        bool task_local_erase(const task& t, uint64_t key_id) noexcept {
            return t ? erase_in_obj(&get_data(t), key_id) : false;
        }

        bool task_local_erase_current(uint64_t key_id) noexcept {
            return erase_in_obj(current_task_obj(), key_id);
        }

        bool task_local_push_scoped_current(task_local_scoped_node* node) noexcept {
            auto* obj = current_task_obj();
            if (!obj || !node)
                return false;
            const uintptr_t raw = reinterpret_cast<uintptr_t>(obj->tls_slot.load(std::memory_order_acquire));
            if (is_table(raw)) {
                task_local_table* tbl = as_table(raw);
                node->prev = tbl->scoped_head;
                tbl->scoped_head = node;
            } else {
                node->prev = as_scoped(raw);
                obj->tls_slot.store(node, std::memory_order_release);
            }
            return true;
        }

        void task_local_pop_scoped_current(task_local_scoped_node* node) noexcept {
            auto* obj = current_task_obj();
            if (!obj || !node)
                return;
            const uintptr_t raw = reinterpret_cast<uintptr_t>(obj->tls_slot.load(std::memory_order_acquire));
            if (is_table(raw)) {
                task_local_table* tbl = as_table(raw);
                if (tbl->scoped_head == node)
                    tbl->scoped_head = node->prev;
            } else if (as_scoped(raw) == node) {
                obj->tls_slot.store(node->prev, std::memory_order_release);
            }
            node->prev = nullptr;
        }
    } // namespace detail
} // namespace fast_task
