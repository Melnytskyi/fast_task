// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <atomic>
#include <bit>
#include <cstdlib>
#include <new>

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
        inline constexpr uint8_t tls_all_inline_mask = static_cast<uint8_t>((1u << tls_inline_cap) - 1u);

        // Single-allocation Structure-of-Arrays open-addressed hash table with
        // used_mask / inline_mask bitmaps and backward-shift deletion (no tombstones,
        // no 0/UINT64_MAX key sentinels, zero padding even with per-entry is_inline).
        // All sub-arrays are 8-byte aligned inside one calloc block:
        //   keys[cap] | vals[cap] | dtors[cap] | used_words[words] | inline_words[words]
        struct tls_overflow_map {
            void* block = nullptr;
            uint64_t* keys = nullptr;
            void** vals = nullptr;
            detail::task_local_dtor_fn* dtors = nullptr;
            uint64_t* used_words = nullptr;
            uint64_t* inline_words = nullptr;
            uint32_t cap = 0;
            uint32_t count = 0;

            static uint64_t hash_key(uint64_t k) noexcept {
                k ^= k >> 33;
                k *= 0xff51afd7ed558ccdULL;
                k ^= k >> 33;
                k *= 0xc4ceb9fe1a85ec53ULL;
                k ^= k >> 33;
                return k;
            }

            static bool test_bit(const uint64_t* words, uint32_t idx) noexcept {
                return ((words[idx >> 6] >> (idx & 63u)) & 1ULL) != 0;
            }

            static void set_bit(uint64_t* words, uint32_t idx, bool v) noexcept {
                const uint64_t bit = 1ULL << (idx & 63u);
                if (v)
                    words[idx >> 6] |= bit;
                else
                    words[idx >> 6] &= ~bit;
            }

            void alloc_storage(uint32_t new_cap) {
                const size_t words = (static_cast<size_t>(new_cap) + 63u) / 64u;
                const size_t total =
                    static_cast<size_t>(new_cap) * (sizeof(uint64_t) + sizeof(void*) + sizeof(detail::task_local_dtor_fn)) +
                    words * 2u * sizeof(uint64_t);
                auto* raw = static_cast<uint8_t*>(std::calloc(1, total));
                if (!raw)
                    throw std::bad_alloc();
                block = raw;
                keys = reinterpret_cast<uint64_t*>(raw);
                raw += static_cast<size_t>(new_cap) * sizeof(uint64_t);
                vals = reinterpret_cast<void**>(raw);
                raw += static_cast<size_t>(new_cap) * sizeof(void*);
                dtors = reinterpret_cast<detail::task_local_dtor_fn*>(raw);
                raw += static_cast<size_t>(new_cap) * sizeof(detail::task_local_dtor_fn);
                used_words = reinterpret_cast<uint64_t*>(raw);
                raw += words * sizeof(uint64_t);
                inline_words = reinterpret_cast<uint64_t*>(raw);
                cap = new_cap;
            }

            void rehash(uint32_t new_cap) {
                tls_overflow_map fresh;
                fresh.alloc_storage(new_cap);
                const uint32_t mask = new_cap - 1u;
                for (uint32_t i = 0; i < cap; ++i) {
                    if (!test_bit(used_words, i))
                        continue;
                    uint32_t idx = static_cast<uint32_t>(hash_key(keys[i])) & mask;
                    while (test_bit(fresh.used_words, idx))
                        idx = (idx + 1u) & mask;
                    fresh.keys[idx] = keys[i];
                    fresh.vals[idx] = vals[i];
                    fresh.dtors[idx] = dtors[i];
                    set_bit(fresh.used_words, idx, true);
                    set_bit(fresh.inline_words, idx, test_bit(inline_words, i));
                    ++fresh.count;
                }
                std::free(block);
                *this = fresh;
            }

            void* find(uint64_t key_id, bool is_inline) noexcept {
                if (!block || cap == 0)
                    return nullptr;
                const uint32_t mask = cap - 1u;
                uint32_t idx = static_cast<uint32_t>(hash_key(key_id)) & mask;
                while (test_bit(used_words, idx)) {
                    if (keys[idx] == key_id) {
                        if (test_bit(inline_words, idx) != is_inline)
                            return nullptr;
                        return is_inline ? static_cast<void*>(&vals[idx]) : vals[idx];
                    }
                    idx = (idx + 1u) & mask;
                }
                return nullptr;
            }

            void* set_and_get(uint64_t key_id, void* val, detail::task_local_dtor_fn dtor, bool is_inline) {
                if (!block)
                    alloc_storage(16);
                else if ((count + 1u) * 4u >= cap * 3u)
                    rehash(cap * 2u);
                const uint32_t mask = cap - 1u;
                uint32_t idx = static_cast<uint32_t>(hash_key(key_id)) & mask;
                while (test_bit(used_words, idx)) {
                    if (keys[idx] == key_id) {
                        auto old_dtor = dtors[idx];
                        void* old_val = vals[idx];
                        vals[idx] = val;
                        dtors[idx] = dtor;
                        set_bit(inline_words, idx, is_inline);
                        if (old_dtor)
                            old_dtor(old_val);
                        return is_inline ? static_cast<void*>(&vals[idx]) : vals[idx];
                    }
                    idx = (idx + 1u) & mask;
                }
                keys[idx] = key_id;
                vals[idx] = val;
                dtors[idx] = dtor;
                set_bit(used_words, idx, true);
                set_bit(inline_words, idx, is_inline);
                ++count;
                return is_inline ? static_cast<void*>(&vals[idx]) : vals[idx];
            }

            void set(uint64_t key_id, void* val, detail::task_local_dtor_fn dtor, bool is_inline) {
                (void)set_and_get(key_id, val, dtor, is_inline);
            }

            bool erase(uint64_t key_id) noexcept {
                if (!block || cap == 0)
                    return false;
                const uint32_t mask = cap - 1u;
                uint32_t hole = static_cast<uint32_t>(hash_key(key_id)) & mask;
                for (;;) {
                    if (!test_bit(used_words, hole))
                        return false;
                    if (keys[hole] == key_id)
                        break;
                    hole = (hole + 1u) & mask;
                }
                auto old_dtor = dtors[hole];
                void* old_val = vals[hole];

                // Backward-shift deletion preserves probe chains without tombstones.
                uint32_t next = (hole + 1u) & mask;
                while (test_bit(used_words, next)) {
                    const uint32_t home = static_cast<uint32_t>(hash_key(keys[next])) & mask;
                    if (((hole - home) & mask) < ((next - home) & mask)) {
                        keys[hole] = keys[next];
                        vals[hole] = vals[next];
                        dtors[hole] = dtors[next];
                        set_bit(inline_words, hole, test_bit(inline_words, next));
                        hole = next;
                    }
                    next = (next + 1u) & mask;
                }
                set_bit(used_words, hole, false);
                set_bit(inline_words, hole, false);
                keys[hole] = 0;
                vals[hole] = nullptr;
                dtors[hole] = nullptr;
                --count;

                if (old_dtor)
                    old_dtor(old_val);
                return true;
            }

            void destroy_all() noexcept {
                if (!block)
                    return;
                for (uint32_t i = 0; i < cap; ++i) {
                    if (test_bit(used_words, i) && dtors[i])
                        dtors[i](vals[i]);
                }
                std::free(block);
                *this = tls_overflow_map{};
            }
        };

        // Design D2: Packed cache-line slab table.
        // CL0 (bytes 0..63): scoped_head + count + used_mask + inline_mask + keys[6]
        // Fits comfortably in medium_256_allocator (254 B payload).
        // Single-owner / pre-start contract: no internal locks or atomics required.
        struct alignas(64) task_local_table {
            detail::task_local_scoped_node* scoped_head = nullptr; //  0..7
            uint32_t count = 0;                                    //  8..11
            uint8_t used_mask = 0;                                 // 12 (bit i: 1=used, 0=free)
            uint8_t inline_mask = 0;                               // 13 (bit i: 1=inline, 0=heap ptr)
            uint16_t reserved = 0;                                 // 14..15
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
            const uintptr_t raw = reinterpret_cast<uintptr_t>(obj->tls_slot.load(std::memory_order_relaxed));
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
            uint8_t m = tbl->used_mask;
            while (m != 0) {
                const uint32_t i = static_cast<uint32_t>(std::countr_zero(m));
                m &= static_cast<uint8_t>(m - 1u);
                if (tbl->keys[i] == key_id) {
                    const bool slot_inline = ((tbl->inline_mask >> i) & 1u) != 0;
                    if (slot_inline != is_inline)
                        return nullptr;
                    return is_inline ? static_cast<void*>(&tbl->vals[i]) : tbl->vals[i];
                }
            }
            return tbl->overflow ? tbl->overflow->find(key_id, is_inline) : nullptr;
        }

        inline task_local_table* ensure_table(task_object* obj) {
            const uintptr_t raw = reinterpret_cast<uintptr_t>(obj->tls_slot.load(std::memory_order_relaxed));
            if (is_table(raw))
                return as_table(raw);
            task_local_table* tbl = pool_new_medium<task_local_table>();
            tbl->scoped_head = as_scoped(raw);
            obj->tls_slot.store(reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(tbl) | tls_table_tag), std::memory_order_relaxed);
            return tbl;
        }

        inline void* insert_in_table(task_local_table* tbl, uint64_t key_id, void* val, detail::task_local_dtor_fn dtor, bool is_inline) {
            if ((tbl->used_mask & tls_all_inline_mask) != tls_all_inline_mask) {
                const uint32_t i = static_cast<uint32_t>(std::countr_one(tbl->used_mask));
                tbl->keys[i] = key_id;
                tbl->vals[i] = val;
                tbl->dtors[i] = dtor;
                tbl->used_mask = static_cast<uint8_t>(tbl->used_mask | (1u << i));
                if (is_inline)
                    tbl->inline_mask = static_cast<uint8_t>(tbl->inline_mask | (1u << i));
                else
                    tbl->inline_mask = static_cast<uint8_t>(tbl->inline_mask & ~(1u << i));
                ++tbl->count;
                return is_inline ? static_cast<void*>(&tbl->vals[i]) : tbl->vals[i];
            }
            if (!tbl->overflow)
                tbl->overflow = new tls_overflow_map();
            return tbl->overflow->set_and_get(key_id, val, dtor, is_inline);
        }

        inline void* get_or_emplace_in_obj(task_object* obj, uint64_t key_id, bool is_inline,
                                           void* init_ctx,
                                           detail::task_local_raw_alloc_fn alloc_fn,
                                           detail::task_local_raw_init_fn inline_init_fn,
                                           detail::task_local_dtor_fn dtor,
                                           bool* out_has_task) {
            if (!obj || key_id == 0) {
                if (out_has_task)
                    *out_has_task = false;
                return nullptr;
            }
            if (out_has_task)
                *out_has_task = true;
            if (void* existing = lookup_in_obj(obj, key_id, is_inline))
                return existing;

            task_local_table* tbl = ensure_table(obj);
            if (is_inline) {
                void* raw = nullptr;
                inline_init_fn(&raw, init_ctx);
                return insert_in_table(tbl, key_id, raw, nullptr, true);
            }
            void* ptr = alloc_fn(init_ctx);
            try {
                return insert_in_table(tbl, key_id, ptr, dtor, false);
            } catch (...) {
                if (dtor)
                    dtor(ptr);
                throw;
            }
        }

        inline bool set_in_obj(task_object* obj, uint64_t key_id, void* val, detail::task_local_dtor_fn dtor, bool is_inline) {
            if (!obj || key_id == 0)
                return false;
            task_local_table* tbl = ensure_table(obj);
            uint8_t m = tbl->used_mask;
            while (m != 0) {
                const uint32_t i = static_cast<uint32_t>(std::countr_zero(m));
                m &= static_cast<uint8_t>(m - 1u);
                if (tbl->keys[i] == key_id) {
                    auto old_dtor = tbl->dtors[i];
                    void* old_val = tbl->vals[i];
                    tbl->vals[i] = val;
                    tbl->dtors[i] = dtor;
                    if (is_inline)
                        tbl->inline_mask = static_cast<uint8_t>(tbl->inline_mask | (1u << i));
                    else
                        tbl->inline_mask = static_cast<uint8_t>(tbl->inline_mask & ~(1u << i));
                    if (old_dtor)
                        old_dtor(old_val);
                    return true;
                }
            }
            if (tbl->overflow && tbl->overflow->find(key_id, is_inline) != nullptr) {
                tbl->overflow->set(key_id, val, dtor, is_inline);
                return true;
            }
            if (tbl->overflow && tbl->overflow->find(key_id, !is_inline) != nullptr) {
                tbl->overflow->set(key_id, val, dtor, is_inline);
                return true;
            }
            (void)insert_in_table(tbl, key_id, val, dtor, is_inline);
            return true;
        }

        inline bool erase_in_obj(task_object* obj, uint64_t key_id) noexcept {
            if (!obj || key_id == 0)
                return false;
            const uintptr_t raw = reinterpret_cast<uintptr_t>(obj->tls_slot.load(std::memory_order_relaxed));
            if (!is_table(raw))
                return false;
            task_local_table* tbl = as_table(raw);
            uint8_t m = tbl->used_mask;
            while (m != 0) {
                const uint32_t i = static_cast<uint32_t>(std::countr_zero(m));
                m &= static_cast<uint8_t>(m - 1u);
                if (tbl->keys[i] == key_id) {
                    auto old_dtor = tbl->dtors[i];
                    void* old_val = tbl->vals[i];
                    const uint8_t bit = static_cast<uint8_t>(1u << i);
                    tbl->used_mask = static_cast<uint8_t>(tbl->used_mask & ~bit);
                    tbl->inline_mask = static_cast<uint8_t>(tbl->inline_mask & ~bit);
                    tbl->keys[i] = 0;
                    tbl->vals[i] = nullptr;
                    tbl->dtors[i] = nullptr;
                    --tbl->count;
                    if (old_dtor)
                        old_dtor(old_val);
                    return true;
                }
            }
            return tbl->overflow ? tbl->overflow->erase(key_id) : false;
        }

        std::atomic<uint64_t> g_next_task_local_id{1};
    } // namespace

    void destroy_task_local_storage(task_object& obj) noexcept {
        const uintptr_t raw = reinterpret_cast<uintptr_t>(obj.tls_slot.exchange(nullptr, std::memory_order_acq_rel));
        if (!is_table(raw))
            return;
        task_local_table* tbl = as_table(raw);
        uint8_t m = tbl->used_mask;
        while (m != 0) {
            const uint32_t i = static_cast<uint32_t>(std::countr_zero(m));
            m &= static_cast<uint8_t>(m - 1u);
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

        void* task_local_get(const task& t, uint64_t key_id, bool is_inline) noexcept {
            return t ? lookup_in_obj(&get_data(t), key_id, is_inline) : nullptr;
        }

        void* task_local_get_current(uint64_t key_id, bool is_inline) noexcept {
            return lookup_in_obj(current_task_obj(), key_id, is_inline);
        }

        bool task_local_set(const task& t, uint64_t key_id, void* val, task_local_dtor_fn dtor, bool is_inline) {
            if (!t)
                return false;
            return set_in_obj(&get_data(t), key_id, val, dtor, is_inline);
        }

        bool task_local_set_current(uint64_t key_id, void* val, task_local_dtor_fn dtor, bool is_inline) {
            if (auto* obj = current_task_obj())
                return set_in_obj(obj, key_id, val, dtor, is_inline);
            return false;
        }

        void* task_local_get_or_emplace(const task& t, uint64_t key_id, bool is_inline,
                                        void* init_ctx, task_local_raw_alloc_fn alloc_fn,
                                        task_local_raw_init_fn inline_init_fn,
                                        task_local_dtor_fn dtor, bool* out_has_task) {
            return get_or_emplace_in_obj(t ? &get_data(t) : nullptr, key_id, is_inline,
                                         init_ctx, alloc_fn, inline_init_fn, dtor, out_has_task);
        }

        void* task_local_get_or_emplace_current(uint64_t key_id, bool is_inline,
                                                void* init_ctx, task_local_raw_alloc_fn alloc_fn,
                                                task_local_raw_init_fn inline_init_fn,
                                                task_local_dtor_fn dtor, bool* out_has_task) {
            return get_or_emplace_in_obj(current_task_obj(), key_id, is_inline,
                                         init_ctx, alloc_fn, inline_init_fn, dtor, out_has_task);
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
            node->owner = obj;
            const uintptr_t raw = reinterpret_cast<uintptr_t>(obj->tls_slot.load(std::memory_order_relaxed));
            if (is_table(raw)) {
                task_local_table* tbl = as_table(raw);
                node->prev = tbl->scoped_head;
                tbl->scoped_head = node;
            } else {
                node->prev = as_scoped(raw);
                obj->tls_slot.store(node, std::memory_order_relaxed);
            }
            return true;
        }

        void task_local_pop_scoped_current(task_local_scoped_node* node) noexcept {
            if (!node)
                return;
            auto* obj = static_cast<task_object*>(node->owner);
            node->owner = nullptr;
            if (!obj)
                obj = current_task_obj();
            if (!obj)
                return;
            const uintptr_t raw = reinterpret_cast<uintptr_t>(obj->tls_slot.load(std::memory_order_relaxed));
            task_local_scoped_node* cur = nullptr;
            if (is_table(raw)) {
                task_local_table* tbl = as_table(raw);
                if (tbl->scoped_head == node) {
                    tbl->scoped_head = node->prev;
                    node->prev = nullptr;
                    return;
                }
                cur = tbl->scoped_head;
            } else if (as_scoped(raw) == node) {
                obj->tls_slot.store(node->prev, std::memory_order_relaxed);
                node->prev = nullptr;
                return;
            } else {
                cur = as_scoped(raw);
            }
            while (cur && cur->prev != node)
                cur = cur->prev;
            if (cur)
                cur->prev = node->prev;
            node->prev = nullptr;
        }
    } // namespace detail
} // namespace fast_task
