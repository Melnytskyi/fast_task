// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#pragma once
#ifndef FAST_TASK_FIXED_POOL_ALLOCATOR
    #define FAST_TASK_FIXED_POOL_ALLOCATOR

    #include <atomic>
    #include <cassert>
    #include <cstddef>
    #include <cstdint>
    #include <cstring>
    #include <mutex>
    #include <new>

    #include <fast_task/native/spin_lock.hpp>
    #include <fast_task/shared.hpp>
    #include <tasks/util/cpu_relax.hpp>
    #include <tasks/util/interrupt.hpp>
    #include <tasks/util/os_alloc.hpp>

namespace fast_task {
    struct FT_API_LOCAL default_pool_block_traits {
        template <size_t BlockSize>
        static uint16_t get_arena_offset(const void* node) noexcept {
            uint16_t val = 0;
            std::memcpy(&val, static_cast<const std::byte*>(node) + (BlockSize - sizeof(uint16_t)), sizeof(val));
            return val;
        }

        template <size_t BlockSize>
        static void set_arena_offset(void* node, uint16_t offset) noexcept {
            std::memcpy(static_cast<std::byte*>(node) + (BlockSize - sizeof(uint16_t)), &offset, sizeof(offset));
        }

        static void init_block(void*) noexcept {}
    };

    template <
        size_t BlockSize,
        size_t BlockAlignment,
        size_t InitBatch,
        size_t MaxLocal,
        size_t MinArenaBlocks,
        size_t MaxArenaBlocks,
        typename Traits = default_pool_block_traits>
    class FT_API_LOCAL fixed_pool_allocator {
    public:
        static constexpr size_t block_size = BlockSize;
        static constexpr size_t block_alignment = BlockAlignment;
        static constexpr size_t init_batch = InitBatch;
        static constexpr size_t max_local = MaxLocal;
        static constexpr size_t min_arena_blocks = MinArenaBlocks;
        static constexpr size_t max_arena_blocks = MaxArenaBlocks;
        static constexpr size_t arena_header_stride = (BlockSize >= 128) ? BlockSize : BlockAlignment;

        static_assert(BlockSize >= sizeof(void*), "BlockSize must hold free_node::next");
        static_assert((BlockAlignment & (BlockAlignment - 1)) == 0 && BlockAlignment != 0,
                      "BlockAlignment must be power of two");
        static_assert(MaxArenaBlocks * BlockSize <= (1ull << 28),
                      "arena size exceeds 16-bit page offset addressing");

        static constexpr size_t num_shards = 16;
        static constexpr size_t shard_mask = num_shards - 1;
        static constexpr size_t ring_cap = 256;
        static constexpr size_t ring_mask = ring_cap - 1;
        static_assert((num_shards & shard_mask) == 0, "num_shards must be power of two");
        static_assert((ring_cap & ring_mask) == 0, "ring_cap must be power of two");
        static_assert(MaxLocal >= 2 * InitBatch, "MaxLocal must be at least 2 * InitBatch");

        struct free_node {
            std::atomic<free_node*> next;       // 0..7   (within-batch link; overlaps task_object::exdata)
            uint64_t reserved_control_;         // 8..15  (untouched: preserves task_object::control)
            std::atomic<free_node*> next_batch; // 16..23 (cold overflow spine link)
            uint32_t batch_count;               // 24..27 (cold overflow block count)
        };
        static_assert(offsetof(free_node, next) == 0, "free_node::next must stay at offset 0");
        static_assert(offsetof(free_node, next_batch) == 16, "free_node::next_batch must skip bytes 8..15");
        static_assert(sizeof(free_node) <= BlockSize - sizeof(uint16_t),
                      "BlockSize too small for 2D free_node + arena_offset_pages");

        struct alignas(block_alignment) arena {
            arena* next;
            void* base;
            size_t size;
            size_t cleanup_current_free = 0;
            bool to_release = false;
        };
        static_assert(sizeof(arena) <= arena_header_stride, "arena header must fit inside arena_header_stride");

    private:
        struct ring_slot {
            std::atomic<size_t> seq{0};
            free_node* head = nullptr;
            uint32_t count = 0;
        };

        struct alignas(64) batch_shard {
            alignas(64) std::atomic<size_t> enqueue_pos{0};
            alignas(64) std::atomic<size_t> dequeue_pos{0};
            alignas(64) std::atomic<size_t> available{0};
            std::atomic<bool> has_overflow{false};
            native::spin_lock overflow_lock;
            free_node* overflow_head = nullptr;
            ring_slot slots[ring_cap];
        };

        batch_shard shards_[num_shards];
        std::atomic<bool> expanding_{false};
        std::atomic<bool> is_cleaning{false};

        native::spin_lock arena_lock_;
        arena* arena_list_ = nullptr;
        size_t last_arena_size_ = 0;

        static bool try_push_ring(batch_shard& sh, free_node* head, uint32_t count) noexcept {
            size_t pos = sh.enqueue_pos.load(std::memory_order_relaxed);
            for (;;) {
                ring_slot& slot = sh.slots[pos & ring_mask];
                const size_t seq = slot.seq.load(std::memory_order_acquire);
                const intptr_t diff = static_cast<intptr_t>(seq) - static_cast<intptr_t>(pos);
                if (diff == 0) {
                    if (sh.enqueue_pos.compare_exchange_weak(pos, pos + 1, std::memory_order_relaxed)) {
                        slot.head = head;
                        slot.count = count;
                        sh.available.fetch_add(count, std::memory_order_relaxed);
                        slot.seq.store(pos + 1, std::memory_order_release);
                        return true;
                    }
                } else if (diff < 0) {
                    return false;
                } else {
                    pos = sh.enqueue_pos.load(std::memory_order_relaxed);
                }
            }
        }

        static free_node* try_pop_ring(batch_shard& sh, uint32_t& out_count) noexcept {
            size_t pos = sh.dequeue_pos.load(std::memory_order_relaxed);
            for (;;) {
                ring_slot& slot = sh.slots[pos & ring_mask];
                const size_t seq = slot.seq.load(std::memory_order_acquire);
                const intptr_t diff = static_cast<intptr_t>(seq) - static_cast<intptr_t>(pos + 1);
                if (diff == 0) {
                    if (sh.dequeue_pos.compare_exchange_weak(pos, pos + 1, std::memory_order_relaxed)) {
                        free_node* head = slot.head;
                        out_count = slot.count;
                        slot.head = nullptr;
                        slot.count = 0;
                        sh.available.fetch_sub(out_count, std::memory_order_relaxed);
                        slot.seq.store(pos + ring_cap, std::memory_order_release);
                        return head;
                    }
                } else if (diff < 0) {
                    return nullptr;
                } else {
                    pos = sh.dequeue_pos.load(std::memory_order_relaxed);
                }
            }
        }

        static free_node* try_pop_overflow(batch_shard& sh, uint32_t& out_count) noexcept {
            if (!sh.has_overflow.load(std::memory_order_acquire))
                return nullptr;
            detail::internal_interrupt_unsafe_region ir;
            std::lock_guard<native::spin_lock> g(sh.overflow_lock);
            free_node* head = sh.overflow_head;
            if (!head) {
                sh.has_overflow.store(false, std::memory_order_release);
                return nullptr;
            }
            sh.overflow_head = head->next_batch.load(std::memory_order_relaxed);
            head->next_batch.store(nullptr, std::memory_order_relaxed);
            out_count = head->batch_count;
            sh.available.fetch_sub(out_count, std::memory_order_relaxed);
            sh.has_overflow.store(sh.overflow_head != nullptr, std::memory_order_release);
            return head;
        }

        static free_node* try_pop_shard(batch_shard& sh, uint32_t& out_count) noexcept {
            if (free_node* head = try_pop_ring(sh, out_count))
                return head;
            return try_pop_overflow(sh, out_count);
        }

        void push_to_shard(size_t home, free_node* head, uint32_t count) noexcept {
            if (try_push_ring(shards_[home], head, count))
                return;
            for (size_t i = 1; i < num_shards; ++i) {
                const size_t s = (home + i) & shard_mask;
                if (try_push_ring(shards_[s], head, count))
                    return;
            }
            detail::internal_interrupt_unsafe_region ir;
            auto& sh = shards_[home];
            std::lock_guard<native::spin_lock> g(sh.overflow_lock);
            head->batch_count = count;
            head->next_batch.store(sh.overflow_head, std::memory_order_relaxed);
            sh.overflow_head = head;
            sh.available.fetch_add(count, std::memory_order_relaxed);
            sh.has_overflow.store(true, std::memory_order_release);
        }

        void expand() {
            bool expected = false;
            if (!expanding_.compare_exchange_strong(expected, true, std::memory_order_acquire))
                return;
            detail::internal_interrupt_unsafe_region ir;

            size_t prev_arena_size = 0;
            {
                std::lock_guard<native::spin_lock> guard(arena_lock_);
                prev_arena_size = last_arena_size_;
            }
            size_t num_blocks = min_arena_blocks;
            if (prev_arena_size != 0) {
                num_blocks = prev_arena_size / block_size * 2;
                if (num_blocks < min_arena_blocks)
                    num_blocks = min_arena_blocks;
                if (num_blocks > max_arena_blocks)
                    num_blocks = max_arena_blocks;
            }
            const size_t arena_size = num_blocks * block_size;

            void* base = os_alloc(arena_size);
            if (!base) {
                expanding_.store(false, std::memory_order_release);
                throw std::bad_alloc();
            }
            assert((reinterpret_cast<uintptr_t>(base) & 0xFFFu) == 0 && "os_alloc must return page-aligned memory");

            auto* begin = static_cast<std::byte*>(base) + arena_header_stride;
            auto* end = static_cast<std::byte*>(base) + arena_size;

            auto* a = static_cast<arena*>(base);
            a->base = begin;
            a->size = arena_size - arena_header_stride;
            a->cleanup_current_free = 0;
            a->to_release = false;
            {
                std::lock_guard<native::spin_lock> guard(arena_lock_);
                a->next = arena_list_;
                arena_list_ = a;
                last_arena_size_ = arena_size;
            }

            const uintptr_t arena_base = reinterpret_cast<uintptr_t>(base);
            static constexpr uintptr_t page_mask = ~static_cast<uintptr_t>(0xFFF);

            free_node* cur_batch = nullptr;
            uint32_t in_batch = 0;
            size_t shard_cursor = 0;

            for (auto* pos = begin; pos < end; pos += block_size) {
                auto* node = reinterpret_cast<free_node*>(pos);
                const uintptr_t node_addr = reinterpret_cast<uintptr_t>(node);
                const uintptr_t page_base = node_addr & page_mask;
                Traits::init_block(node);
                Traits::template set_arena_offset<BlockSize>(node, static_cast<uint16_t>((page_base - arena_base) >> 12));
                node->next.store(cur_batch, std::memory_order_relaxed);
                cur_batch = node;
                if (++in_batch == init_batch) {
                    push_to_shard(shard_cursor++ & shard_mask, cur_batch, in_batch);
                    cur_batch = nullptr;
                    in_batch = 0;
                }
            }
            if (cur_batch)
                push_to_shard(shard_cursor++ & shard_mask, cur_batch, in_batch);
            expanding_.store(false, std::memory_order_release);
        }

    public:
        static arena* get_arena(void* any_node) noexcept {
            return reinterpret_cast<arena*>(
                (reinterpret_cast<uintptr_t>(any_node) & ~static_cast<uintptr_t>(0xFFF)) -
                (static_cast<uintptr_t>(Traits::template get_arena_offset<BlockSize>(any_node)) << 12)
            );
        }

        fixed_pool_allocator() noexcept {
            for (size_t s = 0; s < num_shards; ++s) {
                for (size_t i = 0; i < ring_cap; ++i)
                    shards_[s].slots[i].seq.store(i, std::memory_order_relaxed);
            }
        }

        ~fixed_pool_allocator() {
            std::lock_guard<native::spin_lock> guard(arena_lock_);
            arena* a = arena_list_;
            while (a) {
                arena* next = a->next;
                os_free(a, a->size + arena_header_stride);
                a = next;
            }
            arena_list_ = nullptr;
        }

        fixed_pool_allocator(const fixed_pool_allocator&) = delete;
        fixed_pool_allocator& operator=(const fixed_pool_allocator&) = delete;

        free_node* pop_batch(size_t count, size_t& out_count, size_t shard_hint = 0) {
            (void)count;
            const size_t home = shard_hint & shard_mask;
            for (;;) {
                uint32_t cnt = 0;
                if (free_node* batch = try_pop_shard(shards_[home], cnt)) {
                    out_count = cnt;
                    return batch;
                }
                for (size_t i = 1; i < num_shards; ++i) {
                    const size_t s = (home + i) & shard_mask;
                    if (shards_[s].available.load(std::memory_order_relaxed) != 0) {
                        if (free_node* batch = try_pop_shard(shards_[s], cnt)) {
                            out_count = cnt;
                            return batch;
                        }
                    }
                }
                for (size_t i = 1; i < num_shards; ++i) {
                    const size_t s = (home + i) & shard_mask;
                    if (free_node* batch = try_pop_shard(shards_[s], cnt)) {
                        out_count = cnt;
                        return batch;
                    }
                }

                if (expanding_.load(std::memory_order_acquire))
                    cpu_relax();
                expand();
            }
        }

        void push_batch(free_node* batch_head, size_t count, size_t shard_hint = 0) noexcept {
            push_to_shard(shard_hint & shard_mask, batch_head, static_cast<uint32_t>(count));
        }

        template <typename Fn>
        void iterate_all_blocks(Fn&& fn) {
            std::lock_guard<native::spin_lock> guard(arena_lock_);
            arena* a = arena_list_;
            while (a) {
                arena* next = a->next;
                for (size_t i = 0; i < a->size; i += block_size)
                    fn(static_cast<std::byte*>(a->base) + i);
                a = next;
            }
        }

        void claim_unused() {
            bool expected = false;
            if (!is_cleaning.compare_exchange_strong(expected, true))
                return;

            struct claim_guard {
                std::atomic<bool>& flag;
                bool used = true;

                ~claim_guard() {
                    if (used)
                        flag.store(false, std::memory_order_release);
                }

                void unlock() {
                    if (used) {
                        flag.store(false, std::memory_order_release);
                        used = false;
                    }
                }
            } guard(is_cleaning);

            free_node* drained_heads[num_shards]{};
            bool any_drained = false;
            for (size_t s = 0; s < num_shards; ++s) {
                auto& sh = shards_[s];
                free_node* head = nullptr;
                for (size_t n = 0; n < ring_cap; ++n) {
                    uint32_t cnt = 0;
                    free_node* b = try_pop_ring(sh, cnt);
                    if (!b)
                        break;
                    b->batch_count = cnt;
                    b->next_batch.store(head, std::memory_order_relaxed);
                    head = b;
                }
                if (sh.has_overflow.load(std::memory_order_acquire)) {
                    detail::internal_interrupt_unsafe_region ir;
                    std::lock_guard<native::spin_lock> ov_guard(sh.overflow_lock);
                    while (sh.overflow_head) {
                        free_node* b = sh.overflow_head;
                        sh.overflow_head = b->next_batch.load(std::memory_order_relaxed);
                        sh.available.fetch_sub(b->batch_count, std::memory_order_relaxed);
                        b->next_batch.store(head, std::memory_order_relaxed);
                        head = b;
                    }
                    sh.has_overflow.store(false, std::memory_order_release);
                }
                drained_heads[s] = head;
                if (head)
                    any_drained = true;
            }
            if (!any_drained)
                return;

            for (size_t s = 0; s < num_shards; ++s) {
                for (free_node* b = drained_heads[s]; b; b = b->next_batch.load(std::memory_order_relaxed)) {
                    for (free_node* cur = b; cur; cur = cur->next.load(std::memory_order_relaxed))
                        get_arena(cur)->cleanup_current_free++;
                }
            }

            arena* old_head = nullptr;
            {
                std::lock_guard<native::spin_lock> arena_guard(arena_lock_);
                old_head = arena_list_;
            }
            for (arena* a = old_head; a; a = a->next) {
                a->to_release = (a->cleanup_current_free == a->size / block_size);
                a->cleanup_current_free = 0;
            }

            free_node* keep_chain = nullptr;
            free_node* keep_batch = nullptr;
            uint32_t keep_in_batch = 0;
            auto emit_kept = [&](free_node* b, uint32_t cnt) noexcept {
                b->batch_count = cnt;
                b->next_batch.store(keep_chain, std::memory_order_relaxed);
                keep_chain = b;
            };

            for (size_t s = 0; s < num_shards; ++s) {
                for (free_node* b = drained_heads[s]; b;) {
                    free_node* b_next = b->next_batch.load(std::memory_order_relaxed);
                    for (free_node* cur = b; cur;) {
                        free_node* next = cur->next.load(std::memory_order_relaxed);
                        arena* a = get_arena(cur);
                        if (!a->to_release) {
                            cur->next.store(keep_batch, std::memory_order_relaxed);
                            keep_batch = cur;
                            if (++keep_in_batch == init_batch) {
                                emit_kept(keep_batch, keep_in_batch);
                                keep_batch = nullptr;
                                keep_in_batch = 0;
                            }
                        }
                        cur = next;
                    }
                    b = b_next;
                }
            }
            if (keep_batch)
                emit_kept(keep_batch, keep_in_batch);

            arena* to_free = nullptr;
            {
                std::lock_guard<native::spin_lock> arena_guard(arena_lock_);
                arena** prev_next = &arena_list_;
                arena* cur = arena_list_;
                while (cur) {
                    if (cur->to_release) {
                        *prev_next = cur->next;
                        cur->next = to_free;
                        to_free = cur;
                        cur = *prev_next;
                    } else {
                        prev_next = &cur->next;
                        cur = cur->next;
                    }
                }
                if (arena_list_) {
                    arena* tail = arena_list_;
                    while (tail->next)
                        tail = tail->next;
                    last_arena_size_ = tail->size;
                } else {
                    last_arena_size_ = 0;
                }
            }
            guard.unlock();
            size_t push_cursor = 0;
            while (keep_chain) {
                free_node* next_b = keep_chain->next_batch.load(std::memory_order_relaxed);
                keep_chain->next_batch.store(nullptr, std::memory_order_relaxed);
                push_to_shard(push_cursor++ & shard_mask, keep_chain, keep_chain->batch_count);
                keep_chain = next_b;
            }

            while (to_free) {
                arena* next = to_free->next;
                os_free(to_free, to_free->size + arena_header_stride);
                to_free = next;
            }
        }

        size_t available() const noexcept {
            size_t sum = 0;
            for (size_t s = 0; s < num_shards; ++s)
                sum += shards_[s].available.load(std::memory_order_relaxed);
            return sum;
        }
    };

    template <typename Allocator>
    struct FT_API_LOCAL tl_pool_alloc_cache {
        using free_node = typename Allocator::free_node;
        free_node* free_list = nullptr;
        size_t free_count = 0;
        free_node* spare_list = nullptr;
        size_t spare_count = 0;
        size_t shard_hint = 0;

        void* allocate(Allocator& alloc) {
            if (!free_list) {
                if (spare_list) {
                    free_list = spare_list;
                    free_count = spare_count;
                    spare_list = nullptr;
                    spare_count = 0;
                } else {
                    size_t actual = 0;
                    free_list = alloc.pop_batch(Allocator::init_batch, actual, shard_hint);
                    if (!free_list)
                        throw std::bad_alloc();
                    free_count = actual;
                }
            }
            auto* node = free_list;
            free_list = node->next.load(std::memory_order_relaxed);
            --free_count;
            return node;
        }

        void deallocate(Allocator& alloc, void* p) noexcept {
            auto* node = static_cast<free_node*>(p);
            node->next.store(free_list, std::memory_order_relaxed);
            free_list = node;
            ++free_count;
            if (free_count >= Allocator::init_batch) {
                if (spare_list)
                    alloc.push_batch(spare_list, spare_count, shard_hint);
                spare_list = free_list;
                spare_count = free_count;
                free_list = nullptr;
                free_count = 0;
            }
        }

        void release(Allocator& alloc) noexcept {
            if (free_list) {
                alloc.push_batch(free_list, free_count, shard_hint);
                free_list = nullptr;
                free_count = 0;
            }
            if (spare_list) {
                alloc.push_batch(spare_list, spare_count, shard_hint);
                spare_list = nullptr;
                spare_count = 0;
            }
        }

        void discard_local() noexcept {
            free_list = nullptr;
            free_count = 0;
            spare_list = nullptr;
            spare_count = 0;
        }
    };
}

#endif /* FAST_TASK_FIXED_POOL_ALLOCATOR */
