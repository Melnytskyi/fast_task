// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include "hashed_timing_wheel.hpp"
#include <cassert>
#include <limits>
#include <new>

#include <tasks/core/execution/task_access.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/util/cpu_relax.hpp>
#include <tasks/util/macro.hpp>

namespace fast_task {
    auto timing_allocator::get_arena(void* any_node) -> arena* {
        return reinterpret_cast<arena*>(
            (reinterpret_cast<uintptr_t>(any_node) & ~static_cast<uintptr_t>(0xFFF)) -
            (reinterpret_cast<timing*>(any_node)->arena_offset_pages << 12)
        );
    }

    void timing_allocator::expand() {
        bool expected = false;
        if (!expanding_.compare_exchange_strong(expected, true, std::memory_order_acquire))
            return;
        interrupt_unsafe_region ir;

        size_t prev_arena_size = 0;
        {
            std::lock_guard guard(arena_lock);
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
        static_assert(max_arena_blocks * block_size <= (1ull << 28), "arena size exceeds 16-bit page offset addressing");
        size_t arena_size = num_blocks * block_size;
        size_t alloc_size = arena_size;

        void* base = os_alloc(alloc_size);
        if (!base) {
            expanding_.store(false, std::memory_order_release);
            throw std::bad_alloc();
        }
        assert((reinterpret_cast<uintptr_t>(base) & 0xFFFu) == 0 && "os_alloc must return page-aligned memory");

        auto* a = static_cast<arena*>(base);
        a->base = static_cast<std::byte*>(base) + sizeof(arena);
        a->size = arena_size - sizeof(arena);
        {
            std::lock_guard guard(arena_lock);
            a->next = arena_list_;
            arena_list_ = a;
            last_arena_size_ = arena_size;
        }

        auto* begin = static_cast<std::byte*>(a->base);
        auto* end = begin + arena_size - sizeof(arena);
        free_node* tail = nullptr;
        free_node* head = nullptr;

        uintptr_t arena_base = reinterpret_cast<uintptr_t>(base);
        static constexpr uintptr_t page_mask = ~static_cast<uintptr_t>(0xFFF);
        for (auto* pos = begin; pos < end; pos += block_size) {
            auto* node = reinterpret_cast<free_node*>(pos);
            uintptr_t task_addr = reinterpret_cast<uintptr_t>(node);
            uintptr_t page_base = task_addr & page_mask;

            reinterpret_cast<timing*>(node)->arena_offset_pages = static_cast<uint16_t>((page_base - arena_base) >> 12);
            node->next.store(head, std::memory_order_relaxed);
            head = node;
            if (!tail)
                tail = node;
        }

        push_batch(head, tail, num_blocks - 1);
        expanding_.store(false, std::memory_order_release);
    }

    timing_allocator::timing_allocator() noexcept {
        tagged_node init{nullptr, 0};
        global_stack_.store(init, std::memory_order_relaxed);
    }

    timing_allocator::~timing_allocator() {
        std::lock_guard guard(arena_lock);
        arena* a = arena_list_;
        while (a) {
            arena* next = a->next;
            os_free(a, a->size + sizeof(arena));
            a = next;
        }
        arena_list_ = nullptr;
    }

    timing_allocator::free_node* timing_allocator::pop_batch(size_t count) {
        free_node* head = nullptr;
        free_node* tail = nullptr;
        size_t popped = 0;

        while (popped < count) {
            uint32_t s = pop_state_.load(std::memory_order_acquire);
            while (true) {
                if ((s & CLEANING_BIT) != 0) {
                    if ((s & WAITER_BIT) == 0) {
                        if (!pop_state_.compare_exchange_weak(
                                s,
                                s | WAITER_BIT,
                                std::memory_order_acq_rel,
                                std::memory_order_acquire
                            ))
                            continue;
                        s |= WAITER_BIT;
                    }
                    native_futex_wait(&pop_state_, s);
                    s = pop_state_.load(std::memory_order_acquire);
                    continue;
                }
                if (pop_state_.compare_exchange_weak(s, s + 1, std::memory_order_seq_cst, std::memory_order_acquire))
                    break;
            }

            bool need_expand = false;
            {
                std::lock_guard stack_guard(stack_lock_);
                while (popped < count) {
                    tagged_node old = global_stack_.load(std::memory_order_relaxed);
                    if (!old.ptr) {
                        if (popped == 0)
                            need_expand = true;
                        break;
                    }
                    tagged_node desired{old.ptr->next.load(std::memory_order_relaxed), old.counter + 1};
                    global_stack_.store(desired, std::memory_order_relaxed);
                    old.ptr->next.store(nullptr, std::memory_order_relaxed);
                    if (!head) {
                        head = tail = old.ptr;
                    } else {
                        tail->next.store(old.ptr, std::memory_order_relaxed);
                        tail = old.ptr;
                    }
                    ++popped;
                }
            }

            const uint32_t prev_pop = pop_state_.fetch_sub(1, std::memory_order_acq_rel);
            if ((prev_pop & CLEANING_BIT) != 0 && (prev_pop & ACTIVE_MASK) == 1u)
                native_futex_wake(&pop_state_, UINT32_MAX);

            if (need_expand) {
                expand();
                continue;
            }
            break;
        }

        global_available_.fetch_sub(popped, std::memory_order_relaxed);
        return head;
    }

    void timing_allocator::push_batch(free_node* head, free_node* tail, size_t count) {
        {
            std::lock_guard stack_guard(stack_lock_);
            tagged_node old = global_stack_.load(std::memory_order_relaxed);
            tail->next.store(old.ptr, std::memory_order_relaxed);
            tagged_node desired{head, old.counter + 1};
            global_stack_.store(desired, std::memory_order_relaxed);
        }
        global_available_.fetch_add(count, std::memory_order_relaxed);
    }

    void timing_allocator::claim_unused() {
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

        tagged_node old;
        {
            std::lock_guard stack_guard(stack_lock_);
            old = global_stack_.load(std::memory_order_relaxed);
            global_stack_.store(tagged_node{nullptr, old.counter + 1}, std::memory_order_relaxed);
        }

        uint32_t pop_cur = pop_state_.fetch_or(CLEANING_BIT, std::memory_order_seq_cst) | CLEANING_BIT;
        while ((pop_cur & ACTIVE_MASK) != 0) {
            native_futex_wait(&pop_state_, pop_cur);
            pop_cur = pop_state_.load(std::memory_order_acquire);
        }
        const uint32_t cleared_state = pop_state_.fetch_and(ACTIVE_MASK, std::memory_order_release);
        if ((cleared_state & WAITER_BIT) != 0)
            native_futex_wake(&pop_state_, UINT32_MAX);

        if (!old.ptr)
            return;

        size_t drained_count = 0;
        for (auto cur = old.ptr; cur; cur = cur->next.load(std::memory_order_relaxed)) {
            get_arena(cur)->cleanup_current_free++;
            ++drained_count;
        }
        global_available_.fetch_sub(drained_count, std::memory_order_relaxed);

        arena* old_head;
        {
            std::lock_guard arena_guard(arena_lock);
            old_head = arena_list_;
        }
        for (auto a = old_head; a; a = a->next) {
            a->to_release = a->cleanup_current_free == a->size / block_size;
            a->cleanup_current_free = 0;
        }

        free_node* push_head = nullptr;
        free_node* push_tail = nullptr;
        size_t kept = 0;
        for (auto cur = old.ptr; cur;) {
            auto next = cur->next.load(std::memory_order_relaxed);
            arena* a = get_arena(cur);
            if (!a->to_release) {
                if (!push_head)
                    push_head = cur;
                else
                    push_tail->next.store(cur, std::memory_order_relaxed);
                push_tail = cur;
                kept++;
            }
            cur = next;
        }
        if (push_tail)
            push_tail->next.store(nullptr, std::memory_order_relaxed);
        arena* to_free = nullptr;
        {
            std::lock_guard arena_guard(arena_lock);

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
        if (push_head)
            push_batch(push_head, push_tail, kept);

        while (to_free) {
            arena* next = to_free->next;
            os_free(to_free, to_free->size + sizeof(arena));
            to_free = next;
        }
    }

    void* tl_timing_alloc_cache::allocate() {
        if (!free_list) {
            auto* batch = glob.allocators.timing_alloc.pop_batch(timing_allocator::init_batch);
            if (!batch)
                throw std::bad_alloc();

            size_t actual = 0;
            auto* cur = batch;
            while (cur) {
                ++actual;
                cur = cur->next.load(std::memory_order_relaxed);
            }

            free_list = batch;
            free_count = actual;
        }

        auto* node = free_list;
        free_list = node->next.load(std::memory_order_relaxed);
        node->next.store(nullptr, std::memory_order_relaxed);
        --free_count;
        return node;
    }

    void tl_timing_alloc_cache::deallocate(void* p) {
        auto* node = static_cast<timing_allocator::free_node*>(p);
        node->next.store(free_list, std::memory_order_relaxed);
        free_list = node;
        ++free_count;

        if (free_count > timing_allocator::max_local) {
            auto* head = free_list;
            auto* cur = head;
            size_t count = timing_allocator::init_batch;
            for (size_t i = 1; i < count; ++i)
                cur = cur->next.load(std::memory_order_relaxed);
            free_list = cur->next.load(std::memory_order_relaxed);
            cur->next.store(nullptr, std::memory_order_relaxed);
            free_count -= count;

            glob.allocators.timing_alloc.push_batch(head, cur, count);
        }
    }

    void tl_timing_alloc_cache::release() {
        if (free_list) {
            auto* head = free_list;
            auto* cur = head;
            while (auto* nxt = cur->next.load(std::memory_order_relaxed))
                cur = nxt;

            glob.allocators.timing_alloc.push_batch(head, cur, free_count);
            free_list = nullptr;
            free_count = 0;
        }
    }

    timing* hashed_timing_wheel::allocate_node() {
        void* p = get_alloc_loc().timing_cache.allocate();
        return static_cast<timing*>(p);
    }

    void hashed_timing_wheel::deallocate_node(timing* t) {
        t->awake_task = nullptr;
        t->wheel_next.store(nullptr, std::memory_order_relaxed);
        t->wheel_level = 0;
        t->wheel_slot = 0;
        t->flags.store(0, std::memory_order_relaxed);
        total_nodes_.fetch_sub(1, std::memory_order_seq_cst);
        get_alloc_loc().timing_cache.deallocate(t);
    }

    hashed_timing_wheel::hashed_timing_wheel()
        : epoch_(fast_task::clock::now()) {
        for (auto& level : slots_)
            for (auto& slot : level)
                slot.store(nullptr, std::memory_order_relaxed);
        for (auto& level : level_occupancy_)
            for (auto& word : level)
                word.store(0, std::memory_order_relaxed);
        for (auto& level : overdue_mask_)
            for (auto& word : level)
                word.store(0, std::memory_order_relaxed);
    }

    void hashed_timing_wheel::acquire_insert_gate() noexcept {
        uint32_t s = insert_gate_.load(std::memory_order_acquire);
        for (;;) {
            if ((s & INSERT_CLEAR_BIT) != 0) {
                if ((s & INSERT_WAITER_BIT) == 0) {
                    if (!insert_gate_.compare_exchange_weak(
                            s, s | INSERT_WAITER_BIT, std::memory_order_acq_rel, std::memory_order_acquire))
                        continue;
                    s |= INSERT_WAITER_BIT;
                }
                native_futex_wait(&insert_gate_, s);
                s = insert_gate_.load(std::memory_order_acquire);
                continue;
            }
            if (insert_gate_.compare_exchange_weak(s, s + 1, std::memory_order_acq_rel, std::memory_order_acquire))
                return;
        }
    }

    void hashed_timing_wheel::release_insert_gate() noexcept {
        const uint32_t prev = insert_gate_.fetch_sub(1, std::memory_order_acq_rel);
        if ((prev & INSERT_CLEAR_BIT) != 0 && (prev & INSERT_ACTIVE_MASK) == 1u)
            native_futex_wake(&insert_gate_, UINT32_MAX);
    }

    void hashed_timing_wheel::begin_clear() noexcept {
        uint32_t cur = insert_gate_.fetch_or(INSERT_CLEAR_BIT, std::memory_order_seq_cst) | INSERT_CLEAR_BIT;
        while ((cur & INSERT_ACTIVE_MASK) != 0) {
            if ((cur & INSERT_WAITER_BIT) == 0) {
                if (!insert_gate_.compare_exchange_weak(
                        cur, cur | INSERT_WAITER_BIT, std::memory_order_acq_rel, std::memory_order_acquire))
                    continue;
                cur |= INSERT_WAITER_BIT;
            }
            native_futex_wait(&insert_gate_, cur);
            cur = insert_gate_.load(std::memory_order_acquire);
        }
    }

    void hashed_timing_wheel::end_clear() noexcept {
        const uint32_t cleared = insert_gate_.fetch_and(INSERT_ACTIVE_MASK, std::memory_order_acq_rel);
        if ((cleared & INSERT_WAITER_BIT) != 0)
            native_futex_wake(&insert_gate_, UINT32_MAX);
    }

    hashed_timing_wheel::~hashed_timing_wheel() {
        clear([](timing&) {});
    }

    uint64_t hashed_timing_wheel::ticks_per_level(size_t level) {
        uint64_t t = 1;
        for (size_t i = 0; i < level; ++i)
            t *= SLOTS;
        return t;
    }

    size_t hashed_timing_wheel::slot_of(uint64_t tick, size_t level) {
        return static_cast<size_t>((tick >> (level * SLOT_BITS)) & (SLOTS - 1));
    }

    uint64_t hashed_timing_wheel::to_ticks(fast_task::time_point tp) const {
        if (tp <= epoch_)
            return 0;
        auto dur = tp - epoch_;
        auto us = std::chrono::duration_cast<std::chrono::microseconds>(dur).count();
        if (us <= 0)
            return 0;
#if FT_TIMER_PRECISION == 1
        return static_cast<uint64_t>(us);
#elif FT_TIMER_PRECISION == 1000
        return static_cast<uint64_t>(us / 1000) + (us % 1000 ? 1 : 0);
#else
        return static_cast<uint64_t>(us / 10000) + (us % 10000 ? 1 : 0);
#endif
    }

    fast_task::time_point hashed_timing_wheel::to_timepoint(uint64_t ticks) const {
#if FT_TIMER_PRECISION == 1
        auto dur = std::chrono::microseconds(ticks);
#elif FT_TIMER_PRECISION == 1000
        auto dur = std::chrono::milliseconds(ticks);
#else
        auto dur = std::chrono::milliseconds(ticks * 10);
#endif
        return epoch_ + dur;
    }

    void hashed_timing_wheel::push_slot(size_t level, size_t slot, timing* node) {
        node->wheel_level = static_cast<uint8_t>(level);
        node->wheel_slot = static_cast<uint8_t>(slot);
        node->set_is_overflow(false);

        timing* old_head = slots_[level][slot].load(std::memory_order_acquire);
        do {
            node->wheel_next.store(old_head, std::memory_order_relaxed);
        } while (
            !slots_[level][slot].compare_exchange_weak(
                old_head,
                node,
                std::memory_order_release,
                std::memory_order_acquire
            ));
        level_occupancy_[level][slot >> 6].fetch_or(
            uint64_t(1) << (slot & 63),
            std::memory_order_release
        );
    }

    timing* hashed_timing_wheel::insert(uint64_t wait_ticks, task awake_task, uint16_t check_id, bool is_cold) {
        acquire_insert_gate();
        struct insert_gate_guard {
            hashed_timing_wheel& self;
            ~insert_gate_guard() noexcept { self.release_insert_gate(); }
        } gate_guard{*this};

        timing* node = allocate_node();
        const uint16_t saved_offset = node->arena_offset_pages;
        ::new (node) timing(wait_ticks, std::move(awake_task), check_id, is_cold);
        node->arena_offset_pages = saved_offset;
        total_nodes_.fetch_add(1, std::memory_order_seq_cst);

        uint64_t cur = current_tick_.load(std::memory_order_seq_cst);
        uint64_t tick = node->wait_ticks;
        if (tick <= cur) {
            tick = cur + 1;
            node->wait_ticks = tick;
        }

        uint64_t delta = tick - cur;

        if (delta >= MAX_TICK_RANGE) {
            node->set_is_overflow(true);
            overflow_count_.fetch_add(1, std::memory_order_acq_rel);
            try {
                overflow_.enqueue(node);
            } catch (...) {
                overflow_count_.fetch_sub(1, std::memory_order_release);
                deallocate_node(node);
                throw;
            }
            return node;
        }

        size_t level = 0;
        while (level + 1 < LEVELS &&
               delta >= ticks_per_level(level + 1))
            ++level;

        const size_t slot = slot_of(tick, level);
        push_slot(level, slot, node);

        std::atomic_thread_fence(std::memory_order_seq_cst);
        const uint64_t cur_after = current_tick_.load(std::memory_order_seq_cst);
        if ((cur_after >> (level * SLOT_BITS)) >= (tick >> (level * SLOT_BITS)))
            overdue_mask_[level][slot >> 6].fetch_or(
                uint64_t(1) << (slot & (64 - 1)),
                std::memory_order_acq_rel
            );
        return node;
    }

    void hashed_timing_wheel::remove(timing* handle) {
        if (!handle)
            return;

        handle->set_is_canceled(true);
    }

    void hashed_timing_wheel::cascade_from(size_t level) {
        const uint64_t cur = current_tick_.load(std::memory_order_acquire);
        size_t slot = slot_of(cur, level);
        timing* chain = nullptr;
        {
            std::lock_guard guard(wheel_lock_);
            level_occupancy_[level][slot >> 6].fetch_and(
                ~(uint64_t(1) << (slot & 63)),
                std::memory_order_acq_rel
            );
            chain = slots_[level][slot].exchange(nullptr, std::memory_order_acq_rel);
        }

        while (chain) {
            timing* next = chain->wheel_next.load(std::memory_order_relaxed);
            chain->wheel_next.store(nullptr, std::memory_order_relaxed);

            if (chain->get_is_canceled()) {
                deallocate_node(chain);
                chain = next;
                continue;
            }

            uint64_t tick = chain->wait_ticks;
            if (tick <= cur) {
                tick = cur + 1;
                chain->wait_ticks = tick;
            }

            uint64_t delta = tick - cur;
            size_t finer = 0;
            while (finer + 1 < level && delta >= ticks_per_level(finer + 1))
                ++finer;

            push_slot(finer, slot_of(tick, finer), chain);
            chain = next;
        }
    }

    void hashed_timing_wheel::drain_overflow() {
        if (overflow_count_.load(std::memory_order_acquire) == 0)
            return;

        constexpr size_t BATCH = 256;
        timing* batch[BATCH];
        std::vector<timing*> requeue;
        const uint64_t cur = current_tick_.load(std::memory_order_acquire);

        size_t n;
        size_t removed = 0;
        while ((n = overflow_.try_dequeue_bulk(batch, BATCH)) > 0) {
            for (size_t i = 0; i < n; ++i) {
                timing* t = batch[i];

                if (t->get_is_canceled()) {
                    deallocate_node(t);
                    ++removed;
                    continue;
                }

                uint64_t tick = t->wait_ticks;
                if (tick <= cur) {
                    tick = cur + 1;
                    t->wait_ticks = tick;
                }

                uint64_t delta = tick - cur;

                if (delta >= MAX_TICK_RANGE) {
                    requeue.push_back(t);
                    continue;
                }

                t->set_is_overflow(false);
                size_t level = 0;
                while (level + 1 < LEVELS && delta >= ticks_per_level(level + 1))
                    ++level;
                push_slot(level, slot_of(tick, level), t);
                ++removed;
            }
        }

        if (!requeue.empty())
            overflow_.enqueue_bulk(requeue.data(), requeue.size());
        if (removed != 0)
            overflow_count_.fetch_sub(removed, std::memory_order_release);
    }

    namespace {
        inline bool is_timing_node_stale(const timing& t) noexcept {
            if (t.get_is_canceled() || !t.awake_task)
                return true;
            const uint64_t ctrl = get_data(t.awake_task).control.load(std::memory_order_acquire);
            return task_object::extract_awake_check(ctrl) != t.check_id ||
                   task_object::extract_status(ctrl) == task_object::status_e::ended ||
                   task_object::extract_status(ctrl) == task_object::status_e::cancelling;
        }
    }

    int hashed_timing_wheel::next_occupied_slot(const uint64_t* occupancy, size_t from) noexcept {
        size_t slot = from;
        for (size_t scanned = 0; scanned < SLOTS;) {
            const size_t word = slot >> 6;
            const size_t bit = slot & 63;
            const uint64_t masked = occupancy[word] & (~uint64_t(0) << bit);
            if (masked)
                return static_cast<int>(word * 64 + static_cast<size_t>(std::countr_zero(masked)));
            const size_t step = 64 - bit;
            scanned += step;
            slot = (slot + step) & (SLOTS - 1);
        }
        return -1;
    }

    fast_task::time_point hashed_timing_wheel::next_deadline() const {
        std::lock_guard guard(wheel_lock_);
        auto earliest = fast_task::time_point::max();
        const uint64_t cur = current_tick_.load(std::memory_order_acquire);

        for (size_t level = 0; level < LEVELS; ++level) {
            for (size_t word = 0; word < OCCUPANCY_WORDS; ++word) {
                uint64_t bits = overdue_mask_[level][word].load(std::memory_order_acquire);
                while (bits != 0) {
                    const size_t slot = word * 64 + static_cast<size_t>(std::countr_zero(bits));
                    bits &= bits - 1;
                    for (timing* t = slots_[level][slot].load(std::memory_order_acquire);
                         t;
                         t = t->wheel_next.load(std::memory_order_acquire)) {
                        if (is_timing_node_stale(*t))
                            continue;
                        auto tp = to_timepoint(t->wait_ticks);
                        if (tp < earliest)
                            earliest = tp;
                    }
                }
            }
        }

        uint64_t occupancy[OCCUPANCY_WORDS];
        for (size_t i = 0; i < OCCUPANCY_WORDS; ++i)
            occupancy[i] = level_occupancy_[0][i].load(std::memory_order_acquire);

        size_t from = static_cast<size_t>((cur + 1) & (SLOTS - 1));
        bool found_l0 = false;
        for (size_t checked = 0; checked < SLOTS && !found_l0; ++checked) {
            const int slot = next_occupied_slot(occupancy, from);
            if (slot < 0)
                break;
            const size_t s = static_cast<size_t>(slot);
            occupancy[s >> 6] &= ~(uint64_t(1) << (s & 63));
            for (timing* t = slots_[0][s].load(std::memory_order_acquire);
                 t;
                 t = t->wheel_next.load(std::memory_order_acquire)) {
                if (is_timing_node_stale(*t))
                    continue;
                auto tp = to_timepoint(t->wait_ticks);
                if (tp < earliest)
                    earliest = tp;
                found_l0 = true;
                break;
            }
            from = (s + 1) & (SLOTS - 1);
        }

        if (!found_l0) {
            for (size_t L = 1; L < LEVELS; ++L) {
                uint64_t level_occ[OCCUPANCY_WORDS];
                for (size_t i = 0; i < OCCUPANCY_WORDS; ++i)
                    level_occ[i] = level_occupancy_[L][i].load(std::memory_order_acquire);

                size_t l_from = (slot_of(cur, L) + 1) & (SLOTS - 1);
                bool found_level = false;
                for (size_t checked = 0; checked < SLOTS; ++checked) {
                    const int occ_slot = next_occupied_slot(level_occ, l_from);
                    if (occ_slot < 0)
                        break;
                    const size_t slot = static_cast<size_t>(occ_slot);
                    level_occ[slot >> 6] &= ~(uint64_t(1) << (slot & 63));
                    for (timing* t = slots_[L][slot].load(std::memory_order_acquire);
                         t;
                         t = t->wheel_next.load(std::memory_order_acquire)) {
                        if (is_timing_node_stale(*t))
                            continue;
                        auto tp = to_timepoint(t->wait_ticks);
                        if (tp < earliest)
                            earliest = tp;
                        found_level = true;
                    }
                    if (found_level)
                        break;
                    l_from = (slot + 1) & (SLOTS - 1);
                }
                if (found_level)
                    break;
            }
        }

        if (overflow_count_.load(std::memory_order_acquire) != 0) {
            auto now_plus_range = to_timepoint(cur + MAX_TICK_RANGE);
            if (now_plus_range < earliest)
                earliest = now_plus_range;
        }

        return earliest;
    }

    bool hashed_timing_wheel::empty() const {
        return total_nodes_.load(std::memory_order_seq_cst) == 0;
    }

    bool hashed_timing_wheel::empty_of_live_timers() const {
        if (empty())
            return true;
        if (overflow_count_.load(std::memory_order_acquire) != 0)
            return false;
        std::lock_guard guard(wheel_lock_);
        for (size_t level = 0; level < LEVELS; ++level) {
            for (size_t word = 0; word < OCCUPANCY_WORDS; ++word) {
                uint64_t bits = level_occupancy_[level][word].load(std::memory_order_acquire);
                while (bits != 0) {
                    const size_t bit = static_cast<size_t>(std::countr_zero(bits));
                    bits &= bits - 1;
                    const size_t slot = word * 64 + bit;
                    for (timing* t = slots_[level][slot].load(std::memory_order_acquire);
                         t;
                         t = t->wheel_next.load(std::memory_order_acquire)) {
                        if (!is_timing_node_stale(*t))
                            return false;
                    }
                }
            }
        }
        return overflow_count_.load(std::memory_order_acquire) == 0;
    }

    bool hashed_timing_wheel::prune_stale_and_empty() {
        if (empty())
            return true;

        timing* to_free = nullptr;
        bool any_live = false;
        {
            std::lock_guard guard(wheel_lock_);
            for (size_t level = 0; level < LEVELS; ++level) {
                for (size_t word = 0; word < OCCUPANCY_WORDS; ++word) {
                    uint64_t bits = level_occupancy_[level][word].load(std::memory_order_acquire);
                    while (bits != 0) {
                        const size_t bit = static_cast<size_t>(std::countr_zero(bits));
                        bits &= bits - 1;
                        const size_t slot = word * 64 + bit;
                        level_occupancy_[level][word].fetch_and(
                            ~(uint64_t(1) << bit), std::memory_order_acq_rel
                        );
                        timing* chain = slots_[level][slot].exchange(nullptr, std::memory_order_acq_rel);
                        bool slot_has_live = false;
                        while (chain) {
                            timing* next = chain->wheel_next.load(std::memory_order_relaxed);
                            chain->wheel_next.store(nullptr, std::memory_order_relaxed);
                            if (is_timing_node_stale(*chain)) {
                                chain->wheel_next.store(to_free, std::memory_order_relaxed);
                                to_free = chain;
                            } else {
                                push_slot(level, slot, chain);
                                slot_has_live = true;
                                any_live = true;
                            }
                            chain = next;
                        }
                        if (!slot_has_live) {
                            overdue_mask_[level][word].fetch_and(
                                ~(uint64_t(1) << bit), std::memory_order_acq_rel
                            );
                        }
                    }
                }
            }
        }
        if (overflow_count_.load(std::memory_order_acquire) != 0) {
            constexpr size_t BATCH = 256;
            timing* batch[BATCH];
            std::vector<timing*> requeue;
            size_t n;
            size_t removed = 0;
            while ((n = overflow_.try_dequeue_bulk(batch, BATCH)) > 0) {
                for (size_t i = 0; i < n; ++i) {
                    timing* t = batch[i];
                    if (is_timing_node_stale(*t)) {
                        t->wheel_next.store(to_free, std::memory_order_relaxed);
                        to_free = t;
                        ++removed;
                    } else {
                        try {
                            requeue.push_back(t);
                        } catch (...) {
                            overflow_.enqueue(t);
                        }
                        any_live = true;
                    }
                }
            }
            if (!requeue.empty()) {
                bool bulk_ok = false;
                try {
                    bulk_ok = overflow_.enqueue_bulk(requeue.data(), requeue.size());
                } catch (...) {
                    bulk_ok = false;
                }
                if (!bulk_ok) {
                    for (timing* t : requeue) {
                        bool single_ok = false;
                        try {
                            single_ok = overflow_.enqueue(t);
                        } catch (...) {
                            single_ok = false;
                        }
                        if (!single_ok) {
                            t->wheel_next.store(to_free, std::memory_order_relaxed);
                            to_free = t;
                            ++removed;
                        }
                    }
                }
            }
            if (removed != 0)
                overflow_count_.fetch_sub(removed, std::memory_order_release);
            if (overflow_count_.load(std::memory_order_acquire) != 0)
                any_live = true;
        }
        while (to_free) {
            timing* next = to_free->wheel_next.load(std::memory_order_relaxed);
            to_free->wheel_next.store(nullptr, std::memory_order_relaxed);
            deallocate_node(to_free);
            to_free = next;
        }
        return !any_live;
    }

    size_t hashed_timing_wheel::size() const {
        std::lock_guard guard(wheel_lock_);
        size_t n = 0;
        for (auto& level : slots_)
            for (auto& slot : level)
                for (
                    timing* t = slot.load(std::memory_order_acquire);
                    t;
                    t = t->wheel_next.load(std::memory_order_acquire))
                    ++n;
        n += overflow_count_.load(std::memory_order_acquire);
        return n;
    }
} // namespace fast_task