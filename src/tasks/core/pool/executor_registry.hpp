// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_CORE_EXECUTOR_REGISTRY
#define FAST_TASK_CORE_EXECUTOR_REGISTRY

#include <array>
#include <atomic>
#include <bit>
#include <cstdint>

#include <fast_task/native/spin_lock.hpp>
#include <fast_task/shared.hpp>
#include <fast_task/task.hpp>
#include <tasks/util/cpu_relax.hpp>
#include <tasks/util/macro.hpp>
#include <tasks/util/pcg32.hpp>
#include <tasks/util/work_stealing_deque.hpp>

namespace fast_task {
    inline constexpr uint8_t slot_flag_nonempty = 0x1;

    inline constexpr uint64_t pack_exec(uint32_t seq, int32_t delta) noexcept {
        return (static_cast<uint64_t>(seq) << 32) | static_cast<uint32_t>(delta);
    }

    inline constexpr int32_t unpack_exec_delta(uint64_t packed) noexcept {
        return static_cast<int32_t>(static_cast<uint32_t>(packed));
    }

    inline constexpr uint32_t unpack_exec_seq(uint64_t packed) noexcept {
        return static_cast<uint32_t>(packed >> 32);
    }

    inline constexpr uint32_t pack_busy(uint32_t seq24, bool busy) noexcept {
        return ((seq24 & 0x00FFFFFFu) << 8) | static_cast<uint32_t>(busy ? 1u : 0u);
    }

    inline constexpr bool unpack_busy_flag(uint32_t packed) noexcept {
        return (packed & 0xFFu) != 0;
    }

    inline constexpr uint32_t unpack_busy_seq(uint32_t packed) noexcept {
        return packed >> 8;
    }

    inline constexpr uint64_t pack_overflow_busy(uint32_t seq, int32_t delta) noexcept {
        return (static_cast<uint64_t>(seq) << 32) | static_cast<uint32_t>(delta);
    }

    inline constexpr uint32_t unpack_overflow_busy_count(uint64_t packed) noexcept {
        return static_cast<uint32_t>(packed);
    }

    struct FT_API_LOCAL worker_counter_fields {
        std::atomic<uint64_t> exec_packed{0}; // [32-bit seq | 32-bit int32_t delta]
        std::atomic<int64_t> in_run_delta{0};
        std::atomic<uint64_t> completed{0};
        std::atomic<uint32_t> busy_packed{0};   // [24-bit seq | 8-bit busy]
        std::atomic<uint8_t> local_nonempty{0}; // 1 when local_tasks non-empty (offset 28)
    };
    static_assert(sizeof(worker_counter_fields) == 32, "worker_counter_fields must be 32 bytes");

    struct alignas(64) FT_API_LOCAL worker_counter_slot : worker_counter_fields {};
    static_assert(sizeof(worker_counter_slot) == 64, "worker_counter_slot must be 64 bytes");
    static_assert(alignof(worker_counter_slot) == 64, "worker_counter_slot must be 64-byte aligned");

    template <uint32_t MaxSlots, bool PadSlots = true>
    struct FT_API_LOCAL executor_registry {
        struct alignas(PadSlots ? 64 : alignof(void*)) slot_entry {
            std::atomic<work_stealing_deque<task_object*>*> deque{nullptr};
            mutable fast_task::native::spin_lock lock;
            std::atomic<uint8_t> flags{0};
            std::atomic<uint8_t> llc{UINT8_MAX};
            std::atomic<uint8_t> occupied{0};
        };
        static_assert(!PadSlots || sizeof(slot_entry) == 64, "padded slot_entry must stay 64 bytes");

        slot_entry entries[MaxSlots]{};
        worker_counter_slot counters[MaxSlots]{};
        std::atomic<uint32_t> active_indices[MaxSlots]{};

        std::atomic<uint32_t> active_count{0};
        std::atomic<uint32_t> next_free_hint{0};
        fast_task::native::spin_lock lock;
        alignas(64) std::atomic<uint64_t> membership_seq{0};

        executor_registry() noexcept = default;

        executor_registry(const executor_registry&) = delete;
        executor_registry& operator=(const executor_registry&) = delete;
        executor_registry(executor_registry&&) = delete;
        executor_registry& operator=(executor_registry&&) = delete;

        uint32_t active() const noexcept {
            return active_count.load(std::memory_order_acquire);
        }

        worker_counter_fields* slot_counters(uint32_t idx) noexcept {
            if (idx >= MaxSlots)
                return nullptr;
            return &counters[idx];
        }

        void store_slot_flags(uint32_t idx, uint8_t flags) noexcept {
            entries[idx].flags.store(flags, std::memory_order_release);
        }

        bool maybe_nonempty(uint32_t idx) const noexcept {
            return (entries[idx].flags.load(std::memory_order_acquire) & slot_flag_nonempty) != 0;
        }

        uint32_t claim(work_stealing_deque<task_object*>* deque, uint8_t llc) noexcept {
            const uint32_t start = next_free_hint.load(std::memory_order_relaxed);
            for (uint32_t i = 0; i < MaxSlots; ++i) {
                uint32_t idx = start + i;
                if (idx >= MaxSlots)
                    idx -= MaxSlots;
                uint8_t expected = 0;
                if (!entries[idx].occupied.compare_exchange_strong(expected, 1, std::memory_order_acq_rel, std::memory_order_relaxed))
                    continue;
                next_free_hint.store(idx + 1 >= MaxSlots ? 0 : idx + 1, std::memory_order_relaxed);
                entries[idx].flags.store(0, std::memory_order_relaxed);
                counters[idx].local_nonempty.store(0, std::memory_order_relaxed);
                entries[idx].llc.store(llc, std::memory_order_relaxed);
                entries[idx].deque.store(deque, std::memory_order_release);

                lock.lock();
                const uint64_t seq = membership_seq.load(std::memory_order_relaxed);
                membership_seq.store(seq + 1, std::memory_order_release);
                std::atomic_thread_fence(std::memory_order_seq_cst);
                const uint32_t pos = active_count.load(std::memory_order_relaxed);
                active_indices[pos].store(idx, std::memory_order_relaxed);
                active_count.store(pos + 1, std::memory_order_release);
                membership_seq.store(seq + 2, std::memory_order_release);
                lock.unlock();
                return idx;
            }
            return UINT32_MAX;
        }

        void release(uint32_t idx) noexcept {
            if (idx >= MaxSlots)
                return;

            entries[idx].flags.store(0, std::memory_order_relaxed);
            counters[idx].local_nonempty.store(0, std::memory_order_relaxed);
            entries[idx].llc.store(UINT8_MAX, std::memory_order_relaxed);
            lock.lock();
            const uint64_t seq = membership_seq.load(std::memory_order_relaxed);
            membership_seq.store(seq + 1, std::memory_order_release);
            std::atomic_thread_fence(std::memory_order_seq_cst);
            const uint32_t n = active_count.load(std::memory_order_relaxed);
            for (uint32_t pos = 0; pos < n; ++pos) {
                if (active_indices[pos].load(std::memory_order_relaxed) == idx) {
                    const uint32_t last = active_indices[n - 1].load(std::memory_order_relaxed);
                    active_indices[pos].store(last, std::memory_order_relaxed);
                    active_count.store(n - 1, std::memory_order_release);
                    break;
                }
            }
            membership_seq.store(seq + 2, std::memory_order_release);
            lock.unlock();

            auto* old_deque = entries[idx].deque.exchange(nullptr, std::memory_order_acq_rel);
            if (old_deque != nullptr) {
                entries[idx].lock.lock();
                entries[idx].lock.unlock();
            }
            entries[idx].occupied.store(0, std::memory_order_release);
        }

        bool any_work() const noexcept {
            for (;;) {
                const uint32_t seq1 = membership_seq.load(std::memory_order_acquire);
                if ((seq1 & 1u) != 0) {
                    cpu_relax();
                    continue;
                }
                const uint32_t n = active_count.load(std::memory_order_acquire);
                bool found = false;
                for (uint32_t pos = 0; pos < n; ++pos) {
                    const uint32_t idx = active_indices[pos].load(std::memory_order_acquire);
                    if (idx >= MaxSlots)
                        continue;
                    if (!maybe_nonempty(idx))
                        continue;
                    if (entries[idx].deque.load(std::memory_order_acquire) == nullptr)
                        continue;
                    entries[idx].lock.lock();
                    auto* deque = entries[idx].deque.load(std::memory_order_acquire);
                    const bool non_empty = deque != nullptr && deque->size() != 0;
                    entries[idx].lock.unlock();
                    if (non_empty) {
                        found = true;
                        break;
                    }
                }
                if (found)
                    return true;
                if (membership_seq.load(std::memory_order_acquire) == seq1)
                    return false;
            }
        }

        bool try_steal(work_stealing_deque<task_object*>* self, pcg32& rand, uint32_t* last_index, task_object*& out, uint8_t llc) noexcept {
            auto steal_from = [&](uint32_t idx) -> bool {
                if (idx >= MaxSlots)
                    return false;
                if (!maybe_nonempty(idx))
                    return false;
                if (!entries[idx].lock.try_lock())
                    return false;
                auto* deque = entries[idx].deque.load(std::memory_order_acquire);
                const bool got = deque != nullptr && deque != self && deque->steal(out);
                entries[idx].lock.unlock();
                return got;
            };

            if (last_index && *last_index != UINT32_MAX && steal_from(*last_index))
                return true;

            const uint32_t n = active_count.load(std::memory_order_acquire);
            if (n == 0)
                return false;

            uint32_t attempts = FT_MAX_STEAL_ATTEMPTS;
            if (attempts > n)
                attempts = n;

            const uint32_t start = static_cast<uint32_t>((static_cast<uint64_t>(rand.next()) * n) >> 32);
            for (uint32_t i = 0; i < attempts; ++i) {
                uint32_t pos = start + i;
                if (pos >= n)
                    pos -= n;
                const uint32_t idx = active_indices[pos].load(std::memory_order_acquire);
                if (llc != UINT8_MAX && idx < MaxSlots && entries[idx].llc.load(std::memory_order_relaxed) != llc)
                    continue;
                if (steal_from(idx)) {
                    if (last_index)
                        *last_index = idx;
                    return true;
                }
            }
            if (llc != UINT8_MAX) {
                for (uint32_t i = 0; i < n; ++i) {
                    uint32_t pos = start + i;
                    if (pos >= n)
                        pos -= n;
                    const uint32_t idx = active_indices[pos].load(std::memory_order_acquire);
                    if (idx < MaxSlots && entries[idx].llc.load(std::memory_order_relaxed) == llc)
                        continue;
                    if (steal_from(idx)) {
                        if (last_index)
                            *last_index = idx;
                        return true;
                    }
                }
            }
            return false;
        }
    };

    template <uint32_t MaxSlots>
    struct FT_API_LOCAL counter_bank {
        static constexpr size_t word_count = (MaxSlots + 63) / 64;
        worker_counter_slot slots[MaxSlots]{};
        alignas(64) std::array<std::atomic<uint64_t>, word_count> occupied_words{};
        std::atomic<uint64_t> membership_seq{0};
        fast_task::native::spin_lock lock;

        counter_bank() noexcept = default;
        counter_bank(const counter_bank&) = delete;
        counter_bank& operator=(const counter_bank&) = delete;
        counter_bank(counter_bank&&) = delete;
        counter_bank& operator=(counter_bank&&) = delete;

        uint32_t claim() noexcept {
            lock.lock();
            for (size_t w = 0; w < word_count; ++w) {
                const uint64_t word = occupied_words[w].load(std::memory_order_relaxed);
                const uint64_t free_bits = ~word;
                if (free_bits == 0)
                    continue;
                const uint32_t bit = static_cast<uint32_t>(std::countr_zero(free_bits));
                const uint32_t idx = static_cast<uint32_t>(w * 64 + bit);
                if (idx >= MaxSlots)
                    break;
                const uint64_t seq = membership_seq.load(std::memory_order_relaxed);
                membership_seq.store(seq + 1, std::memory_order_release);
                std::atomic_thread_fence(std::memory_order_seq_cst);
                slots[idx].local_nonempty.store(0, std::memory_order_relaxed);
                occupied_words[w].store(word | (1ULL << bit), std::memory_order_release);
                membership_seq.store(seq + 2, std::memory_order_release);
                lock.unlock();
                return idx;
            }
            lock.unlock();
            return UINT32_MAX;
        }

        void release(uint32_t idx) noexcept {
            if (idx >= MaxSlots)
                return;
            const size_t w = idx / 64;
            const uint32_t bit = idx % 64;
            slots[idx].local_nonempty.store(0, std::memory_order_relaxed);
            lock.lock();
            const uint64_t seq = membership_seq.load(std::memory_order_relaxed);
            membership_seq.store(seq + 1, std::memory_order_release);
            std::atomic_thread_fence(std::memory_order_seq_cst);
            const uint64_t word = occupied_words[w].load(std::memory_order_relaxed);
            occupied_words[w].store(word & ~(1ULL << bit), std::memory_order_release);
            membership_seq.store(seq + 2, std::memory_order_release);
            lock.unlock();
        }

        uint32_t active() const noexcept {
            uint32_t total = 0;
            for (size_t w = 0; w < word_count; ++w)
                total += static_cast<uint32_t>(std::popcount(occupied_words[w].load(std::memory_order_acquire)));
            return total;
        }

        bool any_local_nonempty() const noexcept {
            for (size_t w = 0; w < word_count; ++w) {
                uint64_t word = occupied_words[w].load(std::memory_order_acquire);
                while (word != 0) {
                    const uint32_t bit = static_cast<uint32_t>(std::countr_zero(word));
                    const uint32_t idx = static_cast<uint32_t>(w * 64 + bit);
                    if (idx < MaxSlots && slots[idx].local_nonempty.load(std::memory_order_acquire) != 0)
                        return true;
                    word &= (word - 1);
                }
            }
            return false;
        }

        worker_counter_fields* slot_counters(uint32_t idx) noexcept {
            if (idx >= MaxSlots)
                return nullptr;
            return &slots[idx];
        }
    };

    using global_executor_registry = executor_registry<FT_MAX_EXECUTORS, true>;
    using binded_executor_registry = executor_registry<FT_BINDED_MAX_SLOTS, true>;
}

#endif /* FAST_TASK_CORE_EXECUTOR_REGISTRY */
