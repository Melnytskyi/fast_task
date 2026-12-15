// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <new>
#include <stdexcept>
#include <thread>

#include <tasks/io/io_reactor.hpp>

#include <tasks/core/execution/context_impl.hpp>
#include <tasks/core/execution/executor_wake.hpp>
#include <tasks/core/execution/task_accounting.hpp>
#include <tasks/core/notify/pool_wake.hpp>
#include <tasks/core/pool/executor_registry.hpp>
#include <tasks/core/pool/pool_dormant.hpp>
#include <tasks/core/pool/pool_lifecycle.hpp>
#include <tasks/core/pool/pool_ops.hpp>
#include <tasks/core/pool/pool_storage.hpp>
#include <tasks/core/pool/pool_table.hpp>
#include <tasks/core/pool/router.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/util/cpu_relax.hpp>

namespace fast_task {
    namespace {
        template <class StorageT>
        StorageT& storage_as(worker_pool_storage& pool) noexcept {
            return static_cast<StorageT&>(pool);
        }

        template <class StorageT>
        const StorageT& storage_as(const worker_pool_storage& pool) noexcept {
            return static_cast<const StorageT&>(pool);
        }

        template <class StorageT>
        auto& executor_registry_of(const worker_pool_storage& base) noexcept {
            if constexpr (StorageT::uses_global_registry)
                return glob.pools.registry;
            else
                return const_cast<StorageT&>(storage_as<StorageT>(base)).registry_data;
        }

        template <class StorageT, bool IsGlobal>
        uint32_t exec_claim(worker_pool_storage& base, work_stealing_deque<task_object*>* deque, uint8_t llc) noexcept {
            if constexpr (StorageT::has_registry)
                return executor_registry_of<StorageT>(base).claim(deque, llc);
            else if constexpr (IsGlobal) {
                (void)base;
                (void)deque;
                return glob.pools.registry.claim(nullptr, llc);
            } else {
                (void)deque;
                (void)llc;
                return storage_as<StorageT>(base).registry_data.claim();
            }
        }

        template <class StorageT, bool IsGlobal>
        void exec_release(worker_pool_storage& base, uint32_t idx) noexcept {
            if constexpr (StorageT::has_registry)
                executor_registry_of<StorageT>(base).release(idx);
            else if constexpr (IsGlobal) {
                (void)base;
                glob.pools.registry.release(idx);
            } else
                storage_as<StorageT>(base).registry_data.release(idx);
        }

        template <class StorageT>
        void exec_store_flags(worker_pool_storage& base, uint32_t idx, uint8_t flags) noexcept {
            if constexpr (StorageT::has_registry)
                executor_registry_of<StorageT>(base).store_slot_flags(idx, flags);
            else {
                (void)base;
                (void)idx;
                (void)flags;
            }
        }

        template <class StorageT, bool IsGlobal>
        uint32_t exec_active(const worker_pool_storage& base) noexcept {
            if constexpr (StorageT::has_registry)
                return executor_registry_of<StorageT>(base).active();
            else if constexpr (IsGlobal) {
                (void)base;
                return glob.pools.registry.active();
            } else
                return storage_as<StorageT>(base).registry_data.active();
        }

        template <class StorageT, bool IsGlobal>
        bool exec_any_work(const worker_pool_storage& base) noexcept {
            if constexpr (StorageT::has_registry) {
                return executor_registry_of<StorageT>(base).any_work();
            } else if constexpr (IsGlobal) {
                (void)base;
                const auto& reg = glob.pools.registry;
                const uint32_t n = reg.active_count.load(std::memory_order_acquire);
                for (uint32_t pos = 0; pos < n; ++pos) {
                    const uint32_t idx = reg.active_indices[pos].load(std::memory_order_acquire);
                    if (idx < FT_MAX_EXECUTORS &&
                        reg.entries[idx].counters.local_nonempty.load(std::memory_order_acquire) != 0)
                        return true;
                }
                return false;
            } else {
                return storage_as<StorageT>(base).registry_data.any_local_nonempty();
            }
        }

        template <class StorageT, bool IsGlobal>
        worker_counter_fields* exec_counter_slot(worker_pool_storage& base, uint32_t idx) noexcept {
            if constexpr (StorageT::uses_global_registry || IsGlobal) {
                (void)base;
                return glob.pools.registry.slot_counters(idx);
            } else {
                return storage_as<StorageT>(base).registry_data.slot_counters(idx);
            }
        }

        template <class StorageT, bool IsGlobal>
        constexpr uint32_t counter_max_slots() noexcept {
            if constexpr (StorageT::uses_global_registry || IsGlobal)
                return FT_MAX_EXECUTORS;
            else
                return FT_BINDED_MAX_SLOTS;
        }

        template <class StorageT, bool IsGlobal, class Fn>
        void for_each_counter_slot(const worker_pool_storage& base, uint64_t& mem_seq_out, Fn&& fn) noexcept {
            if constexpr (StorageT::uses_global_registry || IsGlobal) {
                const auto& reg = glob.pools.registry;
                for (;;) {
                    const uint64_t m1 = reg.membership_seq.load(std::memory_order_acquire);
                    if ((m1 & 1u) != 0)
                        continue;
                    const uint32_t n = reg.active_count.load(std::memory_order_acquire);
                    for (uint32_t pos = 0; pos < n; ++pos) {
                        const uint32_t idx = reg.active_indices[pos].load(std::memory_order_acquire);
                        if (idx < FT_MAX_EXECUTORS)
                            fn(idx, reg.entries[idx].counters);
                    }
                    const uint64_t m2 = reg.membership_seq.load(std::memory_order_acquire);
                    if (m1 == m2) {
                        mem_seq_out = m1;
                        return;
                    }
                }
            } else if constexpr (StorageT::uses_local_registry) {
                const auto& reg = storage_as<StorageT>(base).registry_data;
                for (;;) {
                    const uint64_t m1 = reg.membership_seq.load(std::memory_order_acquire);
                    if ((m1 & 1u) != 0)
                        continue;
                    const uint32_t n = reg.active_count.load(std::memory_order_acquire);
                    for (uint32_t pos = 0; pos < n; ++pos) {
                        const uint32_t idx = reg.active_indices[pos].load(std::memory_order_acquire);
                        if (idx < FT_BINDED_MAX_SLOTS)
                            fn(idx, reg.entries[idx].counters);
                    }
                    const uint64_t m2 = reg.membership_seq.load(std::memory_order_acquire);
                    if (m1 == m2) {
                        mem_seq_out = m1;
                        return;
                    }
                }
            } else {
                const auto& bank = storage_as<StorageT>(base).registry_data;
                for (;;) {
                    const uint64_t m1 = bank.membership_seq.load(std::memory_order_acquire);
                    if ((m1 & 1u) != 0)
                        continue;
                    for (size_t w = 0; w < bank.word_count; ++w) {
                        uint64_t word = bank.occupied_words[w].load(std::memory_order_acquire);
                        while (word != 0) {
                            const uint32_t bit = static_cast<uint32_t>(std::countr_zero(word));
                            const uint32_t idx = static_cast<uint32_t>(w * 64 + bit);
                            if (idx < FT_BINDED_MAX_SLOTS)
                                fn(idx, bank.slots[idx]);
                            word &= (word - 1);
                        }
                    }
                    const uint64_t m2 = bank.membership_seq.load(std::memory_order_acquire);
                    if (m1 == m2) {
                        mem_seq_out = m1;
                        return;
                    }
                }
            }
        }

        template <uint32_t MaxSlots>
        struct FT_API_LOCAL exec_snapshot {
            uint64_t fold_seq = 0;
            uint64_t mem_seq = 0;
            int64_t retired = 0;
            uint64_t ext[4]{};
            uint32_t count = 0;
            uint32_t slot_idx[MaxSlots]{};
            uint64_t slot_val[MaxSlots]{};
            int64_t sum = 0;

            bool equals(const exec_snapshot& other) const noexcept {
                if (fold_seq != other.fold_seq || mem_seq != other.mem_seq ||
                    retired != other.retired || count != other.count)
                    return false;
                for (size_t i = 0; i < 4; ++i)
                    if (ext[i] != other.ext[i])
                        return false;
                for (uint32_t i = 0; i < count; ++i)
                    if (slot_idx[i] != other.slot_idx[i] || slot_val[i] != other.slot_val[i])
                        return false;
                return true;
            }

            void copy_from(const exec_snapshot& src) noexcept {
                fold_seq = src.fold_seq;
                mem_seq = src.mem_seq;
                retired = src.retired;
                for (size_t i = 0; i < 4; ++i)
                    ext[i] = src.ext[i];
                count = src.count;
                for (uint32_t i = 0; i < count; ++i) {
                    slot_idx[i] = src.slot_idx[i];
                    slot_val[i] = src.slot_val[i];
                }
                sum = src.sum;
            }
        };

        template <class StorageT, bool IsGlobal, uint32_t MaxSlots>
        void sample_exec(const worker_pool_storage& base, exec_snapshot<MaxSlots>& out) noexcept {
            for (;;) {
                const uint64_t f1 = base.runtime.fold_seq.load(std::memory_order_acquire);
                if ((f1 & 1u) != 0)
                    continue;
                int64_t sum = base.runtime.retired_exec_delta.load(std::memory_order_acquire);
                out.retired = sum;
                for (size_t i = 0; i < 4; ++i) {
                    const uint64_t v = base.runtime.external_shards[i].exec_packed.load(std::memory_order_acquire);
                    out.ext[i] = v;
                    sum += unpack_exec_delta(v);
                }
                uint32_t cnt = 0;
                uint64_t m_seq = 0;
                for_each_counter_slot<StorageT, IsGlobal>(base, m_seq, [&](uint32_t idx, const worker_counter_fields& f) noexcept {
                    const uint64_t v = f.exec_packed.load(std::memory_order_acquire);
                    if (cnt < MaxSlots) {
                        out.slot_idx[cnt] = idx;
                        out.slot_val[cnt] = v;
                        ++cnt;
                    }
                    sum += unpack_exec_delta(v);
                });
                const uint64_t f2 = base.runtime.fold_seq.load(std::memory_order_acquire);
                if (f1 == f2) {
                    out.fold_seq = f1;
                    out.mem_seq = m_seq;
                    out.count = cnt;
                    out.sum = sum;
                    return;
                }
            }
        }

        template <class T>
        struct FT_API_LOCAL snapshot_holder {
            static constexpr bool use_heap = sizeof(T) > 1024;

            struct FT_API_LOCAL empty_t {};
            std::conditional_t<use_heap, empty_t, T> inline_val{};
            std::conditional_t<use_heap, T*, empty_t> heap_ptr = {};

            snapshot_holder() noexcept {
                if constexpr (use_heap)
                    heap_ptr = new (std::nothrow) T();
            }

            ~snapshot_holder() {
                if constexpr (use_heap)
                    delete heap_ptr;
            }

            snapshot_holder(const snapshot_holder&) = delete;
            snapshot_holder& operator=(const snapshot_holder&) = delete;

            explicit operator bool() const noexcept {
                if constexpr (use_heap)
                    return heap_ptr != nullptr;
                else
                    return true;
            }

            T& get() noexcept {
                if constexpr (use_heap)
                    return *heap_ptr;
                else
                    return inline_val;
            }
        };

        template <class StorageT, bool IsGlobal, counter_mode C>
        size_t counter_executing(const worker_pool_storage& base, int64_t threshold) noexcept {
            if constexpr (C == counter_mode::disabled) {
                (void)base;
                (void)threshold;
                return 0;
            } else {
                constexpr uint32_t max_slots = counter_max_slots<StorageT, IsGlobal>();
                snapshot_holder<exec_snapshot<max_slots>> s1_h;
                if (!s1_h)
                    return 0;
                auto& s1 = s1_h.get();
                sample_exec<StorageT, IsGlobal>(base, s1);
                if (s1.sum > threshold && s1.sum >= 0)
                    return static_cast<size_t>(s1.sum);

                snapshot_holder<exec_snapshot<max_slots>> s2_h;
                if (!s2_h)
                    return s1.sum >= 0 ? static_cast<size_t>(s1.sum) : 0;
                auto& s2 = s2_h.get();
                unsigned negative_stable_spins = 0;
                constexpr unsigned max_negative_stable_spins = 64;
                constexpr unsigned max_retries = 64;
                for (unsigned retries = 0; retries < max_retries; ++retries) {
                    std::atomic_thread_fence(std::memory_order_seq_cst);
                    sample_exec<StorageT, IsGlobal>(base, s2);
                    if (s1.equals(s2)) {
                        if (s2.sum >= 0)
                            return static_cast<size_t>(s2.sum);
                        if (++negative_stable_spins >= max_negative_stable_spins) {
                            std::lock_guard<fast_task::native::spin_lock> fold_lk(base.runtime.counter_fold_lock);
                            sample_exec<StorageT, IsGlobal>(base, s2);
                            if (s2.sum >= 0)
                                return static_cast<size_t>(s2.sum);
                            return (threshold == 0) ? 1 : 0;
                        }
                        std::this_thread::yield();
                    } else if (s2.sum > threshold && s2.sum >= 0) {
                        return static_cast<size_t>(s2.sum);
                    } else {
                        negative_stable_spins = 0;
                        std::this_thread::yield();
                    }
                    s1.copy_from(s2);
                }
                {
                    std::lock_guard<fast_task::native::spin_lock> fold_lk(base.runtime.counter_fold_lock);
                    sample_exec<StorageT, IsGlobal>(base, s2);
                    if (s2.sum >= 0)
                        return static_cast<size_t>(s2.sum);
                }
                return (threshold == 0) ? 1 : 0;
            }
        }

        template <class StorageT, bool IsGlobal, counter_mode C>
        uint32_t counter_in_run(const worker_pool_storage& base) noexcept {
            if constexpr (C == counter_mode::disabled) {
                (void)base;
                return 0;
            } else {
                for (;;) {
                    const uint64_t f1 = base.runtime.fold_seq.load(std::memory_order_acquire);
                    if ((f1 & 1u) != 0)
                        continue;
                    int64_t sum = base.runtime.retired_in_run.load(std::memory_order_acquire);
                    for (size_t i = 0; i < 4; ++i)
                        sum += base.runtime.external_shards[i].in_run_delta.load(std::memory_order_acquire);
                    uint64_t m_seq = 0;
                    for_each_counter_slot<StorageT, IsGlobal>(base, m_seq, [&](uint32_t, const worker_counter_fields& f) noexcept {
                        sum += f.in_run_delta.load(std::memory_order_acquire);
                    });
                    const uint64_t f2 = base.runtime.fold_seq.load(std::memory_order_acquire);
                    if (f1 == f2)
                        return sum > 0 ? static_cast<uint32_t>(sum) : 0u;
                }
            }
        }

        template <class StorageT, bool IsGlobal, counter_mode C>
        uint64_t counter_completed(const worker_pool_storage& base) noexcept {
            if constexpr (C == counter_mode::disabled) {
                (void)base;
                return 0;
            } else {
                for (;;) {
                    const uint64_t f1 = base.runtime.fold_seq.load(std::memory_order_acquire);
                    if ((f1 & 1u) != 0)
                        continue;
                    uint64_t sum = base.runtime.retired_completed.load(std::memory_order_acquire);
                    for (size_t i = 0; i < 4; ++i)
                        sum += base.runtime.external_shards[i].completed.load(std::memory_order_acquire);
                    uint64_t m_seq = 0;
                    for_each_counter_slot<StorageT, IsGlobal>(base, m_seq, [&](uint32_t, const worker_counter_fields& f) noexcept {
                        sum += f.completed.load(std::memory_order_acquire);
                    });
                    const uint64_t f2 = base.runtime.fold_seq.load(std::memory_order_acquire);
                    if (f1 == f2)
                        return sum;
                }
            }
        }

        inline uint64_t mix_token(uint64_t h, uint64_t v) noexcept {
            v += 0x9e3779b97f4a7c15ULL;
            v = (v ^ (v >> 30)) * 0xbf58476d1ce4e5b9ULL;
            v = (v ^ (v >> 27)) * 0x94d049bb133111ebULL;
            v ^= (v >> 31);
            h ^= v + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
            return h;
        }

        template <class StorageT, bool IsGlobal>
        uint32_t counter_busy_count(const worker_pool_storage& base) noexcept {
            uint32_t busy = unpack_overflow_busy_count(base.runtime.overflow_busy_packed.load(std::memory_order_acquire));
            uint64_t m_seq = 0;
            for_each_counter_slot<StorageT, IsGlobal>(base, m_seq, [&](uint32_t, const worker_counter_fields& f) noexcept {
                if (unpack_busy_flag(f.busy_packed.load(std::memory_order_acquire)))
                    ++busy;
            });
            return busy;
        }

        template <uint32_t MaxSlots>
        struct FT_API_LOCAL busy_snapshot {
            uint64_t mem_seq = 0;
            uint64_t overflow_busy_packed = 0;
            uint32_t count = 0;
            uint32_t slot_idx[MaxSlots]{};
            uint32_t slot_busy[MaxSlots]{};

            bool equals(const busy_snapshot& other) const noexcept {
                if (mem_seq != other.mem_seq || overflow_busy_packed != other.overflow_busy_packed || count != other.count)
                    return false;
                for (uint32_t i = 0; i < count; ++i)
                    if (slot_idx[i] != other.slot_idx[i] || slot_busy[i] != other.slot_busy[i])
                        return false;
                return true;
            }

            void copy_from(const busy_snapshot& src) noexcept {
                mem_seq = src.mem_seq;
                overflow_busy_packed = src.overflow_busy_packed;
                count = src.count;
                for (uint32_t i = 0; i < count; ++i) {
                    slot_idx[i] = src.slot_idx[i];
                    slot_busy[i] = src.slot_busy[i];
                }
            }
        };

        template <class StorageT, bool IsGlobal, counter_mode C>
        bool counter_quiescent_snapshot(const worker_pool_storage& base, uint64_t& token_out) noexcept {
            if constexpr (C == counter_mode::enabled) {
                if (glob.driver.polling.load(std::memory_order_acquire) ||
                    !glob.timing.wheel.empty_of_live_timers() ||
                    io::io_reactor::has_active_or_pending_io() ||
                    io::io_reactor::has_active_callbacks())
                    return false;
                constexpr uint32_t max_slots = counter_max_slots<StorageT, IsGlobal>();
                snapshot_holder<exec_snapshot<max_slots>> s1_h;
                snapshot_holder<exec_snapshot<max_slots>> s2_h;
                if (!s1_h || !s2_h)
                    return false;
                auto& s1 = s1_h.get();
                auto& s2 = s2_h.get();
                sample_exec<StorageT, IsGlobal>(base, s1);
                if (s1.sum > 0)
                    return false;

                unsigned negative_stable_spins = 0;
                constexpr unsigned max_negative_stable_spins = 64;
                constexpr unsigned max_retries = 32;
                unsigned retries = 0;
                for (;;) {
                    if (++retries > max_retries)
                        return false;
                    std::atomic_thread_fence(std::memory_order_seq_cst);
                    if (glob.driver.polling.load(std::memory_order_acquire) ||
                        !glob.timing.wheel.empty_of_live_timers() ||
                        io::io_reactor::has_active_or_pending_io() ||
                        io::io_reactor::has_active_callbacks())
                        return false;
                    sample_exec<StorageT, IsGlobal>(base, s2);
                    if (s1.equals(s2)) {
                        if (s2.sum == 0)
                            break;
                        if (s2.sum > 0)
                            return false;
                        if (++negative_stable_spins >= max_negative_stable_spins) {
                            std::lock_guard<fast_task::native::spin_lock> fold_lk(base.runtime.counter_fold_lock);
                            sample_exec<StorageT, IsGlobal>(base, s2);
                            if (s2.sum != 0)
                                return false;
                            break;
                        }
                        std::this_thread::yield();
                    } else if (s2.sum > 0) {
                        return false;
                    } else {
                        negative_stable_spins = 0;
                        std::this_thread::yield();
                    }
                    s1.copy_from(s2);
                }
                if (counter_in_run<StorageT, IsGlobal, C>(base) != 0)
                    return false;
                if (base.ops.queue.pending(base) != 0 || base.ops.executors.any_work(base))
                    return false;
                uint64_t h = 0x517cc1b727220a95ULL;
                h = mix_token(h, s2.fold_seq);
                h = mix_token(h, s2.mem_seq);
                h = mix_token(h, static_cast<uint64_t>(s2.retired));
                for (size_t i = 0; i < 4; ++i)
                    h = mix_token(h, s2.ext[i]);
                h = mix_token(h, s2.count);
                for (uint32_t i = 0; i < s2.count; ++i) {
                    h = mix_token(h, s2.slot_idx[i]);
                    h = mix_token(h, s2.slot_val[i]);
                }
                token_out = h;
                return true;
            } else {
                constexpr uint32_t max_slots = counter_max_slots<StorageT, IsGlobal>();
                auto sample_busy = [&](busy_snapshot<max_slots>& out) noexcept -> bool {
                    const uint64_t ob = base.runtime.overflow_busy_packed.load(std::memory_order_acquire);
                    if (unpack_overflow_busy_count(ob) != 0)
                        return false;
                    uint32_t cnt = 0;
                    bool any_busy = false;
                    uint64_t m_seq = 0;
                    for_each_counter_slot<StorageT, IsGlobal>(base, m_seq, [&](uint32_t idx, const worker_counter_fields& f) noexcept {
                        const uint32_t bp = f.busy_packed.load(std::memory_order_acquire);
                        if (unpack_busy_flag(bp))
                            any_busy = true;
                        if (cnt < max_slots) {
                            out.slot_idx[cnt] = idx;
                            out.slot_busy[cnt] = bp;
                            ++cnt;
                        }
                    });
                    const uint64_t ob2 = base.runtime.overflow_busy_packed.load(std::memory_order_acquire);
                    if (any_busy || ob2 != ob || unpack_overflow_busy_count(ob2) != 0)
                        return false;
                    out.mem_seq = m_seq;
                    out.overflow_busy_packed = ob2;
                    out.count = cnt;
                    return true;
                };

                snapshot_holder<busy_snapshot<max_slots>> b1_h;
                snapshot_holder<busy_snapshot<max_slots>> b2_h;
                if (!b1_h || !b2_h)
                    return false;
                auto& b1 = b1_h.get();
                auto& b2 = b2_h.get();
                if (glob.driver.polling.load(std::memory_order_acquire) ||
                    !glob.timing.wheel.empty_of_live_timers() ||
                    io::io_reactor::has_active_or_pending_io() ||
                    io::io_reactor::has_active_callbacks())
                    return false;
                if (!sample_busy(b1))
                    return false;
                if (base.ops.queue.pending(base) != 0 || base.ops.executors.any_work(base))
                    return false;

                constexpr unsigned max_retries = 32;
                for (unsigned retries = 0; retries < max_retries; ++retries) {
                    std::atomic_thread_fence(std::memory_order_seq_cst);

                    if (glob.driver.polling.load(std::memory_order_acquire) ||
                        !glob.timing.wheel.empty_of_live_timers() ||
                        io::io_reactor::has_active_or_pending_io() ||
                        io::io_reactor::has_active_callbacks())
                        return false;
                    if (base.ops.queue.pending(base) != 0 || base.ops.executors.any_work(base))
                        return false;
                    if (!sample_busy(b2))
                        return false;
                    if (b1.equals(b2)) {
                        uint64_t h = 0x517cc1b727220a95ULL;
                        h = mix_token(h, b2.mem_seq);
                        h = mix_token(h, b2.overflow_busy_packed);
                        h = mix_token(h, b2.count);
                        for (uint32_t i = 0; i < b2.count; ++i) {
                            h = mix_token(h, b2.slot_idx[i]);
                            h = mix_token(h, b2.slot_busy[i]);
                        }
                        token_out = h;
                        return true;
                    }
                    b1.copy_from(b2);
                    std::this_thread::yield();
                }
                return false;
            }
        }

        template <class StorageT, bool IsGlobal, counter_mode C>
        bool counter_quiescent_other_snapshot(
            const worker_pool_storage& base,
            uint32_t self_slot,
            bool self_has_counter_slot,
            uint64_t& token_out
        ) noexcept {
            if constexpr (C == counter_mode::enabled) {
                (void)self_slot;
                (void)self_has_counter_slot;
                constexpr uint32_t max_slots = counter_max_slots<StorageT, IsGlobal>();
                snapshot_holder<exec_snapshot<max_slots>> s1_h;
                snapshot_holder<exec_snapshot<max_slots>> s2_h;
                if (!s1_h || !s2_h)
                    return false;
                auto& s1 = s1_h.get();
                auto& s2 = s2_h.get();
                sample_exec<StorageT, IsGlobal>(base, s1);
                if (s1.sum > 1)
                    return false;

                unsigned negative_stable_spins = 0;
                constexpr unsigned max_negative_stable_spins = 64;
                constexpr unsigned max_retries = 32;
                for (unsigned retries = 0; ; ) {
                    if (++retries > max_retries)
                        return false;
                    std::atomic_thread_fence(std::memory_order_seq_cst);
                    sample_exec<StorageT, IsGlobal>(base, s2);
                    if (s1.equals(s2)) {
                        if (s2.sum == 1)
                            break;
                        if (s2.sum > 1 || s2.sum == 0)
                            return false;
                        if (++negative_stable_spins >= max_negative_stable_spins)
                            return false;
                        std::this_thread::yield();
                    } else if (s2.sum > 1) {
                        return false;
                    } else {
                        negative_stable_spins = 0;
                        std::this_thread::yield();
                    }
                    s1.copy_from(s2);
                }
                if (base.ops.queue.pending(base) != 0 || base.ops.executors.any_work(base))
                    return false;
                uint64_t h = 0x517cc1b727220a95ULL;
                h = mix_token(h, s2.fold_seq);
                h = mix_token(h, s2.mem_seq);
                h = mix_token(h, static_cast<uint64_t>(s2.retired));
                for (size_t i = 0; i < 4; ++i)
                    h = mix_token(h, s2.ext[i]);
                h = mix_token(h, s2.count);
                for (uint32_t i = 0; i < s2.count; ++i) {
                    h = mix_token(h, s2.slot_idx[i]);
                    h = mix_token(h, s2.slot_val[i]);
                }
                token_out = h;
                return true;
            } else {
                constexpr uint32_t max_slots = counter_max_slots<StorageT, IsGlobal>();
                auto sample_busy_other = [&](busy_snapshot<max_slots>& out) noexcept -> bool {
                    const uint64_t ob = base.runtime.overflow_busy_packed.load(std::memory_order_acquire);
                    const uint32_t ob_limit = self_has_counter_slot ? 0u : 1u;
                    if (unpack_overflow_busy_count(ob) > ob_limit)
                        return false;
                    uint32_t cnt = 0;
                    bool any_busy = false;
                    uint64_t m_seq = 0;
                    for_each_counter_slot<StorageT, IsGlobal>(base, m_seq, [&](uint32_t idx, const worker_counter_fields& f) noexcept {
                        if (self_has_counter_slot && idx == self_slot)
                            return;
                        const uint32_t bp = f.busy_packed.load(std::memory_order_acquire);
                        if (unpack_busy_flag(bp))
                            any_busy = true;
                        if (cnt < max_slots) {
                            out.slot_idx[cnt] = idx;
                            out.slot_busy[cnt] = bp;
                            ++cnt;
                        }
                    });
                    const uint64_t ob2 = base.runtime.overflow_busy_packed.load(std::memory_order_acquire);
                    if (any_busy || ob2 != ob || unpack_overflow_busy_count(ob2) > ob_limit)
                        return false;
                    out.mem_seq = m_seq;
                    out.overflow_busy_packed = ob2;
                    out.count = cnt;
                    return true;
                };

                snapshot_holder<busy_snapshot<max_slots>> b1_h;
                snapshot_holder<busy_snapshot<max_slots>> b2_h;
                if (!b1_h || !b2_h)
                    return false;
                auto& b1 = b1_h.get();
                auto& b2 = b2_h.get();
                if (!sample_busy_other(b1))
                    return false;
                if (base.ops.queue.pending(base) != 0 || base.ops.executors.any_work(base))
                    return false;

                constexpr unsigned max_retries = 32;
                for (unsigned retries = 0; retries < max_retries; ++retries) {
                    std::atomic_thread_fence(std::memory_order_seq_cst);

                    if (base.ops.queue.pending(base) != 0 || base.ops.executors.any_work(base))
                        return false;
                    if (!sample_busy_other(b2))
                        return false;
                    if (b1.equals(b2)) {
                        uint64_t h = 0x517cc1b727220a95ULL;
                        h = mix_token(h, b2.mem_seq);
                        h = mix_token(h, b2.overflow_busy_packed);
                        h = mix_token(h, b2.count);
                        for (uint32_t i = 0; i < b2.count; ++i) {
                            h = mix_token(h, b2.slot_idx[i]);
                            h = mix_token(h, b2.slot_busy[i]);
                        }
                        token_out = h;
                        return true;
                    }
                    b1.copy_from(b2);
                    std::this_thread::yield();
                }
                return false;
            }
        }

        template <class StorageT, bool IsGlobal, counter_mode C>
        bool counter_quiescent(const worker_pool_storage& base) noexcept {
            uint64_t unused = 0;
            return counter_quiescent_snapshot<StorageT, IsGlobal, C>(base, unused);
        }

        inline bool pool_accepts_wake(const worker_pool_storage& pool) noexcept {
            return !pool.runtime.paused.load(std::memory_order_relaxed);
        }

        inline void pool_wake_dormant(worker_pool_storage& pool) noexcept {
            if (pool.threads.dormant() != 0)
                pool.dormant_event.notify_one();
        }

        template <scheduler::idle_policy I, driver_mode D>
        void wake_work_for(worker_pool_storage& pool) noexcept {
            if constexpr (I == scheduler::idle_policy::wait) {
                if (pool.work_event.notify_one())
                    return;
            } else {
                std::atomic_thread_fence(std::memory_order_seq_cst);
                if (pool.host_waiters.load(std::memory_order_relaxed) != 0) {
                    if (pool.work_event.notify_one())
                        return;
                }
            }
            if constexpr (D == driver_mode::enabled)
                wake_driver_if_parked(pool.pool_index);
        }

        template <scheduler::idle_policy I, driver_mode D>
        void wake_work_all_for(worker_pool_storage& pool) noexcept {
            if constexpr (I == scheduler::idle_policy::wait) {
                pool.work_event.notify_all();
            } else {
                std::atomic_thread_fence(std::memory_order_seq_cst);
                if (pool.host_waiters.load(std::memory_order_relaxed) != 0)
                    pool.work_event.notify_all();
            }
            if constexpr (D == driver_mode::enabled)
                wake_driver_if_parked(pool.pool_index);
        }

        template <scheduler::idle_policy I, worker_scale S, driver_mode D>
        inline void pool_wake_work_for(worker_pool_storage& pool) noexcept {
            wake_work_for<I, D>(pool);
            if constexpr (S == worker_scale::dynamic)
                pool_wake_dormant(pool);
        }

        inline void mark_global_queue_nonempty(worker_pool_storage& pool) noexcept {
            std::atomic_thread_fence(std::memory_order_seq_cst);
            if (!pool.global_queue_nonempty.load(std::memory_order_relaxed))
                pool.global_queue_nonempty.store(true, std::memory_order_release);
        }

        template <class StorageT, scheduler::idle_policy I, bool IsGlobal, worker_scale S, counter_mode C, driver_mode D>
        bool ws_enqueue(worker_pool_storage& base, executors_local* loc, task_object* raw) noexcept {
            auto& pool = storage_as<StorageT>(base);

            if (!raw) {
                pool.queue_data.tasks.enqueue(nullptr);
                if (pool_accepts_wake(pool))
                    pool_wake_work_for<I, S, D>(pool);
                return true;
            }

            const bool self_publish = loc && loc->curr_task && &get_data(loc->curr_task) == raw;
            if constexpr (StorageT::has_registry) {
                if (!self_publish && loc && loc->owner_pool == &base &&
                    loc->counter_slot != nullptr &&
                    (loc->is_task_thread || loc->registry_slot != UINT32_MAX) &&
                    loc->local_tasks.emplace(raw)) {
                    mark_local_nonempty(loc, base);
                    if ((loc->local_tasks.size() > 1 || loc->curr_task != nullptr || !loc->is_busy) &&
                        pool_accepts_wake(pool))
                        pool_wake_work_for<I, S, D>(pool);
                    return true;
                }
            } else {
                if (!self_publish && loc && loc->owner_pool == &base &&
                    (loc->is_task_thread || (loc->is_busy && loc->is_spawned)) &&
                    loc->counter_slot != nullptr &&
                    loc->local_tasks.emplace(raw)) {
                    mark_local_nonempty(loc, base);
                    if ((loc->local_tasks.size() > 1 || loc->curr_task != nullptr) && pool_accepts_wake(pool))
                        pool_wake_work_for<I, S, D>(pool);
                    return true;
                }
            }

            if constexpr (IsGlobal && C == counter_mode::enabled) {
                if (!can_be_scheduled_task_to_hot())
                    pool.queue_data.cold_tasks.enqueue(raw);
                else
                    pool.queue_data.tasks.enqueue(raw);
            } else {
                pool.queue_data.tasks.enqueue(raw);
            }
            mark_global_queue_nonempty(pool);
            if (pool_accepts_wake(pool))
                pool_wake_work_for<I, S, D>(pool);
            return false;
        }

        template <class StorageT>
        bool ws_requeue(worker_pool_storage& base, task_object* raw) noexcept {
            auto& pool = storage_as<StorageT>(base);
            pool.queue_data.tasks.enqueue(raw);
            if (raw)
                mark_global_queue_nonempty(pool);
            return true;
        }

        template <class StorageT>
        bool ws_enqueue_cold(worker_pool_storage& base, task_object* raw) noexcept {
            auto& pool = storage_as<StorageT>(base);
            pool.queue_data.cold_tasks.enqueue(raw);
            if (raw)
                mark_global_queue_nonempty(pool);
            return true;
        }

        template <class StorageT, bool IsGlobal, counter_mode C>
        size_t ws_dequeue_bulk(worker_pool_storage& base, executors_local* loc, task_object** out, size_t max) noexcept {
            auto& pool = storage_as<StorageT>(base);
            size_t count = pool.queue_data.tasks.try_dequeue_bulk(out, max);
            if constexpr (IsGlobal && C == counter_mode::enabled) {
                if (count == 0 && can_be_scheduled_task_to_hot())
                    count = pool.queue_data.cold_tasks.try_dequeue_bulk(out, max);
            }
            if (count == 0 && pool.global_queue_nonempty.load(std::memory_order_relaxed)) {
                pool.global_queue_nonempty.store(false, std::memory_order_seq_cst);
                bool still_nonempty = pool.queue_data.tasks.size_approx() != 0;
                if constexpr (IsGlobal && C == counter_mode::enabled) {
                    if (!still_nonempty && can_be_scheduled_task_to_hot())
                        still_nonempty = pool.queue_data.cold_tasks.size_approx() != 0;
                }
                if (still_nonempty)
                    mark_global_queue_nonempty(pool);
            }
            (void)loc;
            return count;
        }

        template <class StorageT, bool IsGlobal, counter_mode C>
        bool ws_has_queued_work(const worker_pool_storage& base, const executors_local* loc) noexcept {
            if (loc && loc->local_tasks.size() != 0)
                return true;
            const auto& pool = storage_as<StorageT>(base);
            if (pool.queue_data.tasks.size_approx() != 0)
                return true;
            if constexpr (IsGlobal && C == counter_mode::enabled) {
                if (pool.queue_data.cold_tasks.size_approx() != 0 && can_be_scheduled_task_to_hot())
                    return true;
            }
            return false;
        }

        template <class StorageT, bool IsGlobal, counter_mode C>
        bool ws_has_runnable_work(const worker_pool_storage& base, const executors_local* loc) noexcept {
            if (ws_has_queued_work<StorageT, IsGlobal, C>(base, loc))
                return true;
            if constexpr (StorageT::has_registry)
                return executor_registry_of<StorageT>(base).any_work();
            else
                return false;
        }

        inline size_t priority_index(task_object* raw) noexcept {
            const size_t idx = static_cast<size_t>(raw->get_priority());
            return idx < priority_level_count ? idx : priority_level_count - 1;
        }

        template <class StorageT, scheduler::idle_policy I, bool IsGlobal, worker_scale S, counter_mode C, driver_mode D>
        bool pf_enqueue(worker_pool_storage& base, executors_local* loc, task_object* raw) noexcept {
            auto& pool = storage_as<StorageT>(base);
            (void)loc;

            if (!raw) {
                pool.queue_data.tasks[priority_level_count - 1].enqueue(nullptr);
                if (pool_accepts_wake(pool))
                    pool_wake_work_for<I, S, D>(pool);
                return false;
            }

            if constexpr (IsGlobal && C == counter_mode::enabled) {
                if (!can_be_scheduled_task_to_hot())
                    pool.queue_data.cold_tasks.enqueue(raw);
                else
                    pool.queue_data.tasks[priority_index(raw)].enqueue(raw);
            } else {
                pool.queue_data.tasks[priority_index(raw)].enqueue(raw);
            }
            mark_global_queue_nonempty(pool);
            if (pool_accepts_wake(pool))
                pool_wake_work_for<I, S, D>(pool);
            return false;
        }

        template <class StorageT>
        bool pf_requeue(worker_pool_storage& base, task_object* raw) noexcept {
            auto& pool = storage_as<StorageT>(base);
            if (!raw) {
                pool.queue_data.tasks[priority_level_count - 1].enqueue(nullptr);
            } else {
                pool.queue_data.tasks[priority_index(raw)].enqueue(raw);
                mark_global_queue_nonempty(pool);
            }
            return true;
        }

        template <class StorageT>
        bool pf_enqueue_cold(worker_pool_storage& base, task_object* raw) noexcept {
            auto& pool = storage_as<StorageT>(base);
            pool.queue_data.cold_tasks.enqueue(raw);
            if (raw)
                mark_global_queue_nonempty(pool);
            return true;
        }

        template <class StorageT, bool IsGlobal, counter_mode C>
        size_t pf_dequeue_bulk(worker_pool_storage& base, executors_local* loc, task_object** out, size_t max) noexcept {
            auto& pool = storage_as<StorageT>(base);
            (void)loc;
            if (max == 0)
                return 0;
            for (size_t level = priority_level_count; level-- > 0;) {
                task_object* raw = nullptr;
                if (pool.queue_data.tasks[level].try_dequeue(raw)) {
                    out[0] = raw;
                    return 1;
                }
            }
            if constexpr (IsGlobal && C == counter_mode::enabled) {
                if (can_be_scheduled_task_to_hot()) {
                    task_object* raw = nullptr;
                    if (pool.queue_data.cold_tasks.try_dequeue(raw)) {
                        out[0] = raw;
                        return 1;
                    }
                }
            }
            if (pool.global_queue_nonempty.load(std::memory_order_relaxed)) {
                pool.global_queue_nonempty.store(false, std::memory_order_seq_cst);
                bool still_nonempty = false;
                for (size_t level = 0; level < priority_level_count; ++level) {
                    if (pool.queue_data.tasks[level].size_approx() != 0) {
                        still_nonempty = true;
                        break;
                    }
                }
                if constexpr (IsGlobal && C == counter_mode::enabled) {
                    if (!still_nonempty && can_be_scheduled_task_to_hot())
                        still_nonempty = pool.queue_data.cold_tasks.size_approx() != 0;
                }
                if (still_nonempty)
                    mark_global_queue_nonempty(pool);
            }
            return 0;
        }

        template <class StorageT, bool IsGlobal, counter_mode C>
        bool pf_has_queued_work(const worker_pool_storage& base, const executors_local* loc) noexcept {
            if (loc && loc->local_tasks.size() != 0)
                return true;
            const auto& pool = storage_as<StorageT>(base);
            for (size_t level = 0; level < priority_level_count; ++level) {
                if (pool.queue_data.tasks[level].size_approx() != 0)
                    return true;
            }
            if constexpr (IsGlobal && C == counter_mode::enabled) {
                if (pool.queue_data.cold_tasks.size_approx() != 0 && can_be_scheduled_task_to_hot())
                    return true;
            }
            return false;
        }

        template <class StorageT, bool IsGlobal, counter_mode C>
        bool pf_has_runnable_work(const worker_pool_storage& base, const executors_local* loc) noexcept {
            return pf_has_queued_work<StorageT, IsGlobal, C>(base, loc);
        }

        constexpr unsigned spin_budget = 8192;
        constexpr unsigned spin_interval_cap = 1024;

        template <worker_scale S>
        inline uint16_t max_spinners(const worker_pool_storage& pool) noexcept {
            if constexpr (S == worker_scale::single_fixed) {
                (void)pool;
                return 1;
            } else {
                const uint16_t live = pool.threads.live();
                return live <= 1 ? 1 : 2;
            }
        }

        template <bool (*HasQueued)(const worker_pool_storage&, const executors_local*) noexcept, worker_scale S>
        inline bool spin_before_park(worker_pool_storage& pool, executors_local* loc) noexcept {
            scheduler_event& work_event = pool.work_event;
            spinner_ticket ticket(work_event.line());
            if (!ticket.try_acquire(max_spinners<S>(pool)))
                return false;

            const uint32_t epoch = work_event.current_epoch();
            unsigned budget = spin_budget;
            unsigned pause = 32;
            bool found = false;
            while (budget != 0) {
                const unsigned slice = pause < budget ? pause : budget;
                for (unsigned i = 0; i < slice; ++i)
                    cpu_relax();
                budget -= slice;

                if (scheduler_stopping() ||
                    pool.runtime.stop_requested.load(std::memory_order_relaxed) ||
                    glob.stw.request.load(std::memory_order_relaxed) ||
                    HasQueued(pool, loc) || work_event.current_epoch() != epoch) {
                    found = true;
                    break;
                }

                if (pause < spin_interval_cap)
                    pause <<= 1;
            }

            ticket.release();
            if (found && HasQueued(pool, loc))
                work_event.cascade();
            return found;
        }

        template <bool (*HasQueued)(const worker_pool_storage&, const executors_local*) noexcept,
                  bool (*HasRunnable)(const worker_pool_storage&, const executors_local*) noexcept,
                  worker_scale S,
                  driver_mode D>
        bool wait_until_with(worker_pool_storage& base, executors_local* loc, fast_task::time_point deadline) noexcept {
            const bool allow_driver = (D != driver_mode::enabled) || (loc && loc->driver_polling_enabled);
            if (allow_driver && deadline == fast_task::time_point::max() && spin_before_park<HasQueued, S>(base, loc))
                return true;

            auto pred = [&base, loc] {
                if (scheduler_stopping() ||
                    base.runtime.stop_requested.load(std::memory_order_acquire))
                    return true;
                if constexpr (D == driver_mode::enabled) {
                    if (driver_claimable<std::memory_order_seq_cst>(loc))
                        return true;
                }
                if constexpr (S == worker_scale::dynamic) {
                    if (base.threads.surplus())
                        return true;
                }
                return HasRunnable(base, loc);
            };
            if constexpr (D == driver_mode::enabled) {
                if (loc && !loc->driver_polling_enabled) {
                    base.non_driver_host_waiters.fetch_add(1, std::memory_order_seq_cst);
                    base.work_event.wait(pred, deadline);
                    base.non_driver_host_waiters.fetch_sub(1, std::memory_order_seq_cst);
                    return true;
                }
                if (loc && !loc->is_spawned) {
                    base.driver_host_waiters.fetch_add(1, std::memory_order_seq_cst);
                    base.work_event.wait(pred, deadline);
                    base.driver_host_waiters.fetch_sub(1, std::memory_order_seq_cst);
                    return true;
                }
            }
            base.work_event.wait(pred, deadline);
            return true;
        }

        constexpr unsigned probe_burst = 32;

        template <bool (*HasRunnable)(const worker_pool_storage&, const executors_local*) noexcept,
                  worker_scale S,
                  driver_mode D>
        bool busy_spin_until(worker_pool_storage& base, executors_local* loc, fast_task::time_point deadline) noexcept {
            for (unsigned bursts = 0;; ++bursts) {
                if (scheduler_stopping() ||
                    base.runtime.stop_requested.load(std::memory_order_acquire))
                    return true;
                if constexpr (S == worker_scale::dynamic) {
                    if (base.threads.surplus())
                        return true;
                }

                if (base.runtime.paused.load(std::memory_order_acquire)) {
                    auto pred = [&base, loc] {
                        if (scheduler_stopping() ||
                            base.runtime.stop_requested.load(std::memory_order_acquire) ||
                            !base.runtime.paused.load(std::memory_order_acquire))
                            return true;
                        if constexpr (D == driver_mode::enabled) {
                            if (loc && driver_claimable<std::memory_order_seq_cst>(loc) && glob.driver.driver_needed())
                                return true;
                        } else {
                            (void)loc;
                        }
                        if constexpr (S == worker_scale::dynamic) {
                            if (base.threads.surplus())
                                return true;
                        }
                        return false;
                    };
                    return base.dormant_event.wait(pred, deadline);
                }

                if constexpr (D == driver_mode::enabled) {
                    if (driver_claimable<std::memory_order_acquire>(loc))
                        return true;
                }
                if (HasRunnable(base, loc))
                    return true;

                for (unsigned i = 0; i < probe_burst; ++i)
                    cpu_relax();

                if ((bursts & 0x1F) == 0) {
                    std::this_thread::yield();
                    if (deadline != fast_task::time_point::max() && fast_task::clock::now() >= deadline)
                        return false;
                }
            }
        }

        template <class StorageT>
        void ws_drain_all(worker_pool_storage& base, std::vector<task_object*>& out) noexcept {
            auto& pool = storage_as<StorageT>(base);
            task_object* raw = nullptr;
            while (pool.queue_data.tasks.try_dequeue(raw)) {
                if (raw)
                    out.push_back(raw);
            }
            while (pool.queue_data.cold_tasks.try_dequeue(raw)) {
                if (raw)
                    out.push_back(raw);
            }
            pool.global_queue_nonempty.store(false, std::memory_order_relaxed);
        }

        template <class StorageT>
        void pf_drain_all(worker_pool_storage& base, std::vector<task_object*>& out) noexcept {
            auto& pool = storage_as<StorageT>(base);
            task_object* raw = nullptr;
            for (auto& queue : pool.queue_data.tasks) {
                while (queue.try_dequeue(raw)) {
                    if (raw)
                        out.push_back(raw);
                }
            }
            while (pool.queue_data.cold_tasks.try_dequeue(raw)) {
                if (raw)
                    out.push_back(raw);
            }
            pool.global_queue_nonempty.store(false, std::memory_order_relaxed);
        }

        template <class StorageT>
        void common_drain_cold(worker_pool_storage& base) noexcept {
            task_object* raw = nullptr;
            while (storage_as<StorageT>(base).queue_data.cold_tasks.try_dequeue(raw))
                task::adopt(raw);
        }

        template <class StorageT>
        size_t ws_pending(const worker_pool_storage& base) noexcept {
            const auto& pool = storage_as<StorageT>(base);
            size_t queued = pool.queue_data.tasks.size_approx();
            if (pool.is_global)
                queued += pool.queue_data.cold_tasks.size_approx();
            return queued;
        }

        template <class StorageT>
        size_t pf_pending(const worker_pool_storage& base) noexcept {
            const auto& pool = storage_as<StorageT>(base);
            size_t queued = 0;
            for (const auto& queue : pool.queue_data.tasks)
                queued += queue.size_approx();
            if (pool.is_global)
                queued += pool.queue_data.cold_tasks.size_approx();
            return queued;
        }

        template <class StorageT>
        void storage_destroy(worker_pool_storage& base) noexcept {
            storage_as<StorageT>(base).~StorageT();
        }

        template <class StorageT>
        void balance_arm(worker_pool_storage& base) noexcept {
            storage_as<StorageT>(base).balancer.arm(base);
        }

        template <class StorageT>
        void balance_run(worker_pool_storage& base) noexcept {
            storage_as<StorageT>(base).balancer.run(base);
        }

        template <class StorageT>
        uint64_t balance_samples(const worker_pool_storage& base) noexcept {
            return storage_as<StorageT>(base).balancer.samples();
        }

        inline bool no_steal(worker_pool_storage&, executors_local*, task_object*&) noexcept {
            return false;
        }

        template <class StorageT>
        bool steal_from_pool(worker_pool_storage& pool, executors_local* loc, task_object*& out) noexcept {
            if constexpr (StorageT::has_registry)
                return executor_registry_of<StorageT>(pool).try_steal(&loc->local_tasks, loc->rand, &loc->steal_cache.last_slot, out, loc->llc_id);
            else {
                (void)pool;
                (void)loc;
                (void)out;
                return false;
            }
        }

        template <class StorageT,
                  scheduler::queue_policy Q,
                  scheduler::idle_policy I,
                  bool IsGlobal,
                  worker_scale S,
                  counter_mode C,
                  driver_mode D>
        bool fetch_one_for(StorageT& pool, executors_local* loc) noexcept {
            auto clear_pending_work = [&pool]() noexcept -> bool {
                if constexpr (I == scheduler::idle_policy::wait)
                    return pool.work_event.clear_pending();
                else
                    return pool.host_waiters.load(std::memory_order_relaxed) != 0 &&
                           pool.work_event.clear_pending();
            };
            auto has_more_work = [&pool, loc]() noexcept -> bool {
                if constexpr (Q == scheduler::queue_policy::work_stealing_lifo)
                    return ws_has_runnable_work<StorageT, IsGlobal, C>(pool, loc);
                else
                    return pf_has_runnable_work<StorageT, IsGlobal, C>(pool, loc);
            };

            task_object* raw = nullptr;
            if (loc->local_tasks.pop(raw)) {
                loc->curr_task = task::adopt(raw);
                if (clear_pending_work() && has_more_work())
                    wake_work_for<I, D>(pool);
                return true;
            }

            clear_local_nonempty(loc, pool);

            constexpr size_t BATCH_SIZE = 32;
            const size_t dequeue_max = loc->counter_slot ? BATCH_SIZE : 1;
            task_object* batch[BATCH_SIZE];
            size_t count = 0;
            if constexpr (Q == scheduler::queue_policy::work_stealing_lifo)
                count = ws_dequeue_bulk<StorageT, IsGlobal, C>(pool, loc, batch, dequeue_max);
            else
                count = pf_dequeue_bulk<StorageT, IsGlobal, C>(pool, loc, batch, dequeue_max);

            if (count != 0) {
                for (size_t i = 1; i < count; ++i) {
                    if (!loc->local_tasks.emplace(batch[i])) {
                        if constexpr (Q == scheduler::queue_policy::work_stealing_lifo)
                            ws_requeue<StorageT>(pool, batch[i]);
                        else
                            pf_requeue<StorageT>(pool, batch[i]);
                    }
                }
                if (count > 1)
                    mark_local_nonempty(loc, pool);
                loc->curr_task = task::adopt(batch[0]);
                const bool cleared = clear_pending_work();
                if (count > 1 || (cleared && has_more_work()))
                    wake_work_for<I, D>(pool);
                return true;
            }

            if constexpr (Q == scheduler::queue_policy::work_stealing_lifo && S == worker_scale::multi_fixed) {
                if (steal_from_pool<StorageT>(pool, loc, raw)) {
                    loc->curr_task = task::adopt(raw);
                    if (clear_pending_work() && has_more_work())
                        wake_work_for<I, D>(pool);
                    return true;
                }
            } else if constexpr (Q == scheduler::queue_policy::work_stealing_lifo && S == worker_scale::dynamic) {
                if (pool.ops.queue.steal(pool, loc, raw)) {
                    loc->curr_task = task::adopt(raw);
                    if (clear_pending_work() && has_more_work())
                        wake_work_for<I, D>(pool);
                    return true;
                }
            }

            loc->curr_task = nullptr;
            return false;
        }

        template <class StorageT,
                  scheduler::queue_policy Q,
                  scheduler::idle_policy I,
                  bool IsGlobal,
                  worker_scale S,
                  counter_mode C,
                  driver_mode D>
        size_t run_batch_for(StorageT& pool, executors_local* loc, size_t count, bool* retire_requested = nullptr) noexcept {
            if constexpr (C == counter_mode::disabled) {
                if (!loc->is_busy) {
                    const bool runnable = [&pool, loc]() noexcept {
                        if constexpr (Q == scheduler::queue_policy::work_stealing_lifo)
                            return ws_has_runnable_work<StorageT, IsGlobal, C>(pool, loc);
                        else
                            return pf_has_runnable_work<StorageT, IsGlobal, C>(pool, loc);
                    }();
                    if (!runnable)
                        return 0;
                    loc->is_busy = true;
                    if (loc->counter_slot)
                        loc->counter_slot->busy_packed.store(pack_busy(++loc->local_busy_seq, true), std::memory_order_release);
                    else
                        pool.runtime.overflow_busy_packed.fetch_add(pack_overflow_busy(1, 1), std::memory_order_acq_rel);
                    std::atomic_thread_fence(std::memory_order_seq_cst);
                }
            } else {
                loc->is_busy = true;
            }

            if constexpr (D == driver_mode::enabled) {
                if (loc->driver_polling_enabled &&
                    loc->last_driver_poll == fast_task::time_point::min() &&
                    glob.driver.driver_needed())
                    loc->last_driver_poll = fast_task::clock::now();
            }

            size_t done = 0;
            while (done < count) {
                glob.stw.safepoint(loc->stw);
                if (pool.config.abort_tasks_on_shutdown && pool.runtime.stop_requested.load(std::memory_order_acquire)) {
                    if (retire_requested)
                        *retire_requested = true;
                    break;
                }
                if (!fetch_one_for<StorageT, Q, I, IsGlobal, S, C, D>(pool, loc))
                    break;
                if (!loc->curr_task) {
                    if (retire_requested)
                        *retire_requested = true;
                    break;
                }
                auto& task_data = get_data(loc->curr_task);
                if (task_data.get_pool_assigned() && task_data.get_pool_slot() != pool.slot_token()) {
                    transfer_task(std::move(loc->curr_task));
                    continue;
                }
                loc->self_suspended_no_tasks = false;
                execute_task<C>();
                ++done;
                if constexpr (D == driver_mode::enabled) {
                    if (loc->driver_polling_enabled) {
                        ++loc->driver_poll_tasks;
                        if (!glob.driver.driver_lock.is_locked() && glob.driver.driver_needed()) {
                            const auto now = fast_task::clock::now();
                            if (loc->last_driver_poll == fast_task::time_point::min())
                                loc->last_driver_poll = now;
                            if (loc->driver_poll_tasks >= 10 ||
                                (now - loc->last_driver_poll) >= std::chrono::milliseconds(1)) {
                                loc->driver_poll_tasks = 0;
                                loc->last_driver_poll = now;
                                if (glob.driver.try_claim()) {
                                    {
                                        driver_context::lock_guard driver_guard(glob.driver, std::adopt_lock);
                                        glob.driver.poll(loc);
                                    }
                                    std::atomic_thread_fence(std::memory_order_seq_cst);
                                }
                            }
                        } else if (loc->driver_poll_tasks >= 10) {
                            loc->driver_poll_tasks = 0;
                            loc->last_driver_poll = fast_task::time_point::min();
                        }
                    }
                }
            }

            const bool self_suspended = loc->self_suspended_no_tasks;
            const uint64_t self_suspended_epoch = loc->self_suspended_no_tasks_epoch;
            loc->self_suspended_no_tasks = false;
            if constexpr (C == counter_mode::disabled) {
                if (loc->is_busy) {
                    loc->is_busy = false;
                    if (loc->counter_slot)
                        loc->counter_slot->busy_packed.store(pack_busy(++loc->local_busy_seq, false), std::memory_order_release);
                    else
                        pool.runtime.overflow_busy_packed.fetch_add(pack_overflow_busy(1, -1), std::memory_order_acq_rel);
                    std::atomic_thread_fence(std::memory_order_seq_cst);
                    if (pool.runtime.idle_waiters.load(std::memory_order_relaxed) != 0)
                        pool.runtime.idle_event.notify_all();
                    if (!self_suspended ||
                        glob.no_tasks.epoch.load(std::memory_order_acquire) != self_suspended_epoch)
                        notify_no_tasks_waiters();
                }
            } else {
                loc->is_busy = false;
                if (done != 0) {
                    std::atomic_thread_fence(std::memory_order_seq_cst);
                    if (pool.runtime.idle_waiters.load(std::memory_order_relaxed) != 0)
                        pool.runtime.idle_event.notify_all();
                    if (!self_suspended ||
                        glob.no_tasks.epoch.load(std::memory_order_acquire) != self_suspended_epoch)
                        notify_no_tasks_waiters();
                }
            }

            auto has_queued = [&pool, loc]() noexcept {
                if constexpr (Q == scheduler::queue_policy::work_stealing_lifo)
                    return ws_has_queued_work<StorageT, IsGlobal, C>(pool, loc);
                else
                    return pf_has_queued_work<StorageT, IsGlobal, C>(pool, loc);
            };
            if constexpr (I == scheduler::idle_policy::wait) {
                if (pool.work_event.clear_pending() && has_queued())
                    pool.work_event.notify_one();
            } else {
                if (pool.host_waiters.load(std::memory_order_relaxed) != 0 &&
                    pool.work_event.clear_pending() && has_queued())
                    pool.work_event.notify_one();
            }
            return done;
        }

        template <class StorageT,
                  scheduler::queue_policy Q,
                  scheduler::idle_policy I,
                  bool IsGlobal,
                  worker_scale S,
                  counter_mode C,
                  driver_mode D>
        size_t run_batch_ops(worker_pool_storage& base, executors_local& loc, size_t count, bool* retire_requested) noexcept {
            return run_batch_for<StorageT, Q, I, IsGlobal, S, C, D>(storage_as<StorageT>(base), &loc, count, retire_requested);
        }

        template <driver_mode D>
        void pause_service_for(worker_pool_storage& pool, executors_local* loc, stw_active_guard& guard) noexcept {
            for (;;) {
                const bool should_exit =
                    !pool.runtime.paused.load(std::memory_order_acquire) ||
                    pool.runtime.stop_requested.load(std::memory_order_acquire) ||
                    glob.shutdown.executors_down.load(std::memory_order_acquire);
                if (should_exit) {
                    if constexpr (D == driver_mode::enabled) {
                        if (loc && loc->driver_polling_enabled && glob.driver.driver_needed())
                            glob.driver.handoff();
                    }
                    return;
                }
                if constexpr (D == driver_mode::enabled) {
                    if (loc && loc->driver_polling_enabled && !glob.driver.driver_needed() &&
                        glob.timing.enabled.load(std::memory_order_acquire) &&
                        !glob.timing.wheel.empty() && glob.driver.try_claim()) {
                        driver_context::lock_guard driver_guard(glob.driver, std::adopt_lock);
                        (void)glob.timing.wheel.prune_stale_and_empty();
                    }
                    if (loc && loc->driver_polling_enabled && glob.driver.driver_needed() && glob.driver.try_claim()) {
                        driver_context::lock_guard driver_guard(glob.driver, std::adopt_lock);
                        const uint32_t token = glob.driver.wake_token.load(std::memory_order_seq_cst);
                        const bool timers_enabled = glob.timing.enabled.load(std::memory_order_acquire);
                        const bool has_wheel_nodes = timers_enabled && !glob.timing.wheel.empty();
                        const fast_task::time_point next_tp =
                            has_wheel_nodes ? glob.timing.wheel.next_deadline() : fast_task::time_point::max();
                        const bool timer_due = has_wheel_nodes && next_tp <= fast_task::clock::now();
                        const bool only_stale_wheel = has_wheel_nodes && (next_tp == fast_task::time_point::max());
                        if (timer_due || only_stale_wheel || io::io_reactor::has_ready_work() || io::io_reactor::has_active_or_pending_io())
                            glob.driver.poll(nullptr);
                        if (pool.runtime.paused.load(std::memory_order_acquire) &&
                            !pool.runtime.stop_requested.load(std::memory_order_acquire) &&
                            !glob.shutdown.executors_down.load(std::memory_order_acquire) &&
                            glob.driver.driver_needed()) {
                            guard.release();
                            glob.driver.park_until(nullptr, fast_task::time_point::max(), token, 0);
                            driver_guard.unlock();
                            std::atomic_thread_fence(std::memory_order_seq_cst);
                            guard.reacquire();
                        } else {
                            driver_guard.unlock();
                            std::atomic_thread_fence(std::memory_order_seq_cst);
                        }
                        check_stw();
                        continue;
                    }
                } else {
                    (void)loc;
                }

                guard.release();
                pool.dormant_event.wait(
                    [&pool, loc] {
                        if (!pool.runtime.paused.load(std::memory_order_acquire) ||
                            pool.runtime.stop_requested.load(std::memory_order_acquire) ||
                            glob.shutdown.executors_down.load(std::memory_order_acquire))
                            return true;
                        if constexpr (D == driver_mode::enabled) {
                            if (loc && driver_claimable<std::memory_order_seq_cst>(loc) && glob.driver.driver_needed())
                                return true;
                        } else {
                            (void)loc;
                        }
                        return false;
                    },
                    fast_task::time_point::max()
                );
                guard.reacquire();
                check_stw();
            }
        }

        inline bool dormant_should_exit(worker_pool_storage& home) noexcept {
            return glob.shutdown.executors_down.load(std::memory_order_acquire) ||
                   home.closing ||
                   home.runtime.stop_requested.load(std::memory_order_acquire);
        }

        inline bool dormant_home_wants(worker_pool_storage& home) noexcept {
            return home.threads.wants_worker() || home.ops.queue.has_runnable_work(home, nullptr);
        }

        inline bool dormant_needs_driver(worker_pool_storage& home) noexcept {
            if (!home.config.allow_driver_polling ||
                home.closing.load(std::memory_order_acquire) ||
                home.runtime.stop_requested.load(std::memory_order_acquire) ||
                home.runtime.paused.load(std::memory_order_acquire) ||
                glob.shutdown.executors_down.load(std::memory_order_acquire) ||
                home.threads.active() != 0)
                return false;
            if (!glob.driver.driver_needed())
                return false;
            if (has_active_driver_worker())
                return false;
            if (!home.is_global)
                return true;
            for (size_t w = 0; w < 4; ++w) {
                uint64_t word = glob.driver.driver_pools_mask[w].load(std::memory_order_acquire);
                if (w == 3)
                    word &= ~(uint64_t(1) << 63);
                while (word != 0) {
                    const uint32_t bit = static_cast<uint32_t>(std::countr_zero(word));
                    word &= (word - 1);
                    const uint8_t idx = static_cast<uint8_t>(w * 64 + bit);
                    if (auto p = acquire_pool_ref(idx)) {
                        if (!p->closing.load(std::memory_order_acquire) &&
                            !p->runtime.stop_requested.load(std::memory_order_acquire) &&
                            !p->runtime.paused.load(std::memory_order_acquire) &&
                            p->config.allow_driver_polling &&
                            p->threads.dormant() != 0)
                            return false;
                    }
                }
            }
            return true;
        }

        inline void serve_dormant_lease(scheduler::worker_context_impl& impl, worker_pool_storage& home, worker_pool_storage& borrower) noexcept {
            try {
                impl.join(borrower, true, true);
            } catch (...) {
                return_dormant_lease(home, borrower);
                return;
            }
            {
                stw_active_guard lease_guard(glob.stw, impl.local.stw);
                constexpr size_t lease_batch = 32;
                impl.run_batch_step(lease_batch);
            }
            impl.leave(true, true);
            return_dormant_lease(home, borrower);
        }

        inline bool dormant_service_for(scheduler::worker_context_impl& impl, worker_pool_storage& home, stw_active_guard& guard, bool* for_driver = nullptr) noexcept {
            guard.release();
            impl.leave(false, false);
            bool exit_thread = false;
            for (;;) {
                if (dormant_should_exit(home)) {
                    if (home.dormant_event.has_sleepers())
                        home.dormant_event.notify_all();
                    exit_thread = true;
                    break;
                }
                if (worker_pool_storage* borrower = take_dormant_lease(home)) {
                    if (home.threads.pending_leases() != 0 || dormant_home_wants(home) || dormant_needs_driver(home))
                        home.dormant_event.notify_one();
                    serve_dormant_lease(impl, home, *borrower);
                    continue;
                }
                if (dormant_home_wants(home)) {
                    if (home.threads.pending_leases() != 0 ||
                        static_cast<uint32_t>(home.threads.active()) + 1 < home.threads.target())
                        home.dormant_event.notify_one();
                    break;
                }
                if (dormant_needs_driver(home)) {
                    if (home.threads.pending_leases() != 0)
                        home.dormant_event.notify_one();
                    if (for_driver)
                        *for_driver = true;
                    break;
                }
                home.dormant_event.wait(
                    [&home] {
                        return dormant_should_exit(home) || dormant_home_wants(home) ||
                               home.threads.pending_leases() != 0 || dormant_needs_driver(home);
                    },
                    fast_task::time_point::max()
                );
                home.dormant_event.clear_pending();
            }
            if (exit_thread) {
                home.threads.unpark_and_detach_live();
                return true;
            }
            home.threads.unpark();
            try {
                impl.join(home, true, false);
            } catch (...) {
                home.threads.detach_live();
                return true;
            }
            guard.reacquire();
            return false;
        }

        template <scheduler::queue_policy Q,
                  scheduler::idle_policy I,
                  scheduler::worker_balancer B,
                  bool IsGlobal,
                  worker_scale S,
                  counter_mode C,
                  driver_mode D>
        size_t serve_pool(worker_pool_storage& base, executors_local& loc, bool spawned) noexcept {
            using storage_t = configured_worker_pool_storage<Q, I, B, IsGlobal, S, C, D>;
            auto& pool = storage_as<storage_t>(base);

            stw_active_guard guard(glob.stw, loc.stw);
            check_stw();

            size_t total = 0;
            bool woke_for_driver = false;
            while (!glob.shutdown.executors_down.load(std::memory_order_acquire)) {
                if (pool.runtime.stop_requested.load(std::memory_order_acquire)) {
                    if constexpr (D == driver_mode::enabled) {
                        if (loc.driver_polling_enabled && glob.driver.driver_needed())
                            glob.driver.handoff();
                    }
                    break;
                }
                if (pool.runtime.paused.load(std::memory_order_acquire)) {
                    woke_for_driver = false;
                    pause_service_for<D>(pool, &loc, guard);
                    continue;
                }

                if constexpr (S == worker_scale::dynamic && B != scheduler::worker_balancer::none)
                    pool.balancer.run(pool);

                if constexpr (S == worker_scale::dynamic) {
                    if (!woke_for_driver && claim_dormant_slot(pool, spawned)) {
                        bool for_driver = false;
                        if (dormant_service_for(scheduler::worker_context_impl::of(*loc.host_context), pool, guard, &for_driver))
                            break;
                        if (!for_driver)
                            continue;
                        woke_for_driver = true;
                    } else {
                        woke_for_driver = false;
                    }
                } else {
                    (void)spawned;
                }

                constexpr size_t batch_limit =
                    (S == worker_scale::dynamic && B != scheduler::worker_balancer::none) ? 256 : SIZE_MAX;
                bool retire = false;
                const size_t done = run_batch_for<storage_t, Q, I, IsGlobal, S, C, D>(pool, &loc, batch_limit, &retire);
                total += done;
                if (retire) {
                    if constexpr (D == driver_mode::enabled) {
                        if (loc.driver_polling_enabled && glob.driver.driver_needed())
                            glob.driver.handoff();
                    }
                    break;
                }
                if (done != 0)
                    continue;

                if (pool.runtime.stop_requested.load(std::memory_order_acquire)) {
                    if constexpr (D == driver_mode::enabled) {
                        if (loc.driver_polling_enabled && glob.driver.driver_needed())
                            glob.driver.handoff();
                    }
                    break;
                }

                if constexpr (D == driver_mode::enabled) {
                    if (loc.driver_polling_enabled && !glob.driver.driver_needed() &&
                        glob.timing.enabled.load(std::memory_order_acquire) &&
                        !glob.timing.wheel.empty() && glob.driver.try_claim()) {
                        driver_context::lock_guard driver_guard(glob.driver, std::adopt_lock);
                        (void)glob.timing.wheel.prune_stale_and_empty();
                    }
                    if (loc.driver_polling_enabled && glob.driver.driver_needed() && glob.driver.try_claim()) {
                        driver_context::lock_guard driver_guard(glob.driver, std::adopt_lock);

                        const uint32_t token = glob.driver.wake_token.load(std::memory_order_seq_cst);
                        const uint32_t work_epoch = pool.work_event.current_epoch();

                        auto has_runnable = [&pool, &loc]() noexcept {
                            if constexpr (Q == scheduler::queue_policy::work_stealing_lifo)
                                return ws_has_runnable_work<storage_t, IsGlobal, C>(pool, &loc);
                            else
                                return pf_has_runnable_work<storage_t, IsGlobal, C>(pool, &loc);
                        };

                        const bool drain = glob.shutdown.requested.load(std::memory_order_acquire);
                        const bool timers_enabled = glob.timing.enabled.load(std::memory_order_acquire);
                        const bool has_wheel_nodes = timers_enabled && !glob.timing.wheel.empty();
                        const fast_task::time_point next_tp =
                            has_wheel_nodes ? glob.timing.wheel.next_deadline() : fast_task::time_point::max();
                        const bool timer_due = drain || (has_wheel_nodes && next_tp <= fast_task::clock::now());
                        const bool only_stale_wheel = has_wheel_nodes && (next_tp == fast_task::time_point::max());

                        if (has_runnable() || pool.work_event.current_epoch() != work_epoch) {
                            if (timer_due || only_stale_wheel || io::io_reactor::has_ready_work())
                                glob.driver.poll(&loc);
                            driver_guard.unlock();
                            std::atomic_thread_fence(std::memory_order_seq_cst);
                            if (!pool.runtime.paused.load(std::memory_order_acquire) && glob.driver.driver_needed())
                                glob.driver.handoff();
                            continue;
                        }

                        if (timer_due || only_stale_wheel || io::io_reactor::has_ready_work() || io::io_reactor::has_active_or_pending_io())
                            glob.driver.poll(&loc);

                        if (has_runnable() || pool.work_event.current_epoch() != work_epoch || !glob.driver.driver_needed()) {
                            driver_guard.unlock();
                            std::atomic_thread_fence(std::memory_order_seq_cst);
                            if (!pool.runtime.paused.load(std::memory_order_acquire) && glob.driver.driver_needed())
                                glob.driver.handoff();
                            continue;
                        }

                        guard.release();
                        glob.driver.park_until(&loc, fast_task::time_point::max(), token, work_epoch);
                        driver_guard.unlock();
                        std::atomic_thread_fence(std::memory_order_seq_cst);
                        guard.reacquire();
                        if (!pool.runtime.paused.load(std::memory_order_acquire) && glob.driver.driver_needed())
                            glob.driver.handoff();
                        continue;
                    }
                }

                guard.release();
                if constexpr (I == scheduler::idle_policy::wait) {
                    if constexpr (Q == scheduler::queue_policy::work_stealing_lifo)
                        wait_until_with<&ws_has_queued_work<storage_t, IsGlobal, C>, &ws_has_runnable_work<storage_t, IsGlobal, C>, S, D>(pool, &loc, fast_task::time_point::max());
                    else
                        wait_until_with<&pf_has_queued_work<storage_t, IsGlobal, C>, &pf_has_runnable_work<storage_t, IsGlobal, C>, S, D>(pool, &loc, fast_task::time_point::max());
                } else {
                    if constexpr (Q == scheduler::queue_policy::work_stealing_lifo)
                        busy_spin_until<&ws_has_runnable_work<storage_t, IsGlobal, C>, S, D>(pool, &loc, fast_task::time_point::max());
                    else
                        busy_spin_until<&pf_has_runnable_work<storage_t, IsGlobal, C>, S, D>(pool, &loc, fast_task::time_point::max());
                }
                guard.reacquire();
            }
            return total;
        }

        void post_hook_noop(worker_pool_storage&) noexcept {}

        void post_hook_ensure_only(worker_pool_storage& pool) noexcept {
            ensure_pool_worker(pool);
        }

        void post_hook_dynamic(worker_pool_storage& pool) noexcept {
            ensure_pool_worker(pool);
            try_borrow_dormant(pool);
        }

        template <scheduler::queue_policy Q,
                  scheduler::idle_policy I,
                  scheduler::worker_balancer B,
                  bool IsGlobal,
                  worker_scale S,
                  counter_mode C,
                  driver_mode D>
        worker_pool_ops make_ops() noexcept {
            using storage_t = configured_worker_pool_storage<Q, I, B, IsGlobal, S, C, D>;

            worker_pool_ops ops{};
            if constexpr (Q == scheduler::queue_policy::work_stealing_lifo) {
                ops.queue.enqueue = &ws_enqueue<storage_t, I, IsGlobal, S, C, D>;
                ops.queue.requeue = &ws_requeue<storage_t>;
                ops.queue.enqueue_cold = &ws_enqueue_cold<storage_t>;
                ops.queue.dequeue_bulk = &ws_dequeue_bulk<storage_t, IsGlobal, C>;
                ops.queue.has_queued_work = &ws_has_queued_work<storage_t, IsGlobal, C>;
                ops.queue.has_runnable_work = &ws_has_runnable_work<storage_t, IsGlobal, C>;
                ops.queue.drain_all = &ws_drain_all<storage_t>;
                ops.queue.pending = &ws_pending<storage_t>;
                if constexpr (I == scheduler::idle_policy::wait)
                    ops.queue.wait_until = &wait_until_with<&ws_has_queued_work<storage_t, IsGlobal, C>, &ws_has_runnable_work<storage_t, IsGlobal, C>, S, D>;
                else
                    ops.queue.wait_until = &busy_spin_until<&ws_has_runnable_work<storage_t, IsGlobal, C>, S, D>;
            } else {
                static_assert(Q == scheduler::queue_policy::priority_fifo, "unknown queue_policy: add its policy functions to pool_ops.cpp");
                ops.queue.enqueue = &pf_enqueue<storage_t, I, IsGlobal, S, C, D>;
                ops.queue.requeue = &pf_requeue<storage_t>;
                ops.queue.enqueue_cold = &pf_enqueue_cold<storage_t>;
                ops.queue.dequeue_bulk = &pf_dequeue_bulk<storage_t, IsGlobal, C>;
                ops.queue.has_queued_work = &pf_has_queued_work<storage_t, IsGlobal, C>;
                ops.queue.has_runnable_work = &pf_has_runnable_work<storage_t, IsGlobal, C>;
                ops.queue.drain_all = &pf_drain_all<storage_t>;
                ops.queue.pending = &pf_pending<storage_t>;
                if constexpr (I == scheduler::idle_policy::wait)
                    ops.queue.wait_until = &wait_until_with<&pf_has_queued_work<storage_t, IsGlobal, C>, &pf_has_runnable_work<storage_t, IsGlobal, C>, S, D>;
                else
                    ops.queue.wait_until = &busy_spin_until<&pf_has_runnable_work<storage_t, IsGlobal, C>, S, D>;
            }
            static_assert(I == scheduler::idle_policy::wait || I == scheduler::idle_policy::busy_spin, "unknown idle_policy: add its wait implementation to pool_ops.cpp");
            ops.queue.drain_cold = &common_drain_cold<storage_t>;
            ops.queue.destroy = &storage_destroy<storage_t>;
            if constexpr (storage_t::has_registry) {
                ops.queue.multi_worker_steal = &steal_from_pool<storage_t>;
                ops.queue.steal = &steal_from_pool<storage_t>;
            } else {
                ops.queue.multi_worker_steal = &no_steal;
                ops.queue.steal = &no_steal;
            }
            ops.executors.claim = &exec_claim<storage_t, IsGlobal>;
            ops.executors.release = &exec_release<storage_t, IsGlobal>;
            ops.executors.store_flags = &exec_store_flags<storage_t>;
            ops.executors.active = &exec_active<storage_t, IsGlobal>;
            ops.executors.any_work = &exec_any_work<storage_t, IsGlobal>;
            ops.executors.counter_slot = &exec_counter_slot<storage_t, IsGlobal>;
            ops.counters.executing = &counter_executing<storage_t, IsGlobal, C>;
            ops.counters.in_run = &counter_in_run<storage_t, IsGlobal, C>;
            ops.counters.completed = &counter_completed<storage_t, IsGlobal, C>;
            ops.counters.quiescent = &counter_quiescent<storage_t, IsGlobal, C>;
            ops.counters.quiescent_snapshot = &counter_quiescent_snapshot<storage_t, IsGlobal, C>;
            ops.counters.quiescent_other_snapshot = &counter_quiescent_other_snapshot<storage_t, IsGlobal, C>;
            ops.counters.busy_count = &counter_busy_count<storage_t, IsGlobal>;
            ops.balancer.arm = &balance_arm<storage_t>;
            ops.balancer.run = &balance_run<storage_t>;
            ops.balancer.samples = &balance_samples<storage_t>;
            ops.wake.wake_work = &wake_work_for<I, D>;
            ops.wake.wake_work_all = &wake_work_all_for<I, D>;
            ops.worker.serve = &serve_pool<Q, I, B, IsGlobal, S, C, D>;
            ops.worker.run_batch = &run_batch_ops<storage_t, Q, I, IsGlobal, S, C, D>;
            if constexpr (S == worker_scale::dynamic)
                ops.post_hook = &post_hook_dynamic;
            else if constexpr (IsGlobal)
                ops.post_hook = &post_hook_ensure_only;
            else
                ops.post_hook = &post_hook_noop;
            return ops;
        }

        template <scheduler::queue_policy Q,
                  scheduler::idle_policy I,
                  scheduler::worker_balancer B,
                  bool IsGlobal,
                  worker_scale S,
                  counter_mode C,
                  driver_mode D>
        worker_pool_storage* make_pool_storage_at(void* buffer) {
            using storage_t = configured_worker_pool_storage<Q, I, B, IsGlobal, S, C, D>;
            static_assert(sizeof(storage_t) <= worker_pool_storage_size, "worker pool storage exceeds worker_pool_storage_size");
            static_assert(alignof(storage_t) <= 64, "worker pool storage alignment must not exceed a cache line");
            return ::new (buffer) storage_t();
        }

        template <scheduler::queue_policy Q,
                  scheduler::idle_policy I,
                  bool IsGlobal,
                  worker_scale S,
                  counter_mode C,
                  driver_mode D>
        worker_pool_storage* make_pool_storage_balancer(void* buffer, scheduler::worker_balancer balancer) {
            if constexpr (S == worker_scale::dynamic && C == counter_mode::enabled) {
                if (balancer == scheduler::worker_balancer::hill_climb)
                    return make_pool_storage_at<Q, I, scheduler::worker_balancer::hill_climb, IsGlobal, S, C, D>(buffer);
            } else {
                (void)balancer;
            }
            return make_pool_storage_at<Q, I, scheduler::worker_balancer::none, IsGlobal, S, C, D>(buffer);
        }

        template <scheduler::queue_policy Q,
                  scheduler::idle_policy I,
                  bool IsGlobal,
                  worker_scale S,
                  counter_mode C>
        worker_pool_storage* make_pool_storage_driver(void* buffer, const scheduler::worker_pool_options& options) {
            if constexpr (IsGlobal) {
                return make_pool_storage_balancer<Q, I, true, S, C, driver_mode::enabled>(buffer, options.balancer);
            } else {
                if (options.allow_driver_polling)
                    return make_pool_storage_balancer<Q, I, false, S, C, driver_mode::enabled>(buffer, options.balancer);
                return make_pool_storage_balancer<Q, I, false, S, C, driver_mode::disabled>(buffer, options.balancer);
            }
        }

        template <scheduler::queue_policy Q,
                  scheduler::idle_policy I,
                  bool IsGlobal,
                  worker_scale S>
        worker_pool_storage* make_pool_storage_counter(void* buffer, const scheduler::worker_pool_options& options) {
            if (options.enable_counters)
                return make_pool_storage_driver<Q, I, IsGlobal, S, counter_mode::enabled>(buffer, options);
            return make_pool_storage_driver<Q, I, IsGlobal, S, counter_mode::disabled>(buffer, options);
        }

        template <scheduler::queue_policy Q, scheduler::idle_policy I, bool IsGlobal>
        worker_pool_storage* make_pool_storage_scale(void* buffer, const scheduler::worker_pool_options& options) {
            if (options.fixed_workers) {
                if (options.max_workers <= 1)
                    return make_pool_storage_counter<Q, I, IsGlobal, worker_scale::single_fixed>(buffer, options);
                return make_pool_storage_counter<Q, I, IsGlobal, worker_scale::multi_fixed>(buffer, options);
            }
            auto* storage = make_pool_storage_counter<Q, I, IsGlobal, worker_scale::dynamic>(buffer, options);
            if constexpr (Q == scheduler::queue_policy::work_stealing_lifo) {
                if (options.max_workers <= 1)
                    storage->ops.queue.steal = &no_steal;
            }
            return storage;
        }

        template <scheduler::queue_policy Q, bool IsGlobal>
        worker_pool_storage* make_pool_storage_idle(void* buffer, const scheduler::worker_pool_options& options) {
            if (options.idle == scheduler::idle_policy::busy_spin)
                return make_pool_storage_scale<Q, scheduler::idle_policy::busy_spin, IsGlobal>(buffer, options);
            return make_pool_storage_scale<Q, scheduler::idle_policy::wait, IsGlobal>(buffer, options);
        }

        template <bool IsGlobal>
        worker_pool_storage* make_pool_storage_for(void* buffer, const scheduler::worker_pool_options& options) {
            if (options.queue == scheduler::queue_policy::priority_fifo)
                return make_pool_storage_idle<scheduler::queue_policy::priority_fifo, IsGlobal>(buffer, options);
            return make_pool_storage_idle<scheduler::queue_policy::work_stealing_lifo, IsGlobal>(buffer, options);
        }

        void validate_options(const scheduler::worker_pool_options& options) {
            if (options.queue != scheduler::queue_policy::work_stealing_lifo &&
                options.queue != scheduler::queue_policy::priority_fifo)
                throw std::invalid_argument("worker_pool: unknown queue policy");
            if (options.idle != scheduler::idle_policy::wait &&
                options.idle != scheduler::idle_policy::busy_spin)
                throw std::invalid_argument("worker_pool: unknown idle policy");
            if (options.affinity.mode != scheduler::pool_affinity_mode::mask &&
                options.affinity.mode != scheduler::pool_affinity_mode::round_robin)
                throw std::invalid_argument("worker_pool: unknown affinity mode");
            if (options.affinity.mode == scheduler::pool_affinity_mode::round_robin &&
                options.affinity.cpus.empty())
                throw std::invalid_argument("worker_pool: round_robin affinity requires at least one cpu");
            if (options.fixed_workers && options.balancer == scheduler::worker_balancer::hill_climb)
                throw std::invalid_argument("worker_pool: fixed_workers cannot be used with hill_climb balancer");
            if (options.fixed_workers && options.allow_dormant_sharing)
                throw std::invalid_argument("worker_pool: fixed_workers cannot be used with allow_dormant_sharing");
            if (!options.enable_counters && options.balancer == scheduler::worker_balancer::hill_climb)
                throw std::invalid_argument("worker_pool: hill_climb balancer requires enable_counters");
        }
    }

    template <scheduler::queue_policy Q,
              scheduler::idle_policy I,
              scheduler::worker_balancer B,
              bool IsGlobal,
              worker_scale S,
              counter_mode C,
              driver_mode D>
    configured_worker_pool_storage<Q, I, B, IsGlobal, S, C, D>::configured_worker_pool_storage()
        : queue_data() {
        this->counters_enabled = (C == counter_mode::enabled);
        this->ops = make_ops<Q, I, B, IsGlobal, S, C, D>();
    }

    void FT_API_LOCAL validate_pool_options(const scheduler::worker_pool_options& options) {
        validate_options(options);
    }

    FT_API_LOCAL worker_pool_storage* construct_pool_storage(void* buffer, const scheduler::worker_pool_options& options) {
        validate_options(options);
        return make_pool_storage_for<false>(buffer, options);
    }

    FT_API_LOCAL worker_pool_storage* construct_global_pool_storage(void* buffer, const scheduler::worker_pool_options& options) {
        validate_options(options);
        return make_pool_storage_for<true>(buffer, options);
    }

    template struct configured_worker_pool_storage<
        scheduler::queue_policy::work_stealing_lifo,
        scheduler::idle_policy::wait,
        scheduler::worker_balancer::none,
        true,
        worker_scale::dynamic,
        counter_mode::enabled,
        driver_mode::enabled>;
}
