// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <bit>
#include <mutex>
#include <thread>

#include <tasks/core/execution/executors_local.hpp>
#include <tasks/core/execution/task_accounting.hpp>
#include <tasks/core/pool/executor_registry.hpp>
#include <tasks/core/pool/pool_ops_internal.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/io/io_reactor.hpp>
#include <tasks/util/cpu_relax.hpp>

namespace fast_task::pool_ops_detail {
    namespace {
        template <registry_kind R>
        auto& executor_registry_of(const worker_pool_storage& base) noexcept {
            if constexpr (R == registry_kind::global_slots)
                return glob.pools.registry;
            else
                return *static_cast<registry_storage_for<R>*>(base.registry_ptr);
        }

        template <registry_kind R>
        uint32_t exec_claim(worker_pool_storage& base, work_stealing_deque<task_object*>* deque, uint8_t llc) noexcept {
            if constexpr (R == registry_kind::global_slots) {
                if (base.has_registry)
                    return glob.pools.registry.claim(deque, llc);
                return glob.pools.registry.claim(nullptr, llc);
            } else if constexpr (R == registry_kind::local_reg) {
                return executor_registry_of<R>(base).claim(deque, llc);
            } else {
                (void)deque;
                (void)llc;
                return executor_registry_of<R>(base).claim();
            }
        }

        template <registry_kind R>
        void exec_release(worker_pool_storage& base, uint32_t idx) noexcept {
            executor_registry_of<R>(base).release(idx);
        }

        template <registry_kind R>
        void exec_store_flags(worker_pool_storage& base, uint32_t idx, uint8_t flags) noexcept {
            if constexpr (R == registry_kind::local_bank) {
                (void)base;
                (void)idx;
                (void)flags;
            } else {
                if (base.has_registry)
                    executor_registry_of<R>(base).store_slot_flags(idx, flags);
            }
        }

        template <registry_kind R>
        uint32_t exec_active(const worker_pool_storage& base) noexcept {
            return executor_registry_of<R>(base).active();
        }

        template <registry_kind R>
        bool exec_any_work(const worker_pool_storage& base) noexcept {
            if constexpr (R == registry_kind::global_slots) {
                const auto& reg = glob.pools.registry;
                if (base.has_registry)
                    return reg.any_work();
                const uint32_t n = reg.active_count.load(std::memory_order_acquire);
                for (uint32_t pos = 0; pos < n; ++pos) {
                    const uint32_t idx = reg.active_indices[pos].load(std::memory_order_acquire);
                    if (idx < FT_MAX_EXECUTORS &&
                        reg.counters[idx].local_nonempty.load(std::memory_order_acquire) != 0)
                        return true;
                }
                return false;
            } else if constexpr (R == registry_kind::local_reg) {
                return executor_registry_of<R>(base).any_work();
            } else {
                return executor_registry_of<R>(base).any_local_nonempty();
            }
        }

        template <registry_kind R>
        worker_counter_fields* exec_counter_slot(worker_pool_storage& base, uint32_t idx) noexcept {
            return executor_registry_of<R>(base).slot_counters(idx);
        }

        template <registry_kind R>
        bool steal_from_pool(worker_pool_storage& pool, executors_local* loc, task_object*& out) noexcept {
            return executor_registry_of<R>(pool).try_steal(&loc->local_tasks, loc->rand, &loc->steal_cache.last_slot, out, loc->llc_id);
        }

        template <registry_kind R, class Fn>
        void for_each_counter_slot(const worker_pool_storage& base, uint64_t& mem_seq_out, Fn&& fn) noexcept {
            if constexpr (R == registry_kind::global_slots || R == registry_kind::local_reg) {
                const auto& reg = executor_registry_of<R>(base);
                constexpr uint32_t cap = (R == registry_kind::global_slots) ? FT_MAX_EXECUTORS : FT_BINDED_MAX_SLOTS;
                for (;;) {
                    const uint64_t m1 = reg.membership_seq.load(std::memory_order_acquire);
                    if ((m1 & 1u) != 0) {
                        cpu_relax();
                        continue;
                    }
                    const uint32_t n = reg.active_count.load(std::memory_order_acquire);
                    for (uint32_t pos = 0; pos < n; ++pos) {
                        const uint32_t idx = reg.active_indices[pos].load(std::memory_order_acquire);
                        if (idx < cap)
                            fn(idx, reg.counters[idx]);
                    }
                    const uint64_t m2 = reg.membership_seq.load(std::memory_order_acquire);
                    if (m1 == m2) {
                        mem_seq_out = m1;
                        return;
                    }
                }
            } else {
                const auto& bank = executor_registry_of<R>(base);
                for (;;) {
                    const uint64_t m1 = bank.membership_seq.load(std::memory_order_acquire);
                    if ((m1 & 1u) != 0) {
                        cpu_relax();
                        continue;
                    }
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

        inline uint64_t mix_token(uint64_t h, uint64_t v) noexcept {
            v += 0x9e3779b97f4a7c15ULL;
            v = (v ^ (v >> 30)) * 0xbf58476d1ce4e5b9ULL;
            v = (v ^ (v >> 27)) * 0x94d049bb133111ebULL;
            v ^= (v >> 31);
            h ^= v + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
            return h;
        }

        struct FT_API_LOCAL exec_snapshot {
            uint64_t fold_seq = 0;
            uint64_t mem_seq = 0;
            int64_t retired = 0;
            uint64_t ext_hash = 0;
            uint64_t slot_hash = 0;
            uint32_t count = 0;
            int64_t sum = 0;

            bool equals(const exec_snapshot& other) const noexcept {
                return fold_seq == other.fold_seq &&
                       mem_seq == other.mem_seq &&
                       retired == other.retired &&
                       ext_hash == other.ext_hash &&
                       slot_hash == other.slot_hash &&
                       count == other.count &&
                       sum == other.sum;
            }

            uint64_t token() const noexcept {
                uint64_t h = 0x517cc1b727220a95ULL;
                h = mix_token(h, fold_seq);
                h = mix_token(h, mem_seq);
                h = mix_token(h, static_cast<uint64_t>(retired));
                h = mix_token(h, ext_hash);
                h = mix_token(h, count);
                h = mix_token(h, slot_hash);
                return h;
            }
        };

        struct FT_API_LOCAL busy_snapshot {
            uint64_t mem_seq = 0;
            uint64_t overflow_busy_packed = 0;
            uint64_t slot_hash = 0;
            uint32_t count = 0;

            bool equals(const busy_snapshot& other) const noexcept {
                return mem_seq == other.mem_seq &&
                       overflow_busy_packed == other.overflow_busy_packed &&
                       slot_hash == other.slot_hash &&
                       count == other.count;
            }

            uint64_t token() const noexcept {
                uint64_t h = 0x517cc1b727220a95ULL;
                h = mix_token(h, mem_seq);
                h = mix_token(h, overflow_busy_packed);
                h = mix_token(h, count);
                h = mix_token(h, slot_hash);
                return h;
            }
        };

        template <registry_kind R>
        void sample_exec(const worker_pool_storage& base, exec_snapshot& out) noexcept {
            for (;;) {
                const uint64_t f1 = base.runtime.fold_seq.load(std::memory_order_acquire);
                if ((f1 & 1u) != 0) {
                    cpu_relax();
                    continue;
                }
                int64_t sum = base.runtime.retired_exec_delta.load(std::memory_order_acquire);
                const int64_t retired = sum;
                uint64_t ext_h = 0x517cc1b727220a95ULL;
                for (size_t i = 0; i < worker_pool_runtime::external_shard_count; ++i) {
                    const uint64_t v = base.runtime.external_shards[i].exec_packed.load(std::memory_order_acquire);
                    ext_h = mix_token(ext_h, v);
                    sum += unpack_exec_delta(v);
                }
                uint32_t cnt = 0;
                uint64_t m_seq = 0;
                uint64_t slot_h = 0x9e3779b97f4a7c15ULL;
                for_each_counter_slot<R>(base, m_seq, [&](uint32_t idx, const worker_counter_fields& f) noexcept {
                    const uint64_t v = f.exec_packed.load(std::memory_order_acquire);
                    slot_h = mix_token(slot_h, idx);
                    slot_h = mix_token(slot_h, v);
                    ++cnt;
                    sum += unpack_exec_delta(v);
                });
                const uint64_t f2 = base.runtime.fold_seq.load(std::memory_order_acquire);
                if (f1 == f2) {
                    out.fold_seq = f1;
                    out.mem_seq = m_seq;
                    out.retired = retired;
                    out.ext_hash = ext_h;
                    out.slot_hash = slot_h;
                    out.count = cnt;
                    out.sum = sum;
                    return;
                }
            }
        }

        template <registry_kind R>
        size_t counter_executing_enabled(const worker_pool_storage& base, int64_t threshold) noexcept {
            exec_snapshot s1;
            sample_exec<R>(base, s1);
            if (s1.sum > threshold && s1.sum >= 0)
                return static_cast<size_t>(s1.sum);

            exec_snapshot s2;
            unsigned negative_stable_spins = 0;
            constexpr unsigned max_negative_stable_spins = 4;
            constexpr unsigned max_retries = 16;
            for (unsigned retries = 0; retries < max_retries; ++retries) {
                std::atomic_thread_fence(std::memory_order_seq_cst);
                sample_exec<R>(base, s2);
                if (s1.equals(s2)) {
                    if (s2.sum >= 0)
                        return static_cast<size_t>(s2.sum);
                    if (++negative_stable_spins >= max_negative_stable_spins) {
                        std::lock_guard<fast_task::native::spin_lock> fold_lk(base.runtime.counter_fold_lock);
                        sample_exec<R>(base, s2);
                        if (s2.sum >= 0)
                            return static_cast<size_t>(s2.sum);
                        return (threshold == 0) ? 1 : 0;
                    }
                    cpu_relax();
                } else if (s2.sum > threshold && s2.sum >= 0) {
                    return static_cast<size_t>(s2.sum);
                } else {
                    negative_stable_spins = 0;
                    cpu_relax();
                }
                s1 = s2;
            }
            {
                std::lock_guard<fast_task::native::spin_lock> fold_lk(base.runtime.counter_fold_lock);
                sample_exec<R>(base, s2);
                if (s2.sum >= 0)
                    return static_cast<size_t>(s2.sum);
            }
            return (threshold == 0) ? 1 : 0;
        }

        size_t counter_executing_disabled(const worker_pool_storage&, int64_t) noexcept {
            return 0;
        }

        template <registry_kind R>
        uint32_t counter_in_run_enabled(const worker_pool_storage& base) noexcept {
            for (;;) {
                const uint64_t f1 = base.runtime.fold_seq.load(std::memory_order_acquire);
                if ((f1 & 1u) != 0) {
                    cpu_relax();
                    continue;
                }
                int64_t sum = base.runtime.retired_in_run.load(std::memory_order_acquire);
                for (size_t i = 0; i < worker_pool_runtime::external_shard_count; ++i)
                    sum += base.runtime.external_shards[i].in_run_delta.load(std::memory_order_acquire);
                uint64_t m_seq = 0;
                for_each_counter_slot<R>(base, m_seq, [&](uint32_t, const worker_counter_fields& f) noexcept {
                    sum += f.in_run_delta.load(std::memory_order_acquire);
                });
                const uint64_t f2 = base.runtime.fold_seq.load(std::memory_order_acquire);
                if (f1 == f2)
                    return sum > 0 ? static_cast<uint32_t>(sum) : 0u;
            }
        }

        uint32_t counter_in_run_disabled(const worker_pool_storage&) noexcept {
            return 0;
        }

        template <registry_kind R>
        uint64_t counter_completed_enabled(const worker_pool_storage& base) noexcept {
            for (;;) {
                const uint64_t f1 = base.runtime.fold_seq.load(std::memory_order_acquire);
                if ((f1 & 1u) != 0) {
                    cpu_relax();
                    continue;
                }
                uint64_t sum = base.runtime.retired_completed.load(std::memory_order_acquire);
                for (size_t i = 0; i < worker_pool_runtime::external_shard_count; ++i)
                    sum += base.runtime.external_shards[i].completed.load(std::memory_order_acquire);
                uint64_t m_seq = 0;
                for_each_counter_slot<R>(base, m_seq, [&](uint32_t, const worker_counter_fields& f) noexcept {
                    sum += f.completed.load(std::memory_order_acquire);
                });
                const uint64_t f2 = base.runtime.fold_seq.load(std::memory_order_acquire);
                if (f1 == f2)
                    return sum;
            }
        }

        uint64_t counter_completed_disabled(const worker_pool_storage&) noexcept {
            return 0;
        }

        template <registry_kind R>
        uint32_t counter_busy_count(const worker_pool_storage& base) noexcept {
            uint32_t busy = unpack_overflow_busy_count(base.runtime.overflow_busy_packed.load(std::memory_order_acquire));
            uint64_t m_seq = 0;
            for_each_counter_slot<R>(base, m_seq, [&](uint32_t, const worker_counter_fields& f) noexcept {
                if (unpack_busy_flag(f.busy_packed.load(std::memory_order_acquire)))
                    ++busy;
            });
            return busy;
        }

        inline bool global_io_or_timers_active() noexcept {
            return glob.driver.polling.load(std::memory_order_acquire) ||
                   !all_timing_wheels_empty() ||
                   io::io_reactor::has_active_or_pending_io() ||
                   io::io_reactor::has_active_callbacks();
        }

        template <registry_kind R, bool IncludeSelf>
        bool counter_quiescent_enabled_impl(
            const worker_pool_storage& base,
            uint32_t self_slot,
            bool self_has_counter_slot,
            uint64_t& token_out
        ) noexcept {
            (void)self_slot;
            (void)self_has_counter_slot;
            constexpr unsigned max_retries = 32;
            constexpr int64_t target_sum = IncludeSelf ? 0 : 1;
            if constexpr (IncludeSelf) {
                if (global_io_or_timers_active())
                    return false;
            }
            exec_snapshot s1;
            exec_snapshot s2;
            sample_exec<R>(base, s1);
            if (s1.sum > target_sum)
                return false;

            unsigned negative_stable_spins = 0;
            constexpr unsigned max_negative_stable_spins = 4;
            for (unsigned retries = 0;;) {
                if (++retries > max_retries)
                    return false;
                std::atomic_thread_fence(std::memory_order_seq_cst);
                if constexpr (IncludeSelf) {
                    if (global_io_or_timers_active())
                        return false;
                }
                sample_exec<R>(base, s2);
                if (s1.equals(s2)) {
                    if (s2.sum == target_sum)
                        break;
                    if (s2.sum > target_sum || (!IncludeSelf && s2.sum == 0))
                        return false;
                    if (++negative_stable_spins >= max_negative_stable_spins) {
                        if constexpr (!IncludeSelf) {
                            return false;
                        } else {
                            std::lock_guard<fast_task::native::spin_lock> fold_lk(base.runtime.counter_fold_lock);
                            sample_exec<R>(base, s2);
                            if (s2.sum != 0)
                                return false;
                            break;
                        }
                    }
                    cpu_relax();
                } else if (s2.sum > target_sum) {
                    return false;
                } else {
                    negative_stable_spins = 0;
                    cpu_relax();
                }
                s1 = s2;
            }
            if constexpr (IncludeSelf) {
                if (counter_in_run_enabled<R>(base) != 0)
                    return false;
            }
            if (base.ops.queue.pending(base) != 0 || base.ops.executors.any_work(base))
                return false;
            token_out = s2.token();
            return true;
        }

        template <registry_kind R, bool IncludeSelf>
        bool counter_quiescent_disabled_impl(
            const worker_pool_storage& base,
            uint32_t self_slot,
            bool self_has_counter_slot,
            uint64_t& token_out
        ) noexcept {
            constexpr unsigned max_retries = 32;
            const uint32_t ob_limit = (IncludeSelf || self_has_counter_slot) ? 0u : 1u;
            auto sample_busy = [&](busy_snapshot& out) noexcept -> bool {
                const uint64_t ob = base.runtime.overflow_busy_packed.load(std::memory_order_acquire);
                if (unpack_overflow_busy_count(ob) > ob_limit)
                    return false;
                uint32_t cnt = 0;
                bool any_busy = false;
                uint64_t m_seq = 0;
                uint64_t slot_h = 0x9e3779b97f4a7c15ULL;
                for_each_counter_slot<R>(base, m_seq, [&](uint32_t idx, const worker_counter_fields& f) noexcept {
                    if constexpr (!IncludeSelf) {
                        if (self_has_counter_slot && idx == self_slot)
                            return;
                    }
                    const uint32_t bp = f.busy_packed.load(std::memory_order_acquire);
                    if (unpack_busy_flag(bp))
                        any_busy = true;
                    slot_h = mix_token(slot_h, idx);
                    slot_h = mix_token(slot_h, bp);
                    ++cnt;
                });
                const uint64_t ob2 = base.runtime.overflow_busy_packed.load(std::memory_order_acquire);
                if (any_busy || ob2 != ob || unpack_overflow_busy_count(ob2) > ob_limit)
                    return false;
                out.mem_seq = m_seq;
                out.overflow_busy_packed = ob2;
                out.slot_hash = slot_h;
                out.count = cnt;
                return true;
            };

            busy_snapshot b1;
            busy_snapshot b2;
            if constexpr (IncludeSelf) {
                if (global_io_or_timers_active())
                    return false;
            }
            if (!sample_busy(b1))
                return false;
            if (base.ops.queue.pending(base) != 0 || base.ops.executors.any_work(base))
                return false;

            for (unsigned retries = 0; retries < max_retries; ++retries) {
                std::atomic_thread_fence(std::memory_order_seq_cst);
                if constexpr (IncludeSelf) {
                    if (global_io_or_timers_active())
                        return false;
                }
                if (base.ops.queue.pending(base) != 0 || base.ops.executors.any_work(base))
                    return false;
                if (!sample_busy(b2))
                    return false;
                if (b1.equals(b2)) {
                    token_out = b2.token();
                    return true;
                }
                b1 = b2;
                std::this_thread::yield();
            }
            return false;
        }

        template <registry_kind R>
        bool counter_quiescent_enabled_snap(const worker_pool_storage& base, uint64_t& token_out) noexcept {
            return counter_quiescent_enabled_impl<R, true>(base, 0, false, token_out);
        }

        template <registry_kind R>
        bool counter_quiescent_enabled_other_snap(const worker_pool_storage& base, uint32_t self_slot, bool self_has, uint64_t& token_out) noexcept {
            return counter_quiescent_enabled_impl<R, false>(base, self_slot, self_has, token_out);
        }

        template <registry_kind R>
        bool counter_quiescent_enabled(const worker_pool_storage& base) noexcept {
            uint64_t unused = 0;
            return counter_quiescent_enabled_snap<R>(base, unused);
        }

        template <registry_kind R>
        bool counter_quiescent_disabled_snap(const worker_pool_storage& base, uint64_t& token_out) noexcept {
            return counter_quiescent_disabled_impl<R, true>(base, 0, false, token_out);
        }

        template <registry_kind R>
        bool counter_quiescent_disabled_other_snap(const worker_pool_storage& base, uint32_t self_slot, bool self_has, uint64_t& token_out) noexcept {
            return counter_quiescent_disabled_impl<R, false>(base, self_slot, self_has, token_out);
        }

        template <registry_kind R>
        bool counter_quiescent_disabled(const worker_pool_storage& base) noexcept {
            uint64_t unused = 0;
            return counter_quiescent_disabled_snap<R>(base, unused);
        }

        template <registry_kind R>
        void fill_ops_for(worker_pool_storage& pool, worker_pool_ops& ops, uint16_t max_workers) noexcept {
            ops.executors.claim = &exec_claim<R>;
            ops.executors.release = &exec_release<R>;
            ops.executors.store_flags = &exec_store_flags<R>;
            ops.executors.active = &exec_active<R>;
            ops.executors.any_work = &exec_any_work<R>;
            ops.executors.counter_slot = &exec_counter_slot<R>;
            ops.counters.busy_count = &counter_busy_count<R>;

            if constexpr (R == registry_kind::local_bank) {
                ops.queue.multi_worker_steal = &no_steal;
                ops.queue.steal = &no_steal;
            } else {
                if (pool.has_registry) {
                    ops.queue.multi_worker_steal = &steal_from_pool<R>;
                    ops.queue.steal = (pool.is_dynamic && max_workers <= 1) ? &no_steal : &steal_from_pool<R>;
                } else {
                    ops.queue.multi_worker_steal = &no_steal;
                    ops.queue.steal = &no_steal;
                }
            }

            if (pool.counters_enabled) {
                ops.counters.executing = &counter_executing_enabled<R>;
                ops.counters.in_run = &counter_in_run_enabled<R>;
                ops.counters.completed = &counter_completed_enabled<R>;
                ops.counters.quiescent = &counter_quiescent_enabled<R>;
                ops.counters.quiescent_snapshot = &counter_quiescent_enabled_snap<R>;
                ops.counters.quiescent_other_snapshot = &counter_quiescent_enabled_other_snap<R>;
            } else {
                ops.counters.executing = &counter_executing_disabled;
                ops.counters.in_run = &counter_in_run_disabled;
                ops.counters.completed = &counter_completed_disabled;
                ops.counters.quiescent = &counter_quiescent_disabled<R>;
                ops.counters.quiescent_snapshot = &counter_quiescent_disabled_snap<R>;
                ops.counters.quiescent_other_snapshot = &counter_quiescent_disabled_other_snap<R>;
            }
        }
    }

    bool no_steal(worker_pool_storage&, executors_local*, task_object*&) noexcept {
        return false;
    }

    void init_executor_and_counter_ops(worker_pool_storage& pool, worker_pool_ops& ops, uint16_t max_workers) noexcept {
        switch (pool.reg_kind) {
        case registry_kind::global_slots:
            fill_ops_for<registry_kind::global_slots>(pool, ops, max_workers);
            break;
        case registry_kind::local_reg:
            fill_ops_for<registry_kind::local_reg>(pool, ops, max_workers);
            break;
        case registry_kind::local_bank:
            fill_ops_for<registry_kind::local_bank>(pool, ops, max_workers);
            break;
        }
    }
}
