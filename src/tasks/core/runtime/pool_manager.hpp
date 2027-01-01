// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_CORE_POOL_MANAGER
#define FAST_TASK_CORE_POOL_MANAGER

#include <array>
#include <atomic>
#include <bit>
#include <cstddef>

#include <fast_task/native/mutex.hpp>
#include <fast_task/shared.hpp>
#include <tasks/core/pool/dormant_broker.hpp>
#include <tasks/core/pool/executor_registry.hpp>
#include <tasks/core/pool/pool.hpp>
#include <tasks/core/runtime/wait_word.hpp>

namespace fast_task {
    namespace scheduler {
        class worker_pool;
    }

    struct FT_API_LOCAL pool_manager {
        struct alignas(64) slot_ref_entry {
            static constexpr uint32_t draining_bit = 0x80000000u;
            static constexpr uint32_t count_mask = 0x7FFFFFFFu;

            std::atomic<uint32_t> refs{0};
            std::atomic<uint32_t> gen{1};
            wait_word drain_wait;
        };

        std::array<std::atomic<worker_pool_storage*>, pool_table_size> slots;
        std::array<slot_ref_entry, pool_table_size> slot_refs{};
        alignas(64) std::atomic<uint64_t> active_pools_mask[4]{};
        alignas(64) std::byte global_storage_buffer[worker_pool_storage_size];

        std::atomic<scheduler::worker_pool*> global_handle{nullptr};
        std::atomic<worker_pool_storage*> implicit_pool{nullptr};
        global_executor_registry registry;
        std::atomic<bool> dormant_sharing_enabled{false};
        dormant_broker_state dormant_broker;

        fast_task::native::rw_mutex safety;

        pool_manager() noexcept;

        void mark_pool_active(uint8_t index) noexcept {
            active_pools_mask[index >> 6].fetch_or(uint64_t(1) << (index & 63), std::memory_order_seq_cst);
        }

        void mark_pool_inactive(uint8_t index) noexcept {
            active_pools_mask[index >> 6].fetch_and(~(uint64_t(1) << (index & 63)), std::memory_order_seq_cst);
        }

        template <class Fn>
        bool for_each_active_pool(Fn&& fn) const {
            for (size_t w = 0; w < 4; ++w) {
                uint64_t word = active_pools_mask[w].load(std::memory_order_acquire);
                while (word != 0) {
                    const uint32_t bit = static_cast<uint32_t>(std::countr_zero(word));
                    word &= (word - 1);
                    if (fn(static_cast<uint8_t>(w * 64 + bit)))
                        return true;
                }
            }
            return false;
        }

        worker_pool_storage* find(uint8_t index) const noexcept {
            return slots[index].load(std::memory_order_acquire);
        }

        worker_pool_storage& global() const noexcept {
            return *slots[global_pool_index].load(std::memory_order_acquire);
        }
    };
}

#endif /* FAST_TASK_CORE_POOL_MANAGER */
