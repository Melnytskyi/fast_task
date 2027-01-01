// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_NET_SHARED_HELPERS
#define SRC_NET_SHARED_HELPERS

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <thread>

#include "net_address_internal.hpp"
#include <fast_task/net.hpp>
#include <fast_task/task.hpp>
#include <tasks/core/execution/context_switch.hpp>
#include <tasks/core/execution/executors_local.hpp>
#include <tasks/core/notify/driver.hpp>
#include <tasks/core/notify/io_deadline.hpp>
#include <tasks/core/runtime/allocators.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/util/hashed_timing_wheel.hpp>

namespace fast_task::net::detail {
    FT_API_LOCAL void sync_net_state_noop_dtor(void*) noexcept;

    struct FT_API_LOCAL small_64_pooled {
        static void* operator new(size_t size) {
            if (size <= small_64_allocator::block_size - sizeof(uint16_t))
                return alloc_pool_64();
            return ::operator new(size);
        }

        static void operator delete(void* p, size_t size) noexcept {
            if (!p)
                return;
            if (size <= small_64_allocator::block_size - sizeof(uint16_t))
                free_pool_64(p);
            else
                ::operator delete(p);
        }
    };

    template <class Fn>
    inline void wait_sync_net_op_shared(Fn&& fn) {
        wait_sync_net_op_erased(&fn, [](void* ctx, const task& t) -> bool {
            return (*static_cast<Fn*>(ctx))(t);
        });
    }
    template <class WaiterT>
    struct sync_waiter_scope_impl {
        WaiterT*& slot;
        WaiterT* prev;

        sync_waiter_scope_impl(WaiterT*& tls_slot, WaiterT* w) noexcept : slot(tls_slot), prev(tls_slot) {
            slot = w;
        }

        ~sync_waiter_scope_impl() noexcept {
            slot = prev;
        }

        sync_waiter_scope_impl(const sync_waiter_scope_impl&) = delete;
        sync_waiter_scope_impl& operator=(const sync_waiter_scope_impl&) = delete;
    };

    template <class WaiterT, class WaitFn, class EnterFn>
    inline void wait_sync_net_op_impl(WaiterT*& tls_slot, WaitFn&& wait_fn, EnterFn&& enter_fn) {
        auto* loc = get_loc();
        if (loc && loc->is_task_thread) {
            if (!enter_fn(loc->curr_task))
                swapCtx();
        } else {
            WaiterT w;
            bool ready = false;
            {
                sync_waiter_scope_impl<WaiterT> scope(tls_slot, &w);
                ready = enter_fn(task{});
            }
            if (!ready)
                wait_fn(w);
        }
    }

    // Four-tier allocation policy shared by Linux iovec[] and Windows WSABUF[]:
    //   tier 0: caller inline stack/state buffer
    //   tier 1: exec_128_allocator
    //   tier 2: medium_256_allocator
    //   tier 3: heap new ElemT[count]
    template <class ElemT>
    inline ElemT* alloc_tier_array(size_t count, size_t inline_cap, ElemT* inline_buf, uint8_t& tier) {
        if (count <= inline_cap) {
            tier = 0;
            return inline_buf;
        }
        const size_t bytes = count * sizeof(ElemT);
        if (bytes <= exec_128_allocator::block_size - sizeof(uint16_t)) {
            tier = 1;
            return static_cast<ElemT*>(alloc_pool_128());
        }
        if (bytes <= medium_256_allocator::block_size - sizeof(uint16_t)) {
            tier = 2;
            return static_cast<ElemT*>(alloc_pool_256());
        }
        tier = 3;
        return new ElemT[count];
    }

    template <class ElemT>
    inline void free_tier_array(ElemT*& ptr, uint8_t& tier) noexcept {
        if (tier == 0 || !ptr) {
            tier = 0;
            return;
        }
        ElemT* p = ptr;
        const uint8_t t = tier;
        ptr = nullptr;
        tier = 0;
        if (t == 1)
            free_pool_128(p);
        else if (t == 2)
            free_pool_256(p);
        else
            delete[] p;
    }

    using fast_task::io_deadline_node;
}

#endif /* SRC_NET_SHARED_HELPERS */
