// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <fast_task/task/cancellation.hpp>
#include <tasks/core/notify/io_deadline.hpp>

namespace fast_task::detail {
    namespace {
        void on_cancel_deadline(void* raw) noexcept {
            auto* st = static_cast<cancel_state*>(raw);
            (void)st->request_cancel(true);
        }
    } // namespace

    void* arm_cancel_deadline(void* cancel_state_ptr, fast_task::time_point tp) noexcept {
        return io_deadline_node::arm_at(tp, cancel_state_ptr, &on_cancel_deadline);
    }

    void disarm_cancel_deadline(void* node) noexcept {
        if (!node)
            return;
        auto* d = static_cast<io_deadline_node*>(node);
        (void)io_deadline_node::disarm(d);
    }
} // namespace fast_task::detail
