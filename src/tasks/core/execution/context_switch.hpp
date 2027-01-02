// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_CORE_CONTEXT_SWITCH
#define FAST_TASK_CORE_CONTEXT_SWITCH

#include <chrono>

#include <boost/context/continuation.hpp>

#include <fast_task/native/spin_lock.hpp>
#include <fast_task/shared.hpp>
#include <fast_task/task.hpp>

namespace fast_task {
    namespace detail {
        void invoke_unhandled_exception_handler(std::exception_ptr ex) noexcept;
    }

    std::chrono::nanoseconds FT_API_LOCAL next_quantum(task_priority priority, std::chrono::nanoseconds& current_available_quantum);

    void FT_API_LOCAL swapCtx();
    void FT_API_LOCAL swapCtxFromPreempt() noexcept;
    void FT_API_LOCAL swapCtxUnlock(native::spin_lock& lock);
    boost::context::continuation FT_API_LOCAL context_exec(boost::context::continuation&& sink);
}

#endif /* FAST_TASK_CORE_CONTEXT_SWITCH */
