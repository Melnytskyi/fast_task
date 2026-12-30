#ifndef FAST_TASK_INCLUDE_COROUTINE_PROMISE
#define FAST_TASK_INCLUDE_COROUTINE_PROMISE

#include "../task/fwd.hpp"
#include "../task/task.hpp"
#include <coroutine>

namespace fast_task::this_task {
    void FT_API the_coroutine_ended(const task&) noexcept;
}

namespace fast_task {
    struct FT_API task_promise_base {
        task task_object;
        std::suspend_always initial_suspend() noexcept {
            return {};
        }

        auto final_suspend() noexcept {
            struct final_awaiter {
                fast_task::task t;

                bool await_ready() noexcept {
                    return false;
                }

                void await_suspend(std::coroutine_handle<>) noexcept {
                    if (t) {
                        fast_task::this_task::the_coroutine_ended(t);
                        t.reset();
                    }
                }

                void await_resume() noexcept {}
            };

            return final_awaiter{std::move(task_object)};
        }
    };
}

#endif /* FAST_TASK_INCLUDE_COROUTINE_PROMISE */
