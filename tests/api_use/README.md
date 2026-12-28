# `fast_task` API Usage Examples (`tests/api_use`)

Self-contained, tested **C11** and **C++20** examples using only public headers (`<fast_task/c_api.h>`, `<fast_task.hpp>`, `<fast_task/coroutine.hpp>`). Every file compiles into an executable and runs as part of `ctest` (`ApiUse.*`).

## Examples

| File | CTest Name | Language | What it demonstrates |
|---|---|---|---|
| [c_foreign_coroutine.c](c_foreign_coroutine.c) | `ApiUse.CForeignCoroutine` | C11 | Restartable C foreign coroutines built with `ft_task_vtable_t`, `ft_enter_state_t`, `ft_net_state_t`, and `ft_*_enter_*` across **4 classic C coroutine styles**: Protothreads/Duff's-device `__LINE__` `switch`, explicit `enum` state-machine `switch`, continuation-passing step pointers (`next_fn`), and guarded GCC/Clang computed-`goto` (`&&label`) |
| [c_basics_and_sync.c](c_basics_and_sync.c) | `ApiUse.CBasicsAndSync` | C11 | Worker pools, tasks, `ft_task_group_t`, `ft_parallel_for`, `ft_future_t`, channels (`ft_channel_t`, `ft_spsc_channel_t`, `ft_oneshot_t`), synchronization primitives, timers, cancellation, and clean teardown |
| [cpp_tasks_and_sync.cpp](cpp_tasks_and_sync.cpp) | `ApiUse.CppTasksAndSync` | C++20 | `scheduler::worker_pool`, stackfull/callback `task::create`/`task::run`, `task_group`, `parallel_for`, `future<T>`, `bounded_channel<T>`, `spsc_channel<T>`, `make_oneshot<T>`, `mutex`/`condition_variable`/`latch`, `cancellation_source`, and clean `scheduler::shut_down()` |
| [cpp_coroutines_and_foreign.cpp](cpp_coroutines_and_foreign.cpp) | `ApiUse.CppCoroutinesAndForeign` | C++20 | `task_coro<T>`, `task_auto_start_coro<T>`, `when_all`/`when_any`, `task_generator<T>`, custom zero-alloc `enter_state` awaitable, and foreign (non-`task_promise_base`) `std::coroutine_handle<>` bridging |
| [cpp_file_and_net.cpp](cpp_file_and_net.cpp) | `ApiUse.CppFileAndNet` | C++20 | Unified `file_handle` (`open`, zero-alloc `async_*`, movable `make_*` direct `co_await`, `.with_timeout()`, `.as_expected()`, `async_iofstream`) and `net` (`address::resolve`, `tcp_listener`, `tcp_socket`, `udp_socket`, `udp_peer`) |
