// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
    #define NOMINMAX
#endif
#include <Windows.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <mutex>
#include <stdexcept>
#include <unordered_set>
#include <vector>

#include <fast_task/native/thread.hpp>
#include <tasks/io/io_reactor_ops.hpp>
#include <tasks/io/win_io.hpp>
#include <tasks/util/log.hpp>

namespace fast_task::io {
    namespace {
        constexpr ULONG_PTR WAKEUP_KEY = 0;
        std::atomic<bool> g_skip_iocp_on_sync_success{true};

        struct iocp_reactor_state final : io_backend {
            HANDLE hCompletionPort = NULL;
            std::atomic<uint32_t> posted_packets{0};
            std::mutex handles_mtx;
            std::unordered_set<HANDLE> registered_handles;
            ULONG dequeue_batch_size = 64;
            uint32_t shutdown_drain_timeout_ms = 2000;

            explicit iocp_reactor_state(const iocp_options& opts)
                : dequeue_batch_size(static_cast<ULONG>(std::clamp<uint16_t>(opts.dequeue_batch_size, 1, 256))),
                  shutdown_drain_timeout_ms(opts.shutdown_drain_timeout_ms > 0 ? opts.shutdown_drain_timeout_ms : 2000u) {
                g_skip_iocp_on_sync_success.store(opts.skip_completion_port_on_sync_success, std::memory_order_release);
                hCompletionPort = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, opts.concurrency_hint);
                if (hCompletionPort == NULL)
                    throw std::runtime_error("CreateIoCompletionPort failed");
            }

            ~iocp_reactor_state() override {
                shutdown_drain();
            }

            bool has_ready_work() noexcept override {
                return posted_packets.load(std::memory_order_acquire) != 0;
            }

            static void dispatch_entry_noexcept(const OVERLAPPED_ENTRY& entry) noexcept {
                if (entry.lpCompletionKey == WAKEUP_KEY && entry.lpOverlapped == nullptr)
                    return;
                auto* overlap = reinterpret_cast<io_request*>(entry.lpOverlapped);
                if (!overlap)
                    return;
                detail::completing_request_guard comp_guard(overlap);
                detail::op_finish_guard finish_guard;
                if (!overlap->callback)
                    return;
                try {
                    overlap->callback(
                        reinterpret_cast<void*>(entry.lpCompletionKey),
                        overlap,
                        entry.dwNumberOfBytesTransferred
                    );
                } catch (...) {
                    fast_task::detail::log_printf(
                        fast_task::log_level::error,
                        "io/iocp",
                        "unhandled exception in IOCP completion callback"
                    );
                }
            }

            bool poll_impl(int timeout_ms, bool allow_when_stopped) {
                if (hCompletionPort == NULL || (!allow_when_stopped && detail::reactor_context().stopped.load(std::memory_order_acquire)))
                    return false;
                bool processed = false;
                DWORD wait_ms = timeout_ms < 0 ? INFINITE : static_cast<DWORD>(timeout_ms);
                OVERLAPPED_ENTRY stack_batch[64];
                std::vector<OVERLAPPED_ENTRY> heap_batch;
                OVERLAPPED_ENTRY* batch = stack_batch;
                ULONG batch_cap = std::min<ULONG>(dequeue_batch_size, 64);
                if (dequeue_batch_size > 64) {
                    try {
                        heap_batch.resize(dequeue_batch_size);
                        batch = heap_batch.data();
                        batch_cap = dequeue_batch_size;
                    } catch (...) {
                    }
                }
                for (;;) {
                    if (!allow_when_stopped && detail::reactor_context().stopped.load(std::memory_order_acquire))
                        break;
                    uint32_t post_snap = posted_packets.load(std::memory_order_acquire);
                    ULONG entries_count = 0;
                    auto status = GetQueuedCompletionStatusEx(
                        hCompletionPort,
                        batch,
                        batch_cap,
                        &entries_count,
                        wait_ms,
                        false
                    );
                    if (!status || entries_count == 0) {
                        if (post_snap != 0)
                            posted_packets.compare_exchange_strong(post_snap, 0, std::memory_order_acq_rel, std::memory_order_acquire);
                        break;
                    }

                    for (ULONG i = 0; i < entries_count; ++i) {
                        const auto& entry = batch[i];
                        dispatch_entry_noexcept(entry);
                        if (!(entry.lpCompletionKey == WAKEUP_KEY && entry.lpOverlapped == nullptr))
                            processed = true;
                    }

                    if (entries_count < batch_cap) {
                        if (post_snap != 0)
                            posted_packets.compare_exchange_strong(post_snap, 0, std::memory_order_acq_rel, std::memory_order_acquire);
                        break;
                    }
                    wait_ms = 0;
                }
                return processed;
            }

            bool poll(int timeout_ms) override {
                return poll_impl(timeout_ms, false);
            }

            bool poll_one_for_cancel() noexcept override {
                return poll_impl(1, true);
            }

            void wake() noexcept override {
                if (hCompletionPort != NULL)
                    PostQueuedCompletionStatus(hCompletionPort, 0, WAKEUP_KEY, nullptr);
            }

            void shutdown_drain() noexcept override {
                if (hCompletionPort == NULL)
                    return;

                std::vector<HANDLE> handles;
                {
                    std::lock_guard<std::mutex> lk(handles_mtx);
                    try {
                        handles.assign(registered_handles.begin(), registered_handles.end());
                    } catch (...) {
                    }
                    registered_handles.clear();
                }
                for (HANDLE h : handles) {
                    if (h != NULL && h != INVALID_HANDLE_VALUE)
                        ::CancelIoEx(h, nullptr);
                }

                auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(shutdown_drain_timeout_ms);
                bool retried_cancel = false;
                for (;;) {
                    const uint64_t remaining = detail::reactor_context().active_ops.load(std::memory_order_acquire);
                    DWORD timeout_ms = (remaining > 0) ? 20 : 0;
                    constexpr ULONG batch_cap = 64;
                    OVERLAPPED_ENTRY batch[batch_cap];
                    ULONG entries_count = 0;
                    auto status = GetQueuedCompletionStatusEx(
                        hCompletionPort,
                        batch,
                        batch_cap,
                        &entries_count,
                        timeout_ms,
                        false
                    );
                    if (status && entries_count > 0) {
                        bool any_non_wakeup = false;
                        for (ULONG i = 0; i < entries_count; ++i) {
                            dispatch_entry_noexcept(batch[i]);
                            if (!(batch[i].lpCompletionKey == WAKEUP_KEY && batch[i].lpOverlapped == nullptr))
                                any_non_wakeup = true;
                        }
                        if (any_non_wakeup) {
                            deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(shutdown_drain_timeout_ms);
                            continue;
                        }
                    }
                    if (!status && ::GetLastError() != WAIT_TIMEOUT)
                        break;
                    if (detail::reactor_context().active_ops.load(std::memory_order_acquire) == 0 &&
                        detail::reactor_context().active_callbacks.load(std::memory_order_acquire) == 0)
                        break;
                    if (!retried_cancel) {
                        retried_cancel = true;
                        for (HANDLE h : handles) {
                            if (h != NULL && h != INVALID_HANDLE_VALUE)
                                ::CancelIoEx(h, nullptr);
                        }
                    }
                    if (std::chrono::steady_clock::now() >= deadline) {
                        fast_task::detail::log_printf(
                            fast_task::log_level::warning,
                            "io/iocp",
                            "shutdown_drain timed out with %llu active ops remaining",
                            static_cast<unsigned long long>(detail::reactor_context().active_ops.load(std::memory_order_acquire))
                        );
                        break;
                    }
                }
                posted_packets.store(0, std::memory_order_release);
                const uint64_t remaining_ops = detail::reactor_context().active_ops.load(std::memory_order_acquire);
                const uint64_t remaining_callbacks = detail::reactor_context().active_callbacks.load(std::memory_order_acquire);
                if (remaining_ops == 0 && remaining_callbacks == 0) {
                    CloseHandle(hCompletionPort);
                } else {
                    fast_task::detail::log_printf(
                        fast_task::log_level::error,
                        "io/iocp",
                        "skipping CloseHandle on IOCP port during shutdown with %llu active ops and %llu active callbacks",
                        static_cast<unsigned long long>(remaining_ops),
                        static_cast<unsigned long long>(remaining_callbacks)
                    );
                }
                hCompletionPort = NULL;
            }

            bool register_handle(HANDLE hFile, void* data) {
                if (CreateIoCompletionPort(hFile, hCompletionPort, reinterpret_cast<ULONG_PTR>(data), 0) == NULL)
                    return false;
                std::lock_guard<std::mutex> lk(handles_mtx);
                registered_handles.insert(hFile);
                return true;
            }

            void unregister_handle(HANDLE hFile) noexcept {
                if (hFile == NULL || hFile == INVALID_HANDLE_VALUE)
                    return;
                std::lock_guard<std::mutex> lk(handles_mtx);
                registered_handles.erase(hFile);
            }

            bool post_work(io_request* overlapped, size_t completion_key, DWORD dwBytesTransferred) {
                if (hCompletionPort == NULL)
                    return false;
                on_win_op_started();
                posted_packets.fetch_add(1, std::memory_order_release);
                if (!PostQueuedCompletionStatus(hCompletionPort, dwBytesTransferred, completion_key, reinterpret_cast<OVERLAPPED*>(overlapped))) {
                    posted_packets.fetch_sub(1, std::memory_order_acq_rel);
                    on_win_op_finished();
                    return false;
                }
                return true;
            }
        };
    }

    namespace detail {
        io_backend* create_iocp_reactor(const iocp_options& opts) {
            return new iocp_reactor_state(opts);
        }

        io_backend* create_platform_reactor() {
            return create_iocp_reactor(iocp_options{});
        }
    }

    bool iocp_skip_completion_on_sync_success() noexcept {
        return g_skip_iocp_on_sync_success.load(std::memory_order_acquire);
    }

    bool register_handle(HANDLE hFile, void* data) {
        if (auto lease = detail::acquire_backend(detail::reactor_context(), true))
            return static_cast<iocp_reactor_state*>(lease.get())->register_handle(hFile, data);
        return false;
    }

    void unregister_handle(HANDLE hFile) noexcept {
        if (auto lease = detail::acquire_backend(detail::reactor_context(), false))
            static_cast<iocp_reactor_state*>(lease.get())->unregister_handle(hFile);
    }

    bool post_work(io_request* overlapped, size_t completion_key, DWORD dwBytesTransferred) {
        if (auto lease = detail::acquire_backend(detail::reactor_context(), true))
            return static_cast<iocp_reactor_state*>(lease.get())->post_work(overlapped, completion_key, dwBytesTransferred);
        return false;
    }
}

#endif /* _WIN32 */
