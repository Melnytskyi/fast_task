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
#include <winternl.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <mutex>
#include <stdexcept>
#include <unordered_set>
#include <vector>

#include <fast_task/native/thread.hpp>
#include <tasks/core/notify/driver.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/io/io_config.hpp>
#include <tasks/io/io_reactor_ops.hpp>
#include <tasks/io/win_io.hpp>
#include <tasks/util/log.hpp>

namespace fast_task::util {
    void driver_notify_io_submission() noexcept;
}

namespace fast_task::io {
    namespace {
        constexpr ULONG_PTR WAKEUP_KEY = 0;
        std::atomic<bool> g_skip_iocp_on_sync_success{true};
        std::atomic<uint64_t> g_iocp_epoch{1};

        struct ft_file_completion_info {
            HANDLE Port;
            PVOID Key;
        };
        using nt_set_information_file_fn = NTSTATUS(NTAPI*)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG);

        nt_set_information_file_fn resolve_nt_set_information_file() noexcept {
            static const nt_set_information_file_fn fn = []() -> nt_set_information_file_fn {
                HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
                if (!ntdll)
                    return nullptr;
                return reinterpret_cast<nt_set_information_file_fn>(::GetProcAddress(ntdll, "NtSetInformationFile"));
            }();
            return fn;
        }

        struct iocp_reactor_state final : io_backend {
            HANDLE hCompletionPort = NULL;
            uint64_t port_epoch = 0;
            std::atomic<uint32_t> posted_packets{0};
            std::mutex handles_mtx;
            std::unordered_set<HANDLE> registered_handles;
            ULONG dequeue_batch_size = 64;
            uint32_t shutdown_drain_timeout_ms = 2000;

            explicit iocp_reactor_state(const iocp_options& opts)
                : port_epoch(g_iocp_epoch.fetch_add(1, std::memory_order_acq_rel)),
                  dequeue_batch_size(static_cast<ULONG>(std::clamp<uint16_t>(opts.dequeue_batch_size, 1, 256))),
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
                return posted_packets.load(std::memory_order_acquire) != 0 ||
                       detail::reactor_context().active_ops.load(std::memory_order_acquire) != 0;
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
                // Fixed stack buffer covers the full [1, 256] dequeue_batch_size range (0 heap allocs/poll, B-07).
                OVERLAPPED_ENTRY stack_batch[256];
                OVERLAPPED_ENTRY* batch = stack_batch;
                const ULONG batch_cap = std::min<ULONG>(dequeue_batch_size, 256);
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
                if (hCompletionPort == NULL || hFile == NULL || hFile == INVALID_HANDLE_VALUE)
                    return false;
                if (CreateIoCompletionPort(hFile, hCompletionPort, reinterpret_cast<ULONG_PTR>(data), 0) == NULL)
                    return false;
                std::lock_guard<std::mutex> lk(handles_mtx);
                registered_handles.insert(hFile);
                return true;
            }

            bool ensure_registered(HANDLE hFile, void* data, uint64_t& handle_epoch) noexcept {
                if (hCompletionPort == NULL || hFile == NULL || hFile == INVALID_HANDLE_VALUE)
                    return false;
                if (handle_epoch == port_epoch && handle_epoch != 0)
                    return true;
                if (handle_epoch == 0) {
                    try {
                        if (!register_handle(hFile, data))
                            return false;
                        handle_epoch = port_epoch;
                        return true;
                    } catch (...) {
                        return false;
                    }
                }
                // Handle was registered on an older IOCP port before configure(): rebind via
                // FileReplaceCompletionInformation (class 61, Win8.1+) (D-07).
                auto nt_set = resolve_nt_set_information_file();
                if (!nt_set)
                    return false;
                IO_STATUS_BLOCK iosb{};
                ft_file_completion_info info{hCompletionPort, data};
                constexpr ULONG FileReplaceCompletionInformation = 61;
                const NTSTATUS st = nt_set(hFile, &iosb, &info, sizeof(info), FileReplaceCompletionInformation);
                if (st < 0)
                    return false;
                try {
                    std::lock_guard<std::mutex> lk(handles_mtx);
                    registered_handles.insert(hFile);
                } catch (...) {
                }
                handle_epoch = port_epoch;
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

    void on_win_op_started() noexcept {
        const uint64_t prev = glob.io.active_ops.load(std::memory_order_relaxed);
        detail::on_io_op_started();
        if (prev == 0 && !detail::io_is_dedicated_polling())
            fast_task::util::driver_notify_io_submission();
    }

    bool iocp_skip_completion_on_sync_success() noexcept {
        return g_skip_iocp_on_sync_success.load(std::memory_order_acquire);
    }

    bool register_handle(HANDLE hFile, void* data) {
        if (detail::io_is_disabled())
            return false;
        if (auto lease = detail::acquire_backend(detail::reactor_context(), true))
            return static_cast<iocp_reactor_state*>(lease.get())->register_handle(hFile, data);
        return false;
    }

    bool ensure_handle_registered(HANDLE hFile, void* data, uint64_t& handle_epoch) noexcept {
        if (detail::io_is_disabled() || io_reactor::is_stopped())
            return false;
        try {
            if (auto lease = detail::acquire_backend(detail::reactor_context(), true))
                return static_cast<iocp_reactor_state*>(lease.get())->ensure_registered(hFile, data, handle_epoch);
        } catch (...) {
        }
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
