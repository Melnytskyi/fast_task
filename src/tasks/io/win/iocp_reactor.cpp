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
#include <stdexcept>
#include <vector>

#include <fast_task/native/thread.hpp>
#include <tasks/io/io_reactor_ops.hpp>
#include <tasks/io/win_io.hpp>

namespace fast_task::io {
    namespace {
        constexpr ULONG_PTR WAKEUP_KEY = 0;

        struct iocp_reactor_state final : io_backend {
            HANDLE hCompletionPort = NULL;
            std::vector<OVERLAPPED_ENTRY> entries;

            iocp_reactor_state() {
                hCompletionPort = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
                if (hCompletionPort == NULL)
                    throw std::runtime_error("CreateIoCompletionPort failed");
                unsigned hw = fast_task::native::thread::hardware_concurrency();
                size_t entries_cap = std::max<size_t>(16, static_cast<size_t>(hw) * 2);
                entries.resize(std::min<size_t>(entries_cap, static_cast<size_t>(INT32_MAX)));
            }

            ~iocp_reactor_state() override {
                if (hCompletionPort != NULL) {
                    CloseHandle(hCompletionPort);
                    hCompletionPort = NULL;
                }
            }

            bool has_ready_work() noexcept override {
                return false;
            }

            bool poll(int timeout_ms) override {
                bool processed = false;
                DWORD wait_ms = timeout_ms < 0 ? INFINITE : static_cast<DWORD>(timeout_ms);
                for (;;) {
                    if (detail::reactor_context().stopped.load(std::memory_order_acquire))
                        break;
                    ULONG entries_count = 0;
                    auto status = GetQueuedCompletionStatusEx(
                        hCompletionPort,
                        entries.data(),
                        static_cast<ULONG>(entries.size()),
                        &entries_count,
                        wait_ms,
                        false
                    );
                    if (!status || entries_count == 0)
                        break;

                    for (ULONG i = 0; i < entries_count; ++i) {
                        auto& entry = entries[i];
                        if (entry.lpCompletionKey == WAKEUP_KEY && entry.lpOverlapped == nullptr)
                            continue;
                        auto overlap = reinterpret_cast<io_request*>(entry.lpOverlapped);
                        if (!overlap || !overlap->callback)
                            continue;
                        overlap->callback(
                            reinterpret_cast<void*>(entry.lpCompletionKey),
                            overlap,
                            entry.dwNumberOfBytesTransferred
                        );
                        processed = true;
                    }

                    if (entries_count < entries.size())
                        break;
                    wait_ms = 0;
                }
                return processed;
            }

            void wake() noexcept override {
                if (hCompletionPort != NULL)
                    PostQueuedCompletionStatus(hCompletionPort, 0, WAKEUP_KEY, nullptr);
            }

            bool register_handle(HANDLE hFile, void* data) {
                return CreateIoCompletionPort(hFile, hCompletionPort, reinterpret_cast<ULONG_PTR>(data), 0) != NULL;
            }

            bool post_work(io_request* overlapped, size_t completion_key, DWORD dwBytesTransferred) {
                return PostQueuedCompletionStatus(hCompletionPort, dwBytesTransferred, completion_key, reinterpret_cast<OVERLAPPED*>(overlapped)) != FALSE;
            }
        };
    }

    namespace detail {
        io_backend* create_platform_reactor() {
            return new iocp_reactor_state();
        }
    }

    bool register_handle(HANDLE hFile, void* data) {
        io_backend* b = detail::ensure_reactor(detail::reactor_context());
        return b ? static_cast<iocp_reactor_state*>(b)->register_handle(hFile, data) : false;
    }

    bool post_work(io_request* overlapped, size_t completion_key, DWORD dwBytesTransferred) {
        io_backend* b = detail::ensure_reactor(detail::reactor_context());
        return b ? static_cast<iocp_reactor_state*>(b)->post_work(overlapped, completion_key, dwBytesTransferred) : false;
    }
}

#endif /* _WIN32 */
