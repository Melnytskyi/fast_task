// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include <cerrno>
#include <poll.h>
#include <unistd.h>
#include <vector>

#include <tasks/io/linux/linux_state.hpp>

namespace fast_task::io::detail {
    namespace {
        // Fallback thread-pool backend reusing glob.io.blocking_pool directly.
        // File/fsync/close/nop execute on the fast lane; socket/poll ops execute
        // via blocking poll() on the worker-driven path so no worker thread stalls.
        struct thread_pool_reactor_state final : linux_io_backend {
            file_pool_state& bpool;
            linux_io_backend* delegate = nullptr;

            explicit thread_pool_reactor_state(int wakeup_fd, const thread_pool_options& opts, int& out_err)
                : bpool(get_global_blocking_pool()) {
                wakeup_eventfd = wakeup_fd;
                bpool.configure(opts.fast_lane, opts.slow_lane);
                posix_poll_options popts{};
                popts.fast_lane = opts.fast_lane;
                popts.slow_lane = opts.slow_lane;
                delegate = create_posix_poll_reactor(-1, out_err, popts);
                if (delegate)
                    delegate->wakeup_eventfd = wakeup_fd;
            }

            ~thread_pool_reactor_state() override {
                if (delegate) {
                    delegate->wakeup_eventfd = -1;
                    delete delegate;
                    delegate = nullptr;
                }
            }

            int pollable_fd() const noexcept override {
                return wakeup_eventfd;
            }

            bool has_ready_work() noexcept override {
                return delegate ? delegate->has_ready_work() : false;
            }

            bool poll(int timeout_ms) override {
                return delegate ? delegate->poll(timeout_ms) : false;
            }

            bool poll_one_for_cancel() noexcept override {
                return delegate ? delegate->poll_one_for_cancel() : false;
            }

            void shutdown_drain() noexcept override {
                if (delegate)
                    delegate->shutdown_drain();
            }

            void submit(io_request* handle, bool allow_spawn, bool is_resubmit) override {
                if (delegate)
                    delegate->submit(handle, allow_spawn, is_resubmit);
            }

            void cleanup_fd(int fd) noexcept override {
                if (delegate)
                    delegate->cleanup_fd(fd);
            }
        };
    }

    linux_io_backend* create_thread_pool_reactor(int wakeup_fd, int& out_err, const thread_pool_options& opts) {
        auto* st = new thread_pool_reactor_state(wakeup_fd, opts, out_err);
        if (!st->delegate) {
            st->wakeup_eventfd = -1;
            delete st;
            return nullptr;
        }
        return st;
    }
}

#endif /* !_WIN32 */
