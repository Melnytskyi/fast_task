// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include <cerrno>
#include <stdexcept>
#include <unistd.h>

#include <fast_task/io_error.hpp>
#include <fast_task/task/scheduler.hpp>
#include <tasks/io/linux/linux_state.hpp>

namespace fast_task::io::detail {
    namespace {
        scheduler::io::custom_io_op to_custom_op(operations op) noexcept {
            switch (op) {
            case operations::connect:      return scheduler::io::custom_io_op::connect;
            case operations::fast_connect: return scheduler::io::custom_io_op::fast_connect;
            case operations::accept:       return scheduler::io::custom_io_op::accept;
            case operations::recv:         return scheduler::io::custom_io_op::recv;
            case operations::send:         return scheduler::io::custom_io_op::send;
            case operations::readv:        return scheduler::io::custom_io_op::readv;
            case operations::recvmsg:      return scheduler::io::custom_io_op::recvmsg;
            case operations::sendmsg:      return scheduler::io::custom_io_op::sendmsg;
            case operations::read:         return scheduler::io::custom_io_op::read;
            case operations::write:        return scheduler::io::custom_io_op::write;
            case operations::fsync:        return scheduler::io::custom_io_op::fsync;
            case operations::close:        return scheduler::io::custom_io_op::close;
            case operations::poll_add:     return scheduler::io::custom_io_op::poll_add;
            case operations::sendfile:     return scheduler::io::custom_io_op::sendfile;
            case operations::sendv_file:   return scheduler::io::custom_io_op::sendv_file;
            default:                       return scheduler::io::custom_io_op::read;
            }
        }

        uint32_t required_cap_for(operations op) noexcept {
            using cap = scheduler::io::capability;
            switch (op) {
            case operations::connect:
            case operations::fast_connect:
            case operations::accept:
            case operations::recv:
            case operations::send:
            case operations::readv:
            case operations::recvmsg:
            case operations::sendmsg:
                return static_cast<uint32_t>(cap::native_sockets);
            case operations::read:
            case operations::write:
                return static_cast<uint32_t>(cap::native_file_io);
            case operations::fsync:
                return static_cast<uint32_t>(cap::native_fsync);
            case operations::close:
                return static_cast<uint32_t>(cap::native_close);
            case operations::poll_add:
                return static_cast<uint32_t>(cap::native_poll_fd);
            case operations::sendfile:
            case operations::sendv_file:
                return static_cast<uint32_t>(cap::native_sendfile);
            default:
                return 0;
            }
        }

        void fill_custom_desc(const linux_request_data& req, scheduler::io::custom_op_desc& desc) noexcept {
            desc = scheduler::io::custom_op_desc{};
            desc.op = to_custom_op(req.opcode);
            desc.fd = static_cast<intptr_t>(req.fd);
            desc.offset = req.offset;
            desc.flags = req.flags;
            switch (req.opcode) {
            case operations::connect:
                desc.target_addr = req.addr_target.addr;
                desc.target_len = static_cast<uint32_t>(req.addr_target.len);
                break;
            case operations::fast_connect:
                desc.target_addr = req.addr_target.addr;
                desc.target_len = static_cast<uint32_t>(req.addr_target.len);
                desc.buf = const_cast<void*>(req.b.buf);
                desc.len = req.b.len;
                break;
            case operations::accept:
                desc.peer_addr = req.addr_recv.addr;
                desc.peer_len = reinterpret_cast<uint32_t*>(req.addr_recv.len);
                break;
            case operations::recv:
            case operations::read:
                desc.buf = const_cast<void*>(req.b.buf);
                desc.len = req.b.len;
                break;
            case operations::send:
            case operations::write:
                desc.cbuf = req.b.buf;
                desc.len = req.b.len;
                break;
            case operations::readv:
                desc.iovs = req.vector.iovs;
                desc.len = req.vector.iovcnt;
                break;
            case operations::recvmsg:
            case operations::sendmsg:
                desc.msg = req.pMsg;
                break;
            case operations::poll_add:
                desc.events = req.mask;
                break;
            case operations::sendfile:
            case operations::sendv_file:
                desc.file_fd = static_cast<intptr_t>(req.splice_fds.file_fd);
                desc.pipe_rfd = static_cast<intptr_t>(req.splice_fds.pipe_rfd);
                desc.pipe_wfd = static_cast<intptr_t>(req.splice_fds.pipe_wfd);
                desc.len = req.splice_fds.len;
                desc.splice_state = req.send_file_v;
                break;
            default:
                break;
            }
        }

        void custom_host_complete(scheduler::io::custom_request_handle* handle, int32_t res, uint32_t flags) noexcept {
            auto* h = reinterpret_cast<io_request*>(handle);
            complete_io_handle</*FinishGlobalOp=*/true>(h, res, flags);
        }

        void* custom_host_get_scratch(scheduler::io::custom_request_handle* handle) noexcept {
            auto* h = reinterpret_cast<io_request*>(handle);
            return h ? static_cast<void*>(linux_io_access::ring_prev(h)) : nullptr;
        }

        void custom_host_set_scratch(scheduler::io::custom_request_handle* handle, void* ptr) noexcept {
            if (auto* h = reinterpret_cast<io_request*>(handle))
                linux_io_access::ring_prev(h) = reinterpret_cast<io_request*>(ptr);
        }

        void custom_host_notify_started() noexcept {
            on_io_op_started();
        }

        void custom_host_notify_finished() noexcept {
            on_io_op_finished();
        }

        void custom_host_wake_drivers() noexcept {
            if (!reactor_context().stopped.load(std::memory_order_acquire))
                fast_task::util::driver_notify_io_submission();
        }

        int custom_host_submit_blocking(
            scheduler::io::custom_request_handle* handle,
            const scheduler::io::custom_op_desc*,
            uint8_t lane
        ) noexcept {
            auto* h = reinterpret_cast<io_request*>(handle);
            if (!h)
                return -EINVAL;
            auto& fp = get_global_blocking_pool();
            auto* b = fp.bound_backend.load(std::memory_order_acquire);
            if (!b)
                return -ENODEV;
            try {
                file_pool_submit(*b, fp, h, lane ? blocking_lane::slow : blocking_lane::fast);
                return 0;
            } catch (const io_exception& ex) {
                switch (ex.error()) {
                case io_error::canceled:      return -ECANCELED;
                case io_error::would_block:   return -EAGAIN;
                case io_error::not_supported: return -ENOSYS;
                case io_error::no_memory:     return -ENOMEM;
                case io_error::invalid_argument: return -EINVAL;
                default:                      return -EIO;
                }
            } catch (...) {
                return -ENOMEM;
            }
        }

        const scheduler::io::custom_host_api& get_custom_host_api() noexcept {
            static const scheduler::io::custom_host_api api{
                sizeof(scheduler::io::custom_host_api),
                &custom_host_complete,
                &custom_host_submit_blocking,
                &custom_host_get_scratch,
                &custom_host_set_scratch,
                &custom_host_notify_started,
                &custom_host_notify_finished,
                &custom_host_wake_drivers,
            };
            return api;
        }

        struct custom_reactor_state final : linux_io_backend {
            scheduler::io::custom_backend_vtable vtable_copy{};
            const scheduler::io::custom_backend_vtable* vtable;
            file_pool_state& bpool;
            bool initialized = false;

            custom_reactor_state(
                int wakeup_fd,
                const scheduler::io::custom_backend_vtable* vt,
                blocking_pool_lane_config fast_lane,
                blocking_pool_lane_config slow_lane
            )
                : vtable_copy(*vt), vtable(&vtable_copy), bpool(get_global_blocking_pool()) {
                wakeup_eventfd = wakeup_fd;
                bpool.configure(fast_lane, slow_lane);
                bpool.bound_backend.store(this, std::memory_order_release);
            }

            ~custom_reactor_state() override {
                shutdown_drain();
                if (initialized && vtable && vtable->shutdown) {
                    vtable->shutdown(vtable->user_data);
                    initialized = false;
                }
            }

            static void complete_blocking(linux_io_backend&, io_request* h, int32_t res, uint32_t flags) noexcept {
                complete_io_handle</*FinishGlobalOp=*/true>(h, res, flags);
            }

            bool has_ready_work() noexcept override {
                if (bpool.ready_completions.load(std::memory_order_acquire) != 0)
                    return true;
                return (vtable && vtable->has_ready_work) ? vtable->has_ready_work(vtable->user_data) : false;
            }

            bool poll(int timeout_ms) override {
                bool progressed = false;
                while (file_pool_drain_completions(*this, bpool, &complete_blocking))
                    progressed = true;
                if (vtable && vtable->poll) {
                    if (vtable->poll(vtable->user_data, progressed ? 0 : timeout_ms))
                        progressed = true;
                }
                while (file_pool_drain_completions(*this, bpool, &complete_blocking))
                    progressed = true;
                return progressed;
            }

            bool poll_one_for_cancel() noexcept override {
                bool progressed = file_pool_drain_completions(*this, bpool, &complete_blocking);
                if (vtable && vtable->poll_one_for_cancel)
                    progressed = vtable->poll_one_for_cancel(vtable->user_data) || progressed;
                return progressed;
            }

            void wake() noexcept override {
                wake_eventfd(wakeup_write_fd >= 0 ? wakeup_write_fd : wakeup_eventfd);
                if (vtable && vtable->wake)
                    vtable->wake(vtable->user_data);
            }

            void on_dedicated_poller_start() noexcept override {
                if (vtable && vtable->on_poller_start)
                    vtable->on_poller_start(vtable->user_data);
            }

            void on_dedicated_poller_stop() noexcept override {
                if (vtable && vtable->on_poller_stop)
                    vtable->on_poller_stop(vtable->user_data);
            }

            void shutdown_drain() noexcept override {
                file_pool_shutdown(*this, bpool, &complete_blocking);
                if (initialized && vtable && vtable->shutdown) {
                    vtable->shutdown(vtable->user_data);
                    initialized = false;
                }
            }

            void cleanup_fd(int fd) noexcept override {
                if (vtable && vtable->cleanup_fd)
                    vtable->cleanup_fd(vtable->user_data, static_cast<intptr_t>(fd));
                io_request* file_dangling = file_pool_cancel_fd(bpool, fd);
                while (file_dangling) {
                    auto& fc = linux_io_access::data(file_dangling).file_comp;
                    io_request* next = fc.next;
                    fc.next = nullptr;
                    complete_blocking(*this, file_dangling, -ECANCELED, 0);
                    file_dangling = next;
                }
            }

            void submit(io_request* handle, bool allow_spawn, bool is_resubmit) override {
                auto& req = linux_io_access::data(handle);
                if (!is_resubmit && req.opcode != operations::async_cancel)
                    linux_io_access::cancel_requested(handle).store(false, std::memory_order_relaxed);
                linux_io_access::mark_in_flight(handle);
                linux_io_access::owner_engine(handle).store(this, std::memory_order_release);
                on_io_op_started();

                if (req.opcode == operations::async_cancel) {
                    auto* target = static_cast<io_request*>(req.cancel_target);
                    int32_t rc = -ENOENT;
                    if (target) {
                        linux_io_access::cancel_requested(target).store(true, std::memory_order_release);
                        if (file_pool_try_cancel(bpool, target)) {
                            complete_blocking(*this, target, -ECANCELED, 0);
                            rc = 0;
                        } else if (vtable && vtable->submit_cancel) {
                            rc = vtable->submit_cancel(vtable->user_data, reinterpret_cast<scheduler::io::custom_request_handle*>(target));
                        }
                    }
                    complete_blocking(*this, handle, rc, 0);
                    return;
                }
                if (req.opcode == operations::nop) {
                    complete_blocking(*this, handle, 0, 0);
                    return;
                }

                // Auto-route operations whose capability bit is unset directly to glob.io.blocking_pool.
                const uint32_t need = required_cap_for(req.opcode);
                if (need != 0 && (vtable->capabilities & need) == 0) {
                    try {
                        file_pool_submit(*this, bpool, handle, blocking_lane::fast);
                    } catch (...) {
                        on_io_op_finished();
                        linux_io_access::clear_in_flight(handle);
                        throw;
                    }
                    notify_submission_coalesced(allow_spawn);
                    return;
                }

                scheduler::io::custom_op_desc desc{};
                fill_custom_desc(req, desc);
                const int rc = vtable->submit(vtable->user_data, reinterpret_cast<scheduler::io::custom_request_handle*>(handle), &desc);
                if (rc != 0) {
                    complete_blocking(*this, handle, rc < 0 ? rc : -rc, 0);
                    return;
                }
                notify_submission_coalesced(allow_spawn);
            }
        };
    }

    linux_io_backend* create_custom_reactor(
        int wakeup_fd,
        const scheduler::io::custom_backend_vtable* vtable,
        blocking_pool_lane_config fast_lane,
        blocking_pool_lane_config slow_lane,
        int& out_err
    ) {
        if (!vtable || !vtable->submit) {
            out_err = EINVAL;
            return nullptr;
        }
        auto* st = new custom_reactor_state(wakeup_fd, vtable, fast_lane, slow_lane);
        if (vtable->init) {
            const int rc = vtable->init(vtable->user_data, &get_custom_host_api());
            if (rc != 0) {
                out_err = rc > 0 ? rc : -rc;
                st->wakeup_eventfd = -1;
                delete st;
                return nullptr;
            }
        }
        st->initialized = true;
        out_err = 0;
        return st;
    }
}

#endif /* !_WIN32 */
