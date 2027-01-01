// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <sys/epoll.h>
#include <unistd.h>
#include <vector>

#include <tasks/io/linux/epoll_fd_table.hpp>
#include <tasks/io/linux/linux_state.hpp>
#include <tasks/util/log.hpp>

namespace fast_task::io::detail {
    namespace {
        constexpr uint64_t EPOLL_WAKEUP_TAG = UINT64_MAX;

        bool is_file_pool_op(operations op) noexcept {
            return op == operations::read || op == operations::write || op == operations::fsync;
        }

        struct pending_done {
            io_request* h;
            int32_t res;
        };

        struct epoll_reactor_state final : linux_io_backend {
            int epfd = -1;
            epoll_fd_table fds;
            file_pool_state& file_pool;
            std::vector<epoll_event> event_buf;
            std::atomic<bool> event_buf_in_use{false};
            uint16_t max_events_per_wait = 64;
            bool (*submit_one_fn)(epoll_reactor_state&, io_request*, bool, bool, bool, bool, bool&) = nullptr;
            bool (*poll_fn)(epoll_reactor_state&, int, bool) = nullptr;

            explicit epoll_reactor_state(const epoll_options& opts);

            ~epoll_reactor_state() override {
                shutdown_drain();
                if (epfd >= 0) {
                    ::close(epfd);
                    epfd = -1;
                }
                fds.clear();
            }

            int pollable_fd() const noexcept override {
                return epfd;
            }

            bool has_ready_work() noexcept override {
                if (pending_submissions.load(std::memory_order_acquire) != 0)
                    return true;
                return file_pool.ready_completions.load(std::memory_order_acquire) != 0;
            }

            bool poll(int timeout_ms) override {
                return poll_fn(*this, timeout_ms, false);
            }
            bool poll_one_for_cancel() noexcept override {
                try {
                    return poll_fn(*this, 1, true);
                } catch (...) {
                    return false;
                }
            }
            void shutdown_drain() noexcept override;
            void submit(io_request* handle, bool allow_spawn, bool is_resubmit) override;
            void submit_bulk(io_request** handles, size_t count, bool allow_spawn, bool pre_marked) override;
            void cleanup_fd(int fd) noexcept override;
            bool is_fd_epoch_current(int fd, uint32_t epoch) noexcept override;
        };

        void release_fd_epoch_ref(epoll_reactor_state& st, io_request* h) noexcept {
            const uint32_t cap = linux_io_access::fd_epoch(h);
            if ((cap & 0x80000000u) == 0)
                return;
            linux_io_access::fd_epoch(h) = 0;
            const auto& req = linux_io_access::data(h);
            if (req.fd < 0)
                return;
            std::lock_guard<std::mutex> lk(st.fds.shard_for(req.fd).mtx);
            if (fd_epoll_slot* slot = st.fds.get_slot(req.fd, false)) {
                if (slot->pending_epoch_refs > 0)
                    --slot->pending_epoch_refs;
                st.fds.erase_if_empty(req.fd, *slot);
            }
        }

        void complete_epoll_handle(linux_io_backend& base, io_request* h, int32_t res, uint32_t flags) noexcept {
            if (!h)
                return;
            release_fd_epoch_ref(static_cast<epoll_reactor_state&>(base), h);
            complete_io_handle</*FinishGlobalOp=*/true>(h, res, flags);
        }

        void complete_detached_slots(epoll_reactor_state& st, const detached_fd_slots& out, int32_t res) noexcept {
            if (out.read_h)
                complete_epoll_handle(st, out.read_h, res, 0);
            if (out.write_h)
                complete_epoll_handle(st, out.write_h, res, 0);
            if (out.poll_h)
                complete_epoll_handle(st, out.poll_h, res, 0);
            for (auto* h : out.extra_reads)
                complete_epoll_handle(st, h, res, 0);
            for (auto* h : out.extra_writes)
                complete_epoll_handle(st, h, res, 0);
            for (auto* h : out.extra_polls)
                complete_epoll_handle(st, h, res, 0);
        }

        void handle_close_epoll(epoll_reactor_state& st, io_request* h) {
            const int fd = linux_io_access::data(h).fd;
            detached_fd_slots dangling;
            bool marked_closing = false;
            if (fd >= 0) {
                std::lock_guard<std::mutex> lk(st.fds.shard_for(fd).mtx);
                try {
                    st.fds.detach_locked(st.epfd, fd, dangling);
                } catch (...) {
                    st.fds.detach_existing_locked(st.epfd, fd, dangling);
                }
                if (fd_epoll_slot* slot = st.fds.get_slot(fd, false)) {
                    slot->closing = true;
                    marked_closing = true;
                }
            }
            // Perform ::close(fd) outside the shard mutex so slow closes never block other fds (B-09).
            const int rc = (fd >= 0) ? ::close(fd) : -1;
            const int32_t res = (rc == 0) ? 0 : -(fd >= 0 ? errno : EBADF);
            if (marked_closing) {
                std::lock_guard<std::mutex> lk(st.fds.shard_for(fd).mtx);
                if (fd_epoll_slot* slot = st.fds.get_slot(fd, false)) {
                    slot->closing = false;
                    st.fds.erase_if_empty(fd, *slot);
                }
            }
            complete_detached_slots(st, dangling, -ECANCELED);
            complete_epoll_handle(st, h, res, 0);
        }

        bool remove_waiter(io_request*& head, std::vector<io_request*>* extras, io_request* target, bool promote_first) noexcept {
            if (head == target) {
                head = nullptr;
                if (promote_first && extras && !extras->empty()) {
                    head = extras->front();
                    extras->erase(extras->begin());
                }
                return true;
            }
            if (!extras)
                return false;
            auto it = std::find(extras->begin(), extras->end(), target);
            if (it != extras->end()) {
                extras->erase(it);
                return true;
            }
            return false;
        }

        void handle_async_cancel_epoll(epoll_reactor_state& st, io_request* cancel_req) {
            const auto& creq = linux_io_access::data(cancel_req);
            auto* target = static_cast<io_request*>(creq.cancel_target);
            bool cancelled_target = false;
            detached_fd_slots err_slots;
            int32_t err_code = 0;
            // Never dereference target before locating it in an active queue/slot,
            // so fire-and-forget cancels (e.g. timeouts) cannot UAF completed ops.
            if (target) {
                if (creq.flags != 0) {
                    cancelled_target = file_pool_try_cancel(st.file_pool, target);
                } else if (creq.fd >= 0) {
                    std::lock_guard<std::mutex> lk(st.fds.shard_for(creq.fd).mtx);
                    if (fd_epoll_slot* slot = st.fds.get_slot(creq.fd, false)) {
                        auto* ex = slot->extras.get();
                        cancelled_target = remove_waiter(slot->read_handle, ex ? &ex->reads : nullptr, target, true);
                        if (!cancelled_target)
                            cancelled_target = remove_waiter(slot->write_handle, ex ? &ex->writes : nullptr, target, true);
                        if (!cancelled_target) {
                            const bool was_head = (slot->poll_handle == target);
                            cancelled_target = remove_waiter(slot->poll_handle, ex ? &ex->polls : nullptr, target, true);
                            if (was_head)
                                slot->poll_events = slot->poll_handle
                                                        ? poll_mask_to_epoll(linux_io_access::data(slot->poll_handle).mask)
                                                        : 0u;
                        }
                        if (cancelled_target) {
                            slot->maybe_release_extras();
                            if (const int err = st.fds.sync_epoll(st.epfd, creq.fd, *slot); err != 0) {
                                err_code = -err;
                                st.fds.fail_slot_on_error_locked(creq.fd, *slot, err_slots);
                            }
                        }
                    }
                }
            }
            if (cancelled_target)
                complete_epoll_handle(st, target, -ECANCELED, 0);
            if (err_code != 0)
                complete_detached_slots(st, err_slots, err_code);
            complete_epoll_handle(st, cancel_req, 0, 0);
        }

        bool build_submissions_epoll(epoll_reactor_state& st) {
            io_request* handles[256];
            size_t count;
            bool any = false;
            pending_done completed[256];
            while ((count = st.queue.try_dequeue_bulk(handles, 256)) > 0) {
                any = true;
                st.pending_submissions.fetch_sub(static_cast<uint32_t>(count), std::memory_order_acq_rel);
                size_t completed_count = 0;
                for (size_t idx = 0; idx < count; ++idx) {
                    io_request* h = handles[idx];
                    auto& req = linux_io_access::data(h);
                    if (req.opcode == operations::async_cancel) {
                        for (size_t i = 0; i < completed_count; ++i)
                            complete_epoll_handle(st, completed[i].h, completed[i].res, 0);
                        completed_count = 0;
                        handle_async_cancel_epoll(st, h);
                        continue;
                    }
                    if (req.opcode == operations::close) {
                        for (size_t i = 0; i < completed_count; ++i)
                            complete_epoll_handle(st, completed[i].h, completed[i].res, 0);
                        completed_count = 0;
                        handle_close_epoll(st, h);
                        continue;
                    }
                    if (req.opcode == operations::nop) {
                        completed[completed_count++] = {h, 0};
                        continue;
                    }
                    const int fd = req.fd;
                    if (fd < 0) {
                        completed[completed_count++] = {h, -EBADF};
                        continue;
                    }

                    detached_fd_slots err_slots;
                    int32_t err_code = 0;
                    bool failed_oom = false;
                    {
                        std::lock_guard<std::mutex> lk(st.fds.shard_for(fd).mtx);
                        fd_epoll_slot* active_slot = nullptr;
                        enum class inserted_kind { none, read_head, read_extra, write_head, write_extra, poll_head, poll_extra };
                        inserted_kind inserted = inserted_kind::none;
                        try {
                            if (req.opcode == operations::connect || req.opcode == operations::fast_connect)
                                req.linked_error = 0;

                            if (linux_io_access::cancel_requested(h).load(std::memory_order_acquire)) {
                                completed[completed_count++] = {h, -ECANCELED};
                                continue;
                            }
                            if ((st.fds.get_epoch_locked(fd) & 0x7FFFFFFFu) != (linux_io_access::fd_epoch(h) & 0x7FFFFFFFu)) {
                                completed[completed_count++] = {h, -ECANCELED};
                                continue;
                            }
                            if (fd_epoll_slot* existing = st.fds.get_slot(fd, false); existing && existing->closing) {
                                completed[completed_count++] = {h, -EBADF};
                                continue;
                            }

                            int32_t res = 0;
                            uint32_t poll_mask = 0;
                            const op_status status = try_execute_socket_op(h, res, poll_mask);
                            if (status == op_status::done) {
                                completed[completed_count++] = {h, res};
                                continue;
                            }

                            fd_epoll_slot* slot = st.fds.get_slot(fd, true);
                            if (!slot) {
                                completed[completed_count++] = {h, -EBADF};
                                continue;
                            }
                            active_slot = slot;
                            if (status == op_status::wait_read) {
                                if (!slot->read_handle) {
                                    slot->read_handle = h;
                                    inserted = inserted_kind::read_head;
                                } else {
                                    slot->ensure_extras().reads.push_back(h);
                                    inserted = inserted_kind::read_extra;
                                }
                            } else if (status == op_status::wait_write) {
                                if (!slot->write_handle) {
                                    slot->write_handle = h;
                                    inserted = inserted_kind::write_head;
                                } else {
                                    slot->ensure_extras().writes.push_back(h);
                                    inserted = inserted_kind::write_extra;
                                }
                            } else {
                                if (!slot->poll_handle) {
                                    slot->poll_handle = h;
                                    slot->poll_events = poll_mask;
                                    inserted = inserted_kind::poll_head;
                                } else {
                                    slot->ensure_extras().polls.push_back(h);
                                    inserted = inserted_kind::poll_extra;
                                }
                            }
                            if (const int err = st.fds.sync_epoll(st.epfd, fd, *slot); err != 0) {
                                err_code = -err;
                                st.fds.fail_slot_on_error_locked(fd, *slot, err_slots);
                            }
                        } catch (...) {
                            if (active_slot) {
                                switch (inserted) {
                                case inserted_kind::read_head:
                                    if (active_slot->read_handle == h)
                                        active_slot->read_handle = nullptr;
                                    break;
                                case inserted_kind::read_extra:
                                    if (active_slot->extras && !active_slot->extras->reads.empty() && active_slot->extras->reads.back() == h)
                                        active_slot->extras->reads.pop_back();
                                    break;
                                case inserted_kind::write_head:
                                    if (active_slot->write_handle == h)
                                        active_slot->write_handle = nullptr;
                                    break;
                                case inserted_kind::write_extra:
                                    if (active_slot->extras && !active_slot->extras->writes.empty() && active_slot->extras->writes.back() == h)
                                        active_slot->extras->writes.pop_back();
                                    break;
                                case inserted_kind::poll_head:
                                    if (active_slot->poll_handle == h) {
                                        active_slot->poll_handle = nullptr;
                                        active_slot->poll_events = 0;
                                    }
                                    break;
                                case inserted_kind::poll_extra:
                                    if (active_slot->extras && !active_slot->extras->polls.empty() && active_slot->extras->polls.back() == h)
                                        active_slot->extras->polls.pop_back();
                                    break;
                                case inserted_kind::none:
                                    break;
                                }
                                active_slot->maybe_release_extras();
                            }
                            failed_oom = true;
                        }
                    }
                    if (err_code != 0)
                        complete_detached_slots(st, err_slots, err_code);
                    if (failed_oom)
                        complete_epoll_handle(st, h, -ENOMEM, 0);
                }
                for (size_t i = 0; i < completed_count; ++i)
                    complete_epoll_handle(st, completed[i].h, completed[i].res, 0);
            }
            return any;
        }

        void dispatch_epoll_event(epoll_reactor_state& st, const epoll_event& ev) {
            const int fd = epoll_fd_table::unpack_event_fd(ev.data.u64);
            const uint32_t ev_epoch = epoll_fd_table::unpack_event_epoch(ev.data.u64);
            if (fd < 0)
                return;
            pending_done stack_done[3]{};
            size_t stack_count = 0;
            detached_fd_slots err_slots;
            int32_t err_code = 0;
            {
                std::lock_guard<std::mutex> lk(st.fds.shard_for(fd).mtx);
                fd_epoll_slot* slot = st.fds.get_slot(fd, false);
                if (!slot || slot->closing || (slot->epoch & 0x7FFFFFFFu) != ev_epoch)
                    return;

                slot->armed_mask = 0;

                if (slot->read_handle && (ev.events & (EPOLLIN | EPOLLERR | EPOLLHUP | EPOLLRDHUP))) {
                    io_request* rh = slot->read_handle;
                    int32_t res = 0;
                    uint32_t unused = 0;
                    if (try_execute_socket_op(rh, res, unused) == op_status::done) {
                        slot->read_handle = nullptr;
                        if (slot->extras && !slot->extras->reads.empty()) {
                            slot->read_handle = slot->extras->reads.front();
                            slot->extras->reads.erase(slot->extras->reads.begin());
                        }
                        stack_done[stack_count++] = {rh, res};
                    }
                }

                if (slot->write_handle && (ev.events & (EPOLLOUT | EPOLLERR | EPOLLHUP))) {
                    io_request* wh = slot->write_handle;
                    int32_t res = 0;
                    uint32_t unused = 0;
                    if (try_execute_socket_op(wh, res, unused) == op_status::done) {
                        slot->write_handle = nullptr;
                        if (slot->extras && !slot->extras->writes.empty()) {
                            slot->write_handle = slot->extras->writes.front();
                            slot->extras->writes.erase(slot->extras->writes.begin());
                        }
                        stack_done[stack_count++] = {wh, res};
                    }
                }

                if (slot->poll_handle && (ev.events & (slot->poll_events | EPOLLERR | EPOLLHUP))) {
                    io_request* ph = slot->poll_handle;
                    slot->poll_handle = nullptr;
                    slot->poll_events = 0;
                    if (slot->extras && !slot->extras->polls.empty()) {
                        slot->poll_handle = slot->extras->polls.front();
                        slot->poll_events = poll_mask_to_epoll(linux_io_access::data(slot->poll_handle).mask);
                        slot->extras->polls.erase(slot->extras->polls.begin());
                    }
                    const int32_t poll_res = linux_io_access::cancel_requested(ph).load(std::memory_order_acquire)
                                                 ? -ECANCELED
                                                 : epoll_to_poll_mask(ev.events);
                    stack_done[stack_count++] = {ph, poll_res};
                }
                slot->maybe_release_extras();

                try {
                    if (const int err = st.fds.sync_epoll(st.epfd, fd, *slot); err != 0) {
                        err_code = -err;
                        st.fds.detach_existing_locked(st.epfd, fd, err_slots);
                        st.fds.erase_if_empty(fd, *slot);
                    }
                } catch (...) {
                    err_code = -ENOMEM;
                    st.fds.detach_existing_locked(st.epfd, fd, err_slots);
                    st.fds.erase_if_empty(fd, *slot);
                }
            }

            for (size_t i = 0; i < stack_count; ++i)
                complete_epoll_handle(st, stack_done[i].h, stack_done[i].res, 0);
            if (err_code != 0)
                complete_detached_slots(st, err_slots, err_code);
        }

        template <bool UseStack64>
        bool epoll_poll_impl(epoll_reactor_state& self, int timeout_ms, bool allow_when_stopped) {
            if (self.epfd < 0 || (!allow_when_stopped && reactor_context().stopped.load(std::memory_order_acquire)))
                return false;
            bool progressed = false;
            self.clear_wake_sent();
            while (build_submissions_epoll(self) || file_pool_drain_completions(self, self.file_pool, &complete_epoll_handle))
                progressed = true;

            epoll_event stack_events[64];
            struct event_buf_lease {
                std::atomic<bool>* flag = nullptr;
                ~event_buf_lease() noexcept {
                    if (flag)
                        flag->store(false, std::memory_order_release);
                }
            } buf_lease;

            epoll_event* events = stack_events;
            int actual_cap = std::min<int>(static_cast<int>(self.max_events_per_wait), 64);
            if constexpr (!UseStack64) {
                if (!self.event_buf.empty() &&
                    !self.event_buf_in_use.exchange(true, std::memory_order_acq_rel)) {
                    buf_lease.flag = &self.event_buf_in_use;
                    events = self.event_buf.data();
                    actual_cap = static_cast<int>(self.event_buf.size());
                }
            }

            int wait_ms = (progressed || self.pending_submissions.load(std::memory_order_acquire) != 0) ? 0 : timeout_ms;
            for (;;) {
                if (!allow_when_stopped && reactor_context().stopped.load(std::memory_order_acquire))
                    break;
                const int n = ::epoll_wait(self.epfd, events, actual_cap, wait_ms);
                if (n < 0) {
                    if (errno == EINTR) {
                        self.clear_wake_sent();
                        while (build_submissions_epoll(self) || file_pool_drain_completions(self, self.file_pool, &complete_epoll_handle))
                            progressed = true;
                        return progressed;
                    }
                    return progressed;
                }
                if (n == 0)
                    break;

                bool got_wakeup = false;
                for (int i = 0; i < n; ++i) {
                    if (events[i].data.u64 == EPOLL_WAKEUP_TAG) {
                        got_wakeup = true;
                    } else {
                        dispatch_epoll_event(self, events[i]);
                        progressed = true;
                    }
                }
                if (got_wakeup)
                    drain_eventfd(self.wakeup_eventfd);

                self.clear_wake_sent();
                bool more = false;
                while (build_submissions_epoll(self) || file_pool_drain_completions(self, self.file_pool, &complete_epoll_handle)) {
                    more = true;
                    progressed = true;
                }

                if (n < actual_cap && !more && self.pending_submissions.load(std::memory_order_acquire) == 0)
                    break;
                wait_ms = 0;
            }
            return progressed;
        }

        void epoll_reactor_state::shutdown_drain() noexcept {
            file_pool_shutdown(*this, file_pool, &complete_epoll_handle);

            io_request* handles[256];
            size_t count;
            while ((count = queue.try_dequeue_bulk(handles, 256)) > 0) {
                pending_submissions.fetch_sub(static_cast<uint32_t>(count), std::memory_order_acq_rel);
                for (size_t i = 0; i < count; ++i) {
                    if (linux_io_access::data(handles[i]).opcode == operations::close)
                        handle_close_epoll(*this, handles[i]);
                    else
                        complete_epoll_handle(*this, handles[i], -ECANCELED, 0);
                }
            }

            std::vector<io_request*> dangling;
            for (size_t sh_idx = 0; sh_idx < epoll_fd_table::SHARD_COUNT; ++sh_idx) {
                auto& sh = fds.shards[sh_idx];
                for (;;) {
                    io_request* overflow[64]{};
                    size_t overflow_count = 0;
                    bool more_overflow = false;
                    {
                        std::lock_guard<std::mutex> lk(sh.mtx);
                        auto push_or_stage = [&](io_request* req) -> bool {
                            if (!req)
                                return true;
                            try {
                                dangling.push_back(req);
                                return true;
                            } catch (...) {
                                if (overflow_count < 64) {
                                    overflow[overflow_count++] = req;
                                    return true;
                                }
                                more_overflow = true;
                                return false;
                            }
                        };
                        auto drain_slot = [&](int fd, fd_epoll_slot& slot) {
                            ++slot.epoch;
                            if (slot.in_epfd && epfd >= 0) {
                                ::epoll_ctl(epfd, EPOLL_CTL_DEL, fd, nullptr);
                                slot.in_epfd = false;
                                slot.armed_mask = 0;
                            }
                            if (slot.read_handle && push_or_stage(slot.read_handle))
                                slot.read_handle = nullptr;
                            if (slot.write_handle && push_or_stage(slot.write_handle))
                                slot.write_handle = nullptr;
                            if (slot.poll_handle && push_or_stage(slot.poll_handle)) {
                                slot.poll_handle = nullptr;
                                slot.poll_events = 0;
                            }
                            if (slot.extras) {
                                while (!slot.extras->reads.empty()) {
                                    if (!push_or_stage(slot.extras->reads.back()))
                                        break;
                                    slot.extras->reads.pop_back();
                                }
                                while (!slot.extras->writes.empty()) {
                                    if (!push_or_stage(slot.extras->writes.back()))
                                        break;
                                    slot.extras->writes.pop_back();
                                }
                                while (!slot.extras->polls.empty()) {
                                    if (!push_or_stage(slot.extras->polls.back()))
                                        break;
                                    slot.extras->polls.pop_back();
                                }
                                slot.maybe_release_extras();
                            }
                        };
                        for (size_t vi = 0; vi < sh.fd_vec.size() && !more_overflow; ++vi)
                            drain_slot(static_cast<int>(vi * epoll_fd_table::SHARD_COUNT + sh_idx), sh.fd_vec[vi]);
                        for (auto& [fd, slot] : sh.fd_map) {
                            if (more_overflow)
                                break;
                            drain_slot(fd, slot);
                        }
                        if (!more_overflow) {
                            sh.fd_vec.clear();
                            sh.fd_map.clear();
                        }
                    }
                    for (size_t i = 0; i < overflow_count; ++i)
                        complete_epoll_handle(*this, overflow[i], -ECANCELED, 0);
                    if (!more_overflow)
                        break;
                }
            }
            for (auto* dh : dangling)
                complete_epoll_handle(*this, dh, -ECANCELED, 0);
        }

        template <bool InlineFiles>
        static bool epoll_submit_one(
            epoll_reactor_state& self,
            io_request* handle,
            bool allow_spawn,
            bool is_resubmit,
            bool pre_marked,
            bool bulk_mode,
            bool& out_need_notify
        ) {
            auto& req = linux_io_access::data(handle);
            if (!pre_marked) {
                if (!is_resubmit && req.opcode != operations::async_cancel)
                    linux_io_access::cancel_requested(handle).store(false, std::memory_order_relaxed);
                linux_io_access::mark_in_flight(handle);
            }
            linux_io_access::owner_engine(handle).store(&self, std::memory_order_release);
            on_io_op_started();

            const bool track_epoch = req.opcode != operations::async_cancel &&
                                     req.opcode != operations::nop &&
                                     req.opcode != operations::close &&
                                     req.fd >= 0;
            if (track_epoch) {
                try {
                    std::lock_guard<std::mutex> lk(self.fds.shard_for(req.fd).mtx);
                    if (fd_epoll_slot* slot = self.fds.get_slot(req.fd, true)) {
                        const uint32_t ep = slot->epoch & 0x7FFFFFFFu;
                        linux_io_access::fd_epoch(handle) = ep | 0x80000000u;
                        ++slot->pending_epoch_refs;
                    } else {
                        linux_io_access::fd_epoch(handle) = 0;
                    }
                } catch (...) {
                    if (bulk_mode) {
                        complete_epoll_handle(self, handle, -ENOMEM, 0);
                        return false;
                    }
                    on_io_op_finished();
                    linux_io_access::owner_engine(handle).store(nullptr, std::memory_order_release);
                    linux_io_access::clear_in_flight(handle);
                    throw;
                }
            }

            if (is_file_pool_op(req.opcode)) {
                if constexpr (InlineFiles) {
                    const int32_t res = file_pool_execute_inline(self, handle);
                    complete_epoll_handle(self, handle, res, 0);
                    return false;
                }
                try {
                    file_pool_submit(self, self.file_pool, handle);
                } catch (...) {
                    if (bulk_mode) {
                        complete_epoll_handle(self, handle, -ENOMEM, 0);
                        return false;
                    }
                    release_fd_epoch_ref(self, handle);
                    on_io_op_finished();
                    linux_io_access::clear_in_flight(handle);
                    throw;
                }
                if (bulk_mode) {
                    out_need_notify = true;
                } else if (allow_spawn) {
                    fast_task::util::driver_notify_io_submission();
                } else {
                    fast_task::util::driver_notify_io_submission_no_spawn();
                }
                return true;
            }

            self.pending_submissions.fetch_add(1, std::memory_order_release);
            try {
                if (!self.queue.enqueue(handle))
                    throw std::bad_alloc();
            } catch (...) {
                self.pending_submissions.fetch_sub(1, std::memory_order_acq_rel);
                if (bulk_mode) {
                    complete_epoll_handle(self, handle, -ENOMEM, 0);
                    return false;
                }
                release_fd_epoch_ref(self, handle);
                on_io_op_finished();
                linux_io_access::owner_engine(handle).store(nullptr, std::memory_order_release);
                linux_io_access::clear_in_flight(handle);
                throw;
            }

            if (bulk_mode)
                out_need_notify = true;
            else
                self.notify_submission_coalesced(allow_spawn);
            return true;
        }

        epoll_reactor_state::epoll_reactor_state(const epoll_options& opts)
            : fds(opts.fast_fd_table_limit >= 64 ? opts.fast_fd_table_limit : 4096),
              file_pool(get_global_blocking_pool()),
              event_buf(std::clamp<uint16_t>(opts.max_events_per_wait, 8, 512)),
              max_events_per_wait(std::clamp<uint16_t>(opts.max_events_per_wait, 8, 512)),
              submit_one_fn(opts.file_inline_on_worker ? &epoll_submit_one<true> : &epoll_submit_one<false>),
              poll_fn(max_events_per_wait <= 64 ? &epoll_poll_impl<true> : &epoll_poll_impl<false>) {
            file_pool.configure(
                blocking_pool_lane_config{opts.file_pool_threads, opts.max_fast_queue},
                blocking_pool_lane_config{opts.slow_pool_threads, opts.max_slow_queue}
            );
        }

        void epoll_reactor_state::submit(io_request* handle, bool allow_spawn, bool is_resubmit) {
            bool need_notify = false;
            (void)submit_one_fn(*this, handle, allow_spawn, is_resubmit, /*pre_marked=*/false, /*bulk_mode=*/false, need_notify);
        }

        void epoll_reactor_state::submit_bulk(io_request** handles, size_t count, bool allow_spawn, bool pre_marked) {
            if (count == 0)
                return;
            if (!pre_marked) {
                for (size_t i = 0; i < count; ++i)
                    submit(handles[i], allow_spawn, false);
                return;
            }
            bool need_notify = false;
            for (size_t i = 0; i < count; ++i)
                (void)submit_one_fn(*this, handles[i], allow_spawn, /*is_resubmit=*/false, /*pre_marked=*/true, /*bulk_mode=*/true, need_notify);
            if (need_notify)
                notify_submission_coalesced(allow_spawn);
        }

        bool epoll_reactor_state::is_fd_epoch_current(int fd, uint32_t epoch) noexcept {
            if (fd < 0)
                return true;
            std::lock_guard<std::mutex> lk(fds.shard_for(fd).mtx);
            return (fds.get_epoch_locked(fd) & 0x7FFFFFFFu) == (epoch & 0x7FFFFFFFu);
        }

        void epoll_reactor_state::cleanup_fd(int fd) noexcept {
            if (fd < 0)
                return;
            detached_fd_slots slot_dangling;
            {
                std::lock_guard<std::mutex> lk(fds.shard_for(fd).mtx);
                if (epfd < 0)
                    return;
                try {
                    fds.detach_locked(epfd, fd, slot_dangling);
                } catch (...) {
                    fds.detach_existing_locked(epfd, fd, slot_dangling);
                }
                if (fd_epoll_slot* slot = fds.get_slot(fd, false))
                    fds.erase_if_empty(fd, *slot);
            }
            complete_detached_slots(*this, slot_dangling, -ECANCELED);
            io_request* file_dangling = file_pool_cancel_fd(file_pool, fd);
            while (file_dangling) {
                auto& fc = linux_io_access::data(file_dangling).file_comp;
                io_request* next = fc.next;
                fc.next = nullptr;
                complete_epoll_handle(*this, file_dangling, -ECANCELED, 0);
                file_dangling = next;
            }
        }
    }

    linux_io_backend* create_epoll_reactor(int wakeup_eventfd, int& out_err, const epoll_options& opts) {
        unique_fd epfd(::epoll_create1(EPOLL_CLOEXEC));
        if (!epfd) {
            out_err = errno;
            fast_task::detail::log_printf(
                fast_task::log_level::error,
                "io/epoll",
                "epoll_create1 failed: %s",
                std::strerror(out_err)
            );
            return nullptr;
        }
        if (wakeup_eventfd >= 0) {
            epoll_event ev{};
            ev.events = EPOLLIN;
            ev.data.u64 = EPOLL_WAKEUP_TAG;
            if (::epoll_ctl(epfd.get(), EPOLL_CTL_ADD, wakeup_eventfd, &ev) < 0) {
                out_err = errno;
                fast_task::detail::log_printf(
                    fast_task::log_level::error,
                    "io/epoll",
                    "epoll_ctl wakeup_eventfd failed: %s",
                    std::strerror(out_err)
                );
                return nullptr;
            }
        }
        auto* st = new epoll_reactor_state(opts);
        st->wakeup_eventfd = wakeup_eventfd;
        st->epfd = epfd.release();
        out_err = 0;
        return st;
    }
}

#endif /* !_WIN32 */
