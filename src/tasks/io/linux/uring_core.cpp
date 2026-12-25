// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include <tasks/io/linux/linux_state.hpp>

#if FT_ENABLE_IO_URING

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <poll.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

#include <tasks/io/linux/uring_core.hpp>
#include <tasks/io/linux/uring_splice.hpp>

namespace fast_task::io::detail {
    namespace {
        std::atomic<uint32_t> g_fd_epoch[uring_fixed_files::MAX_SLOTS]{};
        std::atomic<uint64_t> g_any_active_fd[uring_fixed_files::GLOBAL_BITMAP_WORDS]{};
        std::mutex g_fixed_rings_mtx;
        uring_fixed_files* g_fixed_rings_head = nullptr;

        void link_fixed_ring(uring_fixed_files* ff) noexcept {
            std::lock_guard<std::mutex> lk(g_fixed_rings_mtx);
            if (ff->registered_in_global_list)
                return;
            ff->list_prev = nullptr;
            ff->list_next = g_fixed_rings_head;
            if (g_fixed_rings_head)
                g_fixed_rings_head->list_prev = ff;
            g_fixed_rings_head = ff;
            ff->registered_in_global_list = true;
        }

        void unlink_fixed_ring(uring_fixed_files* ff) noexcept {
            std::lock_guard<std::mutex> lk(g_fixed_rings_mtx);
            if (!ff->registered_in_global_list)
                return;
            if (ff->list_prev)
                ff->list_prev->list_next = ff->list_next;
            else
                g_fixed_rings_head = ff->list_next;
            if (ff->list_next)
                ff->list_next->list_prev = ff->list_prev;
            ff->list_prev = nullptr;
            ff->list_next = nullptr;
            ff->registered_in_global_list = false;
        }
    }

    uring_fixed_files::~uring_fixed_files() noexcept {
        unlink_fixed_ring(this);
    }

    void uring_fixed_files::init(struct io_uring* ring, uint32_t slot_count, int owner_wakeup_fd) noexcept {
        enabled = false;
        capacity = 0;
        bitmap_words = 0;
        wakeup_fd = owner_wakeup_fd;
        has_stale.store(false, std::memory_order_relaxed);
        if (!ring || slot_count == 0)
            return;
        const uint32_t capped = std::min(slot_count, MAX_SLOTS);
        if (io_uring_register_files_sparse(ring, capped) < 0)
            return;
        const size_t words = (static_cast<size_t>(capped) + 63u) / 64u;
        try {
            local_epoch = std::make_unique<uint32_t[]>(capped);
            active_bitmap = std::make_unique<std::atomic<uint64_t>[]>(words);
            stale_bitmap = std::make_unique<std::atomic<uint64_t>[]>(words);
        } catch (...) {
            io_uring_unregister_files(ring);
            local_epoch.reset();
            active_bitmap.reset();
            stale_bitmap.reset();
            return;
        }
        std::memset(local_epoch.get(), 0, static_cast<size_t>(capped) * sizeof(uint32_t));
        for (size_t i = 0; i < words; ++i) {
            active_bitmap[i].store(0, std::memory_order_relaxed);
            stale_bitmap[i].store(0, std::memory_order_relaxed);
        }
        capacity = capped;
        bitmap_words = words;
        enabled = true;
        link_fixed_ring(this);
    }

    void uring_fixed_files::teardown(struct io_uring* ring) noexcept {
        if (!enabled)
            return;
        unlink_fixed_ring(this);
        enabled = false;
        if (ring)
            io_uring_unregister_files(ring);
        local_epoch.reset();
        active_bitmap.reset();
        stale_bitmap.reset();
        capacity = 0;
        bitmap_words = 0;
        wakeup_fd = -1;
        has_stale.store(false, std::memory_order_relaxed);
    }

    int uring_fixed_files::get_or_register(struct io_uring* ring, int fd) noexcept {
        if (!enabled || !ring || fd < 0 || static_cast<uint32_t>(fd) >= capacity)
            return -1;
        const uint32_t idx = static_cast<uint32_t>(fd);
        const size_t word = idx >> 6;
        const uint64_t bit = uint64_t(1) << (idx & 63u);
        const uint32_t global_ep = g_fd_epoch[idx].load(std::memory_order_acquire);
        const bool active = (active_bitmap[word].load(std::memory_order_relaxed) & bit) != 0;
        if (active && local_epoch[idx] == global_ep)
            return fd;

        if (io_uring_register_files_update(ring, idx, &fd, 1) != 1)
            return -1;

        local_epoch[idx] = global_ep;
        stale_bitmap[word].fetch_and(~bit, std::memory_order_release);
        active_bitmap[word].fetch_or(bit, std::memory_order_release);
        if ((g_any_active_fd[word].load(std::memory_order_acquire) & bit) == 0)
            g_any_active_fd[word].fetch_or(bit, std::memory_order_release);
        return fd;
    }

    void uring_fixed_files::unregister_local(struct io_uring* ring, int fd) noexcept {
        if (!enabled || !ring || fd < 0 || static_cast<uint32_t>(fd) >= capacity)
            return;
        const uint32_t idx = static_cast<uint32_t>(fd);
        const size_t word = idx >> 6;
        const uint64_t bit = uint64_t(1) << (idx & 63u);
        stale_bitmap[word].fetch_and(~bit, std::memory_order_release);
        if ((active_bitmap[word].load(std::memory_order_relaxed) & bit) == 0)
            return;
        const int neg = -1;
        (void)io_uring_register_files_update(ring, idx, const_cast<int*>(&neg), 1);
        active_bitmap[word].fetch_and(~bit, std::memory_order_release);
    }

    void uring_fixed_files::sweep_stale(struct io_uring* ring) noexcept {
        if (!enabled || !ring || !has_stale.load(std::memory_order_acquire))
            return;
        has_stale.store(false, std::memory_order_seq_cst);
        const int neg = -1;
        for (size_t w = 0; w < bitmap_words; ++w) {
            uint64_t bits = stale_bitmap[w].exchange(0, std::memory_order_acq_rel);
            while (bits != 0) {
                const uint32_t b = static_cast<uint32_t>(__builtin_ctzll(bits));
                bits &= (bits - 1);
                const uint32_t fd = static_cast<uint32_t>(w * 64u + b);
                if (fd >= capacity)
                    continue;
                const uint64_t bit = uint64_t(1) << b;
                if ((active_bitmap[w].load(std::memory_order_relaxed) & bit) != 0) {
                    const uint32_t global_ep = g_fd_epoch[fd].load(std::memory_order_acquire);
                    if (local_epoch[fd] != global_ep) {
                        (void)io_uring_register_files_update(ring, fd, const_cast<int*>(&neg), 1);
                        active_bitmap[w].fetch_and(~bit, std::memory_order_release);
                    }
                }
            }
        }
    }

    void uring_fixed_files::notify_fd_closed(int fd) noexcept {
        if (fd < 0 || static_cast<uint32_t>(fd) >= MAX_SLOTS)
            return;
        const uint32_t idx = static_cast<uint32_t>(fd);
        const size_t word = idx >> 6;
        const uint64_t bit = uint64_t(1) << (idx & 63u);
        g_fd_epoch[idx].fetch_add(1, std::memory_order_acq_rel);
        if ((g_any_active_fd[word].load(std::memory_order_acquire) & bit) == 0)
            return;
        std::lock_guard<std::mutex> lk(g_fixed_rings_mtx);
        bool any_active = false;
        for (uring_fixed_files* ff = g_fixed_rings_head; ff; ff = ff->list_next) {
            if (idx < ff->capacity && (ff->active_bitmap[word].load(std::memory_order_acquire) & bit) != 0) {
                ff->stale_bitmap[word].fetch_or(bit, std::memory_order_release);
                ff->has_stale.store(true, std::memory_order_release);
                if (ff->wakeup_fd >= 0)
                    wake_eventfd(ff->wakeup_fd);
                any_active = true;
            }
        }
        if (!any_active)
            g_any_active_fd[word].fetch_and(~bit, std::memory_order_release);
    }

    bool is_regular_file_opcode(operations op) noexcept {
        return op == operations::read || op == operations::write || op == operations::fsync;
    }

    unsigned uring_core::needed_sqes_for(const io_request* h) noexcept {
        const auto& req = linux_io_access::data(h);
        switch (req.opcode) {
        case operations::fast_connect:
            return (req.b.buf && req.b.len > 0) ? 2u : 1u;
        case operations::async_cancel:
            if (req.cancel_target) {
                const auto& target_req = linux_io_access::data(static_cast<const io_request*>(req.cancel_target));
                if (target_req.opcode == operations::fast_connect && target_req.b.buf && target_req.b.len > 0)
                    return 2u;
            }
            return 1u;
        default:
            return 1u;
        }
    }

    bool uring_core::init(
        uint32_t requested_entries,
        unsigned int setup_flags,
        bool require_setup_flags,
        uint32_t fixed_file_slots,
        bool adaptive_sizing,
        bool enable_sqpoll,
        uint32_t sqpoll_idle_ms,
        int wakeup_fd,
        int& out_err
    ) noexcept {
        struct rlimit mem_rl = {};
        getrlimit(RLIMIT_MEMLOCK, &mem_rl);
        size_t locked_kb = 0;
        if (adaptive_sizing && mem_rl.rlim_cur != RLIM_INFINITY) {
            if (FILE* f = fopen("/proc/self/status", "r")) {
                char line[256];
                while (fgets(line, sizeof(line), f)) {
                    if (sscanf(line, "VmLck: %zu kB", &locked_kb) == 1)
                        break;
                }
                fclose(f);
            }
        }

        auto ring_bytes_estimate = [](unsigned int q) -> size_t {
            return static_cast<size_t>(q) * 112 + 16384;
        };

        uint32_t candidates[12]{};
        unsigned int num_candidates = 0;
        uint32_t q = requested_entries ? requested_entries : 1024u;
        candidates[num_candidates++] = q;
        if (adaptive_sizing) {
            while (q > 64u && num_candidates < 12) {
                q >>= 1;
                candidates[num_candidates++] = q;
            }
        }

        unsigned int start_idx = 0;
        if (adaptive_sizing && mem_rl.rlim_cur != RLIM_INFINITY) {
            const size_t available = static_cast<size_t>(mem_rl.rlim_cur) > locked_kb * 1024
                                         ? static_cast<size_t>(mem_rl.rlim_cur) - locked_kb * 1024
                                         : 0;
            start_idx = num_candidates - 1;
            for (unsigned int ci = 0; ci < num_candidates; ++ci) {
                if (ring_bytes_estimate(candidates[ci]) <= available) {
                    start_idx = ci;
                    break;
                }
            }
        }

        const unsigned int sqpoll_flag = enable_sqpoll ?
#ifdef IORING_SETUP_SQPOLL
            IORING_SETUP_SQPOLL
#else
            0u
#endif
            : 0u;

        int uring_ret = -ENOMEM;
        const int max_flag_tries = require_setup_flags ? 1 : 2;
        for (unsigned int ci = start_idx; ci < num_candidates && (uring_ret == -ENOMEM || uring_ret == -EINVAL); ++ci) {
            for (int flag_try = 0; flag_try < max_flag_tries; ++flag_try) {
                struct io_uring_params params{};
                params.flags = ((flag_try == 0) ? setup_flags : 0u) | sqpoll_flag;
                if (sqpoll_flag != 0u)
                    params.sq_thread_idle = sqpoll_idle_ms;
                for (int attempt = 0; attempt < (adaptive_sizing ? 10 : 1); ++attempt) {
                    uring_ret = io_uring_queue_init_params(candidates[ci], &ring, &params);
                    if (uring_ret != -ENOMEM)
                        break;
                    struct timespec ts = {0, static_cast<long>(20000000L * (attempt + 1))};
                    nanosleep(&ts, nullptr);
                }
                if (uring_ret == 0 || uring_ret != -EINVAL)
                    break;
                if (params.flags == sqpoll_flag)
                    break;
            }
            if (uring_ret == 0)
                break;
        }

        if (uring_ret < 0) {
            out_err = -uring_ret;
            return false;
        }

        wakeup_eventfd = wakeup_fd;
        owner_pid = ::getpid();
        ring_initialized = true;
        fixed_files.init(&ring, fixed_file_slots, wakeup_fd);
        arm_wakeup();
        out_err = 0;
        return true;
    }

    void uring_core::exit() noexcept {
        if (!ring_initialized)
            return;
        // Never issue io_uring_unregister_files on a parent's shared kernel ring from a forked child.
        fixed_files.teardown(is_same_pid() ? &ring : nullptr);
        io_uring_queue_exit(&ring);
        ring_initialized = false;
        owner_pid = 0;
        wake_armed = false;
    }

    void uring_core::in_ring_insert(io_request* req, uint8_t remaining_sqes, bool is_close, bool need_prereq_cancel) noexcept {
        uint8_t flags = static_cast<uint8_t>(remaining_sqes & URING_REMAINING_MASK);
        if (is_close)
            flags |= URING_IS_CLOSE;
        if (need_prereq_cancel)
            flags |= URING_NEED_PREREQ_CANCEL;
        flags |= URING_IN_LIST;
        linux_io_access::uring_flags(req) = flags;
        if (need_prereq_cancel) {
            linux_io_access::ring_main_res(req) = 0;
            linux_io_access::ring_main_flags(req) = 0;
        }
        linux_io_access::ring_prev(req) = in_ring_tail;
        linux_io_access::ring_next(req) = nullptr;
        if (in_ring_tail)
            linux_io_access::ring_next(in_ring_tail) = req;
        else
            in_ring_head = req;
        in_ring_tail = req;
        ++in_ring_count;
    }

    void uring_core::in_ring_remove(io_request* req) noexcept {
        uint8_t& flags = linux_io_access::uring_flags(req);
        if ((flags & URING_IN_LIST) == 0)
            return;
        flags &= static_cast<uint8_t>(~URING_IN_LIST);
        io_request* prev = linux_io_access::ring_prev(req);
        io_request* next = linux_io_access::ring_next(req);
        if (prev)
            linux_io_access::ring_next(prev) = next;
        else
            in_ring_head = next;
        if (next)
            linux_io_access::ring_prev(next) = prev;
        else
            in_ring_tail = prev;
        linux_io_access::ring_prev(req) = nullptr;
        linux_io_access::ring_next(req) = nullptr;
        --in_ring_count;
    }

    void uring_core::arm_wakeup() noexcept {
        if (!ring_initialized || wakeup_eventfd < 0) {
            wake_armed = false;
            return;
        }
        io_uring_sqe* sqe = io_uring_get_sqe(&ring);
        if (!sqe) {
            io_uring_submit(&ring);
            sqe = io_uring_get_sqe(&ring);
        }
        if (!sqe) {
            wake_armed = false;
            return;
        }
#ifdef IORING_POLL_ADD_MULTI
        if (multishot_poll_supported)
            io_uring_prep_poll_multishot(sqe, wakeup_eventfd, POLLIN);
        else
#endif
            io_uring_prep_poll_add(sqe, wakeup_eventfd, POLLIN);
        io_uring_sqe_set_data(sqe, reinterpret_cast<void*>(WAKEUP_USER_DATA));
        wake_armed = true;
    }

    void uring_core::arm_poll_fd_oneshot(int fd, uintptr_t user_data) noexcept {
        if (!ring_initialized || fd < 0)
            return;
        io_uring_sqe* sqe = io_uring_get_sqe(&ring);
        if (!sqe) {
            io_uring_submit(&ring);
            sqe = io_uring_get_sqe(&ring);
        }
        if (!sqe)
            return;
        io_uring_prep_poll_add(sqe, fd, POLLIN);
        io_uring_sqe_set_data(sqe, reinterpret_cast<void*>(user_data));
    }

    uring_core::prep_status uring_core::prep_sqe(io_request* h) noexcept {
        if (!ring_initialized)
            return prep_status::sq_full;

        auto& req = linux_io_access::data(h);
        if (req.opcode != operations::async_cancel &&
            req.opcode != operations::close &&
            req.opcode != operations::nop &&
            linux_io_access::cancel_requested(h).load(std::memory_order_acquire)) {
            return prep_status::cancelled;
        }

        const unsigned needed = needed_sqes_for(h);
        if (io_uring_sq_space_left(&ring) < needed)
            return prep_status::sq_full;

        io_uring_sqe* sqes[4] = {};
        for (unsigned i = 0; i < needed; ++i) {
            sqes[i] = io_uring_get_sqe(&ring);
            if (!sqes[i]) {
                for (unsigned j = 0; j < i; ++j) {
                    io_uring_prep_nop(sqes[j]);
                    io_uring_sqe_set_data(sqes[j], nullptr);
                }
                return prep_status::sq_full;
            }
        }

        req.linked_error = 0;
        const bool is_close = (req.opcode == operations::close);
        const bool need_prereq_cancel = (req.opcode == operations::fast_connect && needed == 2u);
        in_ring_insert(h, static_cast<uint8_t>(needed), is_close, need_prereq_cancel);

        // Fixed files are strictly restricted to regular-file opcodes (read/write/fsync)
        // so an extra kernel struct file* ref never delays TCP FIN / pipe EOF on cross-thread close.
        auto use_fixed_file_fd = [&](io_uring_sqe* sqe, int fd) noexcept -> int {
            const int slot = fixed_files.get_or_register(&ring, fd);
            if (slot >= 0) {
                sqe->flags |= IOSQE_FIXED_FILE;
                return slot;
            }
            return fd;
        };

        switch (req.opcode) {
        case operations::nop:
            io_uring_prep_nop(sqes[0]);
            io_uring_sqe_set_data(sqes[0], h);
            break;
        case operations::connect:
            io_uring_prep_connect(sqes[0], req.fd, req.addr_target.addr, req.addr_target.len);
            io_uring_sqe_set_data(sqes[0], h);
            break;
        case operations::fast_connect:
            io_uring_prep_connect(sqes[0], req.fd, req.addr_target.addr, req.addr_target.len);
            if (needed == 2u) {
                io_uring_sqe_set_data(sqes[0], linked_prereq_data(h));
                sqes[0]->flags |= IOSQE_IO_LINK;
                io_uring_prep_send(sqes[1], req.fd, req.b.buf, req.b.len, 0);
                io_uring_sqe_set_data(sqes[1], h);
            } else {
                io_uring_sqe_set_data(sqes[0], h);
            }
            break;
        case operations::recv:
            io_uring_prep_recv(sqes[0], req.fd, const_cast<void*>(req.b.buf), req.b.len, req.flags);
            io_uring_sqe_set_data(sqes[0], h);
            break;
        case operations::send:
            io_uring_prep_send(sqes[0], req.fd, req.b.buf, req.b.len, req.flags);
            io_uring_sqe_set_data(sqes[0], h);
            break;
        case operations::close:
            fixed_files.unregister_local(&ring, req.fd);
            io_uring_prep_close(sqes[0], req.fd);
            io_uring_sqe_set_data(sqes[0], h);
            break;
        case operations::accept:
            io_uring_prep_accept(sqes[0], req.fd, req.addr_recv.addr, req.addr_recv.len, req.flags);
            io_uring_sqe_set_data(sqes[0], h);
            break;
        case operations::recvmsg:
            io_uring_prep_recvmsg(sqes[0], req.fd, req.pMsg, req.flags);
            io_uring_sqe_set_data(sqes[0], h);
            break;
        case operations::sendmsg:
            io_uring_prep_sendmsg(sqes[0], req.fd, req.pMsg, req.flags);
            io_uring_sqe_set_data(sqes[0], h);
            break;
        case operations::sendfile:
        case operations::sendv_file:
        case operations::sendv_file_postfix:
            prep_uring_splice_sqe(sqes[0], h, req);
            break;
        case operations::async_cancel:
            if (needed == 2u) {
                io_uring_prep_cancel(sqes[0], linked_prereq_data(static_cast<io_request*>(req.cancel_target)), 0);
                io_uring_sqe_set_data(sqes[0], linked_prereq_data(h));
                io_uring_prep_cancel(sqes[1], req.cancel_target, 0);
                io_uring_sqe_set_data(sqes[1], h);
            } else {
                io_uring_prep_cancel(sqes[0], req.cancel_target, 0);
                io_uring_sqe_set_data(sqes[0], h);
            }
            break;
        case operations::read: {
            const int sfd = use_fixed_file_fd(sqes[0], req.fd);
            io_uring_prep_read(sqes[0], sfd, const_cast<void*>(req.b.buf), req.b.len, req.offset);
            io_uring_sqe_set_data(sqes[0], h);
            break;
        }
        case operations::write: {
            const int sfd = use_fixed_file_fd(sqes[0], req.fd);
            io_uring_prep_write(sqes[0], sfd, req.b.buf, req.b.len, req.offset);
            if (req.offset == UINT64_MAX)
                sqes[0]->rw_flags |= RWF_APPEND;
            io_uring_sqe_set_data(sqes[0], h);
            break;
        }
        case operations::readv:
            io_uring_prep_readv2(sqes[0], req.fd, req.vector.iovs, req.vector.iovcnt, req.offset, req.flags);
            io_uring_sqe_set_data(sqes[0], h);
            break;
        case operations::writev:
            io_uring_prep_writev2(sqes[0], req.fd, req.vector.iovs, req.vector.iovcnt, req.offset, req.flags);
            io_uring_sqe_set_data(sqes[0], h);
            break;
        case operations::poll_add:
            io_uring_prep_poll_add(sqes[0], req.fd, static_cast<uint32_t>(static_cast<unsigned short>(req.mask)));
            io_uring_sqe_set_data(sqes[0], h);
            break;
        case operations::fsync: {
            const int sfd = use_fixed_file_fd(sqes[0], req.fd);
            io_uring_prep_fsync(sqes[0], sfd, req.flags ? IORING_FSYNC_DATASYNC : 0u);
            io_uring_sqe_set_data(sqes[0], h);
            break;
        }
        default:
            io_uring_prep_nop(sqes[0]);
            io_uring_sqe_set_data(sqes[0], h);
            break;
        }
        return prep_status::ok;
    }

    bool uring_core::resolve_cqe_locked(raw_cqe& entry) noexcept {
        const uintptr_t ud = entry.user_data;
        if (ud == static_cast<uintptr_t>(LIBURING_UDATA_TIMEOUT) ||
            ud == WAKEUP_USER_DATA ||
            ud == TIER2_POLL_USER_DATA ||
            (ud & ~LINKED_PREREQ_TAG) == 0) {
            return false;
        }
        if ((ud & LINKED_PREREQ_TAG) != 0) {
            auto* handle = reinterpret_cast<io_request*>(ud & ~LINKED_PREREQ_TAG);
            uint8_t& uflags = linux_io_access::uring_flags(handle);
            if ((uflags & URING_IN_LIST) == 0)
                return false;
            auto& hreq = linux_io_access::data(handle);
            if (entry.res < 0 && hreq.linked_error == 0)
                hreq.linked_error = entry.res;
            uint8_t rem = static_cast<uint8_t>(uflags & URING_REMAINING_MASK);
            if (rem > 0) {
                --rem;
                uflags = static_cast<uint8_t>((uflags & ~URING_REMAINING_MASK) | rem);
            }
            if (rem == 0 && (uflags & URING_MAIN_CQE_SEEN) != 0) {
                entry.res = linux_io_access::ring_main_res(handle);
                entry.flags = linux_io_access::ring_main_flags(handle);
                in_ring_remove(handle);
                return true;
            }
            return false;
        }

        auto* handle = reinterpret_cast<io_request*>(ud);
        uint8_t& uflags = linux_io_access::uring_flags(handle);
        if ((uflags & URING_IN_LIST) != 0) {
            uint8_t rem = static_cast<uint8_t>(uflags & URING_REMAINING_MASK);
            if (rem > 0) {
                --rem;
                uflags = static_cast<uint8_t>((uflags & ~URING_REMAINING_MASK) | rem);
            }
            if (rem > 0) {
                uflags |= URING_MAIN_CQE_SEEN;
                linux_io_access::ring_main_res(handle) = entry.res;
                linux_io_access::ring_main_flags(handle) = entry.flags;
                return false;
            }
            in_ring_remove(handle);
        }
        return true;
    }

    void uring_core::prep_cancel_sqe(void* target_user_data) noexcept {
        io_uring_sqe* sqe = io_uring_get_sqe(&ring);
        if (!sqe) {
            io_uring_submit(&ring);
            sqe = io_uring_get_sqe(&ring);
        }
        if (!sqe)
            return;
        io_uring_prep_cancel(sqe, target_user_data, 0);
        io_uring_sqe_set_data(sqe, nullptr);
    }

    io_request* uring_core::pop_in_ring_head() noexcept {
        if (!in_ring_head)
            return nullptr;
        io_request* req = in_ring_head;
        in_ring_remove(req);
        return req;
    }
}

#endif /* FT_ENABLE_IO_URING */

#endif /* !_WIN32 */
