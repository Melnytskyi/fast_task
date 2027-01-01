// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include <tasks/io/linux/linux_state.hpp>

#if FT_HAS_IO_URING

#include <algorithm>
#include <bit>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <poll.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

#include <tasks/io/io_config.hpp>
#include <tasks/io/linux/uring_core.hpp>
#include <tasks/io/linux/uring_splice.hpp>

namespace fast_task::io::detail {
    namespace {
        // Lazily allocated registry stored in glob.io.fixed_files_registry (0 B when disabled,
        // 4 KiB + 128 B at default 1024 slots vs 132 KiB unconditional static .bss).
        struct fixed_files_registry_t {
            uint32_t capacity = 0;
            size_t bitmap_words = 0;
            std::unique_ptr<std::atomic<uint32_t>[]> fd_epoch;
            std::unique_ptr<std::atomic<uint64_t>[]> any_active_fd;
            std::mutex rings_mtx;
            uring_fixed_files* rings_head = nullptr;

            explicit fixed_files_registry_t(uint32_t cap)
                : capacity(cap),
                  bitmap_words((static_cast<size_t>(cap) + 63u) / 64u),
                  fd_epoch(std::make_unique<std::atomic<uint32_t>[]>(cap)),
                  any_active_fd(std::make_unique<std::atomic<uint64_t>[]>(bitmap_words)) {
                for (uint32_t i = 0; i < cap; ++i)
                    fd_epoch[i].store(0, std::memory_order_relaxed);
                for (size_t i = 0; i < bitmap_words; ++i)
                    any_active_fd[i].store(0, std::memory_order_relaxed);
            }
        };

        void destroy_fixed_files_reg(void* p) noexcept {
            delete static_cast<fixed_files_registry_t*>(p);
        }

        fixed_files_registry_t* get_fixed_reg() noexcept {
            return static_cast<fixed_files_registry_t*>(reactor_context().fixed_files_registry.load(std::memory_order_acquire));
        }

        fixed_files_registry_t* ensure_fixed_reg(uint32_t needed_slots) noexcept {
            auto& ctx = reactor_context();
            if (auto* existing = static_cast<fixed_files_registry_t*>(ctx.fixed_files_registry.load(std::memory_order_acquire)))
                return existing;
            const uint32_t cap = std::clamp(needed_slots, uring_fixed_files::DEFAULT_SLOTS, uring_fixed_files::MAX_SLOTS);
            std::unique_ptr<fixed_files_registry_t> fresh;
            try {
                fresh = std::make_unique<fixed_files_registry_t>(cap);
            } catch (...) {
                return nullptr;
            }
            void* expected = nullptr;
            if (ctx.fixed_files_registry.compare_exchange_strong(expected, fresh.get(), std::memory_order_acq_rel, std::memory_order_acquire)) {
                ctx.destroy_fixed_files_registry = &destroy_fixed_files_reg;
                return fresh.release();
            }
            return static_cast<fixed_files_registry_t*>(expected);
        }

        void link_fixed_ring(fixed_files_registry_t* reg, uring_fixed_files* ff) noexcept {
            std::lock_guard<std::mutex> lk(reg->rings_mtx);
            if (ff->registered_in_global_list)
                return;
            ff->list_prev = nullptr;
            ff->list_next = reg->rings_head;
            if (reg->rings_head)
                reg->rings_head->list_prev = ff;
            reg->rings_head = ff;
            ff->registered_in_global_list = true;
        }

        void unlink_fixed_ring(uring_fixed_files* ff) noexcept {
            auto* reg = get_fixed_reg();
            if (!reg) {
                ff->list_prev = nullptr;
                ff->list_next = nullptr;
                ff->registered_in_global_list = false;
                return;
            }
            std::lock_guard<std::mutex> lk(reg->rings_mtx);
            if (!ff->registered_in_global_list)
                return;
            if (ff->list_prev)
                ff->list_prev->list_next = ff->list_next;
            else
                reg->rings_head = ff->list_next;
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

    void uring_fixed_files::configure(uint32_t slot_count, int owner_wakeup_fd) noexcept {
        configured_slots = std::min(slot_count, MAX_SLOTS);
        wakeup_fd = owner_wakeup_fd;
        init_attempted = (configured_slots == 0);
        enabled = false;
        capacity = 0;
        bitmap_words = 0;
        has_stale.store(false, std::memory_order_relaxed);
    }

    void uring_fixed_files::init(struct io_uring* ring, uint32_t slot_count, int owner_wakeup_fd) noexcept {
        init_attempted = true;
        enabled = false;
        capacity = 0;
        bitmap_words = 0;
        wakeup_fd = owner_wakeup_fd;
        has_stale.store(false, std::memory_order_relaxed);
        if (!ring || slot_count == 0)
            return;
        auto* reg = ensure_fixed_reg(slot_count);
        if (!reg)
            return;
        const uint32_t capped = std::min(slot_count, reg->capacity);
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
        link_fixed_ring(reg, this);
    }

    void uring_fixed_files::teardown(struct io_uring* ring) noexcept {
        if (!enabled)
            return;
        unlink_fixed_ring(this);
        enabled = false;
        init_attempted = false;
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
        if (!init_attempted)
            init(ring, configured_slots, wakeup_fd);
        if (!enabled || !ring || fd < 0 || static_cast<uint32_t>(fd) >= capacity)
            return -1;
        auto* reg = get_fixed_reg();
        if (!reg)
            return -1;
        const uint32_t idx = static_cast<uint32_t>(fd);
        const size_t word = idx >> 6;
        const uint64_t bit = uint64_t(1) << (idx & 63u);
        const uint32_t global_ep = reg->fd_epoch[idx].load(std::memory_order_acquire);
        const bool active = (active_bitmap[word].load(std::memory_order_relaxed) & bit) != 0;
        if (active && local_epoch[idx] == global_ep)
            return fd;

        if ((reg->any_active_fd[word].load(std::memory_order_acquire) & bit) == 0)
            reg->any_active_fd[word].fetch_or(bit, std::memory_order_release);
        if (io_uring_register_files_update(ring, idx, &fd, 1) != 1)
            return -1;

        local_epoch[idx] = global_ep;
        stale_bitmap[word].fetch_and(~bit, std::memory_order_release);
        active_bitmap[word].fetch_or(bit, std::memory_order_release);
        std::atomic_thread_fence(std::memory_order_seq_cst);
        if (reg->fd_epoch[idx].load(std::memory_order_acquire) != global_ep) {
            unregister_local(ring, fd);
            return -1;
        }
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
        auto* reg = get_fixed_reg();
        if (!reg)
            return;
        has_stale.store(false, std::memory_order_seq_cst);
        const int neg = -1;
        for (size_t w = 0; w < bitmap_words; ++w) {
            uint64_t bits = stale_bitmap[w].exchange(0, std::memory_order_acq_rel);
            while (bits != 0) {
                const uint32_t b = static_cast<uint32_t>(std::countr_zero(bits));
                bits &= (bits - 1);
                const uint32_t fd = static_cast<uint32_t>(w * 64u + b);
                if (fd >= capacity)
                    continue;
                const uint64_t bit = uint64_t(1) << b;
                if ((active_bitmap[w].load(std::memory_order_relaxed) & bit) != 0) {
                    const uint32_t global_ep = reg->fd_epoch[fd].load(std::memory_order_acquire);
                    if (local_epoch[fd] != global_ep) {
                        (void)io_uring_register_files_update(ring, fd, const_cast<int*>(&neg), 1);
                        active_bitmap[w].fetch_and(~bit, std::memory_order_release);
                    }
                }
            }
        }
    }

    void uring_fixed_files::notify_fd_closed(int fd) noexcept {
        auto* reg = get_fixed_reg();
        if (!reg || fd < 0 || static_cast<uint32_t>(fd) >= reg->capacity)
            return;
        const uint32_t idx = static_cast<uint32_t>(fd);
        const size_t word = idx >> 6;
        const uint64_t bit = uint64_t(1) << (idx & 63u);
        reg->fd_epoch[idx].fetch_add(1, std::memory_order_acq_rel);
        if ((reg->any_active_fd[word].load(std::memory_order_acquire) & bit) == 0)
            return;
        std::lock_guard<std::mutex> lk(reg->rings_mtx);
        bool any_active = false;
        for (uring_fixed_files* ff = reg->rings_head; ff; ff = ff->list_next) {
            if (idx < ff->capacity && (ff->active_bitmap[word].load(std::memory_order_acquire) & bit) != 0) {
                ff->stale_bitmap[word].fetch_or(bit, std::memory_order_release);
                ff->has_stale.store(true, std::memory_order_release);
                if (ff->wakeup_fd >= 0)
                    wake_eventfd(ff->wakeup_fd);
                any_active = true;
            }
        }
        if (!any_active)
            reg->any_active_fd[word].fetch_and(~bit, std::memory_order_release);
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
        fixed_files.configure(fixed_file_slots, wakeup_fd);
        prep_fn = (fixed_file_slots > 0) ? &uring_core::prep_sqe_dispatch<true> : &uring_core::prep_sqe_dispatch<false>;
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

    bool uring_core::arm_wakeup() noexcept {
        if (!ring_initialized || wakeup_eventfd < 0) {
            wake_armed = false;
            return false;
        }
        io_uring_sqe* sqe = io_uring_get_sqe(&ring);
        if (!sqe) {
            io_uring_submit(&ring);
            sqe = io_uring_get_sqe(&ring);
        }
        if (!sqe) {
            wake_armed = false;
            return false;
        }
#ifdef IORING_POLL_ADD_MULTI
        if (multishot_poll_supported)
            io_uring_prep_poll_multishot(sqe, wakeup_eventfd, POLLIN);
        else
#endif
            io_uring_prep_poll_add(sqe, wakeup_eventfd, POLLIN);
        io_uring_sqe_set_data(sqe, reinterpret_cast<void*>(WAKEUP_USER_DATA));
        wake_armed = true;
        return true;
    }

    bool uring_core::arm_poll_fd_oneshot(int fd, uintptr_t user_data) noexcept {
        if (!ring_initialized || fd < 0)
            return false;
        io_uring_sqe* sqe = io_uring_get_sqe(&ring);
        if (!sqe) {
            io_uring_submit(&ring);
            sqe = io_uring_get_sqe(&ring);
        }
        if (!sqe)
            return false;
        io_uring_prep_poll_add(sqe, fd, POLLIN);
        io_uring_sqe_set_data(sqe, reinterpret_cast<void*>(user_data));
        return true;
    }

    template <bool FixedFiles>
    uring_core::prep_status uring_core::prep_sqe_impl(io_request* h) noexcept {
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
                io_uring_prep_send(sqes[1], req.fd, req.b.buf, req.b.len, req.flags | MSG_NOSIGNAL);
                io_uring_sqe_set_data(sqes[1], h);
            } else {
                io_uring_sqe_set_data(sqes[0], h);
            }
            break;
        // Do NOT use IOSQE_FIXED_FILE on socket ops: a worker's fixed-file slot pins
        // the kernel struct file* across ::close() under SINGLE_ISSUER, delaying TCP
        // FIN/EOF until another worker wakes from work_event/spin/pause and sweeps.
        case operations::recv:
            io_uring_prep_recv(sqes[0], req.fd, const_cast<void*>(req.b.buf), req.b.len, req.flags);
            io_uring_sqe_set_data(sqes[0], h);
            break;
        case operations::send:
            io_uring_prep_send(sqes[0], req.fd, req.b.buf, req.b.len, req.flags);
            io_uring_sqe_set_data(sqes[0], h);
            break;
        case operations::close:
            if constexpr (FixedFiles)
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
            pending_splice_sqe = true;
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
            // Set IOSQE_FIXED_FILE AFTER io_uring_prep_* because liburing <= 2.5/2.13
            // io_uring_prep_rw() zeroes sqe->flags = 0 (A-12).
            if constexpr (FixedFiles) {
                const int slot = fixed_files.get_or_register(&ring, req.fd);
                if (!fixed_files.enabled)
                    prep_fn = &uring_core::prep_sqe_dispatch<false>;
                io_uring_prep_read(sqes[0], (slot >= 0) ? slot : req.fd, const_cast<void*>(req.b.buf), req.b.len, req.offset);
                if (slot >= 0)
                    sqes[0]->flags |= IOSQE_FIXED_FILE;
            } else {
                io_uring_prep_read(sqes[0], req.fd, const_cast<void*>(req.b.buf), req.b.len, req.offset);
            }
            io_uring_sqe_set_data(sqes[0], h);
            break;
        }
        case operations::write: {
            if constexpr (FixedFiles) {
                const int slot = fixed_files.get_or_register(&ring, req.fd);
                if (!fixed_files.enabled)
                    prep_fn = &uring_core::prep_sqe_dispatch<false>;
                io_uring_prep_write(sqes[0], (slot >= 0) ? slot : req.fd, req.b.buf, req.b.len, req.offset);
                if (slot >= 0)
                    sqes[0]->flags |= IOSQE_FIXED_FILE;
            } else {
                io_uring_prep_write(sqes[0], req.fd, req.b.buf, req.b.len, req.offset);
            }
            if (req.offset == UINT64_MAX)
                sqes[0]->rw_flags |= RWF_APPEND;
            io_uring_sqe_set_data(sqes[0], h);
            break;
        }
        case operations::readv:
            io_uring_prep_readv2(sqes[0], req.fd, req.vector.iovs, req.vector.iovcnt, req.offset, req.flags);
            io_uring_sqe_set_data(sqes[0], h);
            break;
        case operations::poll_add:
            io_uring_prep_poll_add(sqes[0], req.fd, static_cast<uint32_t>(static_cast<unsigned short>(req.mask)));
            io_uring_sqe_set_data(sqes[0], h);
            break;
        case operations::fsync: {
            if constexpr (FixedFiles) {
                const int slot = fixed_files.get_or_register(&ring, req.fd);
                if (!fixed_files.enabled)
                    prep_fn = &uring_core::prep_sqe_dispatch<false>;
                io_uring_prep_fsync(sqes[0], (slot >= 0) ? slot : req.fd, req.flags ? IORING_FSYNC_DATASYNC : 0u);
                if (slot >= 0)
                    sqes[0]->flags |= IOSQE_FIXED_FILE;
            } else {
                io_uring_prep_fsync(sqes[0], req.fd, req.flags ? IORING_FSYNC_DATASYNC : 0u);
            }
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

    template uring_core::prep_status uring_core::prep_sqe_impl<false>(io_request*) noexcept;
    template uring_core::prep_status uring_core::prep_sqe_impl<true>(io_request*) noexcept;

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

    int uring_core::submit_ring() noexcept {
        sigpipe_guard sp(pending_splice_sqe, /*drain_unconditionally=*/true);
        pending_splice_sqe = false;
        return io_uring_submit(&ring);
    }

    int uring_core::submit_and_wait_one(io_uring_cqe*& cqe, __kernel_timespec* ts_ptr) noexcept {
        sigpipe_guard sp(pending_splice_sqe, /*drain_unconditionally=*/true);
        pending_splice_sqe = false;
        return io_uring_submit_and_wait_timeout(&ring, &cqe, 1, ts_ptr, nullptr);
    }

    unsigned uring_core::peek_raw_cqes(raw_cqe* out, unsigned max_n) noexcept {
        io_uring_cqe* cqes[64];
        const unsigned limit = max_n <= 64u ? max_n : 64u;
        const unsigned n = io_uring_peek_batch_cqe(&ring, cqes, limit);
        if (n == 0)
            return 0;
        for (unsigned i = 0; i < n; ++i) {
            out[i].user_data = reinterpret_cast<uintptr_t>(io_uring_cqe_get_data(cqes[i]));
            out[i].res = cqes[i]->res;
            out[i].flags = cqes[i]->flags;
        }
        io_uring_cq_advance(&ring, n);
        return n;
    }

    size_t uring_core::collect_cancel_batch(
        void** cancel_batch,
        io_request** cancel_reqs,
        size_t max_batch,
        bool& wake_cancel_pending,
        bool& tier2_cancel_pending
    ) noexcept {
        size_t cancel_count = 0;
        if (wake_cancel_pending && cancel_count < max_batch) {
            cancel_batch[cancel_count] = reinterpret_cast<void*>(WAKEUP_USER_DATA);
            cancel_reqs[cancel_count] = nullptr;
            ++cancel_count;
            wake_cancel_pending = false;
        }
        if (tier2_cancel_pending && cancel_count < max_batch) {
            cancel_batch[cancel_count] = reinterpret_cast<void*>(TIER2_POLL_USER_DATA);
            cancel_reqs[cancel_count] = nullptr;
            ++cancel_count;
            tier2_cancel_pending = false;
        }
        for (io_request* req = in_ring_head; req; req = linux_io_access::ring_next(req)) {
            uint8_t& uflags = linux_io_access::uring_flags(req);
            if ((uflags & URING_CANCEL_SENT) != 0)
                continue;
            const bool need_prereq_cancel = (uflags & URING_NEED_PREREQ_CANCEL) != 0;
            const bool is_close = (uflags & URING_IS_CLOSE) != 0;
            const size_t needed_keys = (need_prereq_cancel ? 1u : 0u) + (is_close ? 0u : 1u);
            if (needed_keys == 0) {
                uflags |= URING_CANCEL_SENT;
                continue;
            }
            if (cancel_count + needed_keys > max_batch)
                break;
            if (need_prereq_cancel) {
                cancel_batch[cancel_count] = linked_prereq_data(req);
                cancel_reqs[cancel_count] = req;
                ++cancel_count;
            }
            if (!is_close) {
                cancel_batch[cancel_count] = req;
                cancel_reqs[cancel_count] = req;
                ++cancel_count;
            }
        }
        return cancel_count;
    }

    size_t uring_core::submit_cancel_batch_sqes(void* const* cancel_batch, size_t cancel_count, bool& out_stalled) noexcept {
        out_stalled = false;
        size_t sent = 0;
        for (size_t i = 0; i < cancel_count; ++i) {
            io_uring_sqe* sqe = io_uring_get_sqe(&ring);
            if (!sqe) {
                io_uring_submit(&ring);
                sqe = io_uring_get_sqe(&ring);
            }
            if (!sqe) {
                out_stalled = true;
                break;
            }
            io_uring_prep_cancel(sqe, cancel_batch[i], 0);
            io_uring_sqe_set_data(sqe, nullptr);
            ++sent;
        }
        return sent;
    }

    void uring_core::mark_cancel_batch_sent(io_request* const* cancel_reqs, size_t cancel_count, size_t sent) noexcept {
        for (size_t i = 0; i < sent; ++i) {
            if (!cancel_reqs[i])
                continue;
            const bool all_keys_sent = (i + 1 == sent)
                ? !(i + 1 < cancel_count && cancel_reqs[i + 1] == cancel_reqs[i])
                : true;
            if (all_keys_sent)
                linux_io_access::uring_flags(cancel_reqs[i]) |= URING_CANCEL_SENT;
        }
    }

    io_request* uring_core::pop_in_ring_head() noexcept {
        if (!in_ring_head)
            return nullptr;
        io_request* req = in_ring_head;
        in_ring_remove(req);
        return req;
    }
}

#endif /* FT_HAS_IO_URING */

#endif /* !_WIN32 */
