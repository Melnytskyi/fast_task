// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_TASKS_IO_LINUX_EPOLL_FD_TABLE
#define SRC_TASKS_IO_LINUX_EPOLL_FD_TABLE

#ifndef _WIN32

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <sys/epoll.h>
#include <unordered_map>
#include <vector>

#include <tasks/io/linux/linux_state.hpp>

namespace fast_task::io::detail {
    struct FT_API_LOCAL fd_epoll_slot {
        struct extra_queues {
            std::deque<io_request*> reads;
            std::deque<io_request*> writes;
            std::deque<io_request*> polls;
        };

        io_request* read_handle = nullptr;
        io_request* write_handle = nullptr;
        io_request* poll_handle = nullptr;
        std::unique_ptr<extra_queues> extras;
        uint32_t armed_mask = 0;
        uint32_t poll_events = 0;
        uint32_t epoch = 0;
        uint32_t pending_epoch_refs = 0;
        bool in_epfd = false;
        bool closing = false;

        extra_queues& ensure_extras() {
            if (!extras)
                extras = std::make_unique<extra_queues>();
            return *extras;
        }

        void maybe_release_extras() noexcept {
            if (extras && extras->reads.empty() && extras->writes.empty() && extras->polls.empty())
                extras.reset();
        }

        bool empty() const noexcept {
            return !in_epfd && !closing && !read_handle && !write_handle && !poll_handle &&
                   (!extras || (extras->reads.empty() && extras->writes.empty() && extras->polls.empty()));
        }
    };
    static_assert(sizeof(fd_epoll_slot) <= 64, "fd_epoll_slot must fit in one 64-byte cache line");

    struct FT_API_LOCAL detached_fd_slots {
        io_request* read_h = nullptr;
        io_request* write_h = nullptr;
        io_request* poll_h = nullptr;
        std::deque<io_request*> extra_reads;
        std::deque<io_request*> extra_writes;
        std::deque<io_request*> extra_polls;
    };

    inline void extract_slot_noexcept(fd_epoll_slot& slot, detached_fd_slots& out) noexcept {
        assert(!out.read_h && !out.write_h && !out.poll_h &&
               out.extra_reads.empty() && out.extra_writes.empty() && out.extra_polls.empty());
        if (slot.read_handle) {
            out.read_h = slot.read_handle;
            slot.read_handle = nullptr;
        }
        if (slot.write_handle) {
            out.write_h = slot.write_handle;
            slot.write_handle = nullptr;
        }
        if (slot.poll_handle) {
            out.poll_h = slot.poll_handle;
            slot.poll_handle = nullptr;
            slot.poll_events = 0;
        }
        if (slot.extras) {
            if (!slot.extras->reads.empty()) {
                out.extra_reads = std::move(slot.extras->reads);
                slot.extras->reads.clear();
            }
            if (!slot.extras->writes.empty()) {
                out.extra_writes = std::move(slot.extras->writes);
                slot.extras->writes.clear();
            }
            if (!slot.extras->polls.empty()) {
                out.extra_polls = std::move(slot.extras->polls);
                slot.extras->polls.clear();
            }
            slot.extras.reset();
        }
    }

    // 64-shard striped fd table so socket ops on independent fds never contend on a single mutex (B-09).
    struct FT_API_LOCAL epoll_fd_table {
        static constexpr size_t SHARD_COUNT = 64;

        struct alignas(64) shard {
            std::mutex mtx;
            std::vector<fd_epoll_slot> fd_vec;
            std::unordered_map<int, fd_epoll_slot> fd_map;
        };

        shard shards[SHARD_COUNT];
        size_t fast_limit = 4096;

        explicit epoll_fd_table(size_t limit = 4096) noexcept : fast_limit(limit) {}

        static constexpr size_t shard_index(int fd) noexcept {
            return static_cast<size_t>(fd) & (SHARD_COUNT - 1u);
        }

        static constexpr size_t vec_index(int fd) noexcept {
            return static_cast<size_t>(fd) / SHARD_COUNT;
        }

        shard& shard_for(int fd) noexcept {
            return shards[shard_index(fd)];
        }

        const shard& shard_for(int fd) const noexcept {
            return shards[shard_index(fd)];
        }

        void clear() noexcept {
            for (size_t i = 0; i < SHARD_COUNT; ++i) {
                shards[i].fd_vec.clear();
                shards[i].fd_map.clear();
            }
        }

        fd_epoll_slot* get_slot(int fd, bool create) {
            if (fd < 0)
                return nullptr;
            auto& sh = shard_for(fd);
            if (static_cast<size_t>(fd) < fast_limit) {
                const size_t vi = vec_index(fd);
                if (!create) {
                    if (vi >= sh.fd_vec.size())
                        return nullptr;
                    return &sh.fd_vec[vi];
                }
                if (vi >= sh.fd_vec.size())
                    sh.fd_vec.resize(vi + 1);
                return &sh.fd_vec[vi];
            }
            if (!create) {
                auto it = sh.fd_map.find(fd);
                return it != sh.fd_map.end() ? &it->second : nullptr;
            }
            return &sh.fd_map[fd];
        }

        uint32_t get_epoch_locked(int fd) const noexcept {
            if (fd < 0)
                return 0;
            const auto& sh = shard_for(fd);
            if (static_cast<size_t>(fd) < fast_limit) {
                const size_t vi = vec_index(fd);
                return vi < sh.fd_vec.size() ? sh.fd_vec[vi].epoch : 0;
            }
            auto it = sh.fd_map.find(fd);
            return it != sh.fd_map.end() ? it->second.epoch : 0;
        }

        void erase_if_empty(int fd, fd_epoll_slot& slot) noexcept {
            if (fd >= 0 && static_cast<size_t>(fd) >= fast_limit && slot.empty() && slot.pending_epoch_refs == 0)
                shard_for(fd).fd_map.erase(fd);
        }

        void detach_locked(int epfd, int fd, detached_fd_slots& out) {
            if (fd < 0)
                return;
            fd_epoll_slot* slot = get_slot(fd, true);
            if (!slot)
                return;
            ++slot->epoch;
            if (slot->in_epfd && epfd >= 0) {
                ::epoll_ctl(epfd, EPOLL_CTL_DEL, fd, nullptr);
                slot->in_epfd = false;
                slot->armed_mask = 0;
            }
            extract_slot_noexcept(*slot, out);
        }

        void detach_existing_locked(int epfd, int fd, detached_fd_slots& out) noexcept {
            if (fd < 0)
                return;
            if (fd_epoll_slot* slot = get_slot(fd, false)) {
                ++slot->epoch;
                if (slot->in_epfd && epfd >= 0) {
                    ::epoll_ctl(epfd, EPOLL_CTL_DEL, fd, nullptr);
                    slot->in_epfd = false;
                    slot->armed_mask = 0;
                }
                extract_slot_noexcept(*slot, out);
            }
        }

        void fail_slot_on_error_locked(int fd, fd_epoll_slot& slot, detached_fd_slots& out) noexcept {
            extract_slot_noexcept(slot, out);
            slot.in_epfd = false;
            slot.armed_mask = 0;
            erase_if_empty(fd, slot);
        }

        static constexpr uint64_t pack_event_data(int fd, uint32_t epoch) noexcept {
            return (static_cast<uint64_t>(epoch & 0x7FFFFFFFu) << 32) | static_cast<uint32_t>(fd);
        }

        static constexpr int unpack_event_fd(uint64_t u64) noexcept {
            return static_cast<int>(static_cast<uint32_t>(u64));
        }

        static constexpr uint32_t unpack_event_epoch(uint64_t u64) noexcept {
            return static_cast<uint32_t>(u64 >> 32) & 0x7FFFFFFFu;
        }

        int sync_epoll(int epfd, int fd, fd_epoll_slot& slot) noexcept {
            const uint32_t want = (slot.read_handle ? EPOLLIN : 0u) |
                                  (slot.write_handle ? EPOLLOUT : 0u) |
                                  (slot.poll_handle ? slot.poll_events : 0u);
            if (want == 0) {
                if (slot.in_epfd) {
                    ::epoll_ctl(epfd, EPOLL_CTL_DEL, fd, nullptr);
                    slot.in_epfd = false;
                    slot.armed_mask = 0;
                }
                erase_if_empty(fd, slot);
                return 0;
            }

            const uint32_t target = want | EPOLLONESHOT;
            epoll_event ev{};
            ev.events = target;
            // Pack (31-bit epoch << 32 | fd) so stale buffered events after fd reuse are discarded (B-06).
            ev.data.u64 = pack_event_data(fd, slot.epoch);

            if (!slot.in_epfd) {
                if (::epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) == 0) {
                    slot.in_epfd = true;
                    slot.armed_mask = target;
                    return 0;
                }
                int err = errno;
                if (err == EEXIST) {
                    if (::epoll_ctl(epfd, EPOLL_CTL_MOD, fd, &ev) == 0) {
                        slot.in_epfd = true;
                        slot.armed_mask = target;
                        return 0;
                    }
                    err = errno;
                }
                return err;
            }

            if (slot.armed_mask != target) {
                if (::epoll_ctl(epfd, EPOLL_CTL_MOD, fd, &ev) == 0) {
                    slot.armed_mask = target;
                    return 0;
                }
                int err = errno;
                if (err == ENOENT) {
                    if (::epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) == 0) {
                        slot.armed_mask = target;
                        return 0;
                    }
                    err = errno;
                }
                slot.in_epfd = false;
                slot.armed_mask = 0;
                return err;
            }
            return 0;
        }
    };
}

#endif /* !_WIN32 */

#endif /* SRC_TASKS_IO_LINUX_EPOLL_FD_TABLE */
