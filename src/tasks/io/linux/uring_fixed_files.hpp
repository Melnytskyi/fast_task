// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_TASKS_IO_LINUX_URING_FIXED_FILES
#define SRC_TASKS_IO_LINUX_URING_FIXED_FILES

#ifndef _WIN32

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>

#include <fast_task/shared.hpp>

struct io_uring;

namespace fast_task::io::detail {
    struct FT_API_LOCAL uring_fixed_files {
        static constexpr uint32_t MAX_SLOTS = 32768u;
        static constexpr uint32_t DEFAULT_SLOTS = 1024u;

        uint32_t configured_slots = 0;
        uint32_t capacity = 0;
        size_t bitmap_words = 0;
        bool init_attempted = false;
        bool enabled = false;
        std::atomic<bool> has_stale{false};
        std::unique_ptr<uint32_t[]> local_epoch;
        std::unique_ptr<std::atomic<uint64_t>[]> active_bitmap;
        std::unique_ptr<std::atomic<uint64_t>[]> stale_bitmap;
        int wakeup_fd = -1;
        uring_fixed_files* list_prev = nullptr;
        uring_fixed_files* list_next = nullptr;
        bool registered_in_global_list = false;

        ~uring_fixed_files() noexcept;

        // Configures lazy sparse registration (does NOT issue io_uring_register_files_sparse yet).
        void configure(uint32_t slot_count, int owner_wakeup_fd = -1) noexcept;
        void init(struct io_uring* ring, uint32_t slot_count, int owner_wakeup_fd = -1) noexcept;
        void teardown(struct io_uring* ring) noexcept;

        // Returns 1:1 fixed slot (== fd) for regular-file opcodes, or -1 if disabled/out-of-range/error.
        int get_or_register(struct io_uring* ring, int fd) noexcept;
        void unregister_local(struct io_uring* ring, int fd) noexcept;
        void sweep_stale(struct io_uring* ring) noexcept;

        // Called globally when a regular file FD is closed (file_handle::close()).
        static void notify_fd_closed(int fd) noexcept;
    };
}

#endif /* !_WIN32 */

#endif /* SRC_TASKS_IO_LINUX_URING_FIXED_FILES */
