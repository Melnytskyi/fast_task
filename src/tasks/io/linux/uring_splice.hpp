// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_TASKS_IO_LINUX_URING_SPLICE
#define SRC_TASKS_IO_LINUX_URING_SPLICE

#ifndef _WIN32

#include <cstdint>

#include <tasks/io/linux/linux_state.hpp>

struct io_uring_sqe;

namespace fast_task::io::detail {
    void prep_uring_splice_sqe(struct io_uring_sqe* sqe, io_request* h, linux_request_data& req) noexcept;

    // Returns true if the request must be resubmitted (req.send_file_v->splice_stage was updated).
    // Returns false when the operation is complete (res updated to final result or negative errno).
    bool advance_uring_splice_cqe(io_request* h, linux_request_data& req, int32_t& res) noexcept;
}

#endif /* !_WIN32 */

#endif /* SRC_TASKS_IO_LINUX_URING_SPLICE */
