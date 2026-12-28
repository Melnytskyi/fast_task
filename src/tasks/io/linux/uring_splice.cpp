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
#include <climits>
#include <fcntl.h>
#include <liburing.h>
#undef BLOCK_SIZE
#include <poll.h>

#include <tasks/io/linux/uring_splice.hpp>

namespace fast_task::io::detail {
    namespace {
        constexpr uint32_t MAX_SPLICE_CHUNK = 65536u;

        inline int32_t saturate_splice_total(uint64_t total) noexcept {
            return total > static_cast<uint64_t>(INT32_MAX) ? INT32_MAX : static_cast<int32_t>(total);
        }
    }

    void prep_uring_splice_sqe(io_uring_sqe* sqe, io_request* h, linux_request_data& req) noexcept {
        if (req.opcode == operations::sendv_file_postfix) {
            io_uring_prep_send(sqe, req.fd, req.send_file_v.postfix, req.send_file_v.postfix_len, MSG_NOSIGNAL);
            io_uring_sqe_set_data(sqe, h);
            return;
        }
        const auto stage = static_cast<splice_stage_t>(req.send_file_v.splice_stage);
        switch (stage) {
        case splice_stage_t::prefix:
            io_uring_prep_send(sqe, req.fd, req.send_file_v.prefix, req.send_file_v.prefix_len, MSG_NOSIGNAL);
            io_uring_sqe_set_data(sqe, h);
            break;
        case splice_stage_t::file_to_pipe:
            if (req.splice_fds.len == 0) {
                if (req.opcode == operations::sendv_file && req.send_file_v.postfix_len > 0) {
                    req.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::postfix);
                    io_uring_prep_send(sqe, req.fd, req.send_file_v.postfix, req.send_file_v.postfix_len, MSG_NOSIGNAL);
                } else {
                    io_uring_prep_nop(sqe);
                }
                io_uring_sqe_set_data(sqe, h);
            } else {
                const uint32_t splice_len = std::min<uint32_t>(req.splice_fds.len, MAX_SPLICE_CHUNK);
                io_uring_prep_splice(sqe, req.splice_fds.file_fd, static_cast<int64_t>(req.offset), req.splice_fds.pipe_wfd, -1, splice_len, SPLICE_F_MOVE);
                io_uring_sqe_set_data(sqe, h);
            }
            break;
        case splice_stage_t::pipe_to_sock:
            io_uring_prep_splice(sqe, req.splice_fds.pipe_rfd, -1, req.fd, -1, req.send_file_v.pipe_buffered, SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
            io_uring_sqe_set_data(sqe, h);
            break;
        case splice_stage_t::postfix:
            io_uring_prep_send(sqe, req.fd, req.send_file_v.postfix, req.send_file_v.postfix_len, MSG_NOSIGNAL);
            io_uring_sqe_set_data(sqe, h);
            break;
        case splice_stage_t::wait_pollout_prefix:
        case splice_stage_t::wait_pollout_pipe:
        case splice_stage_t::wait_pollout_postfix:
            io_uring_prep_poll_add(sqe, req.fd, POLLOUT);
            io_uring_sqe_set_data(sqe, h);
            break;
        default:
            io_uring_prep_nop(sqe);
            io_uring_sqe_set_data(sqe, h);
            break;
        }
    }

    bool advance_uring_splice_cqe(io_request* h, linux_request_data& req, int32_t& res) noexcept {
        if (req.opcode == operations::sendv_file_postfix) {
            if (res >= 0)
                res = saturate_splice_total(req.splice_total + static_cast<uint64_t>(res));
            return false;
        }

        auto check_cancel = [&]() noexcept -> bool {
            if (linux_io_access::cancel_requested(h).load(std::memory_order_acquire)) {
                res = -ECANCELED;
                return false;
            }
            return true;
        };

        auto next_after_pipe_empty = [&]() noexcept -> bool {
            if (req.splice_fds.len > 0) {
                req.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::file_to_pipe);
                return check_cancel();
            }
            if (req.opcode == operations::sendv_file && req.send_file_v.postfix_len > 0) {
                req.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::postfix);
                return check_cancel();
            }
            res = saturate_splice_total(req.splice_total);
            return false;
        };

        const auto stage = static_cast<splice_stage_t>(req.send_file_v.splice_stage);
        switch (stage) {
        case splice_stage_t::prefix:
            if (res > 0) {
                const uint32_t sent = static_cast<uint32_t>(res);
                const uint32_t adv = std::min(sent, req.send_file_v.prefix_len);
                req.send_file_v.prefix = static_cast<const uint8_t*>(req.send_file_v.prefix) + adv;
                req.send_file_v.prefix_len -= adv;
                req.splice_total += adv;
                if (req.send_file_v.prefix_len > 0)
                    return check_cancel();
                return next_after_pipe_empty();
            }
            if (res == -EAGAIN || res == -EWOULDBLOCK) {
                req.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::wait_pollout_prefix);
                return check_cancel();
            }
            if (res == -EINTR)
                return check_cancel();
            if (res == 0)
                res = -EPIPE;
            return false;

        case splice_stage_t::wait_pollout_prefix:
            if (res >= 0) {
                req.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::prefix);
                return check_cancel();
            }
            return false;

        case splice_stage_t::file_to_pipe:
            if (req.splice_fds.len == 0) {
                res = saturate_splice_total(req.splice_total);
                return false;
            }
            if (res > 0) {
                const uint32_t got = static_cast<uint32_t>(res);
                req.send_file_v.pipe_buffered = got;
                req.offset += got;
                if (req.splice_fds.len != UINT32_MAX)
                    req.splice_fds.len = (req.splice_fds.len > got) ? (req.splice_fds.len - got) : 0;
                req.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::pipe_to_sock);
                return check_cancel();
            }
            if (res == 0) {
                req.splice_fds.len = 0;
                return next_after_pipe_empty();
            }
            if (res == -EINTR || res == -EAGAIN || res == -EWOULDBLOCK)
                return check_cancel();
            return false;

        case splice_stage_t::pipe_to_sock:
            if (res > 0) {
                const uint32_t sent = static_cast<uint32_t>(res);
                const uint32_t drained = std::min(sent, req.send_file_v.pipe_buffered);
                req.send_file_v.pipe_buffered -= drained;
                req.splice_total += drained;
                if (req.send_file_v.pipe_buffered > 0)
                    return check_cancel();
                return next_after_pipe_empty();
            }
            if (res == -EAGAIN || res == -EWOULDBLOCK) {
                req.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::wait_pollout_pipe);
                return check_cancel();
            }
            if (res == -EINTR)
                return check_cancel();
            if (res == 0)
                res = -EPIPE;
            return false;

        case splice_stage_t::wait_pollout_pipe:
            if (res >= 0) {
                req.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::pipe_to_sock);
                return check_cancel();
            }
            return false;

        case splice_stage_t::postfix:
            if (res > 0) {
                const uint32_t sent = static_cast<uint32_t>(res);
                const uint32_t adv = std::min(sent, req.send_file_v.postfix_len);
                req.send_file_v.postfix = static_cast<const uint8_t*>(req.send_file_v.postfix) + adv;
                req.send_file_v.postfix_len -= adv;
                req.splice_total += adv;
                if (req.send_file_v.postfix_len > 0)
                    return check_cancel();
                res = saturate_splice_total(req.splice_total);
                return false;
            }
            if (res == -EAGAIN || res == -EWOULDBLOCK) {
                req.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::wait_pollout_postfix);
                return check_cancel();
            }
            if (res == -EINTR)
                return check_cancel();
            if (res == 0)
                res = -EPIPE;
            return false;

        case splice_stage_t::wait_pollout_postfix:
            if (res >= 0) {
                req.send_file_v.splice_stage = static_cast<uint8_t>(splice_stage_t::postfix);
                return check_cancel();
            }
            return false;

        default:
            return false;
        }
    }
}

#endif /* FT_ENABLE_IO_URING */

#endif /* !_WIN32 */
