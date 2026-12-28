// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include "net_linux_common.hpp"

#include <string>

#include <fast_task/file.hpp>
#include <tasks/io/io_reactor.hpp>

namespace fast_task::file::internal {
    bool file_pin_for_sendfile(const file_handle& fh, void*& out_state, int8_t& out_shard, int& out_fd) noexcept;
    void file_unpin_for_sendfile(void* state, int8_t shard) noexcept;
}

namespace fast_task::net {
    namespace {
        struct sendfile_pipe_pool {
            struct pipe_pair {
                int rfd = -1;
                int wfd = -1;
            };
            static constexpr size_t max_cached = 64;
            std::mutex mtx;
            pipe_pair pool[max_cached];
            size_t count = 0;

            bool acquire(int& rfd, int& wfd) noexcept {
                {
                    std::lock_guard<std::mutex> lk(mtx);
                    if (count > 0) {
                        const auto p = pool[--count];
                        rfd = p.rfd;
                        wfd = p.wfd;
                        return true;
                    }
                }
                int fds[2];
                if (::pipe2(fds, O_CLOEXEC) == -1)
                    return false;
                rfd = fds[0];
                wfd = fds[1];
                return true;
            }

            void release(int rfd, int wfd, bool reusable) noexcept {
                if (rfd == -1 && wfd == -1)
                    return;
                if (reusable && rfd != -1 && wfd != -1) {
                    std::lock_guard<std::mutex> lk(mtx);
                    if (count < max_cached) {
                        pool[count++] = {rfd, wfd};
                        return;
                    }
                }
                if (rfd != -1)
                    ::close(rfd);
                if (wfd != -1)
                    ::close(wfd);
            }
        };

        // Immortal singleton avoids static destruction order hazards vs ~scheduler_runtime() (C-12).
        sendfile_pipe_pool& sf_pipe_pool() noexcept {
            static sendfile_pipe_pool* p = new sendfile_pipe_pool();
            return *p;
        }
    }

    struct FT_API_LOCAL transmit_file_state : public native_state {
        void* pinned_file_state = nullptr;
        int file_handle = -1;
        int pipe_rfd = -1;
        int pipe_wfd = -1;
        int8_t pinned_file_shard = -1;
        bool close_file_on_complete = false;

        void release_resources(bool reusable_pipes) noexcept {
            if (close_file_on_complete && file_handle != -1) {
                ::close(file_handle);
                file_handle = -1;
            }
            if (pinned_file_state) {
                void* ps = pinned_file_state;
                const int8_t sh = pinned_file_shard;
                pinned_file_state = nullptr;
                pinned_file_shard = -1;
                file_handle = -1;
                fast_task::file::internal::file_unpin_for_sendfile(ps, sh);
            }
            const int rfd = pipe_rfd;
            const int wfd = pipe_wfd;
            pipe_rfd = -1;
            pipe_wfd = -1;
            sf_pipe_pool().release(rfd, wfd, reusable_pipes);
        }

        explicit transmit_file_state(io::io_callback mgr) : native_state(mgr) {
            on_complete = [](void* base) {
                auto* s = static_cast<transmit_file_state*>(base);
                s->release_resources(s->error == 0);
            };
        }

        ~transmit_file_state() {
            cancel_and_wait();
            release_resources(false);
        }
    };

    struct FT_API_LOCAL transmit_filev_state : public transmit_file_state {
        const uint8_t* prefix_data = nullptr;
        uint32_t prefix_len = 0;
        const uint8_t* postfix_data = nullptr;
        uint32_t postfix_len = 0;

        explicit transmit_filev_state(io::io_callback mgr) : transmit_file_state(mgr) {}
    };
    static_assert(sizeof(transmit_filev_state) <= sizeof(opaque_network_state::data), "transmit_filev_state exceeded opaque_network_state::data");

    bool tcp_socket::enter_send_file(const task& t, opaque_network_state& state, int32_t& bytes_sent, const char* file_path, size_t file_path_len, uint32_t data_len, uint64_t offset, uint32_t) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_sent = -1;
            store_sync_net_error(state, EBADF);
            return true;
        }
        auto& ns = *state.use<transmit_file_state>(socket_completion_mgr());
        ns.awaiting_task = t;
        ns.out_processed_bytes = &bytes_sent;

        if (!file_path) {
            bytes_sent = -1;
            ns.error = EINVAL;
            return true;
        }
        if (file_path_len < 512) {
            char path_buf[512];
            memcpy(path_buf, file_path, file_path_len);
            path_buf[file_path_len] = '\0';
            ns.file_handle = ::open(path_buf, O_RDONLY | O_CLOEXEC);
        } else {
            std::string path_str(file_path, file_path_len);
            ns.file_handle = ::open(path_str.c_str(), O_RDONLY | O_CLOEXEC);
        }
        if (ns.file_handle == -1) {
            bytes_sent = -1;
            ns.error = errno;
            return true;
        }
        ns.close_file_on_complete = true;

        if (io::io_reactor::needs_sendfile_pipes() && !sf_pipe_pool().acquire(ns.pipe_rfd, ns.pipe_wfd)) {
            ns.release_resources(false);
            bytes_sent = -1;
            ns.error = errno;
            return true;
        }

        if (!arm_linux_net_deadline(ns, 0)) {
            ns.release_resources(false);
            bytes_sent = -1;
            return true;
        }
        try {
            io::post_op(&ns, {
                .op = io::io_op::sendfile,
                .fd = handle->get_socket(),
                .len = data_len ? data_len : UINT32_MAX,
                .offset = offset,
                .file_fd = ns.file_handle,
                .pipe_rfd = ns.pipe_rfd,
                .pipe_wfd = ns.pipe_wfd,
            });
        } catch (...) {
            fast_task::io_deadline_node::disarm(ns.deadline);
            ns.awaiting_task = nullptr;
            ns.release_resources(false);
            throw;
        }
        return false;
    }

    bool tcp_socket::enter_send_file(const task& t, opaque_network_state& state, int32_t& bytes_sent, class fast_task::file::file_handle& file_path, uint32_t data_len, uint64_t offset, uint32_t) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_sent = -1;
            store_sync_net_error(state, EBADF);
            return true;
        }
        auto& ns = *state.use<transmit_file_state>(socket_completion_mgr());
        ns.awaiting_task = t;
        ns.out_processed_bytes = &bytes_sent;
        ns.close_file_on_complete = false;

        if (!fast_task::file::internal::file_pin_for_sendfile(file_path, ns.pinned_file_state, ns.pinned_file_shard, ns.file_handle)) {
            bytes_sent = -1;
            ns.error = EBADF;
            return true;
        }

        if (io::io_reactor::needs_sendfile_pipes() && !sf_pipe_pool().acquire(ns.pipe_rfd, ns.pipe_wfd)) {
            ns.release_resources(false);
            bytes_sent = -1;
            ns.error = errno;
            return true;
        }

        if (!arm_linux_net_deadline(ns, 0)) {
            ns.release_resources(false);
            bytes_sent = -1;
            return true;
        }
        try {
            io::post_op(&ns, {
                .op = io::io_op::sendfile,
                .fd = handle->get_socket(),
                .len = data_len ? data_len : UINT32_MAX,
                .offset = offset,
                .file_fd = ns.file_handle,
                .pipe_rfd = ns.pipe_rfd,
                .pipe_wfd = ns.pipe_wfd,
            });
        } catch (...) {
            fast_task::io_deadline_node::disarm(ns.deadline);
            ns.awaiting_task = nullptr;
            ns.release_resources(false);
            throw;
        }
        return false;
    }

    bool tcp_socket::enter_sendv_file(const task& t, opaque_network_state& state, int32_t& bytes_sent, const std::span<const uint8_t> prefix, const std::span<const uint8_t> postfix, const char* file_path, size_t file_path_len, uint32_t data_len, uint64_t offset, uint32_t) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_sent = -1;
            store_sync_net_error(state, EBADF);
            return true;
        }

        auto& ns = *state.use<transmit_filev_state>(socket_completion_mgr());
        ns.awaiting_task = t;
        ns.out_processed_bytes = &bytes_sent;
        ns.prefix_data = prefix.data();
        ns.prefix_len = static_cast<uint32_t>(prefix.size());
        ns.postfix_data = postfix.data();
        ns.postfix_len = static_cast<uint32_t>(postfix.size());

        if (!file_path) {
            bytes_sent = -1;
            ns.error = EINVAL;
            return true;
        }
        if (file_path_len < 512) {
            char path_buf[512];
            memcpy(path_buf, file_path, file_path_len);
            path_buf[file_path_len] = '\0';
            ns.file_handle = ::open(path_buf, O_RDONLY | O_CLOEXEC);
        } else {
            std::string path_str(file_path, file_path_len);
            ns.file_handle = ::open(path_str.c_str(), O_RDONLY | O_CLOEXEC);
        }
        if (ns.file_handle == -1) {
            bytes_sent = -1;
            ns.error = errno;
            return true;
        }
        ns.close_file_on_complete = true;

        if (io::io_reactor::needs_sendfile_pipes() && !sf_pipe_pool().acquire(ns.pipe_rfd, ns.pipe_wfd)) {
            ns.release_resources(false);
            bytes_sent = -1;
            ns.error = errno;
            return true;
        }

        if (!arm_linux_net_deadline(ns, 0)) {
            ns.release_resources(false);
            bytes_sent = -1;
            return true;
        }
        try {
            io::post_op(&ns, {
                .op = io::io_op::sendv_file,
                .fd = handle->get_socket(),
                .cbuf = ns.prefix_data,
                .len = data_len ? data_len : UINT32_MAX,
                .offset = offset,
                .flags = static_cast<int32_t>(ns.prefix_len),
                .file_fd = ns.file_handle,
                .pipe_rfd = ns.pipe_rfd,
                .pipe_wfd = ns.pipe_wfd,
                .postfix = ns.postfix_data,
                .postfix_len = ns.postfix_len,
            });
        } catch (...) {
            fast_task::io_deadline_node::disarm(ns.deadline);
            ns.awaiting_task = nullptr;
            ns.release_resources(false);
            throw;
        }
        return false;
    }

    bool tcp_socket::enter_sendv_file(const task& t, opaque_network_state& state, int32_t& bytes_sent, const std::span<const uint8_t> prefix, const std::span<const uint8_t> postfix, class fast_task::file::file_handle& file_path, uint32_t data_len, uint64_t offset, uint32_t) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_sent = -1;
            store_sync_net_error(state, EBADF);
            return true;
        }

        auto& ns = *state.use<transmit_filev_state>(socket_completion_mgr());
        ns.awaiting_task = t;
        ns.out_processed_bytes = &bytes_sent;
        ns.prefix_data = prefix.data();
        ns.prefix_len = static_cast<uint32_t>(prefix.size());
        ns.postfix_data = postfix.data();
        ns.postfix_len = static_cast<uint32_t>(postfix.size());
        ns.close_file_on_complete = false;

        if (!fast_task::file::internal::file_pin_for_sendfile(file_path, ns.pinned_file_state, ns.pinned_file_shard, ns.file_handle)) {
            bytes_sent = -1;
            ns.error = EBADF;
            return true;
        }

        if (io::io_reactor::needs_sendfile_pipes() && !sf_pipe_pool().acquire(ns.pipe_rfd, ns.pipe_wfd)) {
            ns.release_resources(false);
            bytes_sent = -1;
            ns.error = errno;
            return true;
        }

        if (!arm_linux_net_deadline(ns, 0)) {
            ns.release_resources(false);
            bytes_sent = -1;
            return true;
        }
        try {
            io::post_op(&ns, {
                .op = io::io_op::sendv_file,
                .fd = handle->get_socket(),
                .cbuf = ns.prefix_data,
                .len = data_len ? data_len : UINT32_MAX,
                .offset = offset,
                .flags = static_cast<int32_t>(ns.prefix_len),
                .file_fd = ns.file_handle,
                .pipe_rfd = ns.pipe_rfd,
                .pipe_wfd = ns.pipe_wfd,
                .postfix = ns.postfix_data,
                .postfix_len = ns.postfix_len,
            });
        } catch (...) {
            fast_task::io_deadline_node::disarm(ns.deadline);
            ns.awaiting_task = nullptr;
            ns.release_resources(false);
            throw;
        }
        return false;
    }
}

#endif /* !_WIN32 */
