// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef _WIN32

#include "net_linux_common.hpp"

#include <string>

#include <fast_task/file.hpp>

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

            ~sendfile_pipe_pool() {
                std::lock_guard<std::mutex> lk(mtx);
                while (count > 0) {
                    const auto p = pool[--count];
                    if (p.rfd != -1)
                        ::close(p.rfd);
                    if (p.wfd != -1)
                        ::close(p.wfd);
                }
            }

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

        sendfile_pipe_pool& sf_pipe_pool() noexcept {
            static sendfile_pipe_pool p;
            return p;
        }
    }

    struct FT_API_LOCAL transmit_file_state : public native_state {
        int file_handle = -1;
        int pipe_rfd = -1;
        int pipe_wfd = -1;
        bool close_file_on_complete = false;

        explicit transmit_file_state(io::io_callback mgr) : native_state(mgr) {
            on_complete = [](void* base) {
                auto* s = static_cast<transmit_file_state*>(base);
                if (s->close_file_on_complete && s->file_handle != -1) {
                    ::close(s->file_handle);
                    s->file_handle = -1;
                }
                const int rfd = s->pipe_rfd;
                const int wfd = s->pipe_wfd;
                s->pipe_rfd = -1;
                s->pipe_wfd = -1;
                sf_pipe_pool().release(rfd, wfd, s->error == 0);
            };
        }

        ~transmit_file_state() {
            cancel_and_wait();
            if (close_file_on_complete && file_handle != -1) {
                ::close(file_handle);
                file_handle = -1;
            }
            const int rfd = pipe_rfd;
            const int wfd = pipe_wfd;
            pipe_rfd = -1;
            pipe_wfd = -1;
            sf_pipe_pool().release(rfd, wfd, false);
        }
    };

    struct FT_API_LOCAL transmit_filev_state : public transmit_file_state {
        const uint8_t* prefix_data = nullptr;
        uint32_t prefix_len = 0;
        const uint8_t* postfix_data = nullptr;
        uint32_t postfix_len = 0;

        explicit transmit_filev_state(io::io_callback mgr) : transmit_file_state(mgr) {}
    };

    int32_t tcp_socket::send_file(const char* file_path, size_t file_path_len, uint32_t data_len, uint64_t offset, uint32_t chunks_size) {
        opaque_network_state state;
        int32_t res = 0;
        wait_sync_net_op([&](const task& t) {
            return tcp_socket::enter_send_file(t, state, res, file_path, file_path_len, data_len, offset, chunks_size);
        });
        return res;
    }

    int32_t tcp_socket::send_file(class fast_task::file::file_handle& file, uint32_t data_len, uint64_t offset, uint32_t chunks_size) {
        opaque_network_state state;
        int32_t res = 0;
        wait_sync_net_op([&](const task& t) {
            return tcp_socket::enter_send_file(t, state, res, file, data_len, offset, chunks_size);
        });
        return res;
    }

    int32_t tcp_socket::sendv_file(const std::span<const uint8_t> prefix, const std::span<const uint8_t> postfix, const char* file_path, size_t file_path_len, uint32_t data_len, uint64_t offset, uint32_t chunks_size) {
        opaque_network_state state;
        int32_t res = 0;
        wait_sync_net_op([&](const task& t) {
            return tcp_socket::enter_sendv_file(t, state, res, prefix, postfix, file_path, file_path_len, data_len, offset, chunks_size);
        });
        return res;
    }

    int32_t tcp_socket::sendv_file(const std::span<const uint8_t> prefix, const std::span<const uint8_t> postfix, class fast_task::file::file_handle& file, uint32_t data_len, uint64_t offset, uint32_t chunks_size) {
        opaque_network_state state;
        int32_t res = 0;
        wait_sync_net_op([&](const task& t) {
            return tcp_socket::enter_sendv_file(t, state, res, prefix, postfix, file, data_len, offset, chunks_size);
        });
        return res;
    }

    bool tcp_socket::enter_send_file(const task& t, opaque_network_state& state, int32_t& bytes_sent, const char* file_path, size_t file_path_len, uint32_t data_len, uint64_t offset, uint32_t) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_sent = -1;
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

        if (!sf_pipe_pool().acquire(ns.pipe_rfd, ns.pipe_wfd)) {
            ::close(ns.file_handle);
            ns.file_handle = -1;
            bytes_sent = -1;
            ns.error = errno;
            return true;
        }

        io::post_sendfile(&ns, handle->get_socket(), ns.file_handle, ns.pipe_rfd, ns.pipe_wfd, data_len ? data_len : UINT32_MAX, offset);
        return false;
    }

    bool tcp_socket::enter_send_file(const task& t, opaque_network_state& state, int32_t& bytes_sent, class fast_task::file::file_handle& file_path, uint32_t data_len, uint64_t offset, uint32_t) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_sent = -1;
            return true;
        }
        auto& ns = *state.use<transmit_file_state>(socket_completion_mgr());
        ns.awaiting_task = t;
        ns.out_processed_bytes = &bytes_sent;

        ns.file_handle = static_cast<int>(file_path.internal_get_handle());
        ns.close_file_on_complete = false;
        if (ns.file_handle < 0) {
            bytes_sent = -1;
            ns.error = EBADF;
            return true;
        }

        if (!sf_pipe_pool().acquire(ns.pipe_rfd, ns.pipe_wfd)) {
            bytes_sent = -1;
            ns.error = errno;
            return true;
        }

        io::post_sendfile(&ns, handle->get_socket(), ns.file_handle, ns.pipe_rfd, ns.pipe_wfd, data_len ? data_len : UINT32_MAX, offset);
        return false;
    }

    bool tcp_socket::enter_sendv_file(const task& t, opaque_network_state& state, int32_t& bytes_sent, const std::span<const uint8_t> prefix, const std::span<const uint8_t> postfix, const char* file_path, size_t file_path_len, uint32_t data_len, uint64_t offset, uint32_t) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_sent = -1;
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

        if (!sf_pipe_pool().acquire(ns.pipe_rfd, ns.pipe_wfd)) {
            ::close(ns.file_handle);
            ns.file_handle = -1;
            bytes_sent = -1;
            ns.error = errno;
            return true;
        }

        io::post_sendv_file(&ns, handle->get_socket(), ns.file_handle, ns.pipe_rfd, ns.pipe_wfd, data_len ? data_len : UINT32_MAX, offset, ns.prefix_data, ns.prefix_len, ns.postfix_data, ns.postfix_len);
        return false;
    }

    bool tcp_socket::enter_sendv_file(const task& t, opaque_network_state& state, int32_t& bytes_sent, const std::span<const uint8_t> prefix, const std::span<const uint8_t> postfix, class fast_task::file::file_handle& file_path, uint32_t data_len, uint64_t offset, uint32_t) {
        if (!handle || handle->get_socket() == INVALID_SOCKET) {
            bytes_sent = -1;
            return true;
        }

        auto& ns = *state.use<transmit_filev_state>(socket_completion_mgr());
        ns.awaiting_task = t;
        ns.out_processed_bytes = &bytes_sent;
        ns.prefix_data = prefix.data();
        ns.prefix_len = static_cast<uint32_t>(prefix.size());
        ns.postfix_data = postfix.data();
        ns.postfix_len = static_cast<uint32_t>(postfix.size());

        ns.file_handle = static_cast<int>(file_path.internal_get_handle());
        ns.close_file_on_complete = false;
        if (ns.file_handle < 0) {
            bytes_sent = -1;
            ns.error = EBADF;
            return true;
        }

        if (!sf_pipe_pool().acquire(ns.pipe_rfd, ns.pipe_wfd)) {
            bytes_sent = -1;
            ns.error = errno;
            return true;
        }

        io::post_sendv_file(&ns, handle->get_socket(), ns.file_handle, ns.pipe_rfd, ns.pipe_wfd, data_len ? data_len : UINT32_MAX, offset, ns.prefix_data, ns.prefix_len, ns.postfix_data, ns.postfix_len);
        return false;
    }
}

#endif /* !_WIN32 */
