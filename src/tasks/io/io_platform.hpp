// Copyright Danyil Melnytskyi 2024-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef SRC_TASKS_IO_PLATFORM
#define SRC_TASKS_IO_PLATFORM

// Canonical platform and backend feature macros for src/tasks/io/**.
// Prefer FT_OS_WINDOWS / FT_OS_LINUX / FT_OS_MACOS / FT_OS_BSD / FT_OS_POSIX /
// FT_HAS_IO_URING / FT_HAS_KQUEUE over ad-hoc checks inside the I/O subsystem.

#if defined(_WIN32)
    #define FT_OS_WINDOWS 1
    #define FT_OS_LINUX 0
    #define FT_OS_MACOS 0
    #define FT_OS_BSD 0
    #define FT_OS_POSIX 0
    #define FT_HAS_IO_URING 0
    #define FT_HAS_KQUEUE 0

    #ifndef WIN32_LEAN_AND_MEAN
        #define WIN32_LEAN_AND_MEAN
    #endif
    #ifndef NOMINMAX
        #define NOMINMAX
    #endif
#elif defined(__linux__)
    #define FT_OS_WINDOWS 0
    #define FT_OS_LINUX 1
    #define FT_OS_MACOS 0
    #define FT_OS_BSD 0
    #define FT_OS_POSIX 1
    #ifndef FT_ENABLE_IO_URING
        #define FT_ENABLE_IO_URING 1
    #endif
    #if FT_ENABLE_IO_URING
        #define FT_HAS_IO_URING 1
    #else
        #define FT_HAS_IO_URING 0
    #endif
    #define FT_HAS_KQUEUE 0

    #include <unistd.h>
#elif defined(__APPLE__)
    #define FT_OS_WINDOWS 0
    #define FT_OS_LINUX 0
    #define FT_OS_MACOS 1
    #define FT_OS_BSD 0
    #define FT_OS_POSIX 1
    #define FT_HAS_IO_URING 0
    #define FT_HAS_KQUEUE 1

    #include <unistd.h>
#elif defined(__FreeBSD__) || defined(__FreeBSD_kernel__) || defined(__OpenBSD__) || defined(__NetBSD__) || defined(__DragonFly__)
    #define FT_OS_WINDOWS 0
    #define FT_OS_LINUX 0
    #define FT_OS_MACOS 0
    #define FT_OS_BSD 1
    #define FT_OS_POSIX 1
    #define FT_HAS_IO_URING 0
    #define FT_HAS_KQUEUE 1

    #include <unistd.h>
#else
    #define FT_OS_WINDOWS 0
    #define FT_OS_LINUX 0
    #define FT_OS_MACOS 0
    #define FT_OS_BSD 0
    #define FT_OS_POSIX 1
    #define FT_HAS_IO_URING 0
    #define FT_HAS_KQUEUE 0

    #include <unistd.h>
#endif

namespace fast_task::io::detail {
#if FT_OS_POSIX
    // Minimal RAII file-descriptor owner for factory error/throw cleanup (A-14).
    class unique_fd {
        int fd_ = -1;

    public:
        unique_fd() noexcept = default;
        explicit unique_fd(int fd) noexcept : fd_(fd) {}
        unique_fd(const unique_fd&) = delete;
        unique_fd& operator=(const unique_fd&) = delete;

        unique_fd(unique_fd&& other) noexcept : fd_(other.fd_) {
            other.fd_ = -1;
        }

        unique_fd& operator=(unique_fd&& other) noexcept {
            if (this != &other) {
                reset(other.fd_);
                other.fd_ = -1;
            }
            return *this;
        }

        ~unique_fd() noexcept {
            reset();
        }

        int get() const noexcept {
            return fd_;
        }

        explicit operator bool() const noexcept {
            return fd_ >= 0;
        }

        int release() noexcept {
            const int f = fd_;
            fd_ = -1;
            return f;
        }

        void reset(int fd = -1) noexcept {
            if (fd_ >= 0)
                ::close(fd_);
            fd_ = fd;
        }
    };
#endif
}

#endif /* SRC_TASKS_IO_PLATFORM */
