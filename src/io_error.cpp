// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include "io_error_internal.hpp"
#include <cerrno>

#ifdef _WIN32
    #ifndef WIN32_LEAN_AND_MEAN
        #define WIN32_LEAN_AND_MEAN
    #endif
    #ifndef NOMINMAX
        #define NOMINMAX
    #endif
    #include <WinSock2.h>
    #include <Windows.h>
#else
    #include <ares.h>
#endif

namespace fast_task {
    const char* to_string(io_error err) noexcept {
        switch (err) {
        case io_error::none:                         return "no error";
        case io_error::eof:                          return "end of file";
        case io_error::not_found:                    return "not found";
        case io_error::permission_denied:            return "permission denied";
        case io_error::already_exists:               return "already exists";
        case io_error::is_directory:                 return "is a directory";
        case io_error::not_a_directory:              return "not a directory";
        case io_error::invalid_argument:             return "invalid argument";
        case io_error::invalid_handle:               return "invalid handle";
        case io_error::invalid_buffer:               return "invalid buffer";
        case io_error::no_memory:                    return "out of memory";
        case io_error::no_space:                     return "no space left on device";
        case io_error::quota_exceeded:               return "quota exceeded";
        case io_error::would_block:                  return "operation would block";
        case io_error::interrupted:                  return "operation interrupted";
        case io_error::timed_out:                    return "operation timed out";
        case io_error::canceled:                     return "operation canceled";
        case io_error::connection_refused:           return "connection refused";
        case io_error::connection_reset:             return "connection reset";
        case io_error::connection_aborted:           return "connection aborted";
        case io_error::broken_pipe:                  return "broken pipe";
        case io_error::not_connected:                return "not connected";
        case io_error::already_connected:            return "already connected";
        case io_error::address_in_use:               return "address already in use";
        case io_error::address_not_available:        return "address not available";
        case io_error::network_unreachable:          return "network unreachable";
        case io_error::host_unreachable:             return "host unreachable";
        case io_error::host_not_found:               return "host not found";
        case io_error::dns_failure:                  return "DNS lookup failed";
        case io_error::message_too_large:            return "message too large";
        case io_error::address_family_not_supported: return "address family not supported";
        case io_error::not_supported:                return "operation not supported";
        case io_error::too_many_open_files:          return "too many open files";
        case io_error::unknown:                      return "unknown I/O error";
        }
        return "unknown I/O error";
    }

    namespace detail {
        io_error io_error_from_errno(int err) noexcept {
            if (err < 0)
                err = -err;
            switch (err) {
            case 0:            return io_error::none;
            case ENOENT:       return io_error::not_found;
            case EACCES:
            case EPERM:        return io_error::permission_denied;
            case EEXIST:       return io_error::already_exists;
            case EISDIR:       return io_error::is_directory;
            case ENOTDIR:      return io_error::not_a_directory;
            case EINVAL:
            case E2BIG:
            case EFBIG:        return io_error::invalid_argument;
            case EBADF:        return io_error::invalid_handle;
            case EFAULT:
            case ENOBUFS:      return io_error::invalid_buffer;
            case ENOMEM:       return io_error::no_memory;
            case ENOSPC:       return io_error::no_space;
#ifdef EDQUOT
            case EDQUOT:       return io_error::quota_exceeded;
#endif
            case EAGAIN:
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
            case EWOULDBLOCK:
#endif
                               return io_error::would_block;
            case EINTR:        return io_error::interrupted;
            case ETIMEDOUT:    return io_error::timed_out;
            case ECANCELED:    return io_error::canceled;
            case ECONNREFUSED: return io_error::connection_refused;
            case ECONNRESET:   return io_error::connection_reset;
            case ECONNABORTED: return io_error::connection_aborted;
            case EPIPE:        return io_error::broken_pipe;
            case ENOTCONN:     return io_error::not_connected;
            case EISCONN:      return io_error::already_connected;
            case EADDRINUSE:   return io_error::address_in_use;
            case EADDRNOTAVAIL:return io_error::address_not_available;
            case ENETUNREACH:  return io_error::network_unreachable;
            case EHOSTUNREACH: return io_error::host_unreachable;
            case EMSGSIZE:     return io_error::message_too_large;
            case EAFNOSUPPORT: return io_error::address_family_not_supported;
            case ENOTSUP:
#if defined(EOPNOTSUPP) && EOPNOTSUPP != ENOTSUP
            case EOPNOTSUPP:
#endif
            case ENOSYS:       return io_error::not_supported;
            case EMFILE:
            case ENFILE:       return io_error::too_many_open_files;
            default:           return io_error::unknown;
            }
        }

#ifdef _WIN32
        io_error io_error_from_win32(uint32_t err) noexcept {
            switch (err) {
            case ERROR_SUCCESS:                  return io_error::none;
            case ERROR_HANDLE_EOF:
            case ERROR_BROKEN_PIPE:              return io_error::eof;
            case ERROR_FILE_NOT_FOUND:
            case ERROR_PATH_NOT_FOUND:           return io_error::not_found;
            case ERROR_ACCESS_DENIED:
            case WSAEACCES:                      return io_error::permission_denied;
            case ERROR_FILE_EXISTS:
            case ERROR_ALREADY_EXISTS:           return io_error::already_exists;
            case ERROR_DIRECTORY:                return io_error::not_a_directory;
            case ERROR_INVALID_PARAMETER:
            case WSAEINVAL:                      return io_error::invalid_argument;
            case ERROR_INVALID_HANDLE:
            case WSAEBADF:                       return io_error::invalid_handle;
            case ERROR_INVALID_USER_BUFFER:
            case WSAEFAULT:
            case WSAENOBUFS:                     return io_error::invalid_buffer;
            case ERROR_NOT_ENOUGH_MEMORY:
            case ERROR_OUTOFMEMORY:              return io_error::no_memory;
            case ERROR_DISK_FULL:
            case ERROR_HANDLE_DISK_FULL:         return io_error::no_space;
            case ERROR_NOT_ENOUGH_QUOTA:         return io_error::quota_exceeded;
            case WSAEWOULDBLOCK:                 return io_error::would_block;
            case WSAEINTR:                       return io_error::interrupted;
            case WAIT_TIMEOUT:
            case ERROR_TIMEOUT:
            case WSAETIMEDOUT:                   return io_error::timed_out;
            case ERROR_OPERATION_ABORTED:
            case WSA_OPERATION_ABORTED:
            case WSAECANCELLED:                  return io_error::canceled;
            case WSAECONNREFUSED:                return io_error::connection_refused;
            case WSAECONNRESET:                  return io_error::connection_reset;
            case WSAECONNABORTED:                return io_error::connection_aborted;
            case WSAENOTCONN:                    return io_error::not_connected;
            case WSAEISCONN:                     return io_error::already_connected;
            case WSAEADDRINUSE:                  return io_error::address_in_use;
            case WSAEADDRNOTAVAIL:               return io_error::address_not_available;
            case WSAENETUNREACH:                 return io_error::network_unreachable;
            case WSAEHOSTUNREACH:                return io_error::host_unreachable;
            case WSAHOST_NOT_FOUND:
            case WSANO_DATA:                     return io_error::host_not_found;
            case WSATRY_AGAIN:
            case WSANO_RECOVERY:                 return io_error::dns_failure;
            case WSAEMSGSIZE:                    return io_error::message_too_large;
            case WSAEAFNOSUPPORT:                return io_error::address_family_not_supported;
            case ERROR_NOT_SUPPORTED:
            case WSAEOPNOTSUPP:                  return io_error::not_supported;
            case ERROR_TOO_MANY_OPEN_FILES:
            case WSAEMFILE:                      return io_error::too_many_open_files;
            default:                             return io_error::unknown;
            }
        }

        io_error io_error_from_ntstatus(long st) noexcept {
            if (st == 0)
                return io_error::none;
            switch (static_cast<unsigned long>(st)) {
            case 0xC0000011UL: return io_error::eof;             // STATUS_END_OF_FILE
            case 0xC0000120UL: return io_error::canceled;        // STATUS_CANCELLED
            case 0xC0000017UL:
            case 0xC000009AUL: return io_error::no_memory;       // STATUS_NO_MEMORY / STATUS_INSUFFICIENT_RESOURCES
            case 0xC00000E8UL: return io_error::invalid_buffer;  // STATUS_INVALID_USER_BUFFER
            case 0xC0000044UL: return io_error::quota_exceeded;  // STATUS_QUOTA_EXCEEDED
            case 0xC0000034UL: return io_error::not_found;       // STATUS_OBJECT_NAME_NOT_FOUND
            case 0xC0000022UL: return io_error::permission_denied; // STATUS_ACCESS_DENIED
            case 0xC000007FUL: return io_error::no_space;        // STATUS_DISK_FULL
            default:           return io_error::unknown;
            }
        }
#else
        io_error io_error_from_ares(int status) noexcept {
            switch (status) {
            case ARES_SUCCESS:    return io_error::none;
            case ARES_ENOTFOUND:
            case ARES_ENODATA:    return io_error::host_not_found;
            case ARES_ETIMEOUT:   return io_error::timed_out;
            case ARES_ECANCELLED: return io_error::canceled;
            case ARES_ENOMEM:     return io_error::no_memory;
            case ARES_EBADQUERY:
            case ARES_EBADNAME:   return io_error::invalid_argument;
            case ARES_ECONNREFUSED: return io_error::connection_refused;
            default:              return io_error::dns_failure;
            }
        }
#endif
    }
}
