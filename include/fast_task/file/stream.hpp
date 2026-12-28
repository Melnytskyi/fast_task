// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INCLUDE_FILE_STREAM
#define FAST_TASK_INCLUDE_FILE_STREAM

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <exception>
#include <filesystem>
#include <iostream>
#include <memory>
#include <string>

namespace fast_task::file {
    // Drop-in std::iostream adapter for stackful tasks backed by fast_task::file::file_handle.
    namespace detail {
        template <bool _mock>
        struct force_static_iofstream {
            inline static open_mode to_open_mode(std::ios_base::openmode mode) {
                if ((mode & std::ios_base::in) && (mode & std::ios_base::out)) {
                    return open_mode::read_write;
                } else if (mode & std::ios_base::app) {
                    return open_mode::append;
                } else if (mode & std::ios_base::in) {
                    return open_mode::read;
                } else if (mode & std::ios_base::out) {
                    return open_mode::write;
                } else {
                    return open_mode::read_write;
                }
            }

            inline static on_open_action to_open_action(std::ios_base::openmode mode) {
#ifdef _MSC_VER
                if ((mode & std::ios_base::trunc) && (mode & std::ios_base::_Nocreate)) {
                    return on_open_action::truncate_exists;
                } else
#endif
                if (mode & std::ios_base::trunc) {
                    return on_open_action::always_new;
                } else if (mode & std::ios_base::app) {
                    return on_open_action::open;
#if ((defined(_MSVC_LANG) && _MSVC_LANG >= 202302L) || __cplusplus >= 202302L)
                } else if (mode & std::ios_base::noreplace) {
                    return on_open_action::create_new;
#endif
                } else if (mode & std::ios_base::ate) {
                    return on_open_action::open_exists;
                } else {
                    return on_open_action::open;
                }
            }

#ifdef _WIN32
            inline static share_mode to_protection_mode(std::ios_base::openmode op_mod, int mode) {
                share_mode protection_mode;
                if (mode & _SH_DENYRW) {
                    protection_mode.read = false;
                    protection_mode.write = false;
                } else if (mode & _SH_DENYWR) {
                    protection_mode.read = true;
                    protection_mode.write = false;
                } else if (mode & _SH_DENYRD) {
                    protection_mode.read = false;
                    protection_mode.write = true;
                } else if (mode & _SH_DENYNO) {
                    protection_mode.read = true;
                    protection_mode.write = true;
                } else if (mode & _SH_SECURE) {
                    if (op_mod & std::ios_base::in)
                        protection_mode.read = true;
                    else
                        protection_mode.read = false;
                    protection_mode.write = false;
                } else {
                    protection_mode.read = true;
                    protection_mode.write = true;
                }
                return protection_mode;
            }

            static constexpr inline auto default_prot = std::ios_base::_Default_open_prot;
#else
            inline static share_mode to_protection_mode(std::ios_base::openmode op_mod, [[maybe_unused]] int mode) {
                share_mode protection_mode;
                protection_mode.read = bool(op_mod & std::ios_base::in);
                protection_mode.write = false;
                return protection_mode;
            }

            static constexpr inline auto default_prot = 0;
#endif
            inline static file_flags to_flags(std::ios_base::openmode op_mod) {
                file_flags flags{};
                if (op_mod & std::ios_base::ate)
                    flags.at_end = true;

                return flags;
            }

            class async_filebuf : public std::streambuf {
            private:
                static constexpr size_t buffer_size = 4096;
                file_handle& _handle;
                char read_buffer[buffer_size];
                char write_buffer[buffer_size];

            protected:
                std::streamsize xsgetn(char* s, std::streamsize n) override {
                    std::streamsize total_read = 0;
                    while (total_read < n) {
                        if (gptr() == egptr()) {
                            uint32_t bytes_read = _handle.read(reinterpret_cast<uint8_t*>(read_buffer), buffer_size);
                            if (bytes_read == 0)
                                break;
                            setg(read_buffer, read_buffer, read_buffer + bytes_read);
                        }
                        size_t bytes_to_copy = std::min(static_cast<size_t>(n - total_read), static_cast<size_t>(egptr() - gptr()));
                        traits_type::copy(s + total_read, gptr(), bytes_to_copy);
                        gbump(static_cast<int>(bytes_to_copy));
                        total_read += bytes_to_copy;
                    }
                    return total_read;
                }

                int_type underflow() override {
                    if (gptr() == egptr()) {
                        uint32_t bytes_read = _handle.read(reinterpret_cast<uint8_t*>(read_buffer), buffer_size);
                        if (bytes_read == 0) {
                            return traits_type::eof();
                        }
                        setg(read_buffer, read_buffer, read_buffer + bytes_read);
                    }
                    return traits_type::to_int_type(*gptr());
                }

                std::streamsize xsputn(const char* s, std::streamsize n) override {
                    std::streamsize total_written = 0;
                    while (total_written < n) {
                        if (pptr() == epptr()) {
                            if (sync() == -1) {
                                break;
                            }
                        }
                        size_t bytes_to_copy = std::min(static_cast<size_t>(n - total_written), static_cast<size_t>(epptr() - pptr()));
                        traits_type::copy(pptr(), s + total_written, bytes_to_copy);
                        pbump(static_cast<int>(bytes_to_copy));
                        total_written += bytes_to_copy;
                    }
                    return total_written;
                }

                int_type overflow(int_type c) override {
                    if (c != traits_type::eof()) {
                        *pptr() = traits_type::to_char_type(c);
                        pbump(1);
                    }
                    if (flush_buffer() == -1) {
                        return traits_type::eof();
                    }
                    return c;
                }

                int flush_buffer() {
                    std::ptrdiff_t n = pptr() - pbase();
                    if (n > 0) {
                        _handle.write(reinterpret_cast<const uint8_t*>(pbase()), static_cast<uint32_t>(n));
                        pbump(static_cast<int>(-n));
                    }
                    return 0;
                }

                int sync() override {
                    return flush_buffer();
                }

                std::streampos seekoff(std::streamoff off, std::ios_base::seekdir dir, std::ios_base::openmode which) override {
                    if (which & std::ios_base::out) {
                        if (flush_buffer() == -1)
                            return std::streampos(std::streamoff(-1));
                    }

                    pointer_offset offset_mode;
                    switch (dir) {
                    case std::ios_base::beg:
                        offset_mode = pointer_offset::begin;
                        break;
                    case std::ios_base::cur:
                        offset_mode = pointer_offset::current;
                        break;
                    case std::ios_base::end:
                        offset_mode = pointer_offset::end;
                        break;
                    default:
                        return std::streampos(std::streamoff(-1));
                    }

                    pointer pointer_type = (which & std::ios_base::out) ? pointer::write : pointer::read;

                    if (dir == std::ios_base::cur && pointer_type == pointer::read)
                        off -= static_cast<std::streamoff>(egptr() - gptr());

                    if (!_handle.seek_pos(static_cast<int64_t>(off), offset_mode, pointer_type))
                        return std::streampos(std::streamoff(-1));

                    setg(read_buffer, read_buffer, read_buffer);
                    return std::streampos(static_cast<std::streamoff>(_handle.tell_pos(pointer_type)));
                }

                std::streampos seekpos(std::streampos pos, std::ios_base::openmode which) override {
                    return seekoff(static_cast<std::streamoff>(pos), std::ios_base::beg, which);
                }

            public:
                explicit async_filebuf(file_handle& fh)
                    : _handle(fh) {
                    setg(read_buffer, read_buffer, read_buffer);
                    setp(write_buffer, write_buffer + buffer_size);
                }

                ~async_filebuf() {
                    try {
                        flush_buffer();
                    } catch (...) {
                    }
                }
            };

            class async_iofstream : public std::iostream {
                file_handle handle;
                std::unique_ptr<async_filebuf> buf;

            public:
                explicit async_iofstream(
                    const char* str,
                    ios_base::openmode mode = ios_base::in | ios_base::out,
                    int prot = default_prot
                )
                    : async_iofstream(std::filesystem::path(str), mode, prot) {}

                explicit async_iofstream(
                    const std::string& str,
                    ios_base::openmode mode = ios_base::in | ios_base::out,
                    int prot = default_prot
                )
                    : async_iofstream(std::filesystem::path(str), mode, prot) {}

                explicit async_iofstream(
                    const wchar_t* str,
                    ios_base::openmode mode = ios_base::in | ios_base::out,
                    int prot = default_prot
                )
                    : async_iofstream(std::filesystem::path(str), mode, prot) {}

                explicit async_iofstream(
                    const std::wstring& str,
                    ios_base::openmode mode = ios_base::in | ios_base::out,
                    int prot = default_prot
                )
                    : async_iofstream(std::filesystem::path(str), mode, prot) {}

                explicit async_iofstream(
                    const std::filesystem::path& path,
                    ios_base::openmode mode = ios_base::in | ios_base::out,
                    int prot = default_prot
                ) : std::iostream(nullptr) {
                    try {
                        handle = file_handle::open(path, to_open_mode(mode), to_open_action(mode), to_flags(mode), to_protection_mode(mode, prot));
                    } catch (...) {
                        handle = file_handle{};
                    }
                    if (handle.is_open()) {
                        buf = std::make_unique<async_filebuf>(handle);
                        set_rdbuf(buf.get());
                        clear();
                    } else
                        setstate(std::ios_base::badbit);
                }

                explicit async_iofstream(
                    const std::filesystem::path& path,
                    open_mode open,
                    on_open_action action,
                    file_flags flags = {},
                    share_mode share = {},
                    pointer_mode pointer_mode = pointer_mode::combined
                ) : std::iostream(nullptr) {
                    try {
                        handle = file_handle::open(path, open, action, flags, share, pointer_mode);
                    } catch (...) {
                        handle = file_handle{};
                    }
                    if (handle.is_open()) {
                        buf = std::make_unique<async_filebuf>(handle);
                        set_rdbuf(buf.get());
                        clear();
                    } else
                        setstate(std::ios_base::badbit);
                }

                ~async_iofstream() {
                    if (buf) {
                        try {
                            if (handle.is_open())
                                flush();
                        } catch (...) {
                        }
                        set_rdbuf(nullptr);
                        buf.reset();
                    }
                }

                bool is_open() const {
                    return handle.is_open();
                }
            };

            class atomic_async_ofstream : public std::iostream {
                file_handle handle;
                std::filesystem::path real_path;
                std::unique_ptr<async_filebuf> buf;
                std::filesystem::path temp_path;
                int uncaught_on_entry = 0;
                bool finalized = false;

            public:
                explicit atomic_async_ofstream(
                    const std::filesystem::path& path,
                    file_flags flags = {},
                    share_mode share = {}
                ) : std::iostream(nullptr), real_path(path), uncaught_on_entry(std::uncaught_exceptions()) {
                    const auto base_dir = real_path.parent_path();
                    const auto base_name = real_path.filename().string();
                    static std::atomic<uint64_t> tmp_seq{0};
                    for (int attempt = 0; attempt < 16; ++attempt) {
                        const uint64_t id = tmp_seq.fetch_add(1, std::memory_order_relaxed);
                        temp_path = base_dir / (base_name + ".ft_tmp_" + std::to_string(id));
                        try {
                            handle = file_handle::open(temp_path, open_mode::read_write, on_open_action::create_new, flags, share);
                            if (handle.is_open())
                                break;
                        } catch (...) {
                        }
                    }
                    if (handle.is_open()) {
                        buf = std::make_unique<async_filebuf>(handle);
                        set_rdbuf(buf.get());
                        clear();
                    } else {
                        finalized = true;
                        setstate(std::ios_base::badbit);
                    }
                }

                bool commit() {
                    if (finalized)
                        return !fail();
                    finalized = true;
                    bool ok = !fail() && !bad();
                    if (buf) {
                        try {
                            if (handle.is_open())
                                flush();
                            ok = ok && !fail() && !bad();
                        } catch (...) {
                            ok = false;
                        }
                        set_rdbuf(nullptr);
                        buf.reset();
                    }
                    if (handle.is_open()) {
                        try {
                            if (ok)
                                ok = handle.flush();
                            handle.close();
                        } catch (...) {
                            ok = false;
                        }
                    }
                    if (ok && !temp_path.empty()) {
                        std::error_code ec;
                        std::filesystem::rename(temp_path, real_path, ec);
                        if (ec) {
                            std::filesystem::remove(temp_path, ec);
                            setstate(std::ios_base::badbit);
                            return false;
                        }
                        return true;
                    }
                    if (!temp_path.empty()) {
                        std::error_code ec;
                        std::filesystem::remove(temp_path, ec);
                    }
                    setstate(std::ios_base::badbit);
                    return false;
                }

                void abort() noexcept {
                    if (finalized)
                        return;
                    finalized = true;
                    set_rdbuf(nullptr);
                    buf.reset();
                    if (handle.is_open()) {
                        try {
                            handle.close();
                        } catch (...) {
                        }
                    }
                    if (!temp_path.empty()) {
                        std::error_code ec;
                        std::filesystem::remove(temp_path, ec);
                    }
                }

                ~atomic_async_ofstream() {
                    if (!finalized) {
                        if (std::uncaught_exceptions() > uncaught_on_entry || fail() || bad())
                            abort();
                        else {
                            try {
                                (void)commit();
                            } catch (...) {
                                abort();
                            }
                        }
                    }
                }

                bool is_open() const {
                    return handle.is_open();
                }
            };
        };
    }

    using async_filebuf = detail::force_static_iofstream<true>::async_filebuf;
    using async_iofstream = detail::force_static_iofstream<true>::async_iofstream;
    using atomic_async_ofstream = detail::force_static_iofstream<true>::atomic_async_ofstream;
} // namespace fast_task::file

#endif /* FAST_TASK_INCLUDE_FILE_STREAM */
