// Copyright Danyil Melnytskyi 2022-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

// Included inside namespace fast_task::file::internal in platform file_*_manager.cpp
// to eliminate the 34-function duplicated fm_* forwarding block (P-01).

file_manager* fm_open(const std::filesystem::path& path, open_mode open, on_open_action action, share_mode share, file_flags flags, pointer_mode pmode, std::string* err_out) {
    return file_manager::open(path, open, action, share, flags, pmode, err_out);
}

void fm_close_and_release(file_manager* fm) noexcept {
    fm->close_and_release();
}

mutex* fm_mimic_mutex(file_manager* fm) noexcept {
    return fm->mimic_non_async.has_value() ? &(*fm->mimic_non_async) : nullptr;
}

void fm_enable_mimic_mutex(file_manager* fm) {
    fm->mimic_non_async.emplace();
}

uint32_t fm_read(file_manager* fm, uint8_t* data, uint32_t size, bool require_all) {
    return fm->read(data, size, require_all);
}

uint32_t fm_read_at(file_manager* fm, uint64_t offset, uint8_t* data, uint32_t size, bool require_all) {
    return fm->read_at(offset, data, size, require_all);
}

void fm_write_inline(file_manager* fm, const uint8_t* data, uint32_t size) {
    fm->write_inline(data, size);
}

void fm_write_inline_at(file_manager* fm, uint64_t offset, const uint8_t* data, uint32_t size) {
    fm->write_inline_at(offset, data, size);
}

void fm_append_inline(file_manager* fm, const uint8_t* data, uint32_t size) {
    fm->append_inline(data, size);
}

bool fm_seek_pos(file_manager* fm, int64_t offset, pointer_offset off_mode, pointer ptr) {
    return fm->seek_pos(offset, off_mode, ptr);
}

bool fm_seek_pos(file_manager* fm, int64_t offset, pointer_offset off_mode) {
    return fm->seek_pos(offset, off_mode);
}

int64_t fm_tell_pos(file_manager* fm, pointer ptr) {
    return fm->tell_pos(ptr);
}

bool fm_flush(file_manager* fm) {
    return fm->flush();
}

int64_t fm_file_size(file_manager* fm) {
    return fm->file_size();
}

std::string fm_get_path(const file_manager* fm) {
    return fm->get_path();
}

File_* fm_fmake_read(file_manager* fm, uint32_t size, bool require_all) {
    return fm->fmake_read(size, require_all);
}

File_* fm_fmake_read_at(file_manager* fm, uint64_t offset, uint32_t size, bool require_all) {
    return fm->fmake_read_at(offset, size, require_all);
}

File_* fm_fmake_read_borrowed(file_manager* fm, uint8_t* data, uint32_t size, bool require_all) {
    return fm->fmake_read_borrowed(data, size, require_all);
}

File_* fm_fmake_read_at_borrowed(file_manager* fm, uint64_t offset, uint8_t* data, uint32_t size, bool require_all) {
    return fm->fmake_read_at_borrowed(offset, data, size, require_all);
}

File_* fm_fmake_write(file_manager* fm, const uint8_t* data, uint32_t size) {
    return fm->fmake_write(data, size);
}

File_* fm_fmake_write_at(file_manager* fm, uint64_t offset, const uint8_t* data, uint32_t size) {
    return fm->fmake_write_at(offset, data, size);
}

File_* fm_fmake_append(file_manager* fm, const uint8_t* data, uint32_t size) {
    return fm->fmake_append(data, size);
}

future_ptr<std::vector<uint8_t>> fm_fut_read(file_manager* fm, uint32_t size, bool require_all) {
    return fm->fut_read(size, require_all);
}

future_ptr<std::vector<uint8_t>> fm_fut_read_at(file_manager* fm, uint64_t offset, uint32_t size, bool require_all) {
    return fm->fut_read_at(offset, size, require_all);
}

future_ptr<uint32_t> fm_fut_read_borrowed(file_manager* fm, uint8_t* data, uint32_t size, bool require_all) {
    return fm->fut_read_borrowed(data, size, require_all);
}

future_ptr<uint32_t> fm_fut_read_at_borrowed(file_manager* fm, uint64_t offset, uint8_t* data, uint32_t size, bool require_all) {
    return fm->fut_read_at_borrowed(offset, data, size, require_all);
}

future_ptr<void> fm_fut_write(file_manager* fm, const uint8_t* data, uint32_t size) {
    return fm->fut_write(data, size);
}

future_ptr<void> fm_fut_write_at(file_manager* fm, uint64_t offset, const uint8_t* data, uint32_t size) {
    return fm->fut_write_at(offset, data, size);
}

future_ptr<void> fm_fut_append(file_manager* fm, const uint8_t* data, uint32_t size) {
    return fm->fut_append(data, size);
}

bool fm_enter_read(file_manager* fm, const task& t, opaque_file_state& state, uint8_t* data, uint32_t size, bool require_all, uint32_t& out_bytes) {
    return fm->enter_read(t, state, data, size, require_all, out_bytes);
}

bool fm_enter_read_at(file_manager* fm, const task& t, opaque_file_state& state, uint64_t offset, uint8_t* data, uint32_t size, bool require_all, uint32_t& out_bytes) {
    return fm->enter_read_at(t, state, offset, data, size, require_all, out_bytes);
}

bool fm_enter_write(file_manager* fm, const task& t, opaque_file_state& state, const uint8_t* data, uint32_t size) {
    return fm->enter_write(t, state, data, size);
}

bool fm_enter_write_at(file_manager* fm, const task& t, opaque_file_state& state, uint64_t offset, const uint8_t* data, uint32_t size) {
    return fm->enter_write_at(t, state, offset, data, size);
}

bool fm_enter_append(file_manager* fm, const task& t, opaque_file_state& state, const uint8_t* data, uint32_t size) {
    return fm->enter_append(t, state, data, size);
}
