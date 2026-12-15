//! Thin, handle-based wrappers around the Windows/NT APIs rmshred needs.
//! Every open is relative to a parent directory handle (`NtCreateFile` with
//! `RootDirectory`) and uses `FILE_OPEN_REPARSE_POINT`, so links are never
//! followed and path length never matters.

use std::ffi::{c_void, OsString};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FileStreamInformation, NtCreateFile, NtQueryInformationFile, FILE_DIRECTORY_FILE,
    FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_REPARSE_POINT,
    FILE_STREAM_INFORMATION, FILE_SYNCHRONOUS_IO_NONALERT,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, RtlNtStatusToDosError, ERROR_INVALID_PARAMETER,
    ERROR_NOT_SUPPORTED, ERROR_NO_MORE_FILES, GENERIC_ALL, HANDLE, INVALID_HANDLE_VALUE, LUID,
    NTSTATUS, OBJ_CASE_INSENSITIVE, UNICODE_STRING,
};
use windows_sys::Win32::Security::Authorization::{
    SetEntriesInAclW, EXPLICIT_ACCESS_W, NO_MULTIPLE_TRUSTEE, SET_ACCESS, TRUSTEE_IS_SID,
    TRUSTEE_IS_USER, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, GetTokenInformation, LookupPrivilegeValueW, TokenElevation, TokenUser,
    ACL, DACL_SECURITY_INFORMATION, NO_INHERITANCE, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_ELEVATION, TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FileAttributeTagInfo, FileBasicInfo, FileDispositionInfo, FileDispositionInfoEx,
    FileEndOfFileInfo, FileIdBothDirectoryInfo, FileIdBothDirectoryRestartInfo, FileIdInfo,
    FileRenameInfo, FlushFileBuffers, GetFileInformationByHandle, GetFileInformationByHandleEx,
    GetFinalPathNameByHandleW, SetFileInformationByHandle, WriteFile, BY_HANDLE_FILE_INFORMATION,
    FILE_ATTRIBUTE_TAG_INFO, FILE_BASIC_INFO, FILE_DISPOSITION_FLAG_DELETE,
    FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_ID_BOTH_DIR_INFO, FILE_ID_INFO, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
    FILE_RENAME_INFO, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE,
    OPEN_EXISTING, SYNCHRONIZE, VOLUME_NAME_DOS,
};
use windows_sys::Win32::System::RestartManager::{
    RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY,
    RM_PROCESS_INFO,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::System::IO::{IO_STATUS_BLOCK, OVERLAPPED};

use crate::model::ObjectId;

pub const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
pub const DIR_LIST: u32 = FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;

/// Owned Windows handle, closed on drop.
pub struct Handle(pub HANDLE);

// SAFETY: a kernel handle may be used from any thread; all operations we
// perform on it are thread-safe kernel calls.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: we own the handle and close it exactly once.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// An NT status code from a failed open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NtStatus(pub NTSTATUS);

impl NtStatus {
    pub fn message(self) -> String {
        // SAFETY: pure conversion function.
        let code = unsafe { RtlNtStatusToDosError(self.0) };
        std::io::Error::from_raw_os_error(code as i32).to_string()
    }
}

pub fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().collect()
}

pub fn last_error() -> std::io::Error {
    std::io::Error::last_os_error()
}

/// `NtCreateFile` relative to `parent`. `dir`: Some(true) = must be a
/// directory, Some(false) = must not be, None = either.
pub fn open_at(
    parent: &Handle,
    name: &[u16],
    access: u32,
    dir: Option<bool>,
    backup: bool,
) -> Result<Handle, NtStatus> {
    let mut name_buf = name.to_vec();
    let us = UNICODE_STRING {
        Length: (name_buf.len() * 2) as u16,
        MaximumLength: (name_buf.len() * 2) as u16,
        Buffer: name_buf.as_mut_ptr(),
    };
    // SAFETY: zeroed is a valid initial state for these plain structs.
    let mut oa: OBJECT_ATTRIBUTES = unsafe { zeroed() };
    oa.Length = size_of::<OBJECT_ATTRIBUTES>() as u32;
    oa.RootDirectory = parent.0;
    oa.ObjectName = &us;
    oa.Attributes = OBJ_CASE_INSENSITIVE;
    let mut iosb: IO_STATUS_BLOCK = unsafe { zeroed() };
    let mut options = FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT;
    match dir {
        Some(true) => options |= FILE_DIRECTORY_FILE,
        Some(false) => options |= FILE_NON_DIRECTORY_FILE,
        None => {}
    }
    if backup {
        options |= FILE_OPEN_FOR_BACKUP_INTENT;
    }
    let mut h: HANDLE = null_mut();
    // SAFETY: all pointers are valid for the call; `us`/`name_buf` outlive it.
    let st = unsafe {
        NtCreateFile(
            &mut h,
            access | SYNCHRONIZE,
            &oa,
            &mut iosb,
            null(),
            0,
            SHARE_ALL,
            FILE_OPEN,
            options,
            null(),
            0,
        )
    };
    if st >= 0 {
        Ok(Handle(h))
    } else {
        Err(NtStatus(st))
    }
}

/// Open a directory by path (only for the parent of a root argument).
pub fn open_dir_path(path: &Path) -> std::io::Result<Handle> {
    let mut w = wide(path.as_os_str());
    w.push(0);
    // SAFETY: w is NUL-terminated.
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            DIR_LIST,
            SHARE_ALL,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        Err(last_error())
    } else {
        Ok(Handle(h))
    }
}

/// One directory entry from `FileIdBothDirectoryInfo`.
pub struct RawEntry {
    pub name: Vec<u16>,
    pub attrs: u32,
    /// Reparse tag (valid if `attrs` has `FILE_ATTRIBUTE_REPARSE_POINT`).
    pub tag: u32,
    pub meta: EntryMeta,
}

/// Size and time facts that come free with the directory listing.
#[derive(Clone, Copy, Default)]
pub struct EntryMeta {
    pub size: u64,
    /// Allocated bytes on disk.
    pub alloc: u64,
    /// Last write, seconds since the Unix epoch (0 = unknown).
    pub mtime: i64,
}

/// FILETIME (100 ns since 1601) → seconds since the Unix epoch.
pub fn filetime_to_unix(ft: i64) -> i64 {
    if ft <= 0 {
        0
    } else {
        ft / 10_000_000 - 11_644_473_600
    }
}

pub fn read_dir(h: &Handle) -> std::io::Result<Vec<RawEntry>> {
    let mut buf = vec![0u64; 64 * 1024 / 8];
    let mut out = Vec::new();
    let mut class = FileIdBothDirectoryRestartInfo;
    loop {
        // SAFETY: buf is valid and 8-byte aligned for the given size.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                h.0,
                class,
                buf.as_mut_ptr() as *mut c_void,
                (buf.len() * 8) as u32,
            )
        };
        if ok == 0 {
            let e = unsafe { GetLastError() };
            if e == ERROR_NO_MORE_FILES {
                break;
            }
            return Err(std::io::Error::from_raw_os_error(e as i32));
        }
        class = FileIdBothDirectoryInfo;
        let base = buf.as_ptr() as *const u8;
        let mut off = 0usize;
        loop {
            // SAFETY: the kernel filled a chain of FILE_ID_BOTH_DIR_INFO records.
            let info = unsafe { &*(base.add(off) as *const FILE_ID_BOTH_DIR_INFO) };
            let name = unsafe {
                std::slice::from_raw_parts(info.FileName.as_ptr(), info.FileNameLength as usize / 2)
                    .to_vec()
            };
            let dot = name == [b'.' as u16] || name == [b'.' as u16, b'.' as u16];
            if !dot {
                out.push(RawEntry {
                    name,
                    attrs: info.FileAttributes,
                    tag: info.EaSize,
                    meta: EntryMeta {
                        size: info.EndOfFile as u64,
                        alloc: info.AllocationSize as u64,
                        mtime: filetime_to_unix(info.LastWriteTime),
                    },
                });
            }
            if info.NextEntryOffset == 0 {
                break;
            }
            off += info.NextEntryOffset as usize;
        }
    }
    Ok(out)
}

pub fn object_id(h: &Handle) -> std::io::Result<ObjectId> {
    let mut info: FILE_ID_INFO = unsafe { zeroed() };
    // SAFETY: info is a valid out-buffer of the right size.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            h.0,
            FileIdInfo,
            &mut info as *mut _ as *mut c_void,
            size_of::<FILE_ID_INFO>() as u32,
        )
    };
    if ok != 0 {
        return Ok(ObjectId {
            dev: info.VolumeSerialNumber,
            ino: u128::from_le_bytes(info.FileId.Identifier),
        });
    }
    // FAT and some network filesystems: 64-bit index.
    let mut bh: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    if unsafe { GetFileInformationByHandle(h.0, &mut bh) } == 0 {
        return Err(last_error());
    }
    Ok(ObjectId {
        dev: bh.dwVolumeSerialNumber as u64,
        ino: ((bh.nFileIndexHigh as u128) << 32) | bh.nFileIndexLow as u128,
    })
}

pub fn link_count(h: &Handle) -> std::io::Result<u32> {
    let mut bh: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    // SAFETY: bh is a valid out-buffer.
    if unsafe { GetFileInformationByHandle(h.0, &mut bh) } == 0 {
        return Err(last_error());
    }
    Ok(bh.nNumberOfLinks)
}

pub fn attr_tag(h: &Handle) -> std::io::Result<(u32, u32)> {
    let mut info: FILE_ATTRIBUTE_TAG_INFO = unsafe { zeroed() };
    let ok = unsafe {
        GetFileInformationByHandleEx(
            h.0,
            FileAttributeTagInfo,
            &mut info as *mut _ as *mut c_void,
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    Ok((info.FileAttributes, info.ReparseTag))
}

/// Replace the attributes (times unchanged). Needs FILE_WRITE_ATTRIBUTES.
pub fn set_attributes(h: &Handle, attrs: u32) -> std::io::Result<()> {
    let mut info: FILE_BASIC_INFO = unsafe { zeroed() };
    info.FileAttributes = if attrs == 0 {
        0x80 /* NORMAL */
    } else {
        attrs
    };
    let ok = unsafe {
        SetFileInformationByHandle(
            h.0,
            FileBasicInfo,
            &info as *const _ as *const c_void,
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    };
    if ok == 0 {
        Err(last_error())
    } else {
        Ok(())
    }
}

/// Mark for deletion. POSIX semantics remove the name immediately (no
/// delete-pending entries that block the parent's removal); the read-only
/// attribute is ignored. Falls back to classic delete on filesystems
/// without POSIX semantics (FAT/exFAT, some network filesystems).
pub fn delete_by_handle(h: &Handle, readonly: bool) -> std::io::Result<()> {
    let info = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE
            | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
            | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    };
    let ok = unsafe {
        SetFileInformationByHandle(
            h.0,
            FileDispositionInfoEx,
            &info as *const _ as *const c_void,
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    };
    if ok != 0 {
        return Ok(());
    }
    let e = unsafe { GetLastError() };
    if e != ERROR_INVALID_PARAMETER && e != ERROR_NOT_SUPPORTED {
        return Err(std::io::Error::from_raw_os_error(e as i32));
    }
    if readonly {
        // The delete handle has no FILE_WRITE_ATTRIBUTES: reopen with it to
        // clear the read-only attribute (FAT/exFAT have no POSIX delete).
        if let Ok((attrs, _)) = attr_tag(h) {
            if attrs & 1 != 0 {
                use windows_sys::Win32::Storage::FileSystem::{ReOpenFile, FILE_WRITE_ATTRIBUTES};
                // SAFETY: h is a valid handle; the result is checked.
                let w = unsafe {
                    ReOpenFile(
                        h.0,
                        FILE_WRITE_ATTRIBUTES | SYNCHRONIZE,
                        SHARE_ALL,
                        FILE_FLAG_BACKUP_SEMANTICS,
                    )
                };
                if w != INVALID_HANDLE_VALUE {
                    let w = Handle(w);
                    let _ = set_attributes(&w, attrs & !1);
                }
            }
        }
    }
    // BOOLEAN is a u8 since windows-sys 0.101.
    let info = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    let ok = unsafe {
        SetFileInformationByHandle(
            h.0,
            FileDispositionInfo,
            &info as *const _ as *const c_void,
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if ok == 0 {
        Err(last_error())
    } else {
        Ok(())
    }
}

/// Rename within the same directory, never replacing an existing entry.
pub fn rename_by_handle(h: &Handle, new_name: &[u16]) -> std::io::Result<()> {
    let header = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
    let size = header + new_name.len() * 2 + 2;
    let mut buf = vec![0u64; size.div_ceil(8)];
    let p = buf.as_mut_ptr() as *mut FILE_RENAME_INFO;
    // SAFETY: buf is large enough and aligned; we write the header fields and
    // the name right after it.
    unsafe {
        (*p).Anonymous.Flags = 0; // ReplaceIfExists = false
        (*p).RootDirectory = null_mut();
        (*p).FileNameLength = (new_name.len() * 2) as u32;
        std::ptr::copy_nonoverlapping(
            new_name.as_ptr(),
            (*p).FileName.as_mut_ptr(),
            new_name.len(),
        );
    }
    let ok =
        unsafe { SetFileInformationByHandle(h.0, FileRenameInfo, p as *const c_void, size as u32) };
    if ok == 0 {
        Err(last_error())
    } else {
        Ok(())
    }
}

pub fn file_size(h: &Handle) -> std::io::Result<u64> {
    use windows_sys::Win32::Storage::FileSystem::{FileStandardInfo, FILE_STANDARD_INFO};
    let mut info: FILE_STANDARD_INFO = unsafe { zeroed() };
    // SAFETY: info is a valid out-buffer of the right size.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            h.0,
            FileStandardInfo,
            &mut info as *mut _ as *mut c_void,
            size_of::<FILE_STANDARD_INFO>() as u32,
        )
    };
    if ok == 0 {
        Err(last_error())
    } else {
        Ok(info.EndOfFile as u64)
    }
}

pub fn set_len(h: &Handle, len: i64) -> std::io::Result<()> {
    let ok = unsafe {
        SetFileInformationByHandle(
            h.0,
            FileEndOfFileInfo,
            &len as *const i64 as *const c_void,
            8,
        )
    };
    if ok == 0 {
        Err(last_error())
    } else {
        Ok(())
    }
}

pub fn write_at(h: &Handle, buf: &[u8], offset: u64) -> std::io::Result<usize> {
    let mut ov: OVERLAPPED = unsafe { zeroed() };
    ov.Anonymous.Anonymous.Offset = offset as u32;
    ov.Anonymous.Anonymous.OffsetHigh = (offset >> 32) as u32;
    let mut written = 0u32;
    let len = buf.len().min(u32::MAX as usize) as u32;
    let ok = unsafe { WriteFile(h.0, buf.as_ptr(), len, &mut written, &mut ov) };
    if ok == 0 {
        Err(last_error())
    } else {
        Ok(written as usize)
    }
}

pub fn flush(h: &Handle) -> std::io::Result<()> {
    if unsafe { FlushFileBuffers(h.0) } == 0 {
        Err(last_error())
    } else {
        Ok(())
    }
}

/// Allocated ranges of a sparse file (FSCTL_QUERY_ALLOCATED_RANGES).
pub fn allocated_ranges(h: &Handle, len: u64) -> std::io::Result<Vec<(u64, u64)>> {
    use windows_sys::Win32::System::Ioctl::{
        FILE_ALLOCATED_RANGE_BUFFER, FSCTL_QUERY_ALLOCATED_RANGES,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    let mut out = Vec::new();
    let mut start = 0i64;
    loop {
        let q = FILE_ALLOCATED_RANGE_BUFFER {
            FileOffset: start,
            Length: len as i64 - start,
        };
        let mut res = vec![
            FILE_ALLOCATED_RANGE_BUFFER {
                FileOffset: 0,
                Length: 0
            };
            512
        ];
        let mut bytes = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                h.0,
                FSCTL_QUERY_ALLOCATED_RANGES,
                &q as *const _ as *const c_void,
                size_of::<FILE_ALLOCATED_RANGE_BUFFER>() as u32,
                res.as_mut_ptr() as *mut c_void,
                (res.len() * size_of::<FILE_ALLOCATED_RANGE_BUFFER>()) as u32,
                &mut bytes,
                null_mut(),
            )
        };
        let more =
            ok == 0 && unsafe { GetLastError() } == windows_sys::Win32::Foundation::ERROR_MORE_DATA;
        if ok == 0 && !more {
            return Ok(vec![(0, len)]);
        }
        let n = bytes as usize / size_of::<FILE_ALLOCATED_RANGE_BUFFER>();
        for r in &res[..n] {
            let s = r.FileOffset as u64;
            let e = (r.FileOffset + r.Length) as u64;
            out.push((s, e.min(len)));
        }
        if !more || n == 0 {
            break;
        }
        let last = res[n - 1];
        start = last.FileOffset + last.Length;
    }
    Ok(out)
}

/// Names (`:name:$DATA`) and sizes of alternate data streams, excluding the
/// main stream. `Ok(empty)` on filesystems without streams; an error if the
/// list cannot be read (the caller must not claim the file was shredded).
pub fn alternate_streams(h: &Handle) -> std::io::Result<Vec<(Vec<u16>, u64)>> {
    use windows_sys::Win32::Foundation::{
        STATUS_BUFFER_OVERFLOW, STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_DEVICE_REQUEST,
        STATUS_INVALID_INFO_CLASS, STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED,
        STATUS_NOT_SUPPORTED,
    };
    let mut words = 8 * 1024;
    let (buf, len) = loop {
        let mut buf = vec![0u64; words];
        let mut iosb: IO_STATUS_BLOCK = unsafe { zeroed() };
        // SAFETY: buf is a valid, 8-byte aligned out-buffer of the given size.
        let st = unsafe {
            NtQueryInformationFile(
                h.0,
                &mut iosb,
                buf.as_mut_ptr() as *mut c_void,
                (words * 8) as u32,
                FileStreamInformation,
            )
        };
        if st >= 0 {
            break (buf, iosb.Information);
        }
        if (st == STATUS_BUFFER_OVERFLOW || st == STATUS_INFO_LENGTH_MISMATCH)
            && words < 4 * 1024 * 1024
        {
            words *= 4;
            continue;
        }
        if [
            STATUS_INVALID_PARAMETER,
            STATUS_NOT_IMPLEMENTED,
            STATUS_INVALID_INFO_CLASS,
            STATUS_NOT_SUPPORTED,
            STATUS_INVALID_DEVICE_REQUEST,
        ]
        .contains(&st)
        {
            return Ok(Vec::new()); // no stream support (FAT, some network fs)
        }
        return Err(std::io::Error::other(format!(
            "cannot list streams: {}",
            NtStatus(st).message()
        )));
    };
    let mut out = Vec::new();
    if len == 0 {
        return Ok(out);
    }
    let base = buf.as_ptr() as *const u8;
    let main: Vec<u16> = "::$DATA".encode_utf16().collect();
    let mut off = 0usize;
    loop {
        if off + size_of::<FILE_STREAM_INFORMATION>() > len {
            break;
        }
        // SAFETY: chain of FILE_STREAM_INFORMATION records within `len` bytes.
        let info = unsafe { &*(base.add(off) as *const FILE_STREAM_INFORMATION) };
        let name = unsafe {
            std::slice::from_raw_parts(info.StreamName.as_ptr(), info.StreamNameLength as usize / 2)
                .to_vec()
        };
        if !name.is_empty() && name != main {
            out.push((name, info.StreamSize as u64));
        }
        if info.NextEntryOffset == 0 {
            break;
        }
        off += info.NextEntryOffset as usize;
    }
    Ok(out)
}

/// Expand 8.3 short names (`PROGRA~1`) in an existing path.
pub fn long_path(p: &Path) -> Option<std::path::PathBuf> {
    use windows_sys::Win32::Storage::FileSystem::GetLongPathNameW;
    let mut w = wide(p.as_os_str());
    w.push(0);
    let mut buf = vec![0u16; 1024];
    loop {
        // SAFETY: w is NUL-terminated, buf is valid for its length.
        let n =
            unsafe { GetLongPathNameW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if n == 0 {
            return None;
        }
        if n < buf.len() {
            return Some(std::path::PathBuf::from(os_string(&buf[..n])));
        }
        buf.resize(n + 1, 0);
    }
}

/// `\\?\C:\…` path of an open handle (for display and Restart Manager).
pub fn final_path(h: &Handle) -> Option<Vec<u16>> {
    let mut buf = vec![0u16; 1024];
    loop {
        let n = unsafe {
            GetFinalPathNameByHandleW(h.0, buf.as_mut_ptr(), buf.len() as u32, VOLUME_NAME_DOS)
        } as usize;
        if n == 0 {
            return None;
        }
        if n < buf.len() {
            buf.truncate(n);
            return Some(buf);
        }
        buf.resize(n + 1, 0);
    }
}

/// Processes holding a file open, via the Restart Manager.
pub fn lock_holders(path: &[u16]) -> Vec<String> {
    use windows_sys::Win32::Foundation::ERROR_MORE_DATA;
    let mut session = 0u32;
    let mut key = [0u16; CCH_RM_SESSION_KEY as usize + 1];
    // SAFETY: out-pointers are valid.
    if unsafe { RmStartSession(&mut session, 0, key.as_mut_ptr()) } != 0 {
        return Vec::new();
    }
    let mut p = path.to_vec();
    p.push(0);
    let files = [p.as_ptr()];
    let mut out = Vec::new();
    if unsafe { RmRegisterResources(session, 1, files.as_ptr(), 0, null(), 0, null()) } == 0 {
        let mut cap = 16u32;
        for _ in 0..4 {
            let mut needed = 0u32;
            let mut count = cap;
            let mut infos: Vec<RM_PROCESS_INFO> = (0..cap).map(|_| unsafe { zeroed() }).collect();
            let mut reasons = 0u32;
            let e = unsafe {
                RmGetList(
                    session,
                    &mut needed,
                    &mut count,
                    infos.as_mut_ptr(),
                    &mut reasons,
                )
            };
            if e == ERROR_MORE_DATA {
                cap = needed.max(cap * 2);
                continue;
            }
            if e == 0 {
                for i in &infos[..count as usize] {
                    let len = i
                        .strAppName
                        .iter()
                        .position(|c| *c == 0)
                        .unwrap_or(i.strAppName.len());
                    let name = String::from_utf16_lossy(&i.strAppName[..len]);
                    out.push(format!("{name} (PID {})", i.Process.dwProcessId));
                }
            }
            break;
        }
    }
    unsafe { RmEndSession(session) };
    out
}

fn process_token(access: u32) -> Option<Handle> {
    let mut h: HANDLE = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut h) } == 0 {
        None
    } else {
        Some(Handle(h))
    }
}

pub fn is_elevated() -> bool {
    let Some(t) = process_token(TOKEN_QUERY) else {
        return false;
    };
    let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut len = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            t.0,
            TokenElevation,
            &mut e as *mut _ as *mut c_void,
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
    };
    ok != 0 && e.TokenIsElevated != 0
}

/// Enable SeBackup, SeRestore and SeTakeOwnership for this process (only
/// possible when elevated). With them, opens with backup intent bypass ACLs.
pub fn enable_privileges() -> bool {
    let Some(t) = process_token(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY) else {
        return false;
    };
    let mut all = true;
    for name in [
        "SeBackupPrivilege",
        "SeRestorePrivilege",
        "SeTakeOwnershipPrivilege",
    ] {
        let w: Vec<u16> = name.encode_utf16().chain([0]).collect();
        let mut luid = LUID {
            LowPart: 0,
            HighPart: 0,
        };
        if unsafe { LookupPrivilegeValueW(null(), w.as_ptr(), &mut luid) } == 0 {
            all = false;
            continue;
        }
        let mut tp: TOKEN_PRIVILEGES = unsafe { zeroed() };
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        let ok = unsafe { AdjustTokenPrivileges(t.0, 0, &tp, 0, null_mut(), null_mut()) };
        // AdjustTokenPrivileges succeeds with ERROR_NOT_ALL_ASSIGNED if missing.
        if ok == 0 || unsafe { GetLastError() } != 0 {
            all = false;
        }
    }
    all
}

/// Make the current user the owner of the object and replace its DACL with
/// a single "full control for me" entry (the object is deleted right after).
/// Uses `SetKernelObjectSecurity`, which — unlike `SetSecurityInfo` — does
/// not propagate inheritance changes to the children of a directory.
pub fn take_ownership(h_write_owner_dac: &Handle) -> std::io::Result<()> {
    use windows_sys::Win32::Security::{
        InitializeSecurityDescriptor, SetKernelObjectSecurity, SetSecurityDescriptorControl,
        SetSecurityDescriptorDacl, SetSecurityDescriptorOwner, SECURITY_DESCRIPTOR,
        SE_DACL_PROTECTED,
    };
    let Some(t) = process_token(TOKEN_QUERY) else {
        return Err(last_error());
    };
    let mut buf = vec![0u64; 64];
    let mut len = 0u32;
    // SAFETY: buf is an aligned out-buffer of the given size.
    if unsafe {
        GetTokenInformation(
            t.0,
            TokenUser,
            buf.as_mut_ptr() as *mut c_void,
            (buf.len() * 8) as u32,
            &mut len,
        )
    } == 0
    {
        return Err(last_error());
    }
    // SAFETY: GetTokenInformation(TokenUser) filled a TOKEN_USER at buf.
    let sid = unsafe { (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid };
    let ea = EXPLICIT_ACCESS_W {
        grfAccessPermissions: GENERIC_ALL,
        grfAccessMode: SET_ACCESS,
        grfInheritance: NO_INHERITANCE,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_USER,
            ptstrName: sid as *mut u16,
        },
    };
    let mut acl: *mut ACL = null_mut();
    let e = unsafe { SetEntriesInAclW(1, &ea, null(), &mut acl) };
    if e != 0 {
        return Err(std::io::Error::from_raw_os_error(e as i32));
    }
    let mut sd: SECURITY_DESCRIPTOR = unsafe { zeroed() };
    let psd = &mut sd as *mut SECURITY_DESCRIPTOR as *mut c_void;
    // SAFETY: psd points to a SECURITY_DESCRIPTOR we own; sid and acl stay
    // alive until after SetKernelObjectSecurity.
    let ok = unsafe {
        InitializeSecurityDescriptor(
            psd,
            windows_sys::Win32::System::SystemServices::SECURITY_DESCRIPTOR_REVISION,
        ) != 0
            && SetSecurityDescriptorOwner(psd, sid, 0) != 0
            && SetSecurityDescriptorDacl(psd, 1, acl, 0) != 0
            && SetSecurityDescriptorControl(psd, SE_DACL_PROTECTED, SE_DACL_PROTECTED) != 0
            && SetKernelObjectSecurity(
                h_write_owner_dac.0,
                OWNER_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION,
                psd,
            ) != 0
    };
    let err = last_error();
    unsafe { LocalFree(acl as *mut c_void) };
    if ok {
        Ok(())
    } else {
        Err(err)
    }
}

pub fn os_string(w: &[u16]) -> OsString {
    OsString::from_wide(w)
}

/// Is the reparse tag a name surrogate (symlink, junction/mount point, …)?
pub fn is_name_surrogate(tag: u32) -> bool {
    tag & 0x2000_0000 != 0
}
