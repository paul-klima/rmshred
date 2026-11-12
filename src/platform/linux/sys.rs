//! Thin wrappers around the Linux syscalls rmshred needs. All operations are
//! relative to an open directory fd and never follow symlinks.

use std::collections::HashMap;
use std::ffi::{CStr, CString, OsStr};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::sync::Mutex;

use rustix::fs::{
    self, Access, AtFlags, FileType, Mode, OFlags, RawDir, Statx, StatxAttributes, StatxFlags,
};
use rustix::io::Errno;

use crate::model::{Kind, ObjectId};

pub fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Raise the soft open-file limit to the hard limit (trees with more directories
/// than the soft limit would fail with EMFILE).
pub fn raise_nofile_limit() {
    use rustix::process::{getrlimit, setrlimit, Resource};
    let mut l = getrlimit(Resource::Nofile);
    if l.current < l.maximum {
        l.current = l.maximum;
        let _ = setrlimit(Resource::Nofile, l);
    }
}

pub const STATX_MASK: StatxFlags = StatxFlags::TYPE
    .union(StatxFlags::MODE)
    .union(StatxFlags::NLINK)
    .union(StatxFlags::UID)
    .union(StatxFlags::INO)
    .union(StatxFlags::SIZE)
    .union(StatxFlags::BLOCKS)
    .union(StatxFlags::MTIME)
    .union(StatxFlags::MNT_ID);

pub fn statx_at<Fd: AsFd>(dfd: Fd, name: &CStr) -> Result<Statx, Errno> {
    fs::statx(dfd, name, AtFlags::SYMLINK_NOFOLLOW, STATX_MASK)
}

pub fn statx_fd<Fd: AsFd>(fd: Fd) -> Result<Statx, Errno> {
    fs::statx(fd, c"", AtFlags::EMPTY_PATH, STATX_MASK)
}

pub fn object_id(s: &Statx) -> ObjectId {
    let dev = ((s.stx_dev_major as u64) << 32) | s.stx_dev_minor as u64;
    ObjectId {
        dev,
        ino: s.stx_ino as u128,
    }
}

pub fn kind_of(s: &Statx) -> Kind {
    match FileType::from_raw_mode(s.stx_mode as rustix::fs::RawMode) {
        FileType::RegularFile => Kind::File,
        FileType::Directory => Kind::Dir,
        FileType::Symlink => Kind::Link,
        _ => Kind::Special,
    }
}

pub fn is_immutable(s: &Statx) -> bool {
    s.stx_attributes
        .intersects(StatxAttributes::IMMUTABLE | StatxAttributes::APPEND)
}

pub fn is_mount_root(s: &Statx) -> bool {
    s.stx_attributes_mask.contains(StatxAttributes::MOUNT_ROOT)
        && s.stx_attributes.contains(StatxAttributes::MOUNT_ROOT)
}

pub fn mode_bits(s: &Statx) -> u32 {
    s.stx_mode as u32 & 0o7777
}

pub fn open_dir<Fd: AsFd>(dfd: Fd, name: &CStr) -> Result<OwnedFd, Errno> {
    fs::openat(
        dfd,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// Open a directory given by a user path (symlinks in the path are followed;
/// this is only used for the parent of a root argument).
pub fn open_dir_path(path: &std::path::Path) -> Result<OwnedFd, Errno> {
    fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// `noatime`: don't update the access time (only allowed for the owner).
pub fn open_file_read<Fd: AsFd>(dfd: Fd, name: &CStr, noatime: bool) -> Result<OwnedFd, Errno> {
    let mut flags =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    if noatime {
        flags |= OFlags::NOATIME;
    }
    fs::openat(dfd, name, flags, Mode::empty())
}

pub fn open_file_write<Fd: AsFd>(dfd: Fd, name: &CStr) -> Result<OwnedFd, Errno> {
    fs::openat(
        dfd,
        name,
        OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// Effective-ID access check on `name` relative to `dfd` ("." = the dir itself).
pub fn access_r<Fd: AsFd>(dfd: Fd, name: &CStr, a: Access) -> Result<(), Errno> {
    fs::accessat(dfd, name, a, AtFlags::EACCESS)
}

/// chmod an entry without following symlinks and only if it is still the
/// expected object: open it with `O_PATH|O_NOFOLLOW`, verify its identity,
/// then chmod through `/proc/self/fd`. Returns the previous mode bits.
pub fn chmod_checked<Fd: AsFd>(
    dfd: Fd,
    name: &CStr,
    expected: ObjectId,
    new_mode: impl FnOnce(u32) -> u32,
) -> Result<u32, String> {
    use std::os::fd::AsRawFd;
    let fd = fs::openat(
        dfd,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(errno_msg)?;
    let st = statx_fd(&fd).map_err(errno_msg)?;
    if object_id(&st) != expected || kind_of(&st) == Kind::Link {
        return Err("changed since analysis, not touched".into());
    }
    let old = mode_bits(&st);
    let proc_path = format!("/proc/self/fd/{}", fd.as_raw_fd());
    fs::chmodat(
        fs::CWD,
        proc_path.as_str(),
        Mode::from_raw_mode(new_mode(old)),
        AtFlags::empty(),
    )
    .map_err(|e| format!("chmod: {}", errno_msg(e)))?;
    Ok(old)
}

/// Directory entries (without `.` and `..`). Uses a large getdents buffer.
pub fn read_dir_names<Fd: AsFd>(fd: Fd) -> Result<Vec<CString>, Errno> {
    let mut buf: Vec<MaybeUninit<u8>> = Vec::with_capacity(256 * 1024);
    buf.resize(256 * 1024, MaybeUninit::uninit());
    let mut dir = RawDir::new(fd, &mut buf);
    let mut names = Vec::new();
    while let Some(entry) = dir.next() {
        let entry = entry?;
        let n = entry.file_name();
        if n == c"." || n == c".." {
            continue;
        }
        names.push(n.to_owned());
    }
    Ok(names)
}

pub fn cstring(name: &OsStr) -> CString {
    // Names from getdents/paths never contain NUL.
    CString::new(name.as_bytes()).unwrap_or_else(|_| CString::from(c"?"))
}

/// uid → user name, cached.
#[derive(Default)]
pub struct Owners(Mutex<HashMap<u32, String>>);

impl Owners {
    pub fn name(&self, uid: u32) -> String {
        if uid == euid() {
            return "you".into();
        }
        if let Ok(m) = self.0.lock() {
            if let Some(n) = m.get(&uid) {
                return n.clone();
            }
        }
        let n = lookup_user(uid).unwrap_or_else(|| uid.to_string());
        if let Ok(mut m) = self.0.lock() {
            m.insert(uid, n.clone());
        }
        n
    }
}

#[allow(unsafe_code)]
fn lookup_user(uid: u32) -> Option<String> {
    let mut pwd = MaybeUninit::<libc::passwd>::uninit();
    let mut buf = vec![0 as libc::c_char; 4096];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: all pointers are valid for the duration of the call; buf is
    // large enough for typical entries (ERANGE → None).
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            pwd.as_mut_ptr(),
            buf.as_mut_ptr(),
            buf.len(),
            &mut result,
        )
    };
    if rc != 0 || result.is_null() {
        return None;
    }
    // SAFETY: getpwuid_r succeeded, so pw_name points into buf.
    let name = unsafe { CStr::from_ptr((*result).pw_name) };
    Some(name.to_string_lossy().into_owned())
}

pub fn errno_msg(e: Errno) -> String {
    std::io::Error::from(e).to_string()
}
