//! Phase 2 on Linux: execute a confirmed plan.

use std::ffi::{CStr, CString, OsStr};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use rayon::prelude::*;
use rustix::fs::{self, AtFlags, Mode, RenameFlags, SeekFrom};
use rustix::io::Errno;

use super::scan::{rescan, DirFacts};
use super::sys::{self, Owners};
use crate::model::{Action, Fixes, Kind, Node, Plan, Status};
use crate::options::Ctx;
use crate::overwrite::{self, Target};
use crate::report::{Done, Sink};

struct Exec<'a> {
    ctx: &'a Ctx,
    sink: &'a Sink,
    owners: Owners,
    root_mnt: u64,
}

fn count(n: &Node) -> u64 {
    1 + n.children.iter().map(count).sum::<u64>()
}

pub fn execute(plan: &Plan, ctx: &Ctx, sink: &Sink) {
    sys::raise_nofile_limit();
    for root in &plan.roots {
        let rel = Path::new(&root.node.name);
        let pfd = match sys::open_dir_path(&root.parent) {
            Ok(fd) => fd,
            Err(e) => {
                sink.fail(rel, format!("cannot open parent: {}", sys::errno_msg(e)));
                continue;
            }
        };
        let name = sys::cstring(&root.node.name);
        let root_mnt = match sys::statx_at(&pfd, &name) {
            Ok(s) if sys::object_id(&s) == root.node.id => s.stx_mnt_id,
            Ok(_) | Err(_) => {
                sink.fail(rel, "changed since analysis, not touched");
                continue;
            }
        };
        let ex = Exec {
            ctx,
            sink,
            owners: Owners::default(),
            root_mnt,
        };
        ex.entry(&pfd, &root.node, rel);
    }
}

impl Exec<'_> {
    /// Process one entry. Returns true if it no longer exists afterwards.
    fn entry(&self, dfd: &OwnedFd, n: &Node, rel: &Path) -> bool {
        if self.ctx.interrupted() {
            self.sink.not_reached(count(n));
            return false;
        }
        if matches!(n.action, Action::Skip(_)) {
            self.sink.skip(rel, "skipped");
            return false;
        }
        if n.kind == Kind::Dir {
            return self.dir(dfd, n, rel);
        }
        if n.is_blocked() {
            self.sink.skip(rel, "blocked");
            return false;
        }
        let name = sys::cstring(&n.name);
        match sys::statx_at(dfd, &name) {
            Ok(s) if sys::object_id(&s) == n.id => {}
            Ok(_) => {
                self.sink.fail(rel, "changed since analysis, not touched");
                return false;
            }
            Err(Errno::NOENT) => {
                self.sink.fail(rel, "vanished since analysis");
                return false;
            }
            Err(e) => {
                self.sink.fail(rel, sys::errno_msg(e));
                return false;
            }
        }
        let res = match n.action {
            Action::Shred if n.kind == Kind::File => self.shred(dfd, &name, n).map(Done::Shredded),
            _ => fs::unlinkat(dfd, &name, AtFlags::empty())
                .map(|_| Done::Deleted)
                .map_err(sys::errno_msg),
        };
        match res {
            Ok(done) => {
                self.sink.ok(rel, done);
                true
            }
            Err(e) => {
                self.sink.fail(rel, e);
                false
            }
        }
    }

    fn dir(&self, dfd: &OwnedFd, n: &Node, rel: &Path) -> bool {
        let opaque = n.status == Status::Opaque;
        if !n.scanned && !opaque {
            self.sink.skip(rel, "not descended");
            return false;
        }
        let name = sys::cstring(&n.name);
        let stx = match sys::statx_at(dfd, &name) {
            Ok(s) if sys::object_id(&s) == n.id => s,
            Ok(_) | Err(_) => {
                self.sink.fail(rel, "changed since analysis, not touched");
                return false;
            }
        };
        let original_mode = sys::mode_bits(&stx);
        if opaque {
            if let Err(e) = sys::chmod_checked(dfd, &name, n.id, |m| m | 0o700) {
                self.sink.fail(rel, format!("cannot make readable: {e}"));
                return false;
            }
        }
        let cfd = match sys::open_dir(dfd, &name) {
            Ok(fd) => fd,
            Err(e) => {
                self.sink
                    .fail(rel, format!("cannot open: {}", sys::errno_msg(e)));
                return false;
            }
        };
        match sys::statx_fd(&cfd) {
            Ok(s) if sys::object_id(&s) == n.id => {}
            _ => {
                self.sink.fail(rel, "changed since analysis, not touched");
                return false;
            }
        }
        let changed_mode = opaque || n.fixes.contains(Fixes::DIR_WRITE);
        if n.fixes.contains(Fixes::DIR_WRITE) && !opaque {
            let mode = Mode::from_raw_mode(original_mode | 0o300);
            if let Err(e) = fs::fchmod(&cfd, mode) {
                self.sink
                    .fail(rel, format!("cannot make writable: {}", sys::errno_msg(e)));
            }
        }

        let (all_gone, keep) = if opaque {
            let facts = DirFacts {
                uid: stx.stx_uid,
                mode: sys::mode_bits(&stx) | 0o700,
                immutable: false,
                outside: false,
                storage: n.storage,
                mnt: stx.stx_mnt_id,
            };
            let root_mnt = if self.ctx.opts.cross_fs {
                stx.stx_mnt_id
            } else {
                self.root_mnt
            };
            let depth = rel.components().count() as u32;
            match rescan(self.ctx, &self.owners, root_mnt, depth, &cfd, &facts, rel) {
                Ok((children, _)) => {
                    self.sink.discovered(children.iter().map(count).sum());
                    let keep = children.iter().any(|c| c.keep);
                    (self.children(&cfd, &children, rel), keep)
                }
                Err(e) => {
                    self.sink
                        .fail(rel, format!("cannot list after fix: {}", sys::errno_msg(e)));
                    return false;
                }
            }
        } else {
            (self.children(&cfd, &n.children, rel), n.keep)
        };
        drop(cfd);

        if n.is_blocked() || keep || !all_gone {
            if changed_mode {
                // The directory stays: give it its original permissions back.
                let _ = sys::chmod_checked(dfd, &name, n.id, |_| original_mode);
            }
            self.sink.skip(rel, "kept");
            return false;
        }
        match fs::unlinkat(dfd, &name, AtFlags::REMOVEDIR) {
            Ok(()) => {
                self.sink.ok(rel, Done::DirRemoved);
                true
            }
            Err(Errno::NOTEMPTY) => {
                self.sink
                    .fail(rel, "directory not empty (new entries appeared?)");
                false
            }
            Err(e) => {
                self.sink.fail(rel, sys::errno_msg(e));
                false
            }
        }
    }

    fn children(&self, cfd: &OwnedFd, children: &[Node], rel: &Path) -> bool {
        children
            .par_iter()
            .map(|c| self.entry(cfd, c, &rel.join(&c.name)))
            .reduce(|| true, |a, b| a && b)
    }

    /// Overwrite, truncate, rename and unlink a file (design §3.4).
    fn shred(&self, dfd: &OwnedFd, name: &CStr, n: &Node) -> Result<u64, String> {
        if n.fixes.contains(Fixes::OWNER_WRITE) {
            sys::chmod_checked(dfd, name, n.id, |m| m | 0o200)
                .map_err(|e| format!("chmod u+w: {e}"))?;
        }
        let fd = sys::open_file_write(dfd, name)
            .map_err(|e| format!("open for overwrite: {}", sys::errno_msg(e)))?;
        let st = sys::statx_fd(&fd).map_err(sys::errno_msg)?;
        if sys::object_id(&st) != n.id || sys::kind_of(&st) != Kind::File {
            return Err("changed since analysis, not touched".into());
        }
        if st.stx_nlink > 1 {
            return Err("gained hard links since analysis; not overwritten, kept".into());
        }
        let file = FdTarget(&fd);
        let written = overwrite::overwrite(
            &file,
            st.stx_size,
            st.stx_blksize as u64,
            self.ctx.opts.passes,
            // A first Ctrl-C lets the current file finish; a second one exits.
            &|| false,
        )
        .map_err(|e| format!("overwrite failed (file kept, partially overwritten): {e}"))?;
        fs::ftruncate(&fd, 0).map_err(sys::errno_msg)?;
        fs::fsync(&fd).map_err(sys::errno_msg)?;
        remove_user_xattrs(&fd);
        drop(fd);

        let mut current: CString = name.to_owned();
        for len in overwrite::rename_lengths(name.to_bytes().len()) {
            match rename_random(dfd, &current, len) {
                Some(new) => {
                    current = new;
                    let _ = fs::fsync(dfd);
                }
                None => break,
            }
        }
        fs::unlinkat(dfd, &current, AtFlags::empty()).map_err(sys::errno_msg)?;
        let _ = fs::fsync(dfd);
        Ok(written)
    }
}

/// Rename to a fresh random name without replacing anything.
fn rename_random(dfd: &OwnedFd, from: &CStr, len: usize) -> Option<CString> {
    for _ in 0..8 {
        let to = CString::new(overwrite::random_name(len)).ok()?;
        match fs::renameat_with(dfd, from, dfd, &to, RenameFlags::NOREPLACE) {
            Ok(()) => return Some(to),
            Err(Errno::EXIST) => continue,
            Err(Errno::INVAL | Errno::NOSYS) => {
                // Filesystem without RENAME_NOREPLACE: check, then rename.
                if matches!(sys::statx_at(dfd, &to), Err(Errno::NOENT))
                    && fs::renameat(dfd, from, dfd, &to).is_ok()
                {
                    return Some(to);
                }
                return None;
            }
            Err(_) => return None,
        }
    }
    None
}

fn remove_user_xattrs(fd: &OwnedFd) {
    let mut buf = vec![0u8; 64 * 1024];
    let Ok(len) = fs::flistxattr(fd, &mut buf[..]) else {
        return;
    };
    for name in buf[..len]
        .split(|b| *b == 0)
        .filter(|n| n.starts_with(b"user."))
    {
        let _ = fs::fremovexattr(fd, OsStr::from_bytes(name));
    }
}

struct FdTarget<'a>(&'a OwnedFd);

impl Target for FdTarget<'_> {
    fn data_ranges(&self, len: u64) -> std::io::Result<Vec<(u64, u64)>> {
        let mut ranges = Vec::new();
        let mut off = 0u64;
        while off < len {
            let start = match fs::seek(self.0, SeekFrom::Data(off)) {
                Ok(s) => s,
                Err(Errno::NXIO) => break,
                Err(Errno::INVAL | Errno::NOTSUP) => return Ok(vec![(0, len)]),
                Err(e) => return Err(e.into()),
            };
            if start >= len {
                break;
            }
            let end = match fs::seek(self.0, SeekFrom::Hole(start)) {
                Ok(e) => e.min(len),
                Err(_) => len,
            };
            if end <= start {
                ranges.push((start, len));
                break;
            }
            ranges.push((start, end));
            off = end;
        }
        Ok(ranges)
    }

    fn write_at(&self, buf: &[u8], offset: u64) -> std::io::Result<usize> {
        rustix::io::pwrite(self.0.as_fd(), buf, offset).map_err(Into::into)
    }

    fn sync(&self) -> std::io::Result<()> {
        fs::fsync(self.0).map_err(Into::into)
    }
}
