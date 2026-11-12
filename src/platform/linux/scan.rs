//! Phase 1 on Linux: build the plan. Strictly read-only.

use std::ffi::{CStr, OsStr};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rayon::prelude::*;
use rustix::fs::{Access, Statx};
use rustix::io::Errno;
use zeroize::Zeroize;

use super::storage::StorageCache;
use super::sys::{self, Owners};
use crate::model::{
    finalize, Action, Blocked, Fixes, Kind, Node, Plan, Root, SecretReason, SkipReason, Status,
};
use crate::options::{Ctx, ShredAll};
use crate::protect::Protector;
use crate::secrets;

/// Facts about a directory that decide what can happen to its entries.
#[derive(Clone)]
pub(super) struct DirFacts {
    pub uid: u32,
    pub mode: u32,
    pub immutable: bool,
    /// The directory containing a root: outside the target, never changed.
    pub outside: bool,
    pub storage: usize,
    pub mnt: u64,
}

#[derive(Clone, Copy)]
pub(super) struct Scanner<'a> {
    pub ctx: &'a Ctx,
    pub euid: u32,
    pub root_mnt: u64,
    pub owners: &'a Owners,
    /// `None` during execution re-scans (opaque dirs): storage is inherited.
    pub storages: Option<&'a StorageCache>,
    /// Nesting depth below the root (guards the recursion).
    pub depth: u32,
}

/// Deeper trees are reported as blocked instead of risking the stack.
pub(super) const MAX_DEPTH: u32 = 16_384;

impl Scanner<'_> {
    fn is_root(&self) -> bool {
        self.euid == 0
    }

    /// What blocks or needs fixing for every entry of a directory.
    fn dir_policy(&self, dfd: &OwnedFd, d: &DirFacts) -> (Option<Blocked>, Fixes) {
        if d.immutable {
            return (Some(Blocked::ParentImmutable), Fixes::empty());
        }
        match sys::access_r(dfd, c".", Access::WRITE_OK | Access::EXEC_OK) {
            Ok(()) => return (None, Fixes::empty()),
            Err(Errno::ROFS) => return (Some(Blocked::ReadOnlyFs), Fixes::empty()),
            Err(_) if self.is_root() => return (None, Fixes::empty()),
            Err(_) => {}
        }
        if d.outside {
            return (Some(Blocked::RootParentNotWritable), Fixes::empty());
        }
        if d.uid == self.euid && self.ctx.opts.fix {
            return (None, Fixes::DIR_WRITE);
        }
        (
            Some(Blocked::ParentNotWritable {
                owner: self.owners.name(d.uid),
            }),
            Fixes::empty(),
        )
    }

    /// Scan the entries of an open directory. Returns the children and the
    /// fixes the directory itself needs so they can be removed.
    pub fn scan_dir(
        &self,
        dfd: &OwnedFd,
        d: &DirFacts,
        rel: &Path,
    ) -> Result<(Vec<Node>, Fixes), Errno> {
        let names = sys::read_dir_names(dfd)?;
        let (parent_block, dir_fix) = self.dir_policy(dfd, d);
        let children: Vec<Node> = names
            .into_par_iter()
            .filter_map(|name| self.scan_entry(dfd, &name, d, parent_block.as_ref(), rel))
            .collect();
        Ok((children, dir_fix))
    }

    /// Analyse one entry of `dfd`. `None` if it vanished meanwhile.
    pub fn scan_entry(
        &self,
        dfd: &OwnedFd,
        name: &CStr,
        parent: &DirFacts,
        parent_block: Option<&Blocked>,
        parent_rel: &Path,
    ) -> Option<Node> {
        let os_name = OsStr::from_bytes(name.to_bytes());
        let rel = parent_rel.join(os_name);
        let stx = match sys::statx_at(dfd, name) {
            Ok(s) => s,
            Err(Errno::NOENT) => return None,
            Err(e) => {
                let mut n = Node::new(os_name.to_owned(), Kind::File, Default::default());
                n.block(Blocked::Error {
                    message: format!("cannot stat: {}", sys::errno_msg(e)),
                });
                return Some(n);
            }
        };
        let mut n = Node::new(os_name.to_owned(), sys::kind_of(&stx), sys::object_id(&stx));
        n.size = if n.kind == Kind::File {
            stx.stx_size
        } else {
            0
        };
        n.disk = stx.stx_blocks * 512;
        n.mtime = stx.stx_mtime.tv_sec;
        n.foreign = (stx.stx_uid != self.euid).then_some(stx.stx_uid);
        n.nlink = stx.stx_nlink;
        n.storage = parent.storage;
        let rel_str = rel.to_string_lossy().into_owned();
        let name_str = os_name.to_string_lossy();

        if self.ctx.excludes.is_excluded(&rel_str, &name_str) {
            n.action = Action::Skip(SkipReason::Excluded);
            return Some(n);
        }
        if let Some(b) = parent_block {
            n.block(b.clone());
        }
        if !self.is_root()
            && parent.mode & 0o1000 != 0
            && stx.stx_uid != self.euid
            && parent.uid != self.euid
        {
            n.block(Blocked::StickyNotOwner {
                owner: self.owners.name(stx.stx_uid),
            });
        }
        if sys::is_immutable(&stx) {
            n.block(Blocked::Immutable);
        }
        if n.kind != Kind::Dir && sys::is_mount_root(&stx) {
            n.block(Blocked::MountPoint); // bind-mounted file
        }

        match n.kind {
            Kind::File => self.classify_file(dfd, name, &stx, &rel_str, &name_str, &mut n),
            Kind::Dir => self.scan_subdir(dfd, name, &stx, parent, &rel, &mut n),
            Kind::Link | Kind::Special => {}
        }
        Some(n)
    }

    fn classify_file(
        &self,
        dfd: &OwnedFd,
        name: &CStr,
        stx: &Statx,
        rel: &str,
        name_str: &str,
        n: &mut Node,
    ) {
        let opts = &self.ctx.opts;
        if opts.secrets {
            if let Some(p) = self.ctx.secrets.match_name(rel, name_str) {
                n.secret = Some(SecretReason::Name(p.to_string()));
            } else if opts.sniff && secrets::should_sniff(rel, name_str, stx.stx_size) {
                if let Some(m) = sniff_file(dfd, name, stx) {
                    n.secret = Some(SecretReason::Content(m.to_string()));
                }
            }
        }
        if n.secret.is_none() && opts.shred_all != ShredAll::Off {
            n.secret = Some(SecretReason::ShredAll);
        }
        if n.secret.is_none() {
            return;
        }
        // Other hard links share the inode: overwriting would destroy data
        // reachable outside the target. Delete the name only (reported).
        if stx.stx_nlink > 1 {
            n.shred_skipped = Some(format!(
                "{} hard links: the content stays reachable under the other names",
                stx.stx_nlink
            ));
            return;
        }
        n.action = Action::Shred;
        match sys::access_r(dfd, name, Access::WRITE_OK) {
            Ok(()) => return,
            Err(Errno::ROFS) => {
                n.block(Blocked::ReadOnlyFs);
                return;
            }
            Err(_) if self.is_root() => return,
            Err(_) => {}
        }
        if stx.stx_uid == self.euid && opts.fix {
            n.fixes.insert(Fixes::OWNER_WRITE);
        } else {
            n.block(Blocked::SecretNotWritable {
                owner: self.owners.name(stx.stx_uid),
            });
        }
    }

    fn scan_subdir(
        &self,
        dfd: &OwnedFd,
        name: &CStr,
        stx: &Statx,
        parent: &DirFacts,
        rel: &Path,
        n: &mut Node,
    ) {
        if stx.stx_mnt_id != self.root_mnt && !self.ctx.opts.cross_fs {
            n.action = Action::Skip(SkipReason::OtherFilesystem);
            return;
        }
        if sys::is_immutable(stx) {
            return; // entries of an immutable dir cannot be removed: not descended
        }
        if self.depth >= MAX_DEPTH {
            n.block(Blocked::Error {
                message: format!("nested deeper than {MAX_DEPTH} levels"),
            });
            return;
        }
        let own_fixable = stx.stx_uid == self.euid && self.ctx.opts.fix;
        let cfd = match sys::open_dir(dfd, name) {
            Ok(fd) if self.is_root() || sys::access_r(&fd, c".", Access::EXEC_OK).is_ok() => fd,
            Ok(_) | Err(Errno::ACCESS) => {
                if own_fixable {
                    n.status = match &n.status {
                        Status::Blocked(_) => n.status.clone(),
                        _ => Status::Opaque,
                    };
                    n.fixes.insert(Fixes::DIR_READ);
                } else {
                    n.block(Blocked::NotListable {
                        owner: self.owners.name(stx.stx_uid),
                    });
                }
                return;
            }
            Err(e) => {
                n.block(Blocked::Error {
                    message: format!("cannot open dir: {}", sys::errno_msg(e)),
                });
                return;
            }
        };
        match sys::statx_fd(&cfd) {
            Ok(s) if sys::object_id(&s) == n.id => {}
            _ => {
                n.block(Blocked::Error {
                    message: "changed during analysis".into(),
                });
                return;
            }
        }
        let storage = match self.storages {
            Some(cache) if stx.stx_mnt_id != parent.mnt => cache.index(&cfd, stx),
            _ => parent.storage,
        };
        n.storage = storage;
        let facts = DirFacts {
            uid: stx.stx_uid,
            mode: sys::mode_bits(stx),
            immutable: false,
            outside: false,
            storage,
            mnt: stx.stx_mnt_id,
        };
        let scanner = Scanner {
            root_mnt: if self.ctx.opts.cross_fs {
                stx.stx_mnt_id
            } else {
                self.root_mnt
            },
            depth: self.depth + 1,
            ..*self
        };
        match scanner.scan_dir(&cfd, &facts, rel) {
            Ok((children, fix)) => {
                n.children = children;
                n.fixes.insert(fix);
                n.scanned = true;
            }
            Err(e) => n.block(Blocked::Error {
                message: format!("cannot list: {}", sys::errno_msg(e)),
            }),
        }
    }
}

/// Read the first bytes of a small file and look for secret markers.
fn sniff_file(dfd: &OwnedFd, name: &CStr, stx: &Statx) -> Option<&'static str> {
    let fd = sys::open_file_read(dfd, name, true)
        .or_else(|_| sys::open_file_read(dfd, name, false))
        .ok()?;
    let s = sys::statx_fd(&fd).ok()?;
    if s.stx_ino != stx.stx_ino || sys::kind_of(&s) != Kind::File {
        return None;
    }
    let mut buf = vec![0u8; secrets::SNIFF_LEN];
    let n = rustix::io::read(fd.as_fd(), &mut buf[..]).ok()?;
    let found = secrets::sniff(&buf[..n]);
    buf.zeroize();
    found
}

/// Is `p` a path rm also refuses (`.`, `..`, `x/.`, `x/..`)?
fn is_dot_path(p: &Path) -> bool {
    let b = p.as_os_str().as_bytes();
    let mut b = b;
    while b.len() > 1 && b.ends_with(b"/") {
        b = &b[..b.len() - 1];
    }
    b == b"." || b == b".." || b.ends_with(b"/.") || b.ends_with(b"/..")
}

/// Build the plan for the given root paths.
pub fn analyze(paths: &[PathBuf], ctx: &Ctx, protector: &Protector) -> Plan {
    sys::raise_nofile_limit();
    let owners = Owners::default();
    let storages = StorageCache::default();
    let euid = sys::euid();
    let mut plan = Plan::default();
    let mut seen: Vec<PathBuf> = Vec::new();

    for path in paths {
        let fail = |plan: &mut Plan, msg: String| plan.root_errors.push((path.clone(), msg));
        if path.as_os_str().is_empty() || is_dot_path(path) {
            fail(&mut plan, "refusing to remove '.' or '..'".into());
            continue;
        }
        let Some(name) = path.file_name() else {
            fail(&mut plan, "refusing to delete a filesystem root".into());
            continue;
        };
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };
        let pfd = match sys::open_dir_path(&parent) {
            Ok(fd) => fd,
            Err(e) => {
                fail(&mut plan, sys::errno_msg(e));
                continue;
            }
        };
        let cname = sys::cstring(name);
        let stx = match sys::statx_at(&pfd, &cname) {
            Ok(s) => s,
            Err(Errno::NOENT) => {
                plan.missing.push(path.clone());
                continue;
            }
            Err(e) => {
                fail(&mut plan, sys::errno_msg(e));
                continue;
            }
        };
        let canonical = match std::fs::canonicalize(&parent) {
            Ok(p) => p.join(name),
            Err(e) => {
                fail(&mut plan, e.to_string());
                continue;
            }
        };
        if let Err(msg) = protector.check(&canonical) {
            fail(&mut plan, msg);
            continue;
        }
        // Overlapping roots: keep only the outermost.
        if seen.iter().any(|s| canonical.starts_with(s)) {
            continue;
        }
        let mut i = 0;
        while i < seen.len() {
            if seen[i].starts_with(&canonical) {
                seen.remove(i);
                plan.roots.remove(i);
            } else {
                i += 1;
            }
        }

        let Ok(pstx) = sys::statx_fd(&pfd) else {
            fail(&mut plan, "cannot stat parent directory".into());
            continue;
        };
        let parent_storage = storages.index(&pfd, &pstx);
        let parent_facts = DirFacts {
            uid: pstx.stx_uid,
            mode: sys::mode_bits(&pstx),
            immutable: sys::is_immutable(&pstx),
            outside: true,
            storage: parent_storage,
            mnt: pstx.stx_mnt_id,
        };
        let scanner = Scanner {
            ctx,
            euid,
            root_mnt: stx.stx_mnt_id,
            owners: &owners,
            storages: Some(&storages),
            depth: 0,
        };
        let (parent_block, _) = scanner.dir_policy(&pfd, &parent_facts);
        let rel = PathBuf::new();
        let Some(mut node) =
            scanner.scan_entry(&pfd, &cname, &parent_facts, parent_block.as_ref(), &rel)
        else {
            plan.missing.push(path.clone());
            continue;
        };
        if node.kind == Kind::Dir && sys::is_mount_root(&stx) {
            node.block(Blocked::MountPoint);
        }
        finalize(&mut node);
        seen.push(canonical.clone());
        plan.roots.push(Root {
            given: path.clone(),
            parent,
            canonical,
            node,
        });
    }
    plan.storages = storages.into_vec();
    plan
}

/// Used by execution to scan an opaque directory after making it readable.
pub(super) fn rescan(
    ctx: &Ctx,
    owners: &Owners,
    root_mnt: u64,
    depth: u32,
    dfd: &OwnedFd,
    facts: &DirFacts,
    rel: &Path,
) -> Result<(Vec<Node>, Fixes), Errno> {
    let s = Scanner {
        ctx,
        euid: sys::euid(),
        root_mnt,
        owners,
        storages: None,
        depth,
    };
    let (mut children, fixes) = s.scan_dir(dfd, facts, rel)?;
    for c in &mut children {
        finalize(c);
    }
    Ok((children, fixes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dot_paths_are_refused() {
        for p in [".", "..", "a/.", "a/..", "./", "../", "x/.//", "..//"] {
            assert!(is_dot_path(Path::new(p)), "{p}");
        }
        for p in ["a", ".a", "a/.b", "..a"] {
            assert!(!is_dot_path(Path::new(p)), "{p}");
        }
    }
}
