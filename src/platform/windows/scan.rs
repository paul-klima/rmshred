//! Phase 1 on Windows: build the plan. Every entry is probe-opened with the
//! access the deletion needs (DELETE, plus write access for secrets); the
//! result of that open — granted, ACL-denied, shared-locked — is the
//! prediction. Nothing is modified.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use rayon::prelude::*;
use windows_sys::Win32::Foundation::{
    STATUS_ACCESS_DENIED, STATUS_DELETE_PENDING, STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_OBJECT_PATH_NOT_FOUND, STATUS_SHARING_VIOLATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_OFFLINE,
    FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
};
use zeroize::Zeroize;

use super::storage::StorageCache;
use super::sys::{self, Handle, NtStatus, DIR_LIST};
use crate::model::{
    finalize, Action, Blocked, Fixes, Kind, Node, Plan, Root, SecretReason, SkipReason, Status,
};
use crate::options::{Ctx, ShredAll};
use crate::protect::Protector;
use crate::secrets;

#[derive(Clone, Copy)]
pub(super) struct Scanner<'a> {
    pub ctx: &'a Ctx,
    /// Backup/restore privileges are enabled (elevated + take-ownership).
    pub privileged: bool,
    pub storages: Option<&'a StorageCache>,
    pub volume: u64,
    pub root_path: &'a Path,
    /// Nesting depth below the root (guards the recursion).
    pub depth: u32,
    /// The process is elevated (even if privileges are not used).
    pub elevated: bool,
    /// Set when a cloud placeholder was seen (plan-wide warning).
    pub cloud: &'a AtomicBool,
}

const MAX_DEPTH: u32 = 16_384;

/// What a probe-open told us.
pub(super) enum Probe {
    Granted(Handle),
    /// Granted only with backup/restore privileges.
    Privileged(Handle),
    Denied,
    Locked,
    Gone,
    Other(NtStatus),
}

pub(super) fn probe(
    parent: &Handle,
    name: &[u16],
    access: u32,
    dir: Option<bool>,
    privileged: bool,
) -> Probe {
    match sys::open_at(parent, name, access, dir, false) {
        Ok(h) => Probe::Granted(h),
        Err(NtStatus(s)) if s == STATUS_ACCESS_DENIED => {
            if privileged {
                if let Ok(h) = sys::open_at(parent, name, access, dir, true) {
                    return Probe::Privileged(h);
                }
            }
            Probe::Denied
        }
        Err(NtStatus(s)) if s == STATUS_SHARING_VIOLATION => Probe::Locked,
        Err(NtStatus(s))
            if s == STATUS_OBJECT_NAME_NOT_FOUND
                || s == STATUS_OBJECT_PATH_NOT_FOUND
                || s == STATUS_DELETE_PENDING =>
        {
            Probe::Gone
        }
        Err(e) => Probe::Other(e),
    }
}

/// Cloud Files placeholders (OneDrive, Nextcloud, …): IO_REPARSE_TAG_CLOUD_*.
fn is_cloud_tag(tag: u32) -> bool {
    tag & 0xFFFF_0FFF == 0x9000_001A
}

/// Executable images that a running process may have mapped.
fn is_image(name: &str) -> bool {
    matches!(
        name.rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .as_deref(),
        Some("exe" | "dll" | "sys" | "pyd" | "node" | "ocx" | "cpl" | "scr" | "com")
    )
}

pub(super) fn kind_of(attrs: u32, tag: u32) -> Kind {
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 && sys::is_name_surrogate(tag) {
        Kind::Link
    } else if attrs & FILE_ATTRIBUTE_DIRECTORY != 0 {
        Kind::Dir
    } else {
        Kind::File
    }
}

fn locked_holders(parent: &Handle, name: &[u16]) -> Vec<String> {
    let Some(mut p) = sys::final_path(parent) else {
        return Vec::new();
    };
    p.push(b'\\' as u16);
    p.extend_from_slice(name);
    sys::lock_holders(&p)
}

impl Scanner<'_> {
    pub fn scan_dir(&self, dir: &Handle, storage: usize, rel: &Path) -> std::io::Result<Vec<Node>> {
        let entries = sys::read_dir(dir)?;
        Ok(entries
            .into_par_iter()
            .filter_map(|e| self.scan_entry(dir, &e.name, e.attrs, e.tag, e.meta, storage, rel))
            .collect())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn scan_entry(
        &self,
        parent: &Handle,
        name: &[u16],
        attrs: u32,
        tag: u32,
        meta: sys::EntryMeta,
        storage: usize,
        parent_rel: &Path,
    ) -> Option<Node> {
        let size = meta.size;
        let os_name = sys::os_string(name);
        let rel = parent_rel.join(&os_name);
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let name_str = os_name.to_string_lossy().into_owned();
        let kind = kind_of(attrs, tag);
        let mut n = Node::new(os_name, kind, Default::default());
        n.size = if kind == Kind::File { size } else { 0 };
        n.disk = meta.alloc;
        n.mtime = meta.mtime;
        n.storage = storage;
        let reparse = attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0;
        if reparse && is_cloud_tag(tag) {
            self.cloud.store(true, Ordering::Relaxed);
        }
        if self.ctx.excludes.is_excluded(&rel_str, &name_str) {
            n.action = Action::Skip(SkipReason::Excluded);
            return Some(n);
        }

        // Classify secrets before probing: they need write access too.
        let readonly = attrs & FILE_ATTRIBUTE_READONLY != 0;
        let placeholder =
            attrs & (FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) != 0 || reparse;
        if kind == Kind::File {
            self.classify_file(parent, name, &rel_str, &name_str, size, placeholder, &mut n);
            if n.action == Action::Shred && reparse {
                // WOF/dedup/cloud files keep their data outside the main
                // stream: writing would hydrate them or miss the real data.
                n.action = Action::Delete;
                n.shred_skipped =
                    Some("data stored via a reparse point (cloud/dedup/compressed)".into());
            }
        }
        let shred = n.action == Action::Shred;
        if shred && readonly {
            n.fixes.insert(Fixes::CLEAR_READONLY);
        }
        if shred && attrs & FILE_ATTRIBUTE_COMPRESSED != 0 {
            if let Some(c) = self.storages {
                n.storage = c.index(parent, self.volume, self.root_path, true);
            }
        }

        let base = DELETE | FILE_READ_ATTRIBUTES | if kind == Kind::Dir { DIR_LIST } else { 0 };
        let access = if shred {
            base | if readonly {
                FILE_WRITE_ATTRIBUTES
            } else {
                FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES
            }
        } else {
            base
        };
        let dir_opt = match kind {
            Kind::Dir => Some(true),
            Kind::File => Some(false),
            _ => None,
        };
        let mut result = probe(parent, name, access, dir_opt, self.privileged);
        if shred && matches!(result, Probe::Denied) {
            // Deletable but not writable (EFS without the key, ACL): the
            // overwrite would be dropped silently — block instead.
            if let Probe::Granted(_) | Probe::Privileged(_) =
                probe(parent, name, base, dir_opt, self.privileged)
            {
                n.block(Blocked::SecretNotWritable {
                    owner: "another account".into(),
                });
                return Some(n);
            }
        }
        let handle = match std::mem::replace(&mut result, Probe::Gone) {
            Probe::Granted(h) => Some(h),
            Probe::Privileged(h) => {
                n.fixes.insert(Fixes::ELEVATED);
                Some(h)
            }
            Probe::Gone => return None,
            Probe::Locked => {
                n.block(Blocked::Locked {
                    holders: locked_holders(parent, name),
                });
                None
            }
            Probe::Denied => {
                n.block(Blocked::AccessDenied {
                    elevation_would_help: !self.elevated,
                });
                None
            }
            Probe::Other(e) => {
                n.block(Blocked::Error {
                    message: e.message(),
                });
                None
            }
        };
        if let Some(h) = &handle {
            match sys::object_id(h) {
                Ok(id) => n.id = id,
                Err(e) => n.block(Blocked::Error {
                    message: format!("cannot identify: {e}"),
                }),
            }
            // Other hard links share the data: delete the name only.
            if n.action == Action::Shred {
                n.nlink = sys::link_count(h).unwrap_or(1);
                if n.nlink > 1 {
                    n.action = Action::Delete;
                    n.fixes.remove(Fixes::CLEAR_READONLY);
                    n.shred_skipped = Some(format!(
                        "{} hard links: the content stays reachable under the other names",
                        n.nlink
                    ));
                }
            }
            // Running programs and loaded DLLs open their image with
            // SHARE_DELETE, so the probe succeeds but the delete would fail.
            if kind == Kind::File && is_image(&name_str) {
                let holders = locked_holders(parent, name);
                if !holders.is_empty() {
                    n.block(Blocked::Locked { holders });
                }
            }
        }
        if kind != Kind::Dir {
            return Some(n);
        }
        // A directory we cannot delete may still have deletable contents:
        // open it for listing only.
        let list = match handle {
            Some(h) => Some(h),
            None => match probe(parent, name, DIR_LIST, Some(true), self.privileged) {
                Probe::Granted(h) => Some(h),
                Probe::Privileged(h) => {
                    n.fixes.insert(Fixes::ELEVATED);
                    Some(h)
                }
                _ => None,
            },
        };
        let Some(h) = list else {
            if self.privileged && matches!(n.status, Status::Blocked(Blocked::AccessDenied { .. }))
            {
                // Elevated: ownership can be taken in phase 2, contents unknown until then.
                n.status = Status::Opaque;
                n.fixes.insert(Fixes::TAKE_OWNERSHIP);
            }
            return Some(n);
        };
        if n.id == Default::default() {
            if let Ok(id) = sys::object_id(&h) {
                n.id = id;
            }
        }
        if self.depth >= MAX_DEPTH {
            n.block(Blocked::Error {
                message: format!("nested deeper than {MAX_DEPTH} levels"),
            });
            return Some(n);
        }
        let child = Scanner {
            depth: self.depth + 1,
            ..*self
        };
        match child.scan_dir(&h, n.storage, &rel) {
            Ok(children) => {
                n.children = children;
                n.scanned = true;
            }
            Err(e) => n.block(Blocked::Error {
                message: format!("cannot list: {e}"),
            }),
        }
        Some(n)
    }

    #[allow(clippy::too_many_arguments)]
    fn classify_file(
        &self,
        parent: &Handle,
        name: &[u16],
        rel: &str,
        name_str: &str,
        size: u64,
        placeholder: bool,
        n: &mut Node,
    ) {
        let opts = &self.ctx.opts;
        if opts.secrets {
            if let Some(p) = self.ctx.secrets.match_name(rel, name_str) {
                n.secret = Some(SecretReason::Name(p.to_string()));
            } else if opts.sniff && !placeholder && secrets::should_sniff(rel, name_str, size) {
                if let Some(m) = sniff(parent, name) {
                    n.secret = Some(SecretReason::Content(m.to_string()));
                }
            }
        }
        if n.secret.is_none() && opts.shred_all != ShredAll::Off {
            n.secret = Some(SecretReason::ShredAll);
        }
        if n.secret.is_some() {
            n.action = Action::Shred;
        }
    }
}

fn sniff(parent: &Handle, name: &[u16]) -> Option<&'static str> {
    use windows_sys::Win32::Storage::FileSystem::ReadFile;
    let h = sys::open_at(parent, name, FILE_READ_DATA, Some(false), false).ok()?;
    let mut buf = vec![0u8; secrets::SNIFF_LEN];
    let mut read = 0u32;
    // SAFETY: buf is valid for SNIFF_LEN bytes.
    let ok = unsafe {
        ReadFile(
            h.0,
            buf.as_mut_ptr(),
            buf.len() as u32,
            &mut read,
            std::ptr::null_mut(),
        )
    };
    let found = if ok != 0 {
        secrets::sniff(&buf[..read as usize])
    } else {
        None
    };
    buf.zeroize();
    found
}

fn is_dot_path(p: &Path) -> bool {
    let s = p.to_string_lossy();
    let s = s.trim_end_matches(['/', '\\']);
    s == "."
        || s == ".."
        || s.ends_with("\\.")
        || s.ends_with("/.")
        || s.ends_with("\\..")
        || s.ends_with("/..")
}

pub fn analyze(paths: &[PathBuf], ctx: &Ctx, protector: &Protector) -> Plan {
    let elevated = sys::is_elevated();
    let privileged = ctx.opts.take_ownership && elevated && sys::enable_privileges();
    let storages = StorageCache::default();
    let cloud = AtomicBool::new(false);
    let mut plan = Plan::default();
    // Lower-cased resolved paths of accepted roots (NTFS is case-insensitive).
    let mut seen: Vec<PathBuf> = Vec::new();

    for path in paths {
        let fail = |plan: &mut Plan, msg: String| plan.root_errors.push((path.clone(), msg));
        if let Some(msg) = super::detect_quote_mangling(path) {
            fail(&mut plan, msg);
            continue;
        }
        if path.as_os_str().is_empty() || is_dot_path(path) {
            fail(&mut plan, "refusing to remove '.' or '..'".into());
            continue;
        }
        let Some(raw_name) = path.file_name() else {
            fail(
                &mut plan,
                "refusing to delete a drive or volume root".into(),
            );
            continue;
        };
        // Win32 strips trailing dots and spaces; NT would open them literally.
        let name_str = raw_name.to_string_lossy();
        let trimmed = name_str.trim_end_matches(['.', ' ']);
        if trimmed.is_empty() {
            fail(&mut plan, "invalid name".into());
            continue;
        }
        // Stream syntax (`dir::$INDEX_ALLOCATION`, `file:ads`) would bypass
        // the protected-path check and name something else than shown.
        if trimmed.contains(':') {
            fail(
                &mut plan,
                "refusing a name with ':' (alternate stream syntax)".into(),
            );
            continue;
        }
        let name = std::ffi::OsString::from(trimmed);
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };
        let canon_parent = match std::fs::canonicalize(&parent) {
            Ok(p) => p,
            Err(e) => {
                fail(&mut plan, e.to_string());
                continue;
            }
        };
        let canonical = canon_parent.join(&name);
        if let Err(msg) = protector.check(&canonical) {
            fail(&mut plan, msg);
            continue;
        }
        let pdir = match sys::open_dir_path(&canon_parent) {
            Ok(h) => h,
            Err(e) => {
                fail(&mut plan, e.to_string());
                continue;
            }
        };
        let wname = sys::wide(&name);
        // Open the root itself (never following it) for its attributes and
        // its real path: 8.3 short names (PROGRA~1) resolve to long names here.
        let (attrs, tag, size, resolved) =
            match sys::open_at(&pdir, &wname, FILE_READ_ATTRIBUTES, None, false) {
                Ok(h) => {
                    let (a, t) = sys::attr_tag(&h).unwrap_or((0, 0));
                    let size = sys::file_size(&h).unwrap_or(0);
                    let size = sys::EntryMeta {
                        size,
                        alloc: size,
                        mtime: 0,
                    };
                    let resolved = sys::final_path(&h).map(|w| PathBuf::from(sys::os_string(&w)));
                    (a, t, size, resolved)
                }
                Err(NtStatus(s))
                    if s == STATUS_OBJECT_NAME_NOT_FOUND || s == STATUS_OBJECT_PATH_NOT_FOUND =>
                {
                    plan.missing.push(path.clone());
                    continue;
                }
                Err(NtStatus(s)) if s == STATUS_ACCESS_DENIED => {
                    match std::fs::symlink_metadata(&canonical) {
                        Ok(m) => {
                            use std::os::windows::fs::MetadataExt;
                            (
                                m.file_attributes(),
                                0,
                                sys::EntryMeta {
                                    size: m.len(),
                                    alloc: m.len(),
                                    mtime: 0,
                                },
                                sys::long_path(&canonical),
                            )
                        }
                        Err(e) => {
                            fail(&mut plan, e.to_string());
                            continue;
                        }
                    }
                }
                Err(e) => {
                    fail(&mut plan, e.message());
                    continue;
                }
            };
        let Some(resolved) = resolved else {
            fail(
                &mut plan,
                "cannot determine the real path of the target; refusing".into(),
            );
            continue;
        };
        if let Err(msg) = protector.check(&resolved) {
            fail(&mut plan, msg);
            continue;
        }
        let key = PathBuf::from(resolved.to_string_lossy().to_lowercase());
        if seen.iter().any(|s| key.starts_with(s)) {
            continue;
        }
        let mut i = 0;
        while i < seen.len() {
            if seen[i].starts_with(&key) {
                seen.remove(i);
                plan.roots.remove(i);
            } else {
                i += 1;
            }
        }
        let volume = sys::object_id(&pdir).map(|i| i.dev).unwrap_or(0);
        let storage = storages.index(&pdir, volume, &canon_parent, false);
        let scanner = Scanner {
            ctx,
            privileged,
            storages: Some(&storages),
            volume,
            root_path: &canon_parent,
            depth: 0,
            elevated,
            cloud: &cloud,
        };
        let Some(mut node) =
            scanner.scan_entry(&pdir, &wname, attrs, tag, size, storage, Path::new(""))
        else {
            plan.missing.push(path.clone());
            continue;
        };
        finalize(&mut node);
        seen.push(key);
        plan.roots.push(Root {
            given: path.clone(),
            parent: canon_parent,
            canonical: resolved,
            node,
        });
    }
    plan.storages = storages.into_vec();
    if cloud.load(Ordering::Relaxed) {
        plan.warnings.push(
            "cloud-synced files found (OneDrive/Nextcloud/…): deleting them here also deletes them in the cloud \
             after the next sync"
                .into(),
        );
    }
    plan
}

/// Execution re-scan of an opaque directory after taking ownership.
pub(super) fn rescan(
    ctx: &Ctx,
    dir: &Handle,
    storage: usize,
    rel: &Path,
    depth: u32,
) -> std::io::Result<Vec<Node>> {
    let cloud = AtomicBool::new(false);
    let elevated = sys::is_elevated();
    let s = Scanner {
        ctx,
        privileged: ctx.opts.take_ownership && elevated,
        storages: None,
        volume: 0,
        root_path: Path::new(""),
        depth,
        elevated,
        cloud: &cloud,
    };
    let mut children = s.scan_dir(dir, storage, rel)?;
    for c in &mut children {
        finalize(c);
    }
    Ok(children)
}
