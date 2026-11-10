//! Phase 2 on Windows: execute a confirmed plan with handle-based deletes.

use std::path::Path;

use rayon::prelude::*;
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ATTRIBUTE_READONLY, FILE_READ_ATTRIBUTES, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
    READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};

use super::scan::rescan;
use super::sys::{self, Handle, NtStatus, DIR_LIST};
use crate::model::{Action, Fixes, Kind, Node, Plan, Status};
use crate::options::Ctx;
use crate::overwrite::{self, Target};
use crate::report::{Done, Sink};

struct Exec<'a> {
    ctx: &'a Ctx,
    sink: &'a Sink,
}

fn count(n: &Node) -> u64 {
    1 + n.children.iter().map(count).sum::<u64>()
}

pub fn execute(plan: &Plan, ctx: &Ctx, sink: &Sink) {
    for root in &plan.roots {
        let rel = Path::new(&root.node.name);
        let pdir = match sys::open_dir_path(&root.parent) {
            Ok(h) => h,
            Err(e) => {
                sink.fail(rel, format!("cannot open parent: {e}"));
                continue;
            }
        };
        Exec { ctx, sink }.entry(&pdir, &root.node, rel);
    }
}

impl Exec<'_> {
    /// Open `n` relative to `parent` with `access` and verify it is still
    /// the analysed object. Entries the analysis found accessible only with
    /// elevated rights are opened with backup intent; if that is denied too,
    /// ownership is taken as a last resort — only after verifying identity
    /// (and, for files, that no other hard link exists), and always reported.
    fn open(&self, parent: &Handle, n: &Node, access: u32, rel: &Path) -> Result<Handle, String> {
        use windows_sys::Win32::Foundation::STATUS_ACCESS_DENIED;
        let name = sys::wide(&n.name);
        let dir = match n.kind {
            Kind::Dir => Some(true),
            Kind::File => Some(false),
            _ => None,
        };
        let elevated = n.fixes.contains(Fixes::ELEVATED) || n.fixes.contains(Fixes::TAKE_OWNERSHIP);
        let opaque = n.status == Status::Opaque;
        let h = match sys::open_at(parent, &name, access, dir, elevated) {
            Ok(h) => h,
            Err(NtStatus(s))
                if s == STATUS_ACCESS_DENIED && elevated && self.ctx.opts.take_ownership =>
            {
                let owner = sys::open_at(
                    parent,
                    &name,
                    WRITE_OWNER | WRITE_DAC | READ_CONTROL | FILE_READ_ATTRIBUTES,
                    dir,
                    true,
                )
                .map_err(|e| format!("cannot open to take ownership: {}", e.message()))?;
                if opaque {
                    // No identity from the analysis: at least require a real directory.
                    match sys::attr_tag(&owner) {
                        Ok((a, _)) if a & 0x10 != 0 && a & 0x400 == 0 => {}
                        _ => return Err("changed since analysis, not touched".into()),
                    }
                } else if sys::object_id(&owner).ok() != Some(n.id) {
                    return Err("changed since analysis, not touched".into());
                }
                if n.kind == Kind::File && sys::link_count(&owner).unwrap_or(2) > 1 {
                    return Err("has other hard links; ownership not changed".into());
                }
                sys::take_ownership(&owner).map_err(|e| format!("cannot take ownership: {e}"))?;
                drop(owner);
                self.sink.ownership_changed(rel);
                sys::open_at(parent, &name, access, dir, true).map_err(|e| {
                    format!(
                        "ownership changed, but still not deletable: {}",
                        e.message()
                    )
                })?
            }
            Err(e) => return Err(open_error(e)),
        };
        if !opaque {
            match sys::object_id(&h) {
                Ok(id) if id == n.id => {}
                _ => return Err("changed since analysis, not touched".into()),
            }
        }
        Ok(h)
    }

    fn entry(&self, parent: &Handle, n: &Node, rel: &Path) -> bool {
        if self.ctx.interrupted() {
            self.sink.not_reached(count(n));
            return false;
        }
        if matches!(n.action, Action::Skip(_)) {
            self.sink.skip(rel, "skipped");
            return false;
        }
        if n.kind == Kind::Dir {
            return self.dir(parent, n, rel);
        }
        if n.is_blocked() {
            self.sink.skip(rel, "blocked");
            return false;
        }
        let shred = n.action == Action::Shred && n.kind == Kind::File;
        let access = DELETE
            | FILE_READ_ATTRIBUTES
            | if shred {
                FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES
            } else {
                0
            };
        let res: Result<Done, String> = (|| {
            if shred && n.fixes.contains(Fixes::CLEAR_READONLY) {
                let h = self.open(
                    parent,
                    n,
                    DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
                    rel,
                )?;
                let (attrs, _) = sys::attr_tag(&h).map_err(|e| e.to_string())?;
                sys::set_attributes(&h, attrs & !FILE_ATTRIBUTE_READONLY)
                    .map_err(|e| format!("clear read-only: {e}"))?;
            }
            let h = self.open(parent, n, access, rel)?;
            if shred {
                let written = self.shred(n, &h)?;
                Ok(Done::Shredded(written))
            } else {
                sys::delete_by_handle(&h, true).map_err(|e| e.to_string())?;
                Ok(Done::Deleted)
            }
        })();
        match res {
            Ok(d) => {
                self.sink.ok(rel, d);
                true
            }
            Err(e) => {
                self.sink.fail(rel, e);
                false
            }
        }
    }

    fn dir(&self, parent: &Handle, n: &Node, rel: &Path) -> bool {
        let opaque = n.status == Status::Opaque;
        if !n.scanned && !opaque {
            self.sink.skip(rel, "not descended");
            return false;
        }
        let can_delete = !n.is_blocked();
        let access = DIR_LIST | if can_delete { DELETE } else { 0 };
        let h = match self.open(parent, n, access, rel) {
            Ok(h) => h,
            Err(e) => {
                self.sink.fail(rel, e);
                return false;
            }
        };
        let (all_gone, keep) = if opaque {
            match rescan(
                self.ctx,
                &h,
                n.storage,
                rel,
                rel.components().count() as u32,
            ) {
                Ok(children) => {
                    self.sink.discovered(children.iter().map(count).sum());
                    let keep = children.iter().any(|c| c.keep);
                    (self.children(&h, &children, rel), keep)
                }
                Err(e) => {
                    self.sink
                        .fail(rel, format!("cannot list after taking ownership: {e}"));
                    return false;
                }
            }
        } else {
            (self.children(&h, &n.children, rel), n.keep)
        };
        if !can_delete || keep || !all_gone {
            self.sink.skip(rel, "kept");
            return false;
        }
        // Children are gone (POSIX semantics) or delete-pending (fallback on
        // FAT/network filesystems): retry briefly in the latter case.
        let mut delay = 10;
        loop {
            match sys::delete_by_handle(&h, true) {
                Ok(()) => {
                    drop(h);
                    self.sink.ok(rel, Done::DirRemoved);
                    return true;
                }
                Err(e) if e.raw_os_error() == Some(145) && delay <= 320 => {
                    std::thread::sleep(std::time::Duration::from_millis(delay));
                    delay *= 2;
                }
                Err(e) => {
                    self.sink.fail(rel, e.to_string());
                    return false;
                }
            }
        }
    }

    fn children(&self, h: &Handle, children: &[Node], rel: &Path) -> bool {
        children
            .par_iter()
            .map(|c| self.entry(h, c, &rel.join(&c.name)))
            .reduce(|| true, |a, b| a && b)
    }

    /// Overwrite main and alternate data streams, truncate, rename, delete.
    fn shred(&self, n: &Node, h: &Handle) -> Result<u64, String> {
        let passes = self.ctx.opts.passes;
        // A first Ctrl-C lets the current file finish; a second one exits.
        let stop = || false;
        let mut written = 0;
        let name = sys::wide(&n.name);
        if sys::link_count(h).unwrap_or(2) > 1 {
            return Err("gained hard links since analysis; not overwritten, kept".into());
        }
        let elevated = n.fixes.contains(Fixes::ELEVATED) || n.fixes.contains(Fixes::TAKE_OWNERSHIP);
        for (stream, size) in sys::alternate_streams(h).map_err(|e| format!("{e} (file kept)"))? {
            // Relative to the open file handle: cannot be redirected by a rename.
            let sh = sys::open_at(
                h,
                &stream,
                FILE_WRITE_DATA | FILE_READ_ATTRIBUTES,
                Some(false),
                elevated,
            )
            .map_err(|e| format!("open stream: {} (file kept)", e.message()))?;
            written += overwrite::overwrite(&HTarget(&sh), size, 4096, passes, &stop)
                .map_err(|e| format!("overwrite stream failed (file kept): {e}"))?;
            sys::set_len(&sh, 0).map_err(|e| e.to_string())?;
        }
        let len = sys::file_size(h).map_err(|e| e.to_string())?;
        written += overwrite::overwrite(&HTarget(h), len, 4096, passes, &stop)
            .map_err(|e| format!("overwrite failed (file kept, partially overwritten): {e}"))?;
        sys::set_len(h, 0).map_err(|e| e.to_string())?;
        sys::flush(h).map_err(|e| e.to_string())?;
        for l in overwrite::rename_lengths(name.len()) {
            let new: Vec<u16> = overwrite::random_name(l).encode_utf16().collect();
            if sys::rename_by_handle(h, &new).is_err() {
                break;
            }
        }
        sys::delete_by_handle(h, true).map_err(|e| e.to_string())?;
        Ok(written)
    }
}

fn open_error(e: NtStatus) -> String {
    use windows_sys::Win32::Foundation::{STATUS_ACCESS_DENIED, STATUS_SHARING_VIOLATION};
    match e.0 {
        s if s == STATUS_SHARING_VIOLATION => "in use by another process".into(),
        s if s == STATUS_ACCESS_DENIED => "access denied".into(),
        _ => e.message(),
    }
}

struct HTarget<'a>(&'a Handle);

impl Target for HTarget<'_> {
    fn data_ranges(&self, len: u64) -> std::io::Result<Vec<(u64, u64)>> {
        sys::allocated_ranges(self.0, len)
    }
    fn write_at(&self, buf: &[u8], offset: u64) -> std::io::Result<usize> {
        sys::write_at(self.0, buf, offset)
    }
    fn sync(&self) -> std::io::Result<()> {
        sys::flush(self.0)
    }
}
