//! The plan: an in-memory tree of everything below the given roots, with the
//! predicted outcome for every entry. Phase 1 (analysis) builds it, phase 2
//! (execution) consumes it.

use std::ffi::OsString;
use std::path::PathBuf;

use serde::Serialize;

use crate::storage::StorageInfo;

/// Stable identity of a filesystem object, used to verify in phase 2 that an
/// entry is still the object that was analysed.
///
/// Linux: (`st_dev`, `st_ino`). Windows: (volume serial number, 128-bit file id).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Serialize)]
pub struct ObjectId {
    pub dev: u64,
    pub ino: u128,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    File,
    Dir,
    /// Symlink, junction or other name-surrogate reparse point. Only the link
    /// itself is ever removed; it is never followed.
    Link,
    /// FIFO, socket, device node. The name is removed; the object is never opened.
    Special,
}

/// Why a file is shredded instead of plainly deleted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "by", content = "detail", rename_all = "kebab-case")]
pub enum SecretReason {
    /// Matched a name pattern (default list, config or `--secret`).
    Name(String),
    /// Content sniffing found a marker (e.g. a PEM private key header).
    Content(String),
    /// `--shred-all`.
    ShredAll,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SkipReason {
    Excluded,
    OtherFilesystem,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    Delete,
    Shred,
    Skip(SkipReason),
}

/// A change rmshred makes before deleting (only ever on entries inside the
/// target tree, only after confirmation).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize)]
pub struct Fixes(u8);

impl Fixes {
    /// Unix: `chmod u+w` on a file so it can be overwritten.
    pub const OWNER_WRITE: Fixes = Fixes(1);
    /// Unix: `chmod u+wx` on a directory so its entries can be removed.
    pub const DIR_WRITE: Fixes = Fixes(2);
    /// Unix: `chmod u+rwx` on an unreadable directory so it can be listed.
    pub const DIR_READ: Fixes = Fixes(4);
    /// Windows: clear the read-only attribute (only needed for overwriting).
    pub const CLEAR_READONLY: Fixes = Fixes(8);
    /// Windows: take ownership and replace the DACL (last resort, elevated).
    pub const TAKE_OWNERSHIP: Fixes = Fixes(16);
    /// Windows: open with backup intent (backup/restore privileges, elevated);
    /// bypasses the ACL without changing it.
    pub const ELEVATED: Fixes = Fixes(32);

    pub const fn empty() -> Self {
        Fixes(0)
    }
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
    pub const fn contains(self, other: Fixes) -> bool {
        self.0 & other.0 == other.0
    }
    pub fn insert(&mut self, other: Fixes) {
        self.0 |= other.0;
    }
    pub fn remove(&mut self, other: Fixes) {
        self.0 &= !other.0;
    }

    /// Human-readable list, used in the summary and the plan file.
    pub fn describe(self) -> Vec<&'static str> {
        let mut v = Vec::new();
        if self.contains(Self::OWNER_WRITE) {
            v.push("chmod u+w (to overwrite)");
        }
        if self.contains(Self::DIR_WRITE) {
            v.push("chmod u+wx on directory");
        }
        if self.contains(Self::DIR_READ) {
            v.push("chmod u+rwx on unreadable directory");
        }
        if self.contains(Self::CLEAR_READONLY) {
            v.push("clear read-only attribute");
        }
        if self.contains(Self::ELEVATED) {
            v.push("elevated access (backup/restore privilege)");
        }
        if self.contains(Self::TAKE_OWNERSHIP) {
            v.push("take ownership + replace ACL");
        }
        v
    }
}

/// Why an entry cannot be removed with the current rights. Every variant has
/// a remedy the user can act on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "reason", rename_all = "kebab-case")]
pub enum Blocked {
    /// The containing directory is not writable and not ours to fix.
    ParentNotWritable { owner: String },
    /// Sticky directory (like /tmp): only the owner may remove the entry.
    StickyNotOwner { owner: String },
    /// `chattr +i` / `+a` on the entry.
    Immutable,
    /// `chattr +i` / `+a` on the containing directory.
    ParentImmutable,
    /// Directory cannot be listed and is not ours to fix.
    NotListable { owner: String },
    /// A secret that cannot be opened for writing. It is not plainly deleted
    /// instead: that would silently drop the overwrite.
    SecretNotWritable { owner: String },
    /// Windows: access denied by ACL / ownership.
    AccessDenied { elevation_would_help: bool },
    /// Windows: held open by another process.
    Locked { holders: Vec<String> },
    /// A mount point: its contents are processed, the mount point stays.
    MountPoint,
    /// The filesystem is mounted read-only.
    ReadOnlyFs,
    /// Removing the root itself needs write access to its parent, which is
    /// outside the target and is never changed.
    RootParentNotWritable,
    /// Anything else that went wrong during analysis.
    Error { message: String },
}

impl Blocked {
    /// Would running as root / Administrator remove this entry? True for
    /// owner and permission reasons only; flags, read-only filesystems, mount
    /// points, locks, the parent of a target (never changed) and errors stay
    /// blocked for root too.
    pub fn elevation_would_help(&self) -> bool {
        match self {
            Blocked::ParentNotWritable { .. }
            | Blocked::StickyNotOwner { .. }
            | Blocked::NotListable { .. }
            | Blocked::SecretNotWritable { .. } => true,
            Blocked::AccessDenied {
                elevation_would_help,
            } => *elevation_would_help,
            Blocked::Immutable
            | Blocked::ParentImmutable
            | Blocked::Locked { .. }
            | Blocked::MountPoint
            | Blocked::ReadOnlyFs
            | Blocked::RootParentNotWritable
            | Blocked::Error { .. } => false,
        }
    }

    /// Very short category for one-line breakdowns ("3 need root, 1 immutable").
    pub fn category_label(&self) -> &'static str {
        match self {
            Blocked::ParentNotWritable { .. }
            | Blocked::StickyNotOwner { .. }
            | Blocked::NotListable { .. }
            | Blocked::SecretNotWritable { .. } => "need root",
            Blocked::AccessDenied {
                elevation_would_help: true,
            } => "need Administrator",
            Blocked::AccessDenied { .. } => "access denied",
            Blocked::Immutable | Blocked::ParentImmutable => "immutable",
            Blocked::Locked { .. } => "locked",
            Blocked::MountPoint => "mount point",
            Blocked::ReadOnlyFs => "read-only fs",
            Blocked::RootParentNotWritable => "parent of target not writable",
            Blocked::Error { .. } => "error",
        }
    }

    /// Short key used to group entries in the summary.
    pub fn key(&self) -> String {
        match self {
            Blocked::ParentNotWritable { owner } => {
                format!("parent dir not writable (owner {owner})")
            }
            Blocked::StickyNotOwner { owner } => format!("sticky dir, entry owned by {owner}"),
            Blocked::Immutable => "immutable / append-only".into(),
            Blocked::ParentImmutable => "parent dir immutable / append-only".into(),
            Blocked::NotListable { owner } => format!("dir not readable (owner {owner})"),
            Blocked::SecretNotWritable { owner } => format!("secret not writable (owner {owner})"),
            Blocked::AccessDenied { .. } => "access denied".into(),
            Blocked::Locked { holders } if holders.is_empty() => "locked by another process".into(),
            Blocked::Locked { holders } => format!("locked by {}", holders.join(", ")),
            Blocked::MountPoint => "mount point".into(),
            Blocked::ReadOnlyFs => "read-only filesystem".into(),
            Blocked::RootParentNotWritable => "parent of target not writable".into(),
            Blocked::Error { message } => message.clone(),
        }
    }

    pub fn remedy(&self) -> String {
        match self {
            Blocked::ParentNotWritable { .. } | Blocked::StickyNotOwner { .. } => {
                "run as the owner or as root".into()
            }
            Blocked::Immutable | Blocked::ParentImmutable => {
                "remove the flag with `chattr -i -a` (as root)".into()
            }
            Blocked::NotListable { .. } => "run as the owner or as root".into(),
            Blocked::SecretNotWritable { .. } => {
                "run as the owner or as root, or use --no-secrets".into()
            }
            Blocked::AccessDenied {
                elevation_would_help: true,
            } => "run rmshred elevated (as Administrator)".into(),
            Blocked::AccessDenied {
                elevation_would_help: false,
            } => "check ACLs / Controlled Folder Access / EDR policy".into(),
            Blocked::Locked { holders } if holders.is_empty() => {
                "close the program using it, then re-check".into()
            }
            Blocked::Locked { .. } => "close the listed program(s), then re-check".into(),
            Blocked::MountPoint => "unmount it first if it should go too".into(),
            Blocked::ReadOnlyFs => "remount the filesystem read-write".into(),
            Blocked::RootParentNotWritable => {
                "only the contents are removed; remove the empty directory yourself".into()
            }
            Blocked::Error { .. } => "re-check; see the message".into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum Status {
    Ready,
    Blocked(Blocked),
    /// A directory whose contents are unknown because it cannot be listed,
    /// but which we may make readable (fix `DIR_READ`). Its contents are
    /// scanned after the fix in phase 2 and handled by the same policy.
    Opaque,
}

/// One filesystem entry in the plan.
#[derive(Clone, Debug)]
pub struct Node {
    pub name: OsString,
    pub kind: Kind,
    pub id: ObjectId,
    /// Apparent size (files only).
    pub size: u64,
    /// Allocated bytes on disk (files and directories; 0 if unknown).
    pub disk: u64,
    /// Last modification, seconds since the Unix epoch (0 = unknown).
    pub mtime: i64,
    /// Owner uid if it is not the user running rmshred (Linux only).
    pub foreign: Option<u32>,
    pub nlink: u32,
    pub action: Action,
    pub status: Status,
    pub fixes: Fixes,
    pub secret: Option<SecretReason>,
    /// A secret that is deleted WITHOUT overwriting, and why (other hard
    /// links, data stored outside the file, …). Always reported.
    pub shred_skipped: Option<String>,
    /// Index into [`Plan::storages`].
    pub storage: usize,
    /// For directories: were the children scanned? (false for skipped,
    /// opaque or unlistable directories).
    pub scanned: bool,
    pub children: Vec<Node>,
    /// Computed by [`finalize`]: will this entry still exist afterwards?
    pub keep: bool,
}

impl Node {
    pub fn new(name: OsString, kind: Kind, id: ObjectId) -> Self {
        Node {
            name,
            kind,
            id,
            size: 0,
            disk: 0,
            mtime: 0,
            foreign: None,
            nlink: 1,
            action: Action::Delete,
            status: Status::Ready,
            fixes: Fixes::empty(),
            secret: None,
            shred_skipped: None,
            storage: 0,
            scanned: false,
            children: Vec::new(),
            keep: false,
        }
    }

    pub fn is_blocked(&self) -> bool {
        matches!(self.status, Status::Blocked(_))
    }

    pub fn is_skipped(&self) -> bool {
        matches!(self.action, Action::Skip(_))
    }

    /// Set a blocking reason unless one is already present (the first reason
    /// found is usually the most specific one).
    pub fn block(&mut self, reason: Blocked) {
        if !self.is_blocked() {
            self.status = Status::Blocked(reason);
        }
    }
}

/// A user-supplied path and the tree below it.
#[derive(Clone, Debug)]
pub struct Root {
    /// The path as given on the command line (for display).
    pub given: PathBuf,
    /// The directory containing the root; operations are anchored there.
    pub parent: PathBuf,
    /// Resolved absolute path (parent canonicalized, last component as given).
    pub canonical: PathBuf,
    pub node: Node,
}

#[derive(Clone, Debug, Default)]
pub struct Plan {
    pub roots: Vec<Root>,
    pub storages: Vec<StorageInfo>,
    /// Roots that could not be analysed at all (refused, unreadable, …).
    pub root_errors: Vec<(PathBuf, String)>,
    /// Roots that do not exist (ignored with `--force`, like rm).
    pub missing: Vec<PathBuf>,
    /// Plan-wide warnings (e.g. cloud-synced folders).
    pub warnings: Vec<String>,
}

/// Compute `keep` for every node: an entry stays if it is skipped or
/// blocked, and a directory also stays if any child stays.
pub fn finalize(node: &mut Node) {
    let mut child_kept = false;
    for c in &mut node.children {
        finalize(c);
        child_kept |= c.keep;
    }
    node.keep = child_kept || node.is_blocked() || node.is_skipped();
}

/// Visit every node with its path relative to the root's parent.
pub fn walk<'a>(node: &'a Node, rel: &mut PathBuf, f: &mut impl FnMut(&'a Node, &std::path::Path)) {
    rel.push(&node.name);
    f(node, rel);
    for c in &node.children {
        walk(c, rel, f);
    }
    rel.pop();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(name: &str) -> Node {
        Node::new(name.into(), Kind::File, ObjectId::default())
    }

    #[test]
    fn finalize_propagates_kept_children_to_ancestors() {
        let mut blocked = leaf("b");
        blocked.block(Blocked::Immutable);
        let mut inner = Node::new("inner".into(), Kind::Dir, ObjectId::default());
        inner.children = vec![leaf("a"), blocked];
        let mut root = Node::new("root".into(), Kind::Dir, ObjectId::default());
        root.children = vec![inner, leaf("c")];
        finalize(&mut root);
        assert!(root.keep);
        assert!(root.children[0].keep);
        assert!(!root.children[0].children[0].keep);
        assert!(!root.children[1].keep);
    }

    #[test]
    fn skipped_entries_are_kept() {
        let mut n = leaf("x");
        n.action = Action::Skip(SkipReason::Excluded);
        finalize(&mut n);
        assert!(n.keep);
    }

    #[test]
    fn elevation_helps_only_for_owner_and_permission_reasons() {
        let owner = || "bob".to_string();
        for b in [
            Blocked::ParentNotWritable { owner: owner() },
            Blocked::StickyNotOwner { owner: owner() },
            Blocked::NotListable { owner: owner() },
            Blocked::SecretNotWritable { owner: owner() },
            Blocked::AccessDenied {
                elevation_would_help: true,
            },
        ] {
            assert!(b.elevation_would_help(), "{b:?}");
            assert!(b.category_label().starts_with("need "), "{b:?}");
        }
        for b in [
            Blocked::Immutable,
            Blocked::ParentImmutable,
            Blocked::ReadOnlyFs,
            Blocked::MountPoint,
            Blocked::RootParentNotWritable,
            Blocked::Locked { holders: vec![] },
            Blocked::Error {
                message: "x".into(),
            },
            Blocked::AccessDenied {
                elevation_would_help: false,
            },
        ] {
            assert!(!b.elevation_would_help(), "{b:?}");
            assert!(!b.category_label().starts_with("need "), "{b:?}");
        }
    }

    #[test]
    fn first_block_reason_wins() {
        let mut n = leaf("x");
        n.block(Blocked::Immutable);
        n.block(Blocked::MountPoint);
        assert_eq!(n.status, Status::Blocked(Blocked::Immutable));
    }
}
