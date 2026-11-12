//! Aggregates a plan for the analysis summary and the plan file (`--plan-out`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::model::{
    walk, Action, Kind, Node, ObjectId, Plan, Root, SecretReason, SkipReason, Status,
};
use crate::storage::StorageClass;

/// Sample paths kept per group (the default view shows 3, `-v` all).
const SAMPLES: usize = 10;

/// The predicted outcome of one entry. The integration tests compare this
/// prediction with what actually happened (design §6 "plan accuracy matrix").
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    Delete,
    Shred,
    Blocked,
    /// Unreadable directory that will be made readable; contents unknown.
    Opaque,
    Skip,
    /// A directory that stays because something inside it stays.
    Kept,
}

pub fn category(n: &Node) -> Category {
    match (&n.action, &n.status) {
        (Action::Skip(_), _) => Category::Skip,
        (_, Status::Blocked(_)) => Category::Blocked,
        (_, Status::Opaque) => Category::Opaque,
        _ if n.kind == Kind::Dir && n.keep => Category::Kept,
        (Action::Shred, _) => Category::Shred,
        _ => Category::Delete,
    }
}

#[derive(Default)]
pub struct Group {
    pub count: usize,
    pub remedy: String,
    pub samples: Vec<String>,
}

#[derive(Default)]
pub struct Summary {
    pub entries: usize,
    pub bytes: u64,
    pub delete: usize,
    pub shred: usize,
    pub shred_bytes: u64,
    /// Pattern / marker → count, for "shred: .env ×3, id_ed25519".
    pub shred_reasons: BTreeMap<String, usize>,
    /// Storage index → number of shredded files on it.
    pub shred_storage: BTreeMap<usize, usize>,
    pub fix: usize,
    pub fix_kinds: BTreeMap<&'static str, usize>,
    pub blocked: BTreeMap<String, Group>,
    pub opaque: Group,
    pub skip: BTreeMap<&'static str, usize>,
    pub kept_dirs: usize,
    /// Secrets deleted without overwriting (`Node::shred_skipped`).
    pub unshredded_secrets: Vec<String>,
    pub unshredded_count: usize,

    // What goes (delete, shred, opaque).
    pub files: usize,
    pub dirs: usize,
    /// Symlinks and special files.
    pub others: usize,
    /// Allocated bytes that are freed (hard links counted once, and only if
    /// all their names are removed).
    pub freed: u64,
    /// Apparent size of the removed files.
    pub freed_apparent: u64,
    /// Files with other hard links outside the targets: their space stays.
    pub shared_links: usize,
    pub shared_link_bytes: u64,
    /// Storage indexes of everything that is removed.
    pub delete_storages: BTreeSet<usize>,
    /// Newest modification among removed entries: (mtime, path).
    pub newest: Option<(i64, String)>,
    /// Removed entries modified within [`RECENT_SECS`] before the analysis.
    pub recent: usize,
    pub largest_file: Option<(u64, String)>,

    // What stays (blocked, skipped, kept dirs).
    pub stays: usize,
    pub stays_disk: u64,
    /// Skipped directories: their contents were never scanned.
    pub unscanned_dirs: usize,

    /// Removed entries owned by other users: uid → group.
    pub foreign: BTreeMap<u32, Group>,
    /// Analysis time (seconds since the epoch), for relative ages.
    pub now: i64,
}

/// "Recently modified" threshold.
pub const RECENT_SECS: i64 = 10 * 60;

impl Summary {
    pub fn blocked_count(&self) -> usize {
        self.blocked.values().map(|g| g.count).sum()
    }
    /// Entries that will actually be touched in phase 2.
    pub fn actionable(&self) -> usize {
        self.delete + self.shred + self.opaque.count
    }
}

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn summarize(plan: &Plan) -> Summary {
    summarize_at(plan, now())
}

pub fn summarize_at(plan: &Plan, now: i64) -> Summary {
    let mut s = Summary {
        now,
        ..Summary::default()
    };
    accumulate(&mut s, plan.roots.iter());
    s
}

/// The same numbers for a single target.
pub fn summarize_root(root: &Root, now: i64) -> Summary {
    let mut s = Summary {
        now,
        ..Summary::default()
    };
    accumulate(&mut s, std::iter::once(root));
    s
}

fn accumulate<'a>(s: &mut Summary, roots: impl Iterator<Item = &'a Root>) {
    // Hard-linked files: id → (names seen in the plan, link count, disk).
    let mut links: HashMap<ObjectId, (u32, u32, u64)> = HashMap::new();
    for root in roots {
        let mut rel = PathBuf::new();
        walk(&root.node, &mut rel, &mut |n, p| {
            add(s, n, p);
            if goes(n) && n.kind == Kind::File && n.nlink > 1 {
                let e = links.entry(n.id).or_insert((0, n.nlink, n.disk));
                e.0 += 1;
            }
        });
    }
    for (seen, nlink, disk) in links.into_values() {
        if seen >= nlink {
            s.freed += disk;
        } else {
            s.shared_links += seen as usize;
            s.shared_link_bytes += disk;
        }
    }
}

/// Is the path inside a `.git` directory?
pub fn in_git_dir(p: &Path) -> bool {
    p.components().any(|c| c.as_os_str() == ".git")
}

/// Will this entry be removed?
pub fn goes(n: &Node) -> bool {
    matches!(
        category(n),
        Category::Delete | Category::Shred | Category::Opaque
    )
}

fn sample(g: &mut Group, p: &Path) {
    g.count += 1;
    if g.samples.len() < SAMPLES {
        g.samples.push(p.display().to_string());
    }
}

fn add(s: &mut Summary, n: &Node, p: &Path) {
    s.entries += 1;
    s.bytes += n.size;
    let cat = category(n);
    if goes(n) {
        match n.kind {
            Kind::File => s.files += 1,
            Kind::Dir => s.dirs += 1,
            Kind::Link | Kind::Special => s.others += 1,
        }
        if !(n.kind == Kind::File && n.nlink > 1) {
            s.freed += n.disk;
        }
        s.freed_apparent += n.size;
        s.delete_storages.insert(n.storage);
        // Directory times change whenever an entry is added; `.git`
        // internals change on every git command. Neither says much.
        if n.kind != Kind::Dir && n.mtime > 0 && !in_git_dir(p) {
            if s.newest.as_ref().is_none_or(|(t, _)| n.mtime > *t) {
                s.newest = Some((n.mtime, p.display().to_string()));
            }
            if n.mtime >= s.now - RECENT_SECS {
                s.recent += 1;
            }
        }
        if n.kind == Kind::File && s.largest_file.as_ref().is_none_or(|(b, _)| n.disk > *b) {
            s.largest_file = Some((n.disk, p.display().to_string()));
        }
        if let Some(uid) = n.foreign {
            sample(s.foreign.entry(uid).or_default(), p);
        }
    } else {
        s.stays += 1;
        s.stays_disk += n.disk;
        if n.is_skipped() && n.kind == Kind::Dir {
            s.unscanned_dirs += 1;
        }
    }
    if !n.fixes.is_empty()
        && matches!(
            cat,
            Category::Delete | Category::Shred | Category::Opaque | Category::Kept
        )
    {
        s.fix += 1;
        for k in n.fixes.describe() {
            *s.fix_kinds.entry(k).or_default() += 1;
        }
    }
    match cat {
        Category::Delete => {
            s.delete += 1;
            if let Some(why) = &n.shred_skipped {
                s.unshredded_count += 1;
                if s.unshredded_secrets.len() < SAMPLES {
                    s.unshredded_secrets
                        .push(format!("{} ({why})", p.display()));
                }
            }
        }
        Category::Shred => {
            s.shred += 1;
            s.shred_bytes += n.size;
            let reason = match &n.secret {
                Some(SecretReason::Name(p)) => p.clone(),
                Some(SecretReason::Content(m)) => format!("content: {m}"),
                Some(SecretReason::ShredAll) | None => "--shred-all".into(),
            };
            *s.shred_reasons.entry(reason).or_default() += 1;
            *s.shred_storage.entry(n.storage).or_default() += 1;
        }
        Category::Blocked => {
            if let Status::Blocked(b) = &n.status {
                let g = s.blocked.entry(b.key()).or_default();
                g.remedy = b.remedy();
                sample(g, p);
            }
        }
        Category::Opaque => sample(&mut s.opaque, p),
        Category::Skip => {
            let k = match &n.action {
                Action::Skip(SkipReason::Excluded) => "excluded",
                _ => "other filesystem",
            };
            *s.skip.entry(k).or_default() += 1;
        }
        Category::Kept => s.kept_dirs += 1,
    }
}

#[derive(Serialize)]
struct PlanEntry<'a> {
    path: String,
    kind: Kind,
    category: Category,
    size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    secret: Option<&'a SecretReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    blocked: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remedy: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    fixes: Vec<&'static str>,
    storage: StorageClass,
}

#[derive(Serialize)]
struct PlanFile<'a> {
    version: u32,
    roots: Vec<String>,
    storages: &'a [crate::storage::StorageInfo],
    entries: Vec<PlanEntry<'a>>,
}

/// Write the analysed plan as JSON. Paths are relative to each root's parent.
pub fn write_plan_json(plan: &Plan, out: &mut impl Write) -> std::io::Result<()> {
    let mut entries = Vec::new();
    for root in &plan.roots {
        let mut rel = PathBuf::new();
        walk(&root.node, &mut rel, &mut |n, p| {
            let (blocked, remedy) = match &n.status {
                Status::Blocked(b) => (Some(b.key()), Some(b.remedy())),
                _ => (None, None),
            };
            entries.push(PlanEntry {
                path: p.to_string_lossy().replace('\\', "/"),
                kind: n.kind,
                category: category(n),
                size: n.size,
                secret: n.secret.as_ref(),
                blocked,
                remedy,
                fixes: n.fixes.describe(),
                storage: plan
                    .storages
                    .get(n.storage)
                    .map(|s| s.class)
                    .unwrap_or(StorageClass::BestEffort),
            });
        });
    }
    let file = PlanFile {
        version: 1,
        roots: plan
            .roots
            .iter()
            .map(|r| r.given.display().to_string())
            .collect(),
        storages: &plan.storages,
        entries,
    };
    serde_json::to_writer_pretty(&mut *out, &file).map_err(std::io::Error::other)?;
    writeln!(out)
}
