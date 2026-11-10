//! Aggregates a plan for the analysis summary and the plan file (`--plan-out`).

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::model::{walk, Action, Kind, Node, Plan, SecretReason, SkipReason, Status};
use crate::storage::StorageClass;
use crate::ui::{human_bytes, Style};

const SAMPLES: usize = 3;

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
}

impl Summary {
    pub fn blocked_count(&self) -> usize {
        self.blocked.values().map(|g| g.count).sum()
    }
    /// Entries that will actually be touched in phase 2.
    pub fn actionable(&self) -> usize {
        self.delete + self.shred + self.opaque.count
    }
}

pub fn summarize(plan: &Plan) -> Summary {
    let mut s = Summary::default();
    for root in &plan.roots {
        let mut rel = PathBuf::new();
        walk(&root.node, &mut rel, &mut |n, p| add(&mut s, n, p));
    }
    s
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

/// Render the analysis summary (design §2.2).
pub fn render(
    plan: &Plan,
    s: &Summary,
    style: &Style,
    out: &mut impl Write,
) -> std::io::Result<()> {
    let roots: Vec<String> = plan
        .roots
        .iter()
        .map(|r| r.given.display().to_string())
        .collect();
    writeln!(
        out,
        "{} {} — {} entries, {}",
        style.bold("Analyzed"),
        roots.join(", "),
        s.entries,
        human_bytes(s.bytes)
    )?;
    for (path, err) in &plan.root_errors {
        writeln!(out, "  {} {}: {err}", style.red("✗"), path.display())?;
    }
    writeln!(out)?;
    let line =
        |out: &mut dyn Write, label: String, n: usize, rest: String| -> std::io::Result<()> {
            writeln!(out, "  {label:<16} {n:>8}   {rest}")
        };
    line(out, style.green("delete"), s.delete, String::new())?;
    if s.shred > 0 {
        let reasons: Vec<String> = s
            .shred_reasons
            .iter()
            .take(6)
            .map(|(r, c)| {
                if *c > 1 {
                    format!("{r} ×{c}")
                } else {
                    r.clone()
                }
            })
            .collect();
        let more = if s.shred_reasons.len() > 6 {
            ", …"
        } else {
            ""
        };
        line(
            out,
            style.yellow("shred"),
            s.shred,
            format!(
                "{}{more} ({})",
                reasons.join(", "),
                human_bytes(s.shred_bytes)
            ),
        )?;
    }
    if s.fix > 0 {
        let kinds: Vec<String> = s
            .fix_kinds
            .iter()
            .map(|(k, c)| format!("{k} ×{c}"))
            .collect();
        line(out, style.cyan("fix → delete"), s.fix, kinds.join(", "))?;
    }
    if s.opaque.count > 0 {
        line(
            out,
            style.cyan("opaque"),
            s.opaque.count,
            format!(
                "unreadable dirs, made readable first; contents unknown: {}",
                s.opaque.samples.join(", ")
            ),
        )?;
    }
    if !s.blocked.is_empty() {
        line(out, style.red("blocked"), s.blocked_count(), String::new())?;
        let n = s.blocked.len();
        for (i, (key, g)) in s.blocked.iter().enumerate() {
            let branch = if i + 1 == n { "└─" } else { "├─" };
            writeln!(
                out,
                "    {branch} {key}: {}  {}",
                g.count,
                style.dim(&g.samples.join(", "))
            )?;
            writeln!(
                out,
                "    {}    → {}",
                if i + 1 == n { " " } else { "│" },
                g.remedy
            )?;
        }
    }
    if !s.skip.is_empty() {
        let v: Vec<String> = s.skip.iter().map(|(k, c)| format!("{k} ×{c}")).collect();
        line(out, style.dim("skip"), s.skip.values().sum(), v.join(", "))?;
    }
    if s.kept_dirs > 0 {
        line(
            out,
            style.dim("kept dirs"),
            s.kept_dirs,
            "contain skipped or blocked entries".into(),
        )?;
    }
    for w in &plan.warnings {
        writeln!(out, "  {} {w}", style.yellow("⚠"))?;
    }
    // Storage warnings for secrets (decision 9).
    let mut warned = false;
    for (idx, count) in &s.shred_storage {
        let info = &plan.storages[*idx];
        if info.class != StorageClass::Effective {
            if !warned {
                writeln!(out)?;
                warned = true;
            }
            writeln!(
                out,
                "  {} overwriting {count} file(s) on {} is {}: {}",
                style.yellow("⚠"),
                info.description,
                info.class.label(),
                info.note.as_deref().unwrap_or("")
            )?;
        }
    }
    if s.unshredded_count > 0 {
        writeln!(
            out,
            "  {} {} secret(s) deleted WITHOUT overwriting: {}",
            style.yellow("⚠"),
            s.unshredded_count,
            s.unshredded_secrets.join(", ")
        )?;
    }
    Ok(())
}

/// Verbose listing: one line per entry with its predicted category.
pub fn render_entries(plan: &Plan, style: &Style, out: &mut impl Write) -> std::io::Result<()> {
    for root in &plan.roots {
        let mut rel = PathBuf::new();
        let mut res = Ok(());
        walk(&root.node, &mut rel, &mut |n, p| {
            if res.is_err() {
                return;
            }
            let c = category(n);
            let tag = match c {
                Category::Delete => style.green("[delete]"),
                Category::Shred => style.yellow("[shred]"),
                Category::Blocked => style.red("[blocked]"),
                Category::Opaque => style.cyan("[opaque]"),
                Category::Skip => style.dim("[skip]"),
                Category::Kept => style.dim("[kept]"),
            };
            let extra = match &n.status {
                Status::Blocked(b) => format!("  ({})", b.key()),
                _ => String::new(),
            };
            res = writeln!(out, "  {tag:<12} {}{extra}", p.display());
        });
        res?;
    }
    Ok(())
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
