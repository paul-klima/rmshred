//! The analysis preview shown before the confirmation (design §2.2).
//!
//! It answers: is this the folder I meant? how much space comes free? what
//! stays? and is there anything I would regret (unpushed work, files still
//! being written, other users' files)?
//!
//! - default: one block per target (path, fate, size, newest change,
//!   contents by size), the categories, then warnings next to the prompt;
//! - `-v`: the same, enriched (size tree, largest/newest files, file types);
//! - `-vv`: every entry, sorted by path, followed by the default view.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::io::{self, Write};
use std::path::PathBuf;

use crate::model::{Blocked, Kind, Node, Plan, Root, Status};
use crate::storage::StorageClass;
use crate::summary::{category, goes, Category, Summary, RECENT_SECS};
use crate::ui::{human_bytes, pad_right, visible_width, Style};
use crate::vcs::Repos;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Level {
    Default,
    Enriched,
    List,
}

impl Level {
    pub fn from_count(v: u8) -> Self {
        match v {
            0 => Level::Default,
            1 => Level::Enriched,
            _ => Level::List,
        }
    }
}

/// Output width the layout aims for.
const WIDTH: usize = 80;
/// Targets with at most this many entries are listed entry by entry.
const SMALL: usize = 12;
/// Target blocks shown before "… N more targets".
const MAX_ROOTS: usize = 8;

pub struct View<'a> {
    pub plan: &'a Plan,
    pub summary: &'a Summary,
    pub repos: &'a Repos,
    pub level: Level,
    pub style: &'a Style,
}

pub fn render(v: &View, out: &mut impl Write) -> io::Result<()> {
    let (plan, s, st) = (v.plan, v.summary, v.style);
    if v.level == Level::List {
        render_list(plan, s, st, out)?;
        writeln!(out)?;
    }
    let max_roots = if v.level >= Level::Enriched {
        usize::MAX
    } else {
        MAX_ROOTS
    };
    for (i, root) in plan.roots.iter().take(max_roots).enumerate() {
        if i > 0 {
            writeln!(out)?;
        }
        render_root(v, root, out)?;
    }
    if plan.roots.len() > max_roots {
        let rest = &plan.roots[max_roots..];
        let bytes: u64 = rest.iter().map(|r| subtree(&r.node).disk).sum();
        writeln!(
            out,
            "{} … {} more targets ({} on disk; -v lists them)",
            st.bold("Delete"),
            rest.len(),
            human_bytes(bytes)
        )?;
    }
    for (path, err) in &plan.root_errors {
        writeln!(out, "{} {}: {err}", st.red("✗"), path.display())?;
    }
    if plan.roots.len() > 1 {
        writeln!(
            out,
            "{}  {}",
            st.bold("Total"),
            counts_line(st, s.files, s.dirs, s.others, s.freed, s.freed_apparent)
        )?;
    }
    writeln!(out)?;
    render_categories(v, out)?;
    if v.level >= Level::Enriched {
        render_enriched(plan, s, st, out)?;
    }
    render_warnings(v, out)
}

// ---------------------------------------------------------------- targets

/// Aggregate of a subtree: what goes and what stays.
#[derive(Default, Clone, Copy)]
struct Agg {
    disk: u64,
    entries: usize,
    stays: usize,
}

fn subtree(n: &Node) -> Agg {
    let mut a = Agg {
        disk: if goes(n) { n.disk } else { 0 },
        entries: 1,
        stays: usize::from(!goes(n)),
    };
    for c in &n.children {
        let x = subtree(c);
        a.disk += x.disk;
        a.entries += x.entries;
        a.stays += x.stays;
    }
    a
}

fn render_root(v: &View, root: &Root, out: &mut impl Write) -> io::Result<()> {
    let st = v.style;
    let n = &root.node;
    let path = root.canonical.display().to_string();
    let rs = crate::summary::summarize_root(root, v.summary.now);
    let fate = match (&n.status, n.keep) {
        (Status::Blocked(b), _) => st.yellow(&format!("→ stays ({})", b.key())),
        (_, true) => st.yellow(&format!(
            "→ stays: {} entr{} remain inside",
            thousands(rs.stays),
            if rs.stays == 1 { "y" } else { "ies" }
        )),
        _ => st.green("→ gone afterwards"),
    };
    match n.kind {
        Kind::Link => {
            let target = std::fs::read_link(&root.canonical)
                .map(|t| t.display().to_string())
                .unwrap_or_else(|_| "?".into());
            writeln!(out, "{}", st.bold(&format!("Delete {path} → {target}")))?;
            writeln!(
                out,
                "  only the link is removed; {target} and its contents stay"
            )?;
            return Ok(());
        }
        Kind::File | Kind::Special => {
            writeln!(out, "{}  {fate}", st.bold(&format!("Delete {path}")))?;
            let mut parts = vec![st.bold(&size_text(n.disk, n.size))];
            if n.mtime > 0 {
                parts.push(format!("modified {}", age(v.summary.now, n.mtime)));
            }
            writeln!(out, "  {}", parts.join(" · "))?;
            return Ok(());
        }
        Kind::Dir => {}
    }
    writeln!(out, "{}  {fate}", st.bold(&format!("Delete {path}/")))?;
    writeln!(
        out,
        "  {}",
        counts_line(
            st,
            rs.files,
            rs.dirs,
            rs.others,
            rs.freed,
            rs.freed_apparent
        )
    )?;
    if let Some((t, p)) = &rs.newest {
        writeln!(
            out,
            "  newest change: {}  {}",
            age_cell(st, v.summary.now, *t, 0),
            path_cell(st, strip_root(p))
        )?;
    }
    if !n.scanned {
        writeln!(out, "  contents: not listable yet (made readable first)")?;
        return Ok(());
    }
    let total = subtree(n);
    if total.entries <= SMALL {
        render_small(v, root, out)
    } else if v.level >= Level::Enriched {
        render_tree(v, n, total.disk, out)
    } else {
        render_contents(st, n, total.disk, out)
    }
}

/// "1,234 files · 56 dirs · 412.0 MiB on disk (389.0 MiB apparent)"
fn counts_line(
    st: &Style,
    files: usize,
    dirs: usize,
    others: usize,
    disk: u64,
    apparent: u64,
) -> String {
    let mut parts = vec![plural(files, "file", "files"), plural(dirs, "dir", "dirs")];
    if others > 0 {
        parts.push(plural(others, "link/special", "links/special"));
    }
    parts.push(st.bold(&size_text(disk, apparent)));
    parts.join(" · ")
}

/// On-disk size, with the apparent size when it differs noticeably
/// (sparse/compressed files, or many tiny files).
fn size_text(disk: u64, apparent: u64) -> String {
    let differs = disk.abs_diff(apparent) > disk.max(apparent) / 5 && apparent > 64 * 1024;
    if differs {
        format!(
            "{} on disk ({} apparent)",
            human_bytes(disk),
            human_bytes(apparent)
        )
    } else {
        format!("{} on disk", human_bytes(disk))
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{} {}", thousands(n), if n == 1 { one } else { many })
}

/// The top-level children of a directory target, largest first.
fn render_contents(st: &Style, n: &Node, total: u64, out: &mut impl Write) -> io::Result<()> {
    let mut kids: Vec<(&Node, Agg)> = n.children.iter().map(|c| (c, subtree(c))).collect();
    kids.sort_by_key(|(c, a)| (Reverse(a.disk), Reverse(a.entries), c.name.clone()));
    const SHOW: usize = 6;
    let mut items: Vec<String> = kids
        .iter()
        .take(SHOW)
        .map(|(c, a)| {
            let mark = if a.stays > 0 {
                format!(" {}", st.red("✗"))
            } else {
                String::new()
            };
            format!(
                "{} {}{mark}",
                name_cell(st, c),
                size_cell(st, a.disk, total, 0)
            )
        })
        .collect();
    if kids.len() > SHOW {
        let rest = &kids[SHOW..];
        items.push(st.dim(&format!(
            "… {} more ({})",
            rest.len(),
            human_bytes(rest.iter().map(|(_, a)| a.disk).sum())
        )));
    }
    wrap(out, "  contents: ", &items)?;
    if kids.iter().any(|(_, a)| a.stays > 0) {
        writeln!(out, "  {}", st.dim("✗ = contains entries that stay"))?;
    }
    Ok(())
}

/// Write `items` joined by " · ", wrapped at [`WIDTH`] under `prefix`.
fn wrap(out: &mut impl Write, prefix: &str, items: &[String]) -> io::Result<()> {
    let indent = " ".repeat(visible_width(prefix));
    let mut line = prefix.to_string();
    for (i, it) in items.iter().enumerate() {
        let sep = if i == 0 { "" } else { " · " };
        if i > 0 && visible_width(&line) + 3 + visible_width(it) > WIDTH {
            writeln!(out, "{line}")?;
            line = format!("{indent}{it}");
        } else {
            line.push_str(sep);
            line.push_str(it);
        }
    }
    writeln!(out, "{line}")
}

/// A small target: every entry, with size, age and what happens to it.
fn render_small(v: &View, root: &Root, out: &mut impl Write) -> io::Result<()> {
    let mut rows = Vec::new();
    let mut rel = PathBuf::new();
    for c in &root.node.children {
        crate::model::walk(c, &mut rel, &mut |n, p| {
            rows.push((p.to_path_buf(), n));
        });
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    let names: Vec<String> = rows
        .iter()
        .map(|(p, n)| {
            let mut s = p.display().to_string();
            if n.kind == Kind::Dir {
                s.push('/');
            }
            s
        })
        .collect();
    let w = names
        .iter()
        .map(|s| s.chars().count())
        .max()
        .unwrap_or(0)
        .min(48);
    let st = v.style;
    let total = subtree(&root.node).disk;
    for (name, (_, n)) in names.iter().zip(rows) {
        let name = if n.kind == Kind::Dir {
            st.blue(name)
        } else {
            path_cell(st, name)
        };
        writeln!(
            out,
            "    {} {}  {} {}",
            pad_right(&name, w),
            if n.kind == Kind::Dir {
                " ".repeat(10)
            } else {
                size_cell(st, n.disk, total, 10)
            },
            age_cell(st, v.summary.now, n.mtime, 14),
            tag(st, n, false)
        )?;
    }
    Ok(())
}

/// `-v`: size tree. Shows children worth ≥ 2 % of the target (at least the
/// largest), descends only into directories worth ≥ 10 %, depth ≤ 4.
fn render_tree(v: &View, n: &Node, total: u64, out: &mut impl Write) -> io::Result<()> {
    struct Limits {
        show: u64,
        expand: u64,
    }
    const DEPTH: usize = 4;
    const PER_DIR: usize = 6;
    const MAX_LINES: usize = 50;
    let lim = Limits {
        show: total / 50,
        expand: (total / 10).max(1),
    };
    let mut lines = 0usize;
    #[allow(clippy::too_many_arguments)]
    fn rec(
        st: &Style,
        n: &Node,
        prefix: &str,
        depth: usize,
        lim: &Limits,
        total: u64,
        lines: &mut usize,
        out: &mut dyn Write,
    ) -> io::Result<()> {
        let mut kids: Vec<(&Node, Agg)> = n.children.iter().map(|c| (c, subtree(c))).collect();
        kids.sort_by_key(|(c, a)| (Reverse(a.disk), Reverse(a.entries), c.name.clone()));
        let shown = kids
            .iter()
            .enumerate()
            .take_while(|(i, (_, a))| *i < PER_DIR && (*i == 0 || a.disk >= lim.show))
            .count();
        // "… 1 more" is no shorter than the entry itself.
        let shown = if kids.len() == shown + 1 {
            kids.len()
        } else {
            shown
        };
        let rest = &kids[shown..];
        let count = shown + usize::from(!rest.is_empty());
        for (i, (c, a)) in kids[..shown].iter().enumerate() {
            if *lines >= MAX_LINES {
                return Ok(());
            }
            let last = i + 1 == count;
            let mark = if a.stays > 0 {
                format!("  {}", st.red("✗"))
            } else {
                String::new()
            };
            writeln!(
                out,
                "  {} {}  {}{}{mark}",
                size_cell(st, a.disk, total, 10),
                st.dim(&format!("{:>9}", thousands(a.entries))),
                st.dim(&format!("{prefix}{}", if last { "└─ " } else { "├─ " })),
                name_cell(st, c)
            )?;
            *lines += 1;
            if c.kind == Kind::Dir && depth + 1 < DEPTH && a.disk >= lim.expand {
                let next = format!("{prefix}{}", if last { "   " } else { "│  " });
                rec(st, c, &next, depth + 1, lim, total, lines, out)?;
            }
        }
        if !rest.is_empty() && *lines < MAX_LINES {
            let disk: u64 = rest.iter().map(|(_, a)| a.disk).sum();
            let entries: usize = rest.iter().map(|(_, a)| a.entries).sum();
            writeln!(
                out,
                "  {} {}",
                size_cell(st, disk, total, 10),
                st.dim(&format!(
                    "{:>9}  {prefix}└─ … {} more",
                    thousands(entries),
                    rest.len()
                ))
            )?;
            *lines += 1;
        }
        Ok(())
    }
    let st = v.style;
    writeln!(
        out,
        "  {}",
        st.dim(&format!("{:>10} {:>9}", "on disk", "entries"))
    )?;
    rec(st, n, "", 0, &lim, total, &mut lines, out)?;
    if lines >= MAX_LINES {
        writeln!(
            out,
            "  {}",
            st.dim("… (tree truncated; -vv lists every entry)")
        )?;
    }
    Ok(())
}

// ----------------------------------------------------------- colour cells
//
// Colour carries meaning only: big items stand out, structure is dimmed,
// folders are blue, fresh changes yellow. Cells are padded before painting
// so escape codes never shift columns.

/// A size, right-aligned to `width`, emphasised by its share of `total`:
/// ≥ 25 % bold, < 1 % dim.
fn size_cell(st: &Style, bytes: u64, total: u64, width: usize) -> String {
    let text = format!("{:>width$}", human_bytes(bytes));
    if total == 0 {
        text
    } else if bytes >= total / 4 {
        st.bold(&text)
    } else if bytes < total / 100 {
        st.dim(&text)
    } else {
        text
    }
}

/// An entry name: folders blue, links cyan.
fn name_cell(st: &Style, n: &Node) -> String {
    let name = display_name(n);
    match n.kind {
        Kind::Dir => st.blue(&name),
        Kind::Link => st.cyan(&name),
        _ => name,
    }
}

/// A path with its directory part dimmed, so the name reads first.
fn path_cell(st: &Style, p: &str) -> String {
    let trimmed = p.trim_end_matches(['/', '\\']);
    match trimmed.rfind(['/', '\\']) {
        Some(i) => format!("{}{}", st.dim(&p[..=i]), &p[i + 1..]),
        None => p.to_string(),
    }
}

/// A relative age, right-aligned to `width`: < 10 min yellow, older than a
/// day dim.
fn age_cell(st: &Style, now: i64, t: i64, width: usize) -> String {
    if t <= 0 {
        return " ".repeat(width);
    }
    let text = format!("{:>width$}", age(now, t));
    if t >= now - RECENT_SECS {
        st.yellow(&text)
    } else if t < now - 86_400 {
        st.dim(&text)
    } else {
        text
    }
}

fn display_name(n: &Node) -> String {
    let mut s = n.name.to_string_lossy().into_owned();
    match n.kind {
        Kind::Dir => s.push('/'),
        Kind::Link => s.push('@'),
        _ => {}
    }
    s
}

/// Paths in the summary start with the target's name; inside a target block
/// that is redundant.
fn strip_root(p: &str) -> &str {
    match p.split_once(['/', '\\']) {
        Some((_, rest)) if !rest.is_empty() => rest,
        _ => p,
    }
}

// ------------------------------------------------------------- categories

fn row(out: &mut impl Write, label: String, n: usize, rest: &str) -> io::Result<()> {
    writeln!(out, "  {label} {:>9}   {rest}", thousands(n))
}

/// Pad first, then colour: escape codes must not count as width.
fn label(paint: impl Fn(&str) -> String, s: &str) -> String {
    paint(&format!("{s:<8}"))
}

fn render_categories(v: &View, out: &mut impl Write) -> io::Result<()> {
    let (s, st) = (v.summary, v.style);
    let samples = if v.level >= Level::Enriched { 10 } else { 3 };
    let mut any = false;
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
        row(
            out,
            label(|x| st.yellow(x), "shred"),
            s.shred,
            &format!(
                "{}{more} ({}, overwritten before deleting)",
                reasons.join(", "),
                human_bytes(s.shred_bytes)
            ),
        )?;
        any = true;
    }
    if s.opaque.count > 0 {
        row(
            out,
            label(|x| st.cyan(x), "opaque"),
            s.opaque.count,
            &format!(
                "unreadable dirs, made readable first; contents unknown: {}",
                s.opaque
                    .samples
                    .iter()
                    .take(samples)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )?;
        any = true;
    }
    if !s.blocked.is_empty() {
        row(out, label(|x| st.red(x), "blocked"), s.blocked_count(), "")?;
        let n = s.blocked.len();
        for (i, (key, g)) in s.blocked.iter().enumerate() {
            let last = i + 1 == n;
            let shown: Vec<&str> = g.samples.iter().take(samples).map(String::as_str).collect();
            let more = if g.count > shown.len() { ", …" } else { "" };
            writeln!(
                out,
                "    {} {key}: {}  {}",
                if last { "└─" } else { "├─" },
                thousands(g.count),
                st.dim(&format!("{}{more}", shown.join(", ")))
            )?;
            writeln!(
                out,
                "    {}    → {}",
                if last { " " } else { "│" },
                g.remedy
            )?;
        }
        any = true;
    }
    if !s.skip.is_empty() {
        let v: Vec<String> = s.skip.iter().map(|(k, c)| format!("{k} ×{c}")).collect();
        let unscanned = if s.unscanned_dirs > 0 {
            " (not scanned, size unknown)"
        } else {
            ""
        };
        row(
            out,
            label(|x| st.dim(x), "skip"),
            s.skip.values().sum(),
            &format!("{}{unscanned}", v.join(", ")),
        )?;
        any = true;
    }
    if s.stays > 0 {
        row(
            out,
            label(|x| st.yellow(x), "stays"),
            s.stays,
            &format!(
                "{} on disk: blocked, skipped and the folders containing them",
                human_bytes(s.stays_disk)
            ),
        )?;
        any = true;
    }
    if s.fix > 0 {
        let kinds: Vec<String> = s
            .fix_kinds
            .iter()
            .map(|(k, c)| format!("{k} ×{}", thousands(*c)))
            .collect();
        writeln!(
            out,
            "  {}",
            st.dim(&format!(
                "permissions fixed first on {} entr{}: {}",
                thousands(s.fix),
                if s.fix == 1 { "y" } else { "ies" },
                kinds.join(", ")
            ))
        )?;
        any = true;
    }
    if any {
        writeln!(out)?;
    }
    Ok(())
}

// --------------------------------------------------------------- enriched

/// Keeps the `k` largest items.
struct TopK<T: Ord> {
    k: usize,
    heap: BinaryHeap<Reverse<T>>,
}

impl<T: Ord> TopK<T> {
    fn new(k: usize) -> Self {
        TopK {
            k,
            heap: BinaryHeap::new(),
        }
    }
    fn push(&mut self, t: T) {
        if self.heap.len() < self.k {
            self.heap.push(Reverse(t));
        } else if self.heap.peek().is_some_and(|m| t > m.0) {
            self.heap.pop();
            self.heap.push(Reverse(t));
        }
    }
    fn into_sorted(self) -> Vec<T> {
        let mut v: Vec<T> = self.heap.into_iter().map(|r| r.0).collect();
        v.sort_by(|a, b| b.cmp(a));
        v
    }
}

fn render_enriched(plan: &Plan, s: &Summary, st: &Style, out: &mut impl Write) -> io::Result<()> {
    let mut largest = TopK::new(8);
    let mut newest = TopK::new(5);
    let mut types: HashMap<String, (usize, u64)> = HashMap::new();
    for root in &plan.roots {
        let mut rel = PathBuf::new();
        crate::model::walk(&root.node, &mut rel, &mut |n, p| {
            if !goes(n) || n.kind != Kind::File || crate::summary::in_git_dir(p) {
                return;
            }
            largest.push((n.disk, p.display().to_string()));
            if n.mtime > 0 {
                newest.push((n.mtime, p.display().to_string()));
            }
            let e = types.entry(extension(&n.name)).or_default();
            e.0 += 1;
            e.1 += n.disk;
        });
    }
    let largest = largest.into_sorted();
    if !largest.is_empty() {
        writeln!(out, "  {}", st.bold("largest files"))?;
        for (b, p) in &largest {
            writeln!(
                out,
                "    {}  {}",
                size_cell(st, *b, s.freed, 10),
                path_cell(st, p)
            )?;
        }
    }
    let newest = newest.into_sorted();
    if !newest.is_empty() {
        writeln!(out, "  {}", st.bold("newest files"))?;
        for (t, p) in &newest {
            writeln!(
                out,
                "    {}  {}",
                age_cell(st, s.now, *t, 14),
                path_cell(st, p)
            )?;
        }
    }
    let mut types: Vec<(String, (usize, u64))> = types.into_iter().collect();
    types.sort_by_key(|(e, (c, b))| (Reverse(*b), Reverse(*c), e.clone()));
    if !types.is_empty() {
        let shown: Vec<String> = types
            .iter()
            .take(8)
            .map(|(e, (c, b))| {
                format!(
                    "{} {}",
                    st.cyan(e),
                    st.dim(&format!("{} ({})", thousands(*c), human_bytes(*b)))
                )
            })
            .collect();
        writeln!(out, "  {}", st.bold("file types"))?;
        wrap(out, "    ", &shown)?;
    }
    if !s.foreign.is_empty() {
        writeln!(out, "  {}", st.bold("owned by other users"))?;
        for (uid, g) in &s.foreign {
            writeln!(
                out,
                "    {:<12} {:>8}  {}",
                crate::platform::user_name(*uid),
                thousands(g.count),
                st.dim(&g.samples.join(", "))
            )?;
        }
    }
    writeln!(out)
}

fn extension(name: &std::ffi::OsStr) -> String {
    let n = name.to_string_lossy();
    match n.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() && ext.len() <= 10 => {
            format!(".{}", ext.to_ascii_lowercase())
        }
        _ => "(none)".into(),
    }
}

// --------------------------------------------------------------- warnings

fn render_warnings(v: &View, out: &mut impl Write) -> io::Result<()> {
    let (plan, s, st) = (v.plan, v.summary, v.style);
    let warn = st.yellow("⚠");
    // Work or data that may exist nowhere else.
    let danger = st.red("⚠");
    let mut lines: Vec<String> = Vec::new();
    for w in &plan.warnings {
        lines.push(format!("{warn} {w}"));
    }
    // Git repositories.
    let with_issues: Vec<_> = v.repos.with_issues().collect();
    let cap = if v.level >= Level::Enriched {
        usize::MAX
    } else {
        5
    };
    for r in with_issues.iter().take(cap) {
        let mut what = r.issues.clone();
        if let Some(st) = &r.status {
            if st != "clean" {
                what.insert(0, st.clone());
            }
        }
        lines.push(format!(
            "{danger} git repo {}: {}",
            st.bold(&r.rel.display().to_string()),
            what.join("; ")
        ));
    }
    if with_issues.len() > cap {
        lines.push(format!(
            "{danger} … {} more git repos with unpushed work (-v lists them)",
            with_issues.len() - cap
        ));
    }
    let clean = v.repos.repos.len() - with_issues.len();
    if clean > 0 || v.repos.unchecked > 0 {
        let mut t = format!(
            "git: {} repo{} without unpushed commits or stashes",
            clean,
            if clean == 1 { "" } else { "s" }
        );
        if !v.repos.ran_git {
            t.push_str("; uncommitted changes not checked (--git)");
        }
        if v.repos.unchecked > 0 {
            t.push_str(&format!("; {} more not checked", v.repos.unchecked));
        }
        lines.push(format!("  {}", st.dim(&t)));
    }
    if s.recent > 0 {
        let newest = s
            .newest
            .as_ref()
            .map(|(t, p)| format!(" (newest: {p}, {})", age(s.now, *t)))
            .unwrap_or_default();
        lines.push(format!(
            "{warn} {} file{} modified in the last {} min{newest}: is something still writing here?",
            thousands(s.recent),
            if s.recent == 1 { "" } else { "s" },
            RECENT_SECS / 60
        ));
    }
    if !s.foreign.is_empty() && v.level == Level::Default {
        let total: usize = s.foreign.values().map(|g| g.count).sum();
        let who: Vec<String> = s
            .foreign
            .iter()
            .take(3)
            .map(|(uid, g)| {
                format!(
                    "{} ×{} ({})",
                    crate::platform::user_name(*uid),
                    thousands(g.count),
                    g.samples.first().map(String::as_str).unwrap_or("")
                )
            })
            .collect();
        lines.push(format!(
            "{danger} {} entr{} owned by other users: {}",
            thousands(total),
            if total == 1 { "y" } else { "ies" },
            who.join(", ")
        ));
    }
    if s.shared_links > 0 {
        lines.push(format!(
            "{warn} {} hard-linked file{} also exist{} outside the target: {} is not freed",
            thousands(s.shared_links),
            if s.shared_links == 1 { "" } else { "s" },
            if s.shared_links == 1 { "s" } else { "" },
            human_bytes(s.shared_link_bytes)
        ));
    }
    for idx in &s.delete_storages {
        if let Some(note) = plan.storages.get(*idx).and_then(|i| i.delete_note.as_ref()) {
            let line = format!("{warn} {note}");
            if !lines.contains(&line) {
                lines.push(line);
            }
        }
    }
    if v.level == Level::Default {
        if let Some((b, p)) = &s.largest_file {
            if *b >= 64 * 1024 * 1024 && *b >= s.freed / 4 {
                lines.push(format!(
                    "  largest file: {p}  {} ({}% of the total)",
                    human_bytes(*b),
                    b * 100 / s.freed.max(1)
                ));
            }
        }
    }
    // Overwriting on storage where it doesn't fully help (decision 9).
    for (idx, count) in &s.shred_storage {
        let info = &plan.storages[*idx];
        if info.class != StorageClass::Effective {
            lines.push(format!(
                "{warn} overwriting {count} file(s) on {} is {}: {}",
                info.description,
                info.class.label(),
                info.note.as_deref().unwrap_or("")
            ));
        }
    }
    if s.unshredded_count > 0 {
        lines.push(format!(
            "{warn} {} secret(s) deleted WITHOUT overwriting: {}",
            s.unshredded_count,
            s.unshredded_secrets
                .iter()
                .take(if v.level >= Level::Enriched { 10 } else { 3 })
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !crate::platform::is_elevated() && s.blocked.keys().any(|k| k.starts_with("access denied")) {
        lines.push(format!("{warn} some entries need elevated rights"));
    }
    for l in lines {
        writeln!(out, "  {l}")?;
    }
    Ok(())
}

// ------------------------------------------------------------------- list

/// `-vv`: every entry, sorted by path.
fn render_list(plan: &Plan, s: &Summary, st: &Style, out: &mut impl Write) -> io::Result<()> {
    let mut rows: Vec<(PathBuf, &Node)> = Vec::new();
    for root in &plan.roots {
        let mut rel = PathBuf::new();
        crate::model::walk(&root.node, &mut rel, &mut |n, p| {
            rows.push((p.to_path_buf(), n))
        });
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    for (p, n) in rows {
        let mut name = p.display().to_string();
        if n.kind == Kind::Dir {
            name.push('/');
        }
        let name = if n.kind == Kind::Dir {
            st.blue(&name)
        } else {
            path_cell(st, &name)
        };
        writeln!(
            out,
            "  {} {} {}  {name}",
            tag(st, n, true),
            if n.kind == Kind::Dir {
                " ".repeat(10)
            } else {
                size_cell(st, n.disk, s.freed, 10)
            },
            age_cell(st, s.now, n.mtime, 14),
        )?;
    }
    Ok(())
}

/// What happens to an entry, padded to a fixed width when `pad`.
fn tag(st: &Style, n: &Node, pad: bool) -> String {
    let (text, paint): (String, fn(&Style, &str) -> String) = match category(n) {
        Category::Delete => ("delete".into(), Style::green),
        Category::Shred => ("shred".into(), Style::yellow),
        Category::Opaque => ("opaque".into(), Style::cyan),
        Category::Skip => ("skip".into(), Style::dim),
        Category::Kept => ("kept".into(), Style::dim),
        Category::Blocked => match &n.status {
            Status::Blocked(b) => (format!("blocked: {}", blocked_short(b)), Style::red),
            _ => ("blocked".into(), Style::red),
        },
    };
    let text = if pad && category(n) != Category::Blocked {
        format!("{text:<8}")
    } else {
        text
    };
    paint(st, &text)
}

fn blocked_short(b: &Blocked) -> String {
    b.key()
}

// ---------------------------------------------------------------- helpers

/// 48213 → "48,213".
pub fn thousands(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Relative age: "40 s ago", "12 min ago", "3 h ago", "5 days ago",
/// "8 months ago", "2 years ago".
pub fn age(now: i64, t: i64) -> String {
    let d = now - t;
    if d < 0 {
        return "in the future".into();
    }
    let (v, unit) = match d {
        0..=59 => (d, "s"),
        60..=3599 => (d / 60, "min"),
        3600..=86_399 => (d / 3600, "h"),
        86_400..=5_183_999 => (d / 86_400, if d / 86_400 == 1 { "day" } else { "days" }),
        5_184_000..=63_071_999 => (d / 2_592_000, "months"),
        _ => (
            d / 31_536_000,
            if d / 31_536_000 == 1 { "year" } else { "years" },
        ),
    };
    format!("{v} {unit} ago")
}

/// What the confirmation prompt calls the targets.
pub fn target_label(plan: &Plan) -> String {
    match plan.roots.as_slice() {
        [r] => r.canonical.display().to_string(),
        roots => format!("{} targets", roots.len()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thousands_separators() {
        assert_eq!(thousands(0), "0");
        assert_eq!(thousands(999), "999");
        assert_eq!(thousands(1000), "1,000");
        assert_eq!(thousands(48213), "48,213");
        assert_eq!(thousands(1234567), "1,234,567");
    }

    #[test]
    fn ages() {
        assert_eq!(age(100, 60), "40 s ago");
        assert_eq!(age(10_000, 10_000 - 720), "12 min ago");
        assert_eq!(age(1_000_000, 1_000_000 - 86_400), "1 day ago");
        assert_eq!(
            age(100_000_000, 100_000_000 - 8 * 2_592_000),
            "8 months ago"
        );
        assert_eq!(age(0, 10), "in the future");
    }

    #[test]
    fn size_text_mentions_apparent_only_when_different() {
        assert_eq!(size_text(4096, 4000), "4.0 KiB on disk");
        assert_eq!(
            size_text(36 << 20, 10 << 30),
            "36.0 MiB on disk (10.0 GiB apparent)"
        );
    }

    #[test]
    fn padding_ignores_colour_codes() {
        let st = Style { color: true };
        let l = label(|x| st.red(x), "shred");
        assert_eq!(l, "\x1b[31mshred   \x1b[0m");
    }

    #[test]
    fn topk_keeps_largest() {
        let mut t = TopK::new(2);
        for x in [3, 1, 4, 1, 5] {
            t.push(x);
        }
        assert_eq!(t.into_sorted(), vec![5, 4]);
    }

    #[test]
    fn extensions() {
        assert_eq!(extension("a.TAR".as_ref()), ".tar");
        assert_eq!(extension(".bashrc".as_ref()), "(none)");
        assert_eq!(extension("Makefile".as_ref()), "(none)");
    }
}
