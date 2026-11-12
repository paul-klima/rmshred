//! Git repositories inside the targets: work that may exist nowhere else.
//!
//! The default check only *reads* files below `.git` (config, refs,
//! packed-refs) and never runs git: running git on an untrusted repository
//! can execute code configured in it (fsmonitor, filters). It finds repos
//! without a remote, branches whose upstream ref differs or is missing, and
//! stashes. Uncommitted changes need `git status` (`--git`, opt-in).

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::model::{Kind, Node, Plan};

/// Repositories checked at most (the rest is only counted).
pub const MAX_REPOS: usize = 20;
/// Files below `.git` larger than this are not read.
const MAX_FILE: u64 = 4 * 1024 * 1024;
const GIT_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Default, Clone)]
pub struct Repo {
    /// Path of the work tree, relative to the root's parent (as displayed).
    pub rel: PathBuf,
    pub issues: Vec<String>,
    /// `--git` results ("3 modified, 1 untracked"), or why it failed.
    pub status: Option<String>,
}

#[derive(Debug, Default)]
pub struct Repos {
    pub repos: Vec<Repo>,
    /// Found but not checked (over [`MAX_REPOS`]).
    pub unchecked: usize,
    pub ran_git: bool,
}

impl Repos {
    pub fn with_issues(&self) -> impl Iterator<Item = &Repo> {
        self.repos
            .iter()
            .filter(|r| !r.issues.is_empty() || r.status.as_deref().is_some_and(|s| s != "clean"))
    }
}

/// Find and check repositories in the plan. `run_git` adds `git status`.
pub fn check(plan: &Plan, run_git: bool) -> Repos {
    let mut found: Vec<(PathBuf, PathBuf)> = Vec::new(); // (abs work tree, rel)
    for root in &plan.roots {
        let base = root
            .canonical
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
        let mut rel = PathBuf::new();
        find(&root.node, &base, &mut rel, &mut found);
    }
    let unchecked = found.len().saturating_sub(MAX_REPOS);
    found.truncate(MAX_REPOS);
    let repos = found
        .into_iter()
        .map(|(abs, rel)| {
            let git = abs.join(".git");
            let mut r = Repo {
                rel,
                issues: issues(&git),
                status: None,
            };
            if run_git {
                r.status = Some(git_status(&abs));
            }
            r
        })
        .collect();
    Repos {
        repos,
        unchecked,
        ran_git: run_git,
    }
}

fn find(node: &Node, base: &Path, rel: &mut PathBuf, out: &mut Vec<(PathBuf, PathBuf)>) {
    rel.push(&node.name);
    if node.kind == Kind::Dir {
        let has_git = node
            .children
            .iter()
            .any(|c| c.name == ".git" && c.kind == Kind::Dir && c.scanned);
        if has_git {
            out.push((base.join(&*rel), rel.clone()));
        }
        for c in &node.children {
            if c.name != ".git" {
                find(c, base, rel, out);
            }
        }
    }
    rel.pop();
}

fn read_small(p: &Path) -> Option<String> {
    let m = std::fs::symlink_metadata(p).ok()?;
    if !m.is_file() || m.len() > MAX_FILE {
        return None;
    }
    let mut s = String::new();
    std::fs::File::open(p).ok()?.read_to_string(&mut s).ok()?;
    Some(s)
}

/// Minimal git config reader: `section.subsection.key` → value (last wins).
fn parse_config(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut section = String::new();
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with(';') {
            continue;
        }
        if let Some(h) = l.strip_prefix('[').and_then(|h| h.split(']').next()) {
            section = match h.split_once(char::is_whitespace) {
                Some((s, sub)) => {
                    format!(
                        "{}.{}",
                        s.to_ascii_lowercase(),
                        sub.trim().trim_matches('"')
                    )
                }
                None => h.to_ascii_lowercase(),
            };
            continue;
        }
        let (k, v) = match l.split_once('=') {
            Some((k, v)) => (k.trim(), v.trim()),
            None => (l, "true"),
        };
        out.insert(
            format!("{section}.{}", k.to_ascii_lowercase()),
            v.trim_matches('"').to_string(),
        );
    }
    out
}

/// All refs: loose files below `refs/` and `packed-refs`. name → sha.
fn read_refs(git: &Path) -> BTreeMap<String, String> {
    let mut refs = BTreeMap::new();
    if let Some(p) = read_small(&git.join("packed-refs")) {
        for l in p.lines() {
            if l.starts_with('#') || l.starts_with('^') {
                continue;
            }
            if let Some((sha, name)) = l.split_once(' ') {
                refs.insert(name.trim().to_string(), sha.to_string());
            }
        }
    }
    fn walk(dir: &Path, name: &str, refs: &mut BTreeMap<String, String>, depth: u32) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            let Ok(ft) = e.file_type() else { continue };
            let n = format!("{name}/{}", e.file_name().to_string_lossy());
            if ft.is_dir() && depth < 16 {
                walk(&e.path(), &n, refs, depth + 1);
            } else if ft.is_file() {
                if let Some(s) = read_small(&e.path()) {
                    refs.insert(n, s.trim().to_string());
                }
            }
        }
    }
    walk(&git.join("refs"), "refs", &mut refs, 0);
    refs
}

/// Problems found by reading `.git` only.
pub fn issues(git: &Path) -> Vec<String> {
    let config = read_small(&git.join("config"))
        .map(|t| parse_config(&t))
        .unwrap_or_default();
    let refs = read_refs(git);
    let branches: Vec<&String> = refs
        .keys()
        .filter(|k| k.starts_with("refs/heads/"))
        .collect();
    let has_remote = config
        .keys()
        .any(|k| k.starts_with("remote.") && k.ends_with(".url"));
    let mut out = Vec::new();
    if branches.is_empty() {
        // No commits yet: everything in it is uncommitted.
        out.push("no commits yet".into());
    } else if !has_remote {
        out.push("no remote: its commits exist only here".into());
    } else {
        let mut unpushed = Vec::new();
        for b in &branches {
            let short = &b["refs/heads/".len()..];
            let remote = config.get(&format!("branch.{short}.remote"));
            let merge = config.get(&format!("branch.{short}.merge"));
            let in_sync = match (remote, merge) {
                (Some(r), Some(m)) if r != "." => {
                    let up = format!("refs/remotes/{r}/{}", m.trim_start_matches("refs/heads/"));
                    refs.get(&up) == refs.get(*b)
                }
                _ => {
                    // No upstream: pushed if any remote ref points at it.
                    let sha = refs.get(*b);
                    refs.iter()
                        .any(|(k, v)| k.starts_with("refs/remotes/") && Some(v) == sha)
                }
            };
            if !in_sync {
                unpushed.push(short.to_string());
            }
        }
        if !unpushed.is_empty() {
            let n = unpushed.len();
            unpushed.truncate(3);
            out.push(format!(
                "{n} branch{} not pushed or behind ({}{})",
                if n == 1 { "" } else { "es" },
                unpushed.join(", "),
                if n > 3 { ", …" } else { "" }
            ));
        }
    }
    if refs.contains_key("refs/stash") {
        out.push("has stashed changes".into());
    }
    out
}

/// `git status` with the repo's code-executing hooks disabled where git
/// allows it. Bounded by [`GIT_TIMEOUT`].
fn git_status(work: &Path) -> String {
    let child = Command::new("git")
        .arg("-C")
        .arg(work)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.untrackedCache=false",
            "--no-optional-locks",
            "status",
            "--porcelain=v1",
            "-z",
            "--ignore-submodules",
        ])
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => return format!("git not run: {e}"),
    };
    let mut stdout = child.stdout.take().expect("piped");
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        buf
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if start.elapsed() < GIT_TIMEOUT => {
                std::thread::sleep(Duration::from_millis(10))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let out = reader.join().unwrap_or_default();
    match status {
        None => "git status timed out".into(),
        Some(s) if !s.success() => "git status failed (not a trusted/valid repo?)".into(),
        Some(_) => summarize_porcelain(&out),
    }
}

fn summarize_porcelain(out: &[u8]) -> String {
    let (mut modified, mut untracked) = (0usize, 0usize);
    let mut it = out.split(|b| *b == 0).filter(|r| r.len() > 3);
    while let Some(rec) = it.next() {
        if rec.starts_with(b"??") {
            untracked += 1;
        } else {
            modified += 1;
            if rec[0] == b'R' || rec[0] == b'C' {
                it.next(); // the original name of a rename/copy
            }
        }
    }
    match (modified, untracked) {
        (0, 0) => "clean".into(),
        (m, 0) => format!("{m} uncommitted change(s)"),
        (0, u) => format!("{u} untracked file(s)"),
        (m, u) => format!("{m} uncommitted change(s), {u} untracked file(s)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn repo(config: &str, refs: &[(&str, &str)]) -> tempfile::TempDir {
        let t = tempfile::tempdir().unwrap();
        let g = t.path().join(".git");
        fs::create_dir_all(&g).unwrap();
        fs::write(g.join("config"), config).unwrap();
        for (name, sha) in refs {
            let p = g.join(name);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, format!("{sha}\n")).unwrap();
        }
        t
    }

    const ORIGIN: &str = "[remote \"origin\"]\n\turl = x\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n";

    #[test]
    fn pushed_repo_has_no_issues() {
        let t = repo(
            ORIGIN,
            &[
                ("refs/heads/main", "aa"),
                ("refs/remotes/origin/main", "aa"),
            ],
        );
        assert!(issues(&t.path().join(".git")).is_empty());
    }

    #[test]
    fn detects_unpushed_branch_and_stash() {
        let t = repo(
            ORIGIN,
            &[
                ("refs/heads/main", "bb"),
                ("refs/remotes/origin/main", "aa"),
                ("refs/heads/topic", "cc"),
                ("refs/stash", "dd"),
            ],
        );
        let i = issues(&t.path().join(".git"));
        assert_eq!(i.len(), 2, "{i:?}");
        assert!(i[0].starts_with("2 branches not pushed"), "{i:?}");
        assert_eq!(i[1], "has stashed changes");
    }

    #[test]
    fn detects_missing_remote_and_empty_repo() {
        let t = repo("[core]\n\tbare = false\n", &[("refs/heads/main", "aa")]);
        assert_eq!(
            issues(&t.path().join(".git")),
            vec!["no remote: its commits exist only here"]
        );
        let t = repo("", &[]);
        assert_eq!(issues(&t.path().join(".git")), vec!["no commits yet"]);
    }

    #[test]
    fn packed_refs_count() {
        let t = repo(ORIGIN, &[]);
        fs::write(
            t.path().join(".git/packed-refs"),
            "# pack-refs\naa refs/heads/main\naa refs/remotes/origin/main\n",
        )
        .unwrap();
        assert!(issues(&t.path().join(".git")).is_empty());
    }

    #[test]
    fn porcelain_summary() {
        assert_eq!(summarize_porcelain(b""), "clean");
        assert_eq!(
            summarize_porcelain(b" M a\0?? b\0R  new\0old\0"),
            "2 uncommitted change(s), 1 untracked file(s)"
        );
    }
}
