//! End-to-end tests on Linux (design §6). They run the real binary on trees in
//! temporary directories. Cases that need root (foreign owners, sticky dirs,
//! immutable flags) are `#[ignore]`d and run with `cargo test -- --ignored` as root.
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_rmshred");

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .args(["--color=never"])
        .current_dir(dir)
        .env("XDG_CONFIG_HOME", dir.join("no-config"))
        .stdin(Stdio::null())
        .output()
        .expect("run rmshred")
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

fn chmod(p: &Path, mode: u32) {
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
}

fn write(p: &Path, content: &str) {
    if let Some(d) = p.parent() {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(p, content).unwrap();
}

/// Restore permissions so TempDir can clean up.
fn unlock(p: &Path) {
    let _ = Command::new("chmod").args(["-R", "u+rwx"]).arg(p).status();
}

/// Snapshot of a tree: path → (mode, size, content hash-ish).
fn snapshot(root: &Path) -> BTreeMap<PathBuf, (u32, u64, Vec<u8>)> {
    let mut m = BTreeMap::new();
    fn go(p: &Path, m: &mut BTreeMap<PathBuf, (u32, u64, Vec<u8>)>) {
        let Ok(md) = fs::symlink_metadata(p) else {
            return;
        };
        let content = if md.is_file() {
            fs::read(p).unwrap_or_default()
        } else {
            Vec::new()
        };
        m.insert(p.to_path_buf(), (md.mode(), md.len(), content));
        if md.is_dir() {
            if let Ok(rd) = fs::read_dir(p) {
                for e in rd.flatten() {
                    go(&e.path(), m);
                }
            }
        }
    }
    go(root, &mut m);
    m
}

/// A tree that breaks naive `rm -rf`: read-only .git objects, a non-writable dir, an
/// unreadable dir with a key inside, secrets by name and content, a symlink
/// pointing outside the target.
fn messy_tree(base: &Path) -> PathBuf {
    let repo = base.join("repo");
    write(&repo.join(".git/objects/ab/cdef"), "obj");
    chmod(&repo.join(".git/objects/ab/cdef"), 0o444);
    write(&repo.join("locked/f"), "a");
    chmod(&repo.join("locked"), 0o555);
    write(&repo.join("noread/g"), "b");
    write(
        &repo.join("noread/sub/k"),
        "-----BEGIN OPENSSH PRIVATE KEY-----\n",
    );
    chmod(&repo.join("noread"), 0o000);
    write(&repo.join("src/main.rs"), "fn main() {}");
    write(&repo.join(".env"), "SECRET=1");
    write(&repo.join("notes.txt"), "token ghp_abc");
    write(&base.join("outside/target"), "KEEP");
    symlink("../outside/target", repo.join("link")).unwrap();
    repo
}

#[derive(serde::Deserialize)]
struct PlanFile {
    entries: Vec<PlanEntry>,
}
#[derive(serde::Deserialize)]
struct PlanEntry {
    path: String,
    category: String,
}

/// Run `--check --plan-out`, then execute, then verify every prediction.
fn assert_prediction_matches(base: &Path, extra: &[&str]) -> Vec<(String, String)> {
    let mut check = vec!["--check", "--plan-out", "plan.json", "repo"];
    check.extend_from_slice(extra);
    let o = run(base, &check);
    assert!(
        matches!(code(&o), 0 | 3),
        "check failed: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    let plan: PlanFile =
        serde_json::from_slice(&fs::read(base.join("plan.json")).unwrap()).unwrap();

    let mut exec = vec!["-y", "--partial", "repo"];
    exec.extend_from_slice(extra);
    let o = run(base, &exec);
    assert!(
        matches!(code(&o), 0 | 1),
        "run failed: {}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );

    let mut mismatches = Vec::new();
    let mut seen = Vec::new();
    for e in &plan.entries {
        let exists = fs::symlink_metadata(base.join(&e.path)).is_ok();
        let predicted_gone = matches!(e.category.as_str(), "delete" | "shred" | "opaque");
        if exists == predicted_gone {
            mismatches.push((
                e.path.clone(),
                format!("predicted {}, exists={exists}", e.category),
            ));
        }
        seen.push((e.path.clone(), e.category.clone()));
    }
    assert!(
        mismatches.is_empty(),
        "prediction != outcome: {mismatches:#?}"
    );
    seen
}

#[test]
fn check_is_side_effect_free() {
    let t = tempfile::tempdir().unwrap();
    let repo = messy_tree(t.path());
    let before = snapshot(t.path());
    let o = run(t.path(), &["--check", "repo"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    // Declining at the prompt (no TTY → refused) must not change anything either.
    let o = run(t.path(), &["repo"]);
    assert_eq!(code(&o), 2);
    unlock(&repo.join("noread"));
    chmod(&repo.join("noread"), 0o000);
    assert_eq!(before, snapshot(t.path()));
    unlock(t.path());
}

#[test]
fn messy_tree_is_removed_completely_with_fixes() {
    let t = tempfile::tempdir().unwrap();
    messy_tree(t.path());
    let seen = assert_prediction_matches(t.path(), &[]);
    assert!(seen.iter().any(|(p, c)| p == "repo/.env" && c == "shred"));
    assert!(
        seen.iter()
            .any(|(p, c)| p == "repo/notes.txt" && c == "shred"),
        "content sniffing"
    );
    assert!(seen
        .iter()
        .any(|(p, c)| p == "repo/noread" && c == "opaque"));
    assert!(!t.path().join("repo").exists());
    assert_eq!(
        fs::read_to_string(t.path().join("outside/target")).unwrap(),
        "KEEP",
        "symlink target untouched"
    );
}

#[test]
fn no_fix_predicts_blocked_entries_exactly() {
    let t = tempfile::tempdir().unwrap();
    messy_tree(t.path());
    let seen = assert_prediction_matches(t.path(), &["--no-fix"]);
    let cat = |p: &str| seen.iter().find(|(x, _)| x == p).map(|(_, c)| c.as_str());
    assert_eq!(cat("repo/locked/f"), Some("blocked"));
    assert_eq!(cat("repo/noread"), Some("blocked"));
    assert_eq!(cat("repo/locked"), Some("kept"));
    assert_eq!(cat("repo"), Some("kept"));
    assert_eq!(
        cat("repo/.git/objects/ab/cdef"),
        Some("delete"),
        "read-only file in writable dir is deletable"
    );
    unlock(t.path());
}

#[test]
fn blocked_without_partial_changes_nothing() {
    let t = tempfile::tempdir().unwrap();
    let repo = messy_tree(t.path());
    let before = snapshot(t.path());
    let o = run(t.path(), &["-y", "--no-fix", "repo"]);
    assert_eq!(code(&o), 3);
    assert!(String::from_utf8_lossy(&o.stderr).contains("--partial"));
    unlock(&repo.join("noread"));
    chmod(&repo.join("noread"), 0o000);
    chmod(&repo.join("locked"), 0o555);
    assert_eq!(before, snapshot(t.path()));
    unlock(t.path());
}

#[test]
fn check_exit_code_signals_blocked_entries() {
    let t = tempfile::tempdir().unwrap();
    messy_tree(t.path());
    assert_eq!(code(&run(t.path(), &["--check", "--no-fix", "repo"])), 3);
    assert_eq!(code(&run(t.path(), &["--check", "repo"])), 0);
    unlock(t.path());
}

#[test]
fn secret_is_shredded_and_reported() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("d/id_ed25519"), "PRIVATE");
    let o = run(t.path(), &["-y", "--log", "rm.log", "d"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stdout).contains("shredded 1 file(s)"));
    assert!(fs::read_to_string(t.path().join("rm.log"))
        .unwrap()
        .contains("shredded\td/id_ed25519"));
    assert!(!t.path().join("d").exists());
}

#[test]
fn hardlinked_secret_is_not_overwritten() {
    // Review finding: overwriting a shared inode destroyed data outside the target.
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("outside.key"), "KEEP-ME");
    fs::create_dir(t.path().join("d")).unwrap();
    fs::hard_link(t.path().join("outside.key"), t.path().join("d/id_rsa")).unwrap();
    let o = run(t.path(), &["-y", "d"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stdout).contains("WITHOUT overwriting"));
    assert_eq!(
        fs::read_to_string(t.path().join("outside.key")).unwrap(),
        "KEEP-ME"
    );
    assert!(!t.path().join("d").exists());
}

#[test]
fn plain_files_are_not_overwritten() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("d/readme.txt"), "hello");
    fs::hard_link(t.path().join("d/readme.txt"), t.path().join("alias")).unwrap();
    assert_eq!(code(&run(t.path(), &["-y", "d"])), 0);
    assert_eq!(fs::read_to_string(t.path().join("alias")).unwrap(), "hello");
}

#[test]
fn shred_all_overwrites_everything_when_forced() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("d/readme.txt"), "hello");
    write(&t.path().join("d/b.txt"), "world");
    let o = run(t.path(), &["-y", "--shred-all=always", "d"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stdout).contains("shredded 2 file(s)"));
}

#[test]
fn overlapping_roots_collapse_to_the_outermost() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("a/x/1"), "1");
    write(&t.path().join("a/y/2"), "2");
    let o = run(t.path(), &["-y", "a/x", "a/y", "a"]);
    assert_eq!(
        code(&o),
        0,
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    let out = String::from_utf8_lossy(&o.stdout);
    assert_eq!(out.matches("Delete ").count(), 1, "one target block: {out}");
    assert!(out.contains("2 files · 3 dirs"), "{out}");
    assert!(!t.path().join("a").exists());
}

#[test]
fn kept_entries_in_opaque_dirs_count_and_modes_are_restored() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("o/sub/keep"), "k");
    write(&t.path().join("o/sub/gone"), "g");
    chmod(&t.path().join("o/sub"), 0o000);
    let o = run(t.path(), &["-y", "--exclude", "keep", "o"]);
    assert_eq!(
        code(&o),
        1,
        "something was kept: {}",
        String::from_utf8_lossy(&o.stdout)
    );
    let mode = fs::metadata(t.path().join("o/sub")).unwrap().mode() & 0o777;
    assert_eq!(mode, 0o000, "original mode restored on a kept dir");
    unlock(t.path());
    assert!(t.path().join("o/sub/keep").exists());
    assert!(!t.path().join("o/sub/gone").exists());
}

#[test]
fn log_inside_target_is_refused() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("d/x"), "x");
    let o = run(t.path(), &["-y", "--log", "d/rm.log", "d"]);
    assert_eq!(code(&o), 2);
    assert!(t.path().join("d/x").exists());
}

#[test]
fn very_deep_trees_do_not_overflow_the_stack() {
    use rustix::fs::{mkdirat, openat, Mode, OFlags};
    let t = tempfile::tempdir().unwrap();
    let mut dir =
        rustix::fs::open(t.path(), OFlags::DIRECTORY | OFlags::RDONLY, Mode::empty()).unwrap();
    mkdirat(&dir, "deep", Mode::from_raw_mode(0o755)).unwrap();
    dir = openat(
        &dir,
        "deep",
        OFlags::DIRECTORY | OFlags::RDONLY,
        Mode::empty(),
    )
    .unwrap();
    for _ in 0..3000 {
        mkdirat(&dir, "d", Mode::from_raw_mode(0o755)).unwrap();
        dir = openat(&dir, "d", OFlags::DIRECTORY | OFlags::RDONLY, Mode::empty()).unwrap();
    }
    drop(dir);
    let o = run(t.path(), &["-y", "-q", "deep"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!t.path().join("deep").exists());
}

#[test]
fn symlink_root_removes_only_the_link() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("real/file"), "x");
    symlink("real", t.path().join("lnk")).unwrap();
    assert_eq!(code(&run(t.path(), &["--check", "lnk"])), 0);
    assert!(
        t.path().join("lnk").symlink_metadata().is_ok(),
        "check must not remove the link"
    );
    assert_eq!(code(&run(t.path(), &["-y", "lnk"])), 0);
    assert!(t.path().join("lnk").symlink_metadata().is_err());
    assert!(t.path().join("real/file").exists());
}

#[test]
fn fifo_and_non_utf8_names_do_not_hang_or_mix_up() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let t = tempfile::tempdir().unwrap();
    let d = t.path().join("d");
    fs::create_dir(&d).unwrap();
    assert!(Command::new("mkfifo")
        .arg(d.join("pipe"))
        .status()
        .unwrap()
        .success());
    // A name with an invalid byte and its lossy-converted lookalike.
    fs::write(d.join(OsStr::from_bytes(b"a\xff")), "target").unwrap();
    fs::write(t.path().join("a\u{FFFD}"), "bystander").unwrap();
    let o = run(t.path(), &["-y", "d"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!d.exists());
    assert_eq!(
        fs::read_to_string(t.path().join("a\u{FFFD}")).unwrap(),
        "bystander"
    );
}

#[test]
fn many_directories_with_low_fd_limit() {
    let t = tempfile::tempdir().unwrap();
    for i in 0..1500 {
        write(&t.path().join(format!("t/{i}/f")), "x");
    }
    let o = Command::new("sh")
        .arg("-c")
        .arg(format!("ulimit -n 128 && exec {BIN} -y -q t"))
        .current_dir(t.path())
        .env("XDG_CONFIG_HOME", t.path().join("nocfg"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!t.path().join("t").exists());
}

#[test]
fn paths_longer_than_path_max() {
    use rustix::fs::{mkdirat, openat, Mode, OFlags};
    let t = tempfile::tempdir().unwrap();
    let comp = "x".repeat(200);
    // 30 levels × 201 bytes ≈ 6 KiB, beyond PATH_MAX (4096): build it fd-relative.
    let mut dir =
        rustix::fs::open(t.path(), OFlags::DIRECTORY | OFlags::RDONLY, Mode::empty()).unwrap();
    mkdirat(&dir, "deep", Mode::from_raw_mode(0o755)).unwrap();
    dir = openat(
        &dir,
        "deep",
        OFlags::DIRECTORY | OFlags::RDONLY,
        Mode::empty(),
    )
    .unwrap();
    for _ in 0..30 {
        mkdirat(&dir, comp.as_str(), Mode::from_raw_mode(0o755)).unwrap();
        dir = openat(
            &dir,
            comp.as_str(),
            OFlags::DIRECTORY | OFlags::RDONLY,
            Mode::empty(),
        )
        .unwrap();
    }
    let f = openat(
        &dir,
        "id_rsa",
        OFlags::CREATE | OFlags::WRONLY,
        Mode::from_raw_mode(0o600),
    )
    .unwrap();
    rustix::io::write(&f, b"secret").unwrap();
    let o = run(t.path(), &["-y", "deep"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stdout).contains("shredded 1 file"));
    assert!(!t.path().join("deep").exists());
}

#[test]
fn excluded_entries_and_their_parents_stay() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("d/keep.log"), "l");
    write(&t.path().join("d/sub/x.txt"), "x");
    let o = run(t.path(), &["-y", "--exclude", "*.log", "d"]);
    assert_eq!(code(&o), 1, "partial: something kept");
    assert!(t.path().join("d/keep.log").exists());
    assert!(!t.path().join("d/sub").exists());
}

#[test]
fn refuses_protected_and_dot_paths() {
    let t = tempfile::tempdir().unwrap();
    for p in ["/", "/usr", "/etc/ssh", ".", ".."] {
        let o = run(t.path(), &["--check", p]);
        assert_eq!(code(&o), 2, "{p}: {}", String::from_utf8_lossy(&o.stderr));
    }
    let home = std::env::var("HOME").unwrap();
    assert_eq!(code(&run(t.path(), &["--check", &home])), 2);
}

#[test]
fn protect_flag_refuses_the_path_and_its_ancestors() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("data/keep/x"), "x");
    for p in ["data", "data/keep"] {
        let o = run(t.path(), &["--check", "--protect", "data/keep", p]);
        assert_eq!(code(&o), 2, "{p}: {}", String::from_utf8_lossy(&o.stderr));
    }
    assert_eq!(
        code(&run(
            t.path(),
            &["--check", "--protect", "data/keep", "data/keep/x"]
        )),
        0
    );
}

#[test]
fn no_config_ignores_the_default_config() {
    let t = tempfile::tempdir().unwrap();
    // `run` points XDG_CONFIG_HOME at <dir>/no-config: put a broken config there.
    write(&t.path().join("no-config/rmshred/config.toml"), "[bogus]");
    write(&t.path().join("d/x"), "x");
    assert_eq!(code(&run(t.path(), &["--check", "d"])), 2);
    assert_eq!(code(&run(t.path(), &["--check", "--no-config", "d"])), 0);
    let o = run(
        t.path(),
        &["--check", "--no-config", "--config", "c.toml", "d"],
    );
    assert_eq!(code(&o), 2, "--config and --no-config conflict");
}

#[test]
fn missing_paths_and_force() {
    let t = tempfile::tempdir().unwrap();
    assert_eq!(code(&run(t.path(), &["-y", "nope"])), 2);
    assert_eq!(code(&run(t.path(), &["-f", "nope"])), 0);
    write(&t.path().join("a"), "x");
    assert_eq!(code(&run(t.path(), &["-y", "a", "nope"])), 1);
    assert!(!t.path().join("a").exists());
}

#[test]
fn rm_compatible_flags_are_accepted() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("d/x"), "x");
    assert_eq!(code(&run(t.path(), &["-rf", "d"])), 0);
    assert!(!t.path().join("d").exists());
}

#[test]
fn shred_all_requires_equals_for_its_value() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("always"), "x");
    // `--shred-all always` means: shred-all (auto) on the path "always".
    let o = run(t.path(), &["--check", "--shred-all", "always"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
}

#[test]
fn log_file_is_private() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("d/x"), "x");
    assert_eq!(code(&run(t.path(), &["-y", "--log", "rm.log", "d"])), 0);
    let md = fs::metadata(t.path().join("rm.log")).unwrap();
    assert_eq!(md.mode() & 0o777, 0o600);
    assert!(fs::read_to_string(t.path().join("rm.log"))
        .unwrap()
        .contains("d/x"));
}

#[test]
#[ignore = "needs root: creates entries owned by another user in a sticky dir"]
fn sticky_dir_foreign_owner_is_blocked() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path().join("sticky");
    write(&d.join("theirs"), "x");
    chmod(&d, 0o1777);
    assert!(Command::new("chown")
        .args(["65534:65534"])
        .arg(d.join("theirs"))
        .status()
        .unwrap()
        .success());
    // Run as nobody: the file is not ours and the dir is sticky.
    let o = Command::new("setpriv")
        .args([
            "--reuid=65533",
            "--regid=65533",
            "--clear-groups",
            BIN,
            "--check",
            "sticky",
        ])
        .current_dir(t.path())
        .output()
        .unwrap();
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stdout));
}

#[test]
#[ignore = "needs root: chattr +i"]
fn immutable_file_is_blocked() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("d/i"), "x");
    assert!(Command::new("chattr")
        .arg("+i")
        .arg(t.path().join("d/i"))
        .status()
        .unwrap()
        .success());
    let o = run(t.path(), &["--check", "d"]);
    let _ = Command::new("chattr")
        .arg("-i")
        .arg(t.path().join("d/i"))
        .status();
    assert_eq!(code(&o), 3);
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn preview_shows_absolute_path_fate_size_and_contents() {
    let t = tempfile::tempdir().unwrap();
    for i in 0..20 {
        write(&t.path().join(format!("p/big/f{i}")), &"x".repeat(5000));
    }
    write(&t.path().join("p/small/a"), "a");
    let o = run(t.path(), &["--check", "p"]);
    assert_eq!(code(&o), 0);
    let out = stdout(&o);
    let abs = fs::canonicalize(t.path()).unwrap().join("p");
    assert!(
        out.contains(&format!("Delete {}/  → gone afterwards", abs.display())),
        "{out}"
    );
    assert!(out.contains("21 files · 3 dirs"), "{out}");
    assert!(out.contains("on disk"), "{out}");
    let contents = out.lines().find(|l| l.contains("contents:")).expect(&out);
    assert!(
        contents.find("big/").unwrap() < contents.find("small/").unwrap(),
        "largest first: {contents}"
    );
}

#[test]
fn preview_says_what_stays() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("d/keep.log"), "l");
    write(&t.path().join("d/x.txt"), "x");
    let o = run(t.path(), &["--check", "--exclude", "*.log", "d"]);
    let out = stdout(&o);
    assert!(out.contains("→ stays: 2 entries remain inside"), "{out}");
    assert!(
        out.lines().any(|l| l.trim_start().starts_with("stays")),
        "{out}"
    );
}

#[test]
fn preview_warns_about_hard_links_outside_the_target() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("outside"), "shared");
    fs::create_dir(t.path().join("d")).unwrap();
    fs::hard_link(t.path().join("outside"), t.path().join("d/link")).unwrap();
    let out = stdout(&run(t.path(), &["--check", "d"]));
    assert!(
        out.contains("1 hard-linked file also exists outside the target"),
        "{out}"
    );
    // Both names inside the target: the space is freed, no warning.
    fs::hard_link(t.path().join("outside"), t.path().join("d/link2")).unwrap();
    fs::remove_file(t.path().join("outside")).unwrap();
    let out = stdout(&run(t.path(), &["--check", "d"]));
    assert!(!out.contains("hard-linked"), "{out}");
}

#[test]
fn preview_warns_about_recent_changes_and_unpushed_git_work() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("d/repo/.git/config"), "[core]\n");
    write(&t.path().join("d/repo/.git/refs/heads/main"), "aa\n");
    write(&t.path().join("d/repo/file"), "x");
    let out = stdout(&run(t.path(), &["--check", "d"]));
    assert!(
        out.contains("git repo d/repo: no remote: its commits exist only here"),
        "{out}"
    );
    assert!(out.contains("modified in the last 10 min"), "{out}");
}

#[test]
fn verbosity_levels() {
    let t = tempfile::tempdir().unwrap();
    for i in 0..30 {
        write(&t.path().join(format!("d/s{}/f{i}.txt", i % 3)), "x");
    }
    let v = stdout(&run(t.path(), &["--check", "-v", "d"]));
    assert!(
        v.contains("largest files") && v.contains("file types"),
        "{v}"
    );
    assert!(v.contains("├─ ") || v.contains("└─ "), "tree: {v}");
    let vv = stdout(&run(t.path(), &["--check", "-vv", "d"]));
    let listed: Vec<&str> = vv
        .lines()
        .filter(|l| l.trim_start().starts_with("delete"))
        .collect();
    assert_eq!(listed.len(), 34, "every entry once: {vv}");
    let paths: Vec<&str> = listed
        .iter()
        .map(|l| l.rsplit("  ").next().unwrap())
        .collect();
    let mut sorted = paths.clone();
    sorted.sort();
    assert_eq!(paths, sorted, "sorted by path");
}

#[test]
fn small_targets_are_listed_entry_by_entry() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("d/a"), "a");
    write(&t.path().join("d/.env"), "SECRET=1");
    let out = stdout(&run(t.path(), &["--check", "d"]));
    let row = |name: &str| {
        out.lines()
            .find(|l| l.trim_start().starts_with(name))
            .unwrap_or_else(|| panic!("{name}: {out}"))
            .to_string()
    };
    assert!(row(".env").ends_with("shred"), "{out}");
    assert!(row("a ").ends_with("delete"), "{out}");
}
