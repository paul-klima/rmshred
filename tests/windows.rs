//! End-to-end tests on Windows (design §6). Compiled everywhere via
//! `make check-windows`, executed only on a Windows runner — they are the
//! gate for `v1.0.0-beta` tags (docs/git-workflow.md).
#![cfg(windows)]

use std::fs;
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_rmshred");

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .arg("--color=never")
        .current_dir(dir)
        .env("APPDATA", dir.join("no-config"))
        .stdin(Stdio::null())
        .output()
        .expect("run rmshred")
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

fn out(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn write(p: &Path, s: &str) {
    if let Some(d) = p.parent() {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(p, s).unwrap();
}

fn set_readonly(p: &Path) {
    let mut perm = fs::metadata(p).unwrap().permissions();
    perm.set_readonly(true);
    fs::set_permissions(p, perm).unwrap();
}

// Build `link` with `Path::join` per component: cmd parses a `/` inside an
// argument (`...\d/j`) as a switch, and mklink then fails.
fn junction(link: &Path, target: &Path) -> bool {
    Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .stdout(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[test]
fn readonly_git_objects_are_deleted() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("repo/.git/objects/ab/cdef"), "obj");
    set_readonly(&t.path().join("repo/.git/objects/ab/cdef"));
    let o = run(t.path(), &["-y", "repo"]);
    assert_eq!(code(&o), 0, "{}", out(&o));
    assert!(!t.path().join("repo").exists());
}

#[test]
fn check_changes_nothing() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("d/a.txt"), "a");
    write(&t.path().join("d/.env"), "SECRET=1");
    assert_eq!(code(&run(t.path(), &["--check", "d"])), 0);
    assert!(t.path().join("d/a.txt").exists());
    assert!(t.path().join("d/.env").exists());
}

#[test]
fn junction_to_outside_removes_only_the_link() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("outside/keep.txt"), "KEEP");
    fs::create_dir(t.path().join("d")).unwrap();
    assert!(junction(
        &t.path().join("d").join("j"),
        &t.path().join("outside")
    ));
    let o = run(t.path(), &["-y", "d"]);
    assert_eq!(code(&o), 0, "{}", out(&o));
    assert!(!t.path().join("d").exists());
    assert_eq!(
        fs::read_to_string(t.path().join("outside/keep.txt")).unwrap(),
        "KEEP"
    );
}

#[test]
fn junction_as_root_removes_only_the_link() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("outside/keep.txt"), "KEEP");
    assert!(junction(&t.path().join("j"), &t.path().join("outside")));
    let o = run(t.path(), &["-y", "j"]);
    assert_eq!(code(&o), 0, "{}", out(&o));
    assert!(fs::symlink_metadata(t.path().join("j")).is_err());
    assert!(t.path().join("outside/keep.txt").exists());
}

#[test]
fn paths_longer_than_max_path() {
    let t = tempfile::tempdir().unwrap();
    let mut p = std::path::PathBuf::from(format!(r"\\?\{}", t.path().display()));
    p.push("deep");
    for _ in 0..12 {
        p.push("x".repeat(40));
    }
    fs::create_dir_all(&p).unwrap();
    fs::write(p.join("id_rsa"), "secret").unwrap();
    let o = run(t.path(), &["-y", "deep"]);
    assert_eq!(code(&o), 0, "{}", out(&o));
    assert!(!t.path().join("deep").exists());
    assert!(out(&o).contains("shredded 1 file"));
}

#[test]
fn locked_file_is_predicted_blocked_with_holder() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("d/locked.txt"), "x");
    write(&t.path().join("d/free.txt"), "y");
    // Open without FILE_SHARE_DELETE: nobody else can delete it.
    let _guard = fs::OpenOptions::new()
        .read(true)
        .share_mode(1 /* FILE_SHARE_READ */)
        .open(t.path().join("d/locked.txt"))
        .unwrap();
    let o = run(t.path(), &["--check", "d"]);
    assert_eq!(code(&o), 3, "{}", out(&o));
    assert!(out(&o).contains("locked by"), "{}", out(&o));
    let o = run(t.path(), &["-y", "--partial", "d"]);
    assert_eq!(code(&o), 1, "{}", out(&o));
    assert!(t.path().join("d/locked.txt").exists());
    assert!(!t.path().join("d/free.txt").exists());
}

#[test]
fn secret_with_alternate_stream_is_removed() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("d/.env"), "SECRET=1");
    fs::write(t.path().join("d/.env:hidden"), "MORE SECRET").unwrap();
    let o = run(t.path(), &["-y", "d"]);
    assert_eq!(code(&o), 0, "{}", out(&o));
    assert!(!t.path().join("d").exists());
}

#[test]
fn hardlinked_secret_is_not_overwritten() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("outside.key"), "KEEP-ME");
    fs::create_dir(t.path().join("d")).unwrap();
    fs::hard_link(t.path().join("outside.key"), t.path().join("d/id_rsa")).unwrap();
    let o = run(t.path(), &["-y", "d"]);
    assert_eq!(code(&o), 0, "{}", out(&o));
    assert_eq!(
        fs::read_to_string(t.path().join("outside.key")).unwrap(),
        "KEEP-ME"
    );
}

#[test]
fn readonly_secret_is_shredded() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("d/server.key"), "KEY");
    set_readonly(&t.path().join("d/server.key"));
    let o = run(t.path(), &["-y", "d"]);
    assert_eq!(code(&o), 0, "{}", out(&o));
    assert!(out(&o).contains("shredded 1 file"));
}

#[test]
fn refuses_drive_root_and_system_dirs() {
    let t = tempfile::tempdir().unwrap();
    for p in [
        r"C:\",
        r"C:\Windows",
        r"C:\Windows\System32",
        r"C:\Users",
        r"c:\program files",
    ] {
        assert_eq!(code(&run(t.path(), &["--check", p])), 2, "{p}");
    }
}

#[test]
fn powershell_quote_mangling_is_explained() {
    let t = tempfile::tempdir().unwrap();
    let o = run(t.path(), &["--check", r#".\Dir Name" --dry-run"#]);
    assert_eq!(code(&o), 2);
    assert!(out(&o).contains("PowerShell"));
}

#[test]
fn short_names_and_stream_syntax_cannot_bypass_protection() {
    // Review finding: `C:\PROGRA~1` and `dir::$INDEX_ALLOCATION` named a
    // protected directory without matching the protected-path list.
    let t = tempfile::tempdir().unwrap();
    for p in [
        r"C:\PROGRA~1",
        r"C:\Program Files::$INDEX_ALLOCATION",
        r"C:\Windows:x",
    ] {
        let o = run(t.path(), &["--check", p]);
        assert_eq!(code(&o), 2, "{p}: {}", out(&o));
    }
}

#[test]
fn trailing_dot_root_means_the_same_as_win32() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("d/x.txt"), "x");
    let o = run(t.path(), &["-y", "d."]);
    assert_eq!(code(&o), 0, "{}", out(&o));
    assert!(!t.path().join("d").exists());
}

#[test]
fn lock_holder_is_named() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("d/locked.txt"), "x");
    let _guard = fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(t.path().join("d/locked.txt"))
        .unwrap();
    let o = run(t.path(), &["--check", "d"]);
    assert_eq!(code(&o), 3);
    assert!(
        out(&o).contains("PID"),
        "holder process listed: {}",
        out(&o)
    );
}
