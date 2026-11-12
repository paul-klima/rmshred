//! Protected paths (design §5). A root is refused if it is
//! - a filesystem/volume root or a system directory,
//! - a direct child of a system directory (e.g. `/usr/lib`, `C:\Windows\System32`),
//! - the user's home directory, any ancestor of it, or another user's home,
//! - equal to or an ancestor of a path configured as protected.
//!
//! The config can only add paths, never remove the built-in ones.

use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
const SYSTEM_DIRS: &[&str] = &[
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/sys",
    "/usr",
    "/var",
    "/nix",
    "/snap",
    "/lost+found",
];
/// Directories that are protected themselves, but whose children may be removed.
#[cfg(unix)]
const CONTAINER_DIRS: &[&str] = &[
    "/home", "/tmp", "/opt", "/srv", "/mnt", "/media", "/var/tmp",
];
/// Directories whose direct children are user homes.
#[cfg(unix)]
const HOME_PARENTS: &[&str] = &["/home"];

#[cfg(windows)]
const SYSTEM_DIRS: &[&str] = &[
    r"C:\Windows",
    r"C:\Program Files",
    r"C:\Program Files (x86)",
    r"C:\ProgramData",
];
#[cfg(windows)]
const CONTAINER_DIRS: &[&str] = &[r"C:\Users"];
#[cfg(windows)]
const HOME_PARENTS: &[&str] = &[r"C:\Users"];

/// Normalise for comparison: on Windows strip the `\\?\` prefix and compare
/// case-insensitively.
fn norm(p: &Path) -> String {
    let s = p.to_string_lossy();
    #[cfg(windows)]
    {
        let s = s
            .strip_prefix(r"\\?\UNC\")
            .map(|r| format!(r"\\{r}"))
            .unwrap_or_else(|| s.strip_prefix(r"\\?\").unwrap_or(&s).to_string());
        s.trim_end_matches('\\').to_lowercase()
    }
    #[cfg(not(windows))]
    {
        let t = s.trim_end_matches('/');
        if t.is_empty() {
            "/".to_string()
        } else {
            t.to_string()
        }
    }
}

fn is_ancestor_or_equal(a: &str, b: &str) -> bool {
    let sep = std::path::MAIN_SEPARATOR;
    a == b || (b.starts_with(a) && (a.ends_with(sep) || b[a.len()..].starts_with(sep)))
}

fn parent_str(p: &Path) -> Option<String> {
    p.parent().map(norm)
}

/// Is this a filesystem or volume root (`/`, `C:\`, `\\server\share`)?
fn is_fs_root(p: &Path) -> bool {
    let mut comps = p.components().filter(|c| !matches!(c, Component::CurDir));
    match (comps.next(), comps.next()) {
        (Some(Component::RootDir), None) => true,
        (Some(Component::Prefix(_)), None) => true,
        (Some(Component::Prefix(_)), Some(Component::RootDir)) => comps.next().is_none(),
        _ => false,
    }
}

pub struct Protector {
    system: Vec<String>,
    containers: Vec<String>,
    home_parents: Vec<String>,
    /// The user's home and extra configured paths: refuse equal or ancestors.
    precious: Vec<String>,
}

impl Protector {
    pub fn new(home: Option<PathBuf>, extra: &[PathBuf]) -> Self {
        let mut system: Vec<String> = SYSTEM_DIRS.iter().map(|s| norm(Path::new(s))).collect();
        #[cfg(windows)]
        if let Some(sr) = std::env::var_os("SystemRoot") {
            system.push(norm(Path::new(&sr)));
        }
        system.sort();
        system.dedup();
        // Compare against both the literal and the resolved spelling (e.g.
        // `/home` → `/var/home` on Silverblue, symlinked config paths).
        let expand = |list: &[&str]| -> Vec<String> {
            let mut v = Vec::new();
            for s in list {
                v.push(norm(Path::new(s)));
                if let Ok(c) = std::fs::canonicalize(s) {
                    v.push(norm(&c));
                }
            }
            v.sort();
            v.dedup();
            v
        };
        for s in system.clone() {
            if let Ok(c) = std::fs::canonicalize(&s) {
                system.push(norm(&c));
            }
        }
        system.sort();
        system.dedup();
        let mut precious = Vec::new();
        for p in extra.iter().chain(home.iter()) {
            precious.push(norm(p));
            if let Ok(c) = std::fs::canonicalize(p) {
                precious.push(norm(&c));
            }
        }
        Protector {
            system,
            containers: expand(CONTAINER_DIRS),
            home_parents: expand(HOME_PARENTS),
            precious,
        }
    }

    /// `canonical` must be absolute and resolved (symlinks in the parent path
    /// resolved; the final component as given).
    pub fn check(&self, canonical: &Path) -> Result<(), String> {
        if is_fs_root(canonical) {
            return Err("refusing to delete a filesystem/volume root".into());
        }
        let c = norm(canonical);
        if self.system.iter().chain(&self.containers).any(|s| *s == c) {
            return Err("refusing to delete a system directory".into());
        }
        if let Some(parent) = parent_str(canonical) {
            if self.system.contains(&parent) {
                return Err(format!(
                    "refusing to delete a direct child of system directory {parent}"
                ));
            }
            if self.home_parents.contains(&parent) {
                return Err("refusing to delete a user's home directory".into());
            }
        }
        if let Some(p) = self.precious.iter().find(|p| is_ancestor_or_equal(&c, p)) {
            return Err(format!(
                "refusing to delete {p} or one of its ancestors (protected)"
            ));
        }
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn p() -> Protector {
        Protector::new(Some("/home/alice".into()), &["/data/keep".into()])
    }

    #[test]
    fn refuses_roots_system_dirs_and_their_children() {
        let p = p();
        for bad in [
            "/", "/usr", "/usr/", "/usr/lib", "/etc/ssh", "/var/log", "/home", "/tmp",
        ] {
            assert!(p.check(Path::new(bad)).is_err(), "{bad} should be refused");
        }
    }

    #[test]
    fn refuses_home_its_ancestors_and_other_homes() {
        let p = p();
        assert!(p.check(Path::new("/home/alice")).is_err());
        assert!(p.check(Path::new("/home/bob")).is_err());
        assert!(
            p.check(Path::new("/data")).is_err(),
            "ancestor of configured path"
        );
        assert!(p.check(Path::new("/data/keep")).is_err());
    }

    #[test]
    fn allows_ordinary_targets() {
        let p = p();
        for ok in [
            "/home/alice/project",
            "/tmp/build",
            "/opt/app",
            "/var/tmp/x",
            "/data/other",
            "/srv/www/site",
        ] {
            assert!(p.check(Path::new(ok)).is_ok(), "{ok} should be allowed");
        }
    }

    /// After `sudo`, HOME is usually /root. The invoking user's home must
    /// still be refused: by the `/home/*` rule, and — for homes elsewhere —
    /// because the elevated child gets it via `--protect`.
    #[test]
    fn user_home_stays_protected_when_running_as_root() {
        let root = Protector::new(Some("/root".into()), &["/data/alice".into()]);
        for bad in ["/home/alice", "/home", "/data/alice", "/data", "/root"] {
            assert!(
                root.check(Path::new(bad)).is_err(),
                "{bad} should be refused"
            );
        }
        assert!(root.check(Path::new("/home/alice/project")).is_ok());
        assert!(root.check(Path::new("/data/alice/tmp")).is_ok());
    }

    #[test]
    fn ancestor_check_respects_component_boundaries() {
        let p = Protector::new(None, &["/data/keep".into()]);
        assert!(p.check(Path::new("/data/kee")).is_ok());
    }
}
