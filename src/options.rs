//! Resolved options shared by analysis and execution.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};

use crate::secrets::SecretMatcher;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ShredAll {
    Off,
    /// Downgraded on storage where it doesn't help (decision 9).
    Auto,
    Always,
}

pub struct Options {
    pub fix: bool,
    pub take_ownership: bool,
    pub secrets: bool,
    pub sniff: bool,
    pub shred_all: ShredAll,
    pub passes: u32,
    pub cross_fs: bool,
}

/// Everything analysis and execution need besides the plan itself.
pub struct Ctx {
    pub opts: Options,
    pub secrets: SecretMatcher,
    pub excludes: Excludes,
    pub interrupted: Arc<AtomicBool>,
}

impl Ctx {
    pub fn interrupted(&self) -> bool {
        self.interrupted.load(Ordering::Relaxed)
    }
}

/// `--exclude` patterns, with the same name/path rules as secret patterns.
pub struct Excludes {
    names: GlobSet,
    paths: GlobSet,
    any: bool,
}

impl Excludes {
    pub fn new(patterns: &[String]) -> Result<Self, globset::Error> {
        let (mut names, mut paths) = (GlobSetBuilder::new(), GlobSetBuilder::new());
        for p in patterns {
            let p = p.replace('\\', "/");
            let p = p.trim_end_matches('/');
            if p.contains('/') {
                paths.add(
                    GlobBuilder::new(&format!("**/{}", p.trim_start_matches('/')))
                        .literal_separator(true)
                        .build()?,
                );
            } else {
                names.add(GlobBuilder::new(p).literal_separator(true).build()?);
            }
        }
        Ok(Excludes {
            names: names.build()?,
            paths: paths.build()?,
            any: !patterns.is_empty(),
        })
    }

    pub fn is_excluded(&self, rel: &str, name: &str) -> bool {
        self.any && (self.names.is_match(name) || self.paths.is_match(rel))
    }
}

/// Where the optional config file lives.
pub fn default_config_path() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA").map(|d| PathBuf::from(d).join("rmshred").join("config.toml"))
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .map(|d| d.join("rmshred").join("config.toml"))
    }
}

pub fn home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    let h = std::env::var_os("USERPROFILE");
    #[cfg(not(windows))]
    let h = std::env::var_os("HOME");
    h.map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .map(|p| std::fs::canonicalize(&p).unwrap_or(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excludes_by_name_and_path() {
        let e = Excludes::new(&["*.log".into(), "build/cache".into()]).unwrap();
        assert!(e.is_excluded("p/a.log", "a.log"));
        assert!(e.is_excluded("p/build/cache", "cache"));
        assert!(!e.is_excluded("p/cache", "cache"));
        assert!(!Excludes::new(&[]).unwrap().is_excluded("x", "x"));
    }
}
