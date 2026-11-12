//! Offer to re-run the whole command as root when entries are blocked only
//! by ownership / permissions (Linux).
//!
//! Nothing is deleted before elevating: the child re-analyzes from scratch,
//! shows its own summary and asks again. The parent only waits for it and
//! passes its exit code on. Everything here except [`run`] is pure, so the
//! offer logic and the child's command line are unit-tested.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::model::{walk, Plan, Status};
use crate::summary::{category, Category};
use crate::ui::human_bytes;

/// Program used to gain root (`elevate = "…"` in the config).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tool {
    #[default]
    Sudo,
    Doas,
    Run0,
}

impl Tool {
    pub fn program(self) -> &'static str {
        match self {
            Tool::Sudo => "sudo",
            Tool::Doas => "doas",
            Tool::Run0 => "run0",
        }
    }
}

/// Blocked entries of a plan, for the prompt.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct BlockedStats {
    pub count: usize,
    pub bytes: u64,
    /// Blocked entries that root could remove ([`crate::model::Blocked::elevation_would_help`]).
    pub elevatable: usize,
    /// Count per [`crate::model::Blocked::category_label`], in order of first appearance.
    pub labels: Vec<(&'static str, usize)>,
    /// Size of what would be deleted / shredded now.
    pub rest_bytes: u64,
}

pub fn blocked_stats(plan: &Plan) -> BlockedStats {
    let mut s = BlockedStats::default();
    for root in &plan.roots {
        let mut rel = PathBuf::new();
        walk(
            &root.node,
            &mut rel,
            &mut |n, _| match (category(n), &n.status) {
                (Category::Blocked, Status::Blocked(b)) => {
                    s.count += 1;
                    s.bytes += n.disk;
                    if b.elevation_would_help() {
                        s.elevatable += 1;
                    }
                    let l = b.category_label();
                    match s.labels.iter_mut().find(|(k, _)| *k == l) {
                        Some((_, c)) => *c += 1,
                        None => s.labels.push((l, 1)),
                    }
                }
                (Category::Delete | Category::Shred | Category::Opaque, _) => {
                    s.rest_bytes += n.disk
                }
                _ => {}
            },
        );
    }
    s
}

/// Everything that decides whether `[e] elevate` is offered.
#[derive(Clone, Copy, Debug)]
pub struct OfferCtx {
    /// Already root / Administrator.
    pub elevated: bool,
    /// `--yes` / `-f`: never prompt, never elevate.
    pub assume_yes: bool,
    pub stdin_tty: bool,
    pub check: bool,
    /// Elevation is implemented on this platform (Linux).
    pub supported: bool,
    /// The configured tool was found in PATH.
    pub tool_found: bool,
}

pub fn should_offer(c: OfferCtx, stats: &BlockedStats) -> bool {
    c.supported
        && !c.elevated
        && !c.assume_yes
        && c.stdin_tty
        && !c.check
        && c.tool_found
        && stats.elevatable > 0
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The blocked-entries prompt. `delete_rest`: something can be deleted now
/// (offer `y`); `elevate`: offer `e` (see [`should_offer`]).
pub fn prompt(stats: &BlockedStats, delete_rest: bool, elevate: Option<Tool>) -> String {
    let breakdown: Vec<String> = stats
        .labels
        .iter()
        .map(|(l, n)| match l.strip_prefix("need ") {
            Some(what) if *n == 1 => format!("1 needs {what}"),
            _ => format!("{n} {l}"),
        })
        .collect();
    let mut q = format!(
        "\nPlan incomplete: {} ({} on disk) blocked — {}.",
        plural(stats.count, "entry", "entries"),
        human_bytes(stats.bytes),
        breakdown.join(", ")
    );
    if delete_rest {
        q += &format!(
            "\n  [y] delete the rest ({} on disk)",
            human_bytes(stats.rest_bytes)
        );
    } else {
        q += "\n  Nothing else can be deleted with your rights.";
    }
    if let Some(t) = elevate {
        q += &format!(
            "\n  [e] elevate: re-run with {} (root can remove {} of {})",
            t.program(),
            stats.elevatable,
            stats.count
        );
    }
    q += "\n  [r] re-check\n  [N] cancel\n>";
    q
}

/// How the elevated child gets the config the parent used. sudo usually
/// resets HOME (and drops XDG_CONFIG_HOME), so the child must not look up the
/// default location itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChildConfig {
    /// The command line already says `--config` / `--no-config`.
    AsGiven,
    /// Pass this (absolute) path with `--config`.
    Path(PathBuf),
    /// The parent read no config file: pass `--no-config`.
    None,
}

/// Decide [`ChildConfig`] from the parent's arguments and the default config
/// location (`default` only counts if it exists, like `config::load`).
pub fn child_config(
    explicit: bool,
    no_config: bool,
    default: Option<PathBuf>,
    exists: impl Fn(&Path) -> bool,
) -> ChildConfig {
    if explicit || no_config {
        return ChildConfig::AsGiven;
    }
    match default {
        Some(p) if exists(&p) => ChildConfig::Path(p),
        _ => ChildConfig::None,
    }
}

/// The command line of the elevated child: `<tool> <exe> <added> <user args…>`.
/// The added options go before the user's arguments, so a `--` among them
/// cannot turn them into paths. `home` is the invoking user's home, passed as
/// `--protect` because the child sees root's HOME. The user's arguments are
/// passed unchanged — in particular, `--yes` is never added.
pub fn child_command(
    tool: &Path,
    exe: &Path,
    config: &ChildConfig,
    home: Option<&Path>,
    user_args: &[OsString],
) -> Vec<OsString> {
    let mut v: Vec<OsString> = vec![tool.into(), exe.into()];
    match config {
        ChildConfig::AsGiven => {}
        ChildConfig::Path(p) => {
            v.push("--config".into());
            v.push(p.into());
        }
        ChildConfig::None => v.push("--no-config".into()),
    }
    if let Some(h) = home {
        v.push("--protect".into());
        v.push(h.into());
    }
    v.extend(user_args.iter().cloned());
    v
}

/// First executable `name` in a `PATH`-style list.
pub fn find_in_path(name: &str, path: Option<&OsStr>) -> Option<PathBuf> {
    std::env::split_paths(path?)
        .filter(|d| d.is_absolute())
        .map(|d| d.join(name))
        .find(|p| is_executable(p))
}

#[cfg(unix)]
fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(p: &Path) -> bool {
    p.is_file()
}

/// Run the child and return its exit code (128 + signal if it was killed).
#[cfg(unix)]
pub fn run(cmd: &[OsString]) -> Result<u8, String> {
    use std::os::unix::process::ExitStatusExt;
    let (prog, args) = cmd.split_first().ok_or("empty command")?;
    let status = std::process::Command::new(prog)
        .args(args)
        .status()
        .map_err(|e| format!("cannot run {}: {e}", Path::new(prog).display()))?;
    Ok(match (status.code(), status.signal()) {
        (Some(c), _) => c.clamp(0, 255) as u8,
        (None, Some(sig)) => (128 + sig).clamp(0, 255) as u8,
        _ => 1,
    })
}

/// For display: the child's command line, separated by spaces.
pub fn display(cmd: &[OsString]) -> String {
    cmd.iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Blocked, Kind, Node, ObjectId, Root};

    fn file(name: &str, size: u64, b: Option<Blocked>) -> Node {
        let mut n = Node::new(name.into(), Kind::File, ObjectId::default());
        n.size = size;
        n.disk = size;
        if let Some(b) = b {
            n.block(b);
        }
        n
    }

    fn plan() -> Plan {
        let owner = || "root".to_string();
        let mut d = Node::new("d".into(), Kind::Dir, ObjectId::default());
        d.children = vec![
            file(
                "a",
                100,
                Some(Blocked::ParentNotWritable { owner: owner() }),
            ),
            file("b", 200, Some(Blocked::Immutable)),
            file(
                "c",
                300,
                Some(Blocked::SecretNotWritable { owner: owner() }),
            ),
            file("e", 1000, None),
            file("f", 2000, None),
        ];
        crate::model::finalize(&mut d);
        Plan {
            roots: vec![Root {
                given: "d".into(),
                parent: "/t".into(),
                canonical: "/t/d".into(),
                node: d,
            }],
            ..Default::default()
        }
    }

    fn ctx() -> OfferCtx {
        OfferCtx {
            elevated: false,
            assume_yes: false,
            stdin_tty: true,
            check: false,
            supported: true,
            tool_found: true,
        }
    }

    #[test]
    fn stats_classify_blocked_entries() {
        let s = blocked_stats(&plan());
        assert_eq!(s.count, 3);
        assert_eq!(s.bytes, 600);
        assert_eq!(s.elevatable, 2);
        assert_eq!(s.labels, vec![("need root", 2), ("immutable", 1)]);
        assert_eq!(s.rest_bytes, 3000);
    }

    #[test]
    fn offered_only_when_it_can_help_and_may_be_asked() {
        let s = blocked_stats(&plan());
        assert!(should_offer(ctx(), &s));
        for c in [
            OfferCtx {
                elevated: true,
                ..ctx()
            },
            OfferCtx {
                assume_yes: true,
                ..ctx()
            },
            OfferCtx {
                stdin_tty: false,
                ..ctx()
            },
            OfferCtx {
                check: true,
                ..ctx()
            },
            OfferCtx {
                supported: false,
                ..ctx()
            },
            OfferCtx {
                tool_found: false,
                ..ctx()
            },
        ] {
            assert!(!should_offer(c, &s), "{c:?}");
        }
        let only_immutable = BlockedStats {
            count: 1,
            elevatable: 0,
            ..Default::default()
        };
        assert!(!should_offer(ctx(), &only_immutable));
    }

    #[test]
    fn prompt_lists_the_choices() {
        let s = blocked_stats(&plan());
        let q = prompt(&s, true, Some(Tool::Sudo));
        assert!(q.contains(
            "Plan incomplete: 3 entries (600 B on disk) blocked — 2 need root, 1 immutable."
        ));
        assert!(q.contains("[y] delete the rest (2.9 KiB on disk)"));
        assert!(q.contains("[e] elevate: re-run with sudo (root can remove 2 of 3)"));
        assert!(q.contains("[r] re-check"));
        assert!(q.contains("[N] cancel"));
        let q = prompt(&s, false, None);
        assert!(!q.contains("[y]") && !q.contains("[e]"));
        let one = BlockedStats {
            count: 1,
            elevatable: 1,
            labels: vec![("need root", 1)],
            ..Default::default()
        };
        assert!(prompt(&one, true, None).contains("1 entry (0 B on disk) blocked — 1 needs root."));
    }

    #[test]
    fn child_config_survives_elevation() {
        let def = || Some(PathBuf::from("/home/u/.config/rmshred/config.toml"));
        assert_eq!(
            child_config(true, false, def(), |_| true),
            ChildConfig::AsGiven
        );
        assert_eq!(
            child_config(false, true, def(), |_| true),
            ChildConfig::AsGiven
        );
        assert_eq!(
            child_config(false, false, def(), |_| true),
            ChildConfig::Path(def().unwrap())
        );
        // No config file: root must not pick up /root/.config/… either.
        assert_eq!(
            child_config(false, false, def(), |_| false),
            ChildConfig::None
        );
        assert_eq!(
            child_config(false, false, None, |_| true),
            ChildConfig::None
        );
    }

    #[test]
    fn child_command_reruns_the_same_arguments() {
        let args: Vec<OsString> = vec!["-v".into(), "--".into(), "--config".into()];
        let cmd = child_command(
            Path::new("/usr/bin/sudo"),
            Path::new("/opt/rmshred"),
            &ChildConfig::Path("/home/u/c.toml".into()),
            Some(Path::new("/home/u")),
            &args,
        );
        let want: Vec<OsString> = [
            "/usr/bin/sudo",
            "/opt/rmshred",
            "--config",
            "/home/u/c.toml",
            "--protect",
            "/home/u",
            "-v",
            "--",
            "--config",
        ]
        .iter()
        .map(OsString::from)
        .collect();
        assert_eq!(cmd, want);

        let cmd = child_command(
            Path::new("sudo"),
            Path::new("rmshred"),
            &ChildConfig::None,
            None,
            &["x".into()],
        );
        assert_eq!(
            cmd,
            ["sudo", "rmshred", "--no-config", "x"].map(OsString::from)
        );

        let cmd = child_command(
            Path::new("sudo"),
            Path::new("rmshred"),
            &ChildConfig::AsGiven,
            None,
            &["--config".into(), "c".into(), "x".into()],
        );
        assert_eq!(
            cmd,
            ["sudo", "rmshred", "--config", "c", "x"].map(OsString::from)
        );
        assert!(!cmd.iter().any(|a| a == "--yes" || a == "-y"));
    }

    #[cfg(unix)]
    #[test]
    fn finds_programs_in_path() {
        let path = std::env::join_paths(["relative", "/nonexistent", "/bin", "/usr/bin"]).unwrap();
        assert!(find_in_path("sh", Some(&path)).is_some());
        assert!(find_in_path("no-such-program-xyz", Some(&path)).is_none());
        assert!(find_in_path("sh", None).is_none());
    }
}
