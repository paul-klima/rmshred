//! Command line and the analyze → confirm → execute flow.

use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;

use clap::Parser;

use crate::model::Plan;
use crate::options::{self, Ctx, Excludes, Options, ShredAll};
use crate::preview::{self, Level};
use crate::protect::Protector;
use crate::report::{self, Sink};
use crate::secrets::SecretMatcher;
use crate::summary::{self, Summary};
use crate::ui::{self, human_bytes, Style};
use crate::{config, elevate, platform, policy};

/// Exit codes (also documented in the README).
pub mod exit {
    pub const OK: u8 = 0;
    /// Some entries could not be removed (failed, blocked with --partial, or missing).
    pub const PARTIAL: u8 = 1;
    /// Nothing done: usage error, fatal error, or nothing could be removed.
    pub const ERROR: u8 = 2;
    /// `--check` found blocked entries, or blocked entries without --partial.
    pub const INCOMPLETE: u8 = 3;
    /// The user declined at the prompt.
    pub const ABORTED: u8 = 4;
    pub const INTERRUPTED: u8 = 130;
}

#[derive(Parser, Debug)]
#[command(
    name = "rmshred",
    version,
    about = "Robust rm -rf for Linux and Windows: analyzes first, then deletes; overwrites secret files.",
    long_about = "Robust rm -rf for Linux and Windows.\n\n\
        rmshred first analyzes everything below the given paths and shows what will happen — \
        including entries that cannot be removed with your current rights and why. Nothing is \
        changed before you confirm. Directories are always removed recursively.\n\n\
        The preview shows per target the full path, whether it is gone afterwards, the size on \
        disk, the newest change and the contents by size, followed by warnings (unpushed git \
        work, recent changes, other users' files, space that is not freed). -v adds a size \
        tree, -vv lists every entry. On Linux, entries only root can remove can be handled by \
        re-running elevated ([e] at the prompt).\n\n\
        Detected secret files (keys, .env, credentials, …) are overwritten (3 random passes + \
        1 zero pass, like `shred -n 3 -z -u`) before they are deleted. How effective that is \
        depends on the storage (HDD: effective; SSD: best-effort; copy-on-write: ineffective) \
        and is reported per file.",
    after_help = "Exit codes: 0 done, 1 partial, 2 error, 3 incomplete plan (--check / blocked), \
        4 declined, 130 interrupted."
)]
pub struct Args {
    /// Files or directories to delete
    #[arg(required = true, value_name = "PATH")]
    pub paths: Vec<PathBuf>,

    /// Analyze only, change nothing (exit 3 if something would be blocked)
    #[arg(long, visible_alias = "dry-run")]
    pub check: bool,

    /// Don't ask for confirmation (required when stdin is not a terminal)
    #[arg(short = 'y', long)]
    pub yes: bool,

    /// Like --yes, and ignore paths that don't exist (rm -f)
    #[arg(short = 'f', long)]
    pub force: bool,

    /// Accepted for rm compatibility; recursion is always on
    #[arg(short = 'r', short_alias = 'R', long)]
    pub recursive: bool,

    /// Proceed even if some entries are blocked (default: ask)
    #[arg(long)]
    pub partial: bool,

    /// Never change permissions; entries that need a fix become blocked
    #[arg(long)]
    pub no_fix: bool,

    /// Windows: never use elevated access or take ownership
    #[arg(long)]
    pub no_take_ownership: bool,

    /// Additional secret name pattern (glob, case-insensitive; repeatable)
    #[arg(long = "secret", value_name = "GLOB")]
    pub secret: Vec<String>,

    /// No secret detection: plainly delete everything (fastest)
    #[arg(long)]
    pub no_secrets: bool,

    /// Detect secrets by name only, never read file contents
    #[arg(long)]
    pub no_sniff: bool,

    /// Overwrite EVERY file like a secret. Downgraded to plain delete on
    /// storage where overwriting doesn't help, unless =always
    #[arg(long, value_name = "WHEN", num_args = 0..=1, require_equals = true,
          default_missing_value = "auto", value_parser = ["auto", "always"])]
    pub shred_all: Option<String>,

    /// Random passes before the final zero pass
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..=35))]
    pub passes: Option<u32>,

    /// Keep matching entries (glob; name, or path suffix if it contains '/')
    #[arg(long = "exclude", value_name = "GLOB")]
    pub exclude: Vec<String>,

    /// Descend into other filesystems / mount points
    #[arg(long)]
    pub cross_fs: bool,

    /// Number of worker threads (default: number of CPUs)
    #[arg(short = 'j', long, value_name = "N")]
    pub jobs: Option<usize>,

    /// More detail: -v enriched preview (size tree, largest/newest files,
    /// file types); -vv every entry, and every action during execution
    #[arg(short, long, action = clap::ArgAction::Count)]
    pub verbose: u8,

    /// Also run `git status` in git repos inside the targets to find
    /// uncommitted changes. Runs git there: only for repos you trust.
    /// Refused when running as root / Administrator
    #[arg(long)]
    pub git: bool,

    /// Only print errors (still asks unless --yes)
    #[arg(short, long, conflicts_with = "verbose")]
    pub quiet: bool,

    /// Colour output: auto (only on a terminal and without NO_COLOR), always, never
    #[arg(long, value_name = "WHEN", default_value = "auto", value_parser = ["auto", "always", "never"])]
    pub color: String,

    /// Append a log of every action to FILE (created with mode 0600)
    #[arg(long, value_name = "FILE")]
    pub log: Option<PathBuf>,

    /// Write the analysed plan as JSON to FILE
    #[arg(long, value_name = "FILE")]
    pub plan_out: Option<PathBuf>,

    /// Config file (default: ~/.config/rmshred/config.toml or %APPDATA%\rmshred\config.toml)
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Don't read any config file (not even the default one)
    #[arg(long, conflicts_with = "config")]
    pub no_config: bool,

    /// Additional protected path, like `[protect] paths` in the config (repeatable)
    #[arg(long = "protect", value_name = "PATH")]
    pub protect: Vec<PathBuf>,
}

/// 0 = analysing / prompting (Ctrl-C exits at once, nothing changed),
/// 1 = executing (first Ctrl-C finishes the current entry),
/// 2 = waiting for the elevated child (ignored: the child gets the signal
/// too and handles it; exiting here would leave it running unattended).
static PHASE: AtomicU8 = AtomicU8::new(0);
const PHASE_ELEVATED_CHILD: u8 = 2;

fn install_signal_handler(flag: Arc<AtomicBool>) {
    let _ = ctrlc::set_handler(move || {
        let phase = PHASE.load(Ordering::SeqCst);
        if phase == PHASE_ELEVATED_CHILD {
            return;
        }
        if phase == 0 {
            eprintln!("\nInterrupted — nothing was changed.");
            std::process::exit(exit::INTERRUPTED as i32);
        }
        if flag.swap(true, Ordering::SeqCst) {
            eprintln!(
                "\nInterrupted again — exiting now; the current file may be partially overwritten."
            );
            std::process::exit(exit::INTERRUPTED as i32);
        }
        eprintln!("\nInterrupting after the current entries… (press Ctrl-C again to exit at once)");
    });
}

pub fn run() -> ExitCode {
    let args = Args::parse();
    match run_with(args) {
        Ok(code) => ExitCode::from(code),
        Err(msg) => {
            eprintln!("rmshred: {msg}");
            ExitCode::from(exit::ERROR)
        }
    }
}

fn build_ctx(
    args: &Args,
    cfg: &config::Config,
    interrupted: Arc<AtomicBool>,
) -> Result<Ctx, String> {
    let mut secret_patterns = cfg.secrets.patterns.clone();
    secret_patterns.extend(args.secret.iter().cloned());
    let mut excludes = cfg.exclude.patterns.clone();
    excludes.extend(args.exclude.iter().cloned());
    let passes = args.passes.unwrap_or(cfg.secrets.passes);
    if !(1..=35).contains(&passes) {
        return Err(format!("passes must be between 1 and 35 (got {passes})"));
    }
    Ok(Ctx {
        opts: Options {
            fix: !args.no_fix,
            take_ownership: !args.no_take_ownership,
            secrets: !args.no_secrets,
            sniff: !args.no_sniff && cfg.secrets.sniff,
            shred_all: match args.shred_all.as_deref() {
                None => ShredAll::Off,
                Some("always") => ShredAll::Always,
                Some(_) => ShredAll::Auto,
            },
            passes,
            cross_fs: args.cross_fs,
        },
        secrets: SecretMatcher::new(&secret_patterns, true)
            .map_err(|e| format!("invalid secret pattern: {e}"))?,
        excludes: Excludes::new(&excludes).map_err(|e| format!("invalid exclude pattern: {e}"))?,
        interrupted,
    })
}

fn run_with(args: Args) -> Result<u8, String> {
    if args.git && platform::is_elevated() {
        return Err(
            "--git runs git inside the targets, which can execute code configured in a repo; \
             refusing while elevated"
                .into(),
        );
    }
    let cfg = if args.no_config {
        config::Config::default()
    } else {
        config::load(args.config.as_deref(), options::default_config_path())?
    };
    let interrupted = Arc::new(AtomicBool::new(false));
    let ctx = build_ctx(&args, &cfg, interrupted.clone())?;
    install_signal_handler(interrupted);
    // Scan and execution recurse per directory level: give the workers big
    // stacks (virtual memory, committed on use) and run everything inside
    // the pool, so deep trees don't overflow the 8 MiB main-thread stack.
    let mut pool = rayon::ThreadPoolBuilder::new().stack_size(WORKER_STACK);
    if let Some(j) = args.jobs {
        pool = pool.num_threads(j.max(1));
    }
    let pool = pool.build().map_err(|e| e.to_string())?;
    let mut protected = cfg.protect.paths.clone();
    protected.extend(
        args.protect
            .iter()
            .map(|p| std::path::absolute(p).unwrap_or_else(|_| p.clone())),
    );
    let protector = Protector::new(options::home_dir(), &protected);
    let style = Style::new(&args.color, std::io::stdout().is_terminal());
    let assume_yes = args.yes || args.force;

    loop {
        let mut plan = pool.install(|| platform::analyze(&args.paths, &ctx, &protector));
        check_outputs_outside_targets(&args, &plan)?;
        policy::apply_shred_all(&mut plan, ctx.opts.shred_all, false);

        let missing_fatal = !plan.missing.is_empty() && !args.force;
        for m in &plan.missing {
            if !args.force {
                eprintln!("rmshred: {}: no such file or directory", m.display());
            }
        }
        if plan.roots.is_empty() {
            for (p, e) in &plan.root_errors {
                eprintln!("rmshred: {}: {e}", p.display());
            }
            return Ok(if plan.root_errors.is_empty() && !missing_fatal {
                exit::OK
            } else {
                exit::ERROR
            });
        }

        let mut s = summary::summarize(&plan);
        show(&args, &plan, &s, &style)?;

        if args.check {
            let incomplete = s.blocked_count() > 0 || !plan.root_errors.is_empty() || missing_fatal;
            return Ok(if incomplete {
                exit::INCOMPLETE
            } else {
                exit::OK
            });
        }
        if s.actionable() == 0 {
            // Everything is blocked: if root could remove some of it, offer
            // to re-run elevated (only ever interactively).
            if s.blocked_count() > 0 && !args.partial {
                let stats = elevate::blocked_stats(&plan);
                if let Some(tool) = elevation_offer(&args, &cfg, assume_yes, &stats) {
                    match ui::ask(&elevate::prompt(&stats, false, Some(tool.0))) {
                        Some('e') => return run_elevated(&args, tool),
                        Some('r') => continue,
                        _ => return Ok(exit::INCOMPLETE),
                    }
                }
            }
            if !args.quiet {
                println!("\nNothing to delete.");
            }
            return Ok(if s.blocked_count() > 0 {
                exit::INCOMPLETE
            } else {
                exit::OK
            });
        }

        // Decision 9: --shred-all on best-effort storage.
        let (be_count, be_bytes) = policy::shred_all_best_effort(&plan);
        if be_count > 0 {
            let overwrite = if assume_yes {
                false
            } else {
                require_tty()?;
                let q = format!(
                    "\n--shred-all would overwrite {be_count} file(s) ({}) on best-effort storage (see above) — \
                     slow and possibly without effect.\n[d]elete them plainly (recommended) / [o]verwrite anyway / [a]bort?",
                    human_bytes(be_bytes * (ctx.opts.passes as u64 + 1))
                );
                match ui::ask(&q) {
                    Some('o') => true,
                    Some('d') => false,
                    _ => return Ok(exit::ABORTED),
                }
            };
            if !overwrite {
                let n = policy::apply_shred_all(&mut plan, ctx.opts.shred_all, true);
                if !args.quiet {
                    println!("{n} file(s) will be deleted without overwriting.");
                }
                s = summary::summarize(&plan);
            }
        }

        let blocked = s.blocked_count();
        if blocked > 0 && !args.partial {
            if assume_yes {
                eprintln!("rmshred: {blocked} entr{} blocked; nothing changed. Use --partial to delete the rest.", if blocked == 1 { "y" } else { "ies" });
                return Ok(exit::INCOMPLETE);
            }
            require_tty()?;
            let mut stats = elevate::blocked_stats(&plan);
            // Hard links counted once, as in the preview.
            stats.rest_bytes = s.freed;
            let offer = elevation_offer(&args, &cfg, assume_yes, &stats);
            let answer = ui::ask(&elevate::prompt(&stats, true, offer.as_ref().map(|t| t.0)));
            match (answer, offer) {
                (Some('y'), _) => {}
                (Some('e'), Some(tool)) => return run_elevated(&args, tool),
                (Some('r'), _) => continue,
                _ => return Ok(exit::ABORTED),
            }
        } else if !assume_yes {
            require_tty()?;
            let q = format!(
                "\nDelete {} ({} entries, {} on disk{})? [y/N]",
                style.bold(&preview::target_label(&plan)),
                preview::thousands(s.actionable()),
                style.bold(&human_bytes(s.freed)),
                if s.shred > 0 {
                    format!(", {} overwritten first", s.shred)
                } else {
                    String::new()
                }
            );
            if ui::ask(&q) != Some('y') {
                return Ok(exit::ABORTED);
            }
        }
        return pool.install(|| execute(&args, &plan, &ctx, &s, &style, missing_fatal));
    }
}

/// The elevation tool and its resolved path, if `[e] elevate` should be
/// offered (see `elevate::should_offer`). Linux only.
fn elevation_offer(
    args: &Args,
    cfg: &config::Config,
    assume_yes: bool,
    stats: &elevate::BlockedStats,
) -> Option<(elevate::Tool, PathBuf)> {
    let supported = cfg!(target_os = "linux");
    let tool_path = if supported {
        elevate::find_in_path(cfg.elevate.program(), std::env::var_os("PATH").as_deref())
    } else {
        None
    };
    let c = elevate::OfferCtx {
        elevated: platform::is_elevated(),
        assume_yes,
        stdin_tty: ui::stdin_is_tty(),
        check: args.check,
        supported,
        tool_found: tool_path.is_some(),
    };
    if elevate::should_offer(c, stats) {
        tool_path.map(|p| (cfg.elevate, p))
    } else {
        None
    }
}

/// Re-run the whole command (same arguments, same directory) as root and
/// return the child's exit code. Nothing has been changed at this point; the
/// child analyzes from scratch and asks for confirmation itself.
fn run_elevated(args: &Args, (tool, tool_path): (elevate::Tool, PathBuf)) -> Result<u8, String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot locate rmshred itself: {e}"))?;
    let default = options::default_config_path().map(|p| std::path::absolute(&p).unwrap_or(p));
    let config = elevate::child_config(args.config.is_some(), args.no_config, default, |p| {
        p.exists()
    });
    let home = options::home_dir();
    let user_args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let cmd = elevate::child_command(&tool_path, &exe, &config, home.as_deref(), &user_args);
    eprintln!(
        "\nNothing was changed. Re-running as root with {}:\n  {}\n",
        tool.program(),
        elevate::display(&cmd)
    );
    PHASE.store(PHASE_ELEVATED_CHILD, Ordering::SeqCst);
    #[cfg(unix)]
    {
        elevate::run(&cmd)
    }
    #[cfg(not(unix))]
    {
        Err("elevation is not supported on this platform".into())
    }
}

/// Stack size of the worker threads (see `run_with`).
const WORKER_STACK: usize = 256 * 1024 * 1024;

/// `--log` / `--plan-out` must not live inside a target: the directory could
/// not be removed afterwards, and the log would be deleted with it.
fn check_outputs_outside_targets(args: &Args, plan: &Plan) -> Result<(), String> {
    let outputs = [
        args.log.as_ref().map(|p| ("--log", p)),
        args.plan_out
            .as_ref()
            .filter(|_| !args.check)
            .map(|p| ("--plan-out", p)),
    ];
    for (flag, p) in outputs.into_iter().flatten() {
        let parent = p
            .parent()
            .filter(|x| !x.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));
        let Ok(dir) = std::fs::canonicalize(parent) else {
            continue;
        };
        let full = dir.join(p.file_name().unwrap_or_default());
        if let Some(r) = plan.roots.iter().find(|r| full.starts_with(&r.canonical)) {
            return Err(format!(
                "{flag} {} is inside the target {}; put it elsewhere",
                p.display(),
                r.given.display()
            ));
        }
    }
    Ok(())
}

fn require_tty() -> Result<(), String> {
    if ui::stdin_is_tty() {
        Ok(())
    } else {
        Err("confirmation required but stdin is not a terminal; use --yes (or --check to only analyze)".into())
    }
}

fn show(args: &Args, plan: &Plan, s: &Summary, style: &Style) -> Result<(), String> {
    if let Some(p) = &args.plan_out {
        let mut f =
            std::fs::File::create(p).map_err(|e| format!("cannot write {}: {e}", p.display()))?;
        summary::write_plan_json(plan, &mut f).map_err(|e| e.to_string())?;
    }
    if args.quiet {
        for (p, e) in &plan.root_errors {
            eprintln!("rmshred: {}: {e}", p.display());
        }
        return Ok(());
    }
    let repos = crate::vcs::check(plan, args.git);
    let view = preview::View {
        plan,
        summary: s,
        repos: &repos,
        level: Level::from_count(args.verbose),
        style,
    };
    let mut out = std::io::stdout().lock();
    match preview::render(&view, &mut out).and_then(|()| out.flush()) {
        // `rmshred -vv … | head`: the reader is gone, that's fine.
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        r => r.map_err(|e| e.to_string()),
    }
}

fn execute(
    args: &Args,
    plan: &Plan,
    ctx: &Ctx,
    s: &Summary,
    style: &Style,
    missing: bool,
) -> Result<u8, String> {
    let log = match &args.log {
        Some(p) => {
            Some(report::open_log(p).map_err(|e| format!("cannot open log {}: {e}", p.display()))?)
        }
        None => None,
    };
    let per_action = args.verbose >= 2;
    let progress = !args.quiet && !per_action && std::io::stderr().is_terminal();
    let sink = Sink::new(s.entries as u64, progress, per_action, log);
    PHASE.store(1, Ordering::SeqCst);
    platform::execute(plan, ctx, &sink);
    sink.finish();

    let r = &sink.report;
    let failures = r.failures.lock().map(|f| f.clone()).unwrap_or_default();
    let ld = |a: &std::sync::atomic::AtomicU64| a.load(Ordering::Relaxed);
    let kept = ld(&r.kept) as usize;
    if !args.quiet {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(
            out,
            "\n{} {} files, {} directories; shredded {} file(s) ({} written)",
            style.bold("Removed"),
            ld(&r.files_deleted),
            ld(&r.dirs_removed),
            ld(&r.files_shredded),
            human_bytes(ld(&r.bytes_overwritten)),
        );
        if ld(&r.ownership_changed) > 0 {
            let _ = writeln!(
                out,
                "  {} ownership and ACL replaced on {} entr(y/ies) (see log / output above)",
                style.yellow("⚠"),
                ld(&r.ownership_changed)
            );
        }
        if ld(&r.discovered) > 0 {
            let _ = writeln!(
                out,
                "  {} entries found in directories made readable",
                ld(&r.discovered)
            );
        }
        if kept > 0 {
            let _ = writeln!(
                out,
                "  kept: {kept} (blocked, skipped, or directories containing them)"
            );
        }
    }
    for (p, e) in failures.iter().take(50) {
        eprintln!("  {} {}: {e}", style.red("✗"), p.display());
    }
    if failures.len() > 50 {
        eprintln!("  … and {} more failures", failures.len() - 50);
    }
    if r.interrupted.load(Ordering::Relaxed) || ctx.interrupted() {
        eprintln!("Interrupted: {} entries not processed.", ld(&r.not_reached));
        return Ok(exit::INTERRUPTED);
    }
    Ok(
        if failures.is_empty() && kept == 0 && plan.root_errors.is_empty() && !missing {
            exit::OK
        } else if r.removed() == 0 && !failures.is_empty() {
            exit::ERROR
        } else {
            exit::PARTIAL
        },
    )
}
