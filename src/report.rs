//! Execution results, progress and the optional log file.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};

#[derive(Default)]
pub struct Report {
    pub files_deleted: AtomicU64,
    pub files_shredded: AtomicU64,
    pub dirs_removed: AtomicU64,
    pub bytes_overwritten: AtomicU64,
    /// Entries found inside opaque directories after making them readable.
    pub discovered: AtomicU64,
    /// Entries left untouched because of an interrupt.
    pub not_reached: AtomicU64,
    /// Entries intentionally left (blocked, skipped, kept directories),
    /// including ones discovered in opaque directories.
    pub kept: AtomicU64,
    /// Windows: entries whose owner/ACL was replaced (last resort).
    pub ownership_changed: AtomicU64,
    pub interrupted: AtomicBool,
    pub failures: Mutex<Vec<(PathBuf, String)>>,
}

impl Report {
    pub fn failure_count(&self) -> usize {
        self.failures.lock().map(|f| f.len()).unwrap_or(0)
    }
    pub fn removed(&self) -> u64 {
        self.files_deleted.load(Ordering::Relaxed)
            + self.files_shredded.load(Ordering::Relaxed)
            + self.dirs_removed.load(Ordering::Relaxed)
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Done {
    Deleted,
    Shredded(u64),
    DirRemoved,
}

/// Receives every outcome during execution.
pub struct Sink {
    pub report: Report,
    progress: Option<ProgressBar>,
    log: Option<Mutex<BufWriter<File>>>,
    verbose: bool,
}

impl Sink {
    pub fn new(total: u64, show_progress: bool, verbose: bool, log: Option<File>) -> Self {
        let progress = show_progress.then(|| {
            let pb = ProgressBar::with_draw_target(Some(total), ProgressDrawTarget::stderr());
            pb.set_style(
                ProgressStyle::with_template(
                    "{spinner} [{elapsed_precise}] {wide_bar} {pos}/{len} {per_sec}",
                )
                .expect("valid template"),
            );
            pb
        });
        Sink {
            report: Report::default(),
            progress,
            log: log.map(|f| Mutex::new(BufWriter::new(f))),
            verbose,
        }
    }

    fn log_line(&self, what: &str, rel: &Path, detail: &str) {
        if let Some(log) = &self.log {
            if let Ok(mut w) = log.lock() {
                let ts = humantime::format_rfc3339_seconds(std::time::SystemTime::now());
                let _ = writeln!(w, "{ts}\t{what}\t{}\t{detail}", rel.display());
            }
        }
    }

    pub fn ok(&self, rel: &Path, done: Done) {
        let r = &self.report;
        let what = match done {
            Done::Deleted => {
                r.files_deleted.fetch_add(1, Ordering::Relaxed);
                "deleted"
            }
            Done::Shredded(bytes) => {
                r.files_shredded.fetch_add(1, Ordering::Relaxed);
                r.bytes_overwritten.fetch_add(bytes, Ordering::Relaxed);
                "shredded"
            }
            Done::DirRemoved => {
                r.dirs_removed.fetch_add(1, Ordering::Relaxed);
                "rmdir"
            }
        };
        self.log_line(what, rel, "");
        if self.verbose {
            self.println(&format!("{what:>8} {}", rel.display()));
        }
        self.tick();
    }

    pub fn fail(&self, rel: &Path, err: impl Into<String>) {
        let err = err.into();
        self.log_line("FAILED", rel, &err);
        if let Ok(mut f) = self.report.failures.lock() {
            f.push((rel.to_path_buf(), err));
        }
        self.tick();
    }

    /// Entry intentionally left (blocked/skipped/kept): only advances progress.
    pub fn skip(&self, rel: &Path, why: &str) {
        self.report.kept.fetch_add(1, Ordering::Relaxed);
        self.log_line("kept", rel, why);
        self.tick();
    }

    /// Windows last resort: owner and DACL were replaced. Always logged and
    /// reported, even if the entry is deleted afterwards.
    pub fn ownership_changed(&self, rel: &Path) {
        self.report
            .ownership_changed
            .fetch_add(1, Ordering::Relaxed);
        self.log_line("ownership-changed", rel, "");
        self.println(&format!("ownership taken: {}", rel.display()));
    }

    pub fn not_reached(&self, n: u64) {
        self.report.not_reached.fetch_add(n, Ordering::Relaxed);
        self.report.interrupted.store(true, Ordering::Relaxed);
    }

    pub fn discovered(&self, n: u64) {
        self.report.discovered.fetch_add(n, Ordering::Relaxed);
        if let Some(pb) = &self.progress {
            pb.inc_length(n);
        }
    }

    fn tick(&self) {
        if let Some(pb) = &self.progress {
            pb.inc(1);
        }
    }

    pub fn println(&self, s: &str) {
        match &self.progress {
            Some(pb) => pb.println(s),
            None => eprintln!("{s}"),
        }
    }

    pub fn finish(&self) {
        if let Some(pb) = &self.progress {
            pb.finish_and_clear();
        }
        if let Some(log) = &self.log {
            if let Ok(mut w) = log.lock() {
                let _ = w.flush();
            }
        }
    }
}

/// Open the log file with mode 0600 (it contains the names of deleted files).
pub fn open_log(path: &Path) -> std::io::Result<File> {
    let mut o = std::fs::OpenOptions::new();
    o.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
}
