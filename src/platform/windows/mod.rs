//! Windows backend: handle-relative `NtCreateFile`, POSIX-semantics deletes,
//! probe-opens for the analysis, Restart Manager for lock holders,
//! backup/restore privileges and ownership for ACL-blocked entries.
//!
//! Status: compiles (cross-checked from Linux); not yet executed on Windows.

mod exec;
mod scan;
mod storage;
mod sys;

use std::path::Path;

pub use exec::execute;
pub use scan::analyze;

pub fn is_elevated() -> bool {
    sys::is_elevated()
}

/// Owners are not collected on Windows; kept for a uniform interface.
pub fn user_name(uid: u32) -> String {
    uid.to_string()
}

/// PowerShell turns `'.\Dir Name\'` into `".\Dir Name\"` for native programs,
/// and the C runtime reads `\"` as a literal quote — the path then contains
/// a `"` (illegal in Windows names) and swallows following arguments.
pub(crate) fn detect_quote_mangling(p: &Path) -> Option<String> {
    let s = p.to_string_lossy();
    s.contains('"').then(|| {
        format!(
            "path contains a '\"': {s}\n  PowerShell mangles quoted paths ending in a backslash; \
             drop the trailing '\\' (e.g. '.\\Dir Name')"
        )
    })
}
