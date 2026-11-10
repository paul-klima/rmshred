//! Linux backend: fd-relative operations via `rustix`.

mod exec;
mod scan;
mod storage;
mod sys;

pub use exec::execute;
pub use scan::analyze;

/// Linux has no separate elevation concept for rmshred (root is root).
pub fn is_elevated() -> bool {
    sys::euid() == 0
}
