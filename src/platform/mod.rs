//! Platform backends. Each provides:
//! - `analyze(paths, ctx, protector) -> Plan` (phase 1, read-only)
//! - `execute(plan, ctx, sink)` (phase 2)
//! - `is_elevated() -> bool`

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows;
#[cfg(windows)]
pub use self::windows::*;

#[cfg(not(any(target_os = "linux", windows)))]
compile_error!("rmshred supports Linux and Windows only");
