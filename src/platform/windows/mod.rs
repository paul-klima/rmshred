//! Windows backend — implemented in M2 (see docs/design.md, §3.2/§3.3).

use std::path::PathBuf;

use crate::model::Plan;
use crate::options::Ctx;
use crate::protect::Protector;
use crate::report::Sink;

pub fn analyze(paths: &[PathBuf], _ctx: &Ctx, _protector: &Protector) -> Plan {
    let mut plan = Plan::default();
    for p in paths {
        plan.root_errors.push((
            p.clone(),
            "the Windows backend is not implemented yet (M2)".into(),
        ));
    }
    plan
}

pub fn execute(_plan: &Plan, _ctx: &Ctx, _sink: &Sink) {}

pub fn is_elevated() -> bool {
    false
}
