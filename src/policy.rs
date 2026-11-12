//! Plan-wide policies applied between analysis and confirmation.

use crate::model::{finalize, Action, Blocked, Fixes, Node, Plan, SecretReason, Status};
use crate::options::ShredAll;
use crate::storage::{StorageClass, StorageInfo};

/// `--shred-all` files on best-effort storage: (count, bytes).
pub fn shred_all_best_effort(plan: &Plan) -> (usize, u64) {
    let mut acc = (0, 0);
    for r in &plan.roots {
        visit(&r.node, &mut |n| {
            if is_shred_all(n) && class(&plan.storages, n) == StorageClass::BestEffort {
                acc.0 += 1;
                acc.1 += n.size;
            }
        });
    }
    acc
}

/// Decision 9: downgrade `--shred-all` overwrites to plain deletes where
/// they don't help. Ineffective storage is always downgraded in `auto` mode;
/// best-effort storage only if `downgrade_best_effort`. Secrets detected by
/// name or content are never downgraded. Returns the number downgraded.
pub fn apply_shred_all(plan: &mut Plan, mode: ShredAll, downgrade_best_effort: bool) -> usize {
    if mode != ShredAll::Auto {
        return 0;
    }
    let storages = plan.storages.clone();
    let mut downgraded = 0;
    for r in &mut plan.roots {
        visit_mut(&mut r.node, &mut |n| {
            if !is_shred_all(n) {
                return;
            }
            let c = class(&storages, n);
            if c == StorageClass::Ineffective
                || (c == StorageClass::BestEffort && downgrade_best_effort)
            {
                n.action = Action::Delete;
                n.secret = None;
                n.fixes.remove(Fixes::OWNER_WRITE);
                n.fixes.remove(Fixes::CLEAR_READONLY);
                if matches!(n.status, Status::Blocked(Blocked::SecretNotWritable { .. })) {
                    n.status = Status::Ready;
                }
                downgraded += 1;
            }
        });
        finalize(&mut r.node);
    }
    downgraded
}

fn is_shred_all(n: &Node) -> bool {
    n.action == Action::Shred && n.secret == Some(SecretReason::ShredAll)
}

fn class(s: &[StorageInfo], n: &Node) -> StorageClass {
    s.get(n.storage)
        .map(|i| i.class)
        .unwrap_or(StorageClass::BestEffort)
}

fn visit(n: &Node, f: &mut impl FnMut(&Node)) {
    f(n);
    for c in &n.children {
        visit(c, f);
    }
}

fn visit_mut(n: &mut Node, f: &mut impl FnMut(&mut Node)) {
    f(n);
    for c in &mut n.children {
        visit_mut(c, f);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Kind, ObjectId, Root};
    use crate::storage::StorageInfo;

    fn plan_with(class: StorageClass, reason: SecretReason) -> Plan {
        let mut n = Node::new("f".into(), Kind::File, ObjectId::default());
        n.action = Action::Shred;
        n.secret = Some(reason);
        Plan {
            roots: vec![Root {
                given: "f".into(),
                parent: ".".into(),
                canonical: "/f".into(),
                node: n,
            }],
            storages: vec![StorageInfo {
                class,
                description: String::new(),
                note: None,
                delete_note: None,
            }],
            ..Default::default()
        }
    }

    #[test]
    fn ineffective_storage_downgrades_shred_all_but_not_secrets() {
        let mut p = plan_with(StorageClass::Ineffective, SecretReason::ShredAll);
        assert_eq!(apply_shred_all(&mut p, ShredAll::Auto, false), 1);
        assert_eq!(p.roots[0].node.action, Action::Delete);

        let mut p = plan_with(StorageClass::Ineffective, SecretReason::Name(".env".into()));
        assert_eq!(apply_shred_all(&mut p, ShredAll::Auto, true), 0);
        assert_eq!(p.roots[0].node.action, Action::Shred);
    }

    #[test]
    fn always_and_effective_keep_overwriting() {
        let mut p = plan_with(StorageClass::Ineffective, SecretReason::ShredAll);
        assert_eq!(apply_shred_all(&mut p, ShredAll::Always, true), 0);
        let mut p = plan_with(StorageClass::Effective, SecretReason::ShredAll);
        assert_eq!(apply_shred_all(&mut p, ShredAll::Auto, true), 0);
    }

    #[test]
    fn best_effort_only_downgraded_on_request() {
        let mut p = plan_with(StorageClass::BestEffort, SecretReason::ShredAll);
        assert_eq!(shred_all_best_effort(&p).0, 1);
        assert_eq!(apply_shred_all(&mut p, ShredAll::Auto, false), 0);
        assert_eq!(apply_shred_all(&mut p, ShredAll::Auto, true), 1);
    }
}
