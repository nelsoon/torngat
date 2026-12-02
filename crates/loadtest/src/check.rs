//! What each fake node checks in the sets it receives, and how they are compared with the API's
//! view.
//!
//! In the scenarios this tool runs, an instance is placed once and never moves to another node,
//! and a uid is never used again. So, beside "the latest set equals the API's view once the
//! system has settled", these are definite failures whenever they are seen:
//!
//! - a set holds an instance whose `status.node` is another node, or the same uid twice;
//! - a set holds an older generation of an instance than one the node already got;
//! - a node got an instance that the API places on another node;
//! - a set left out an instance the node had, while the API still places it on that node (a real
//!   agent would have stopped it).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use time::OffsetDateTime;
use torngat_api::compute::Instance;
use uuid::Uuid;

/// The API's view: each instance's node and generation.
pub type ApiView = HashMap<Uuid, (Option<String>, u64)>;

/// What one node received over the run.
#[derive(Debug, Default)]
pub struct NodeView {
    /// Its latest set: uid and generation.
    pub current: BTreeMap<Uuid, u64>,
    /// The highest generation it ever got of each instance.
    seen: HashMap<Uuid, u64>,
    /// Instances a set left out after the node had them.
    dropped: BTreeSet<Uuid>,
    /// Failures already reported, so that each is reported once.
    reported: BTreeSet<(Uuid, &'static str)>,
    /// It has received a set since it started.
    pub has_set: bool,
}

/// An instance that reached the node for the first time (or at a newer generation): how long
/// after its last change through the API.
#[derive(Debug, PartialEq)]
pub struct Delivered {
    pub created: bool,
    pub after: Option<std::time::Duration>,
}

impl NodeView {
    /// Takes a set of `instances` for `me`, received at `now`: what reached it for the first
    /// time, and the failures it shows. Instances changed through the API before `since` are not
    /// timed (they were there before the run).
    pub fn take(
        &mut self,
        me: &str,
        instances: &[Instance],
        now: OffsetDateTime,
        since: OffsetDateTime,
    ) -> (Vec<Delivered>, Vec<String>) {
        let mut delivered = Vec::new();
        let mut failures = Vec::new();
        let mut next = BTreeMap::new();
        for i in instances {
            let uid = i.metadata.uid;
            let generation = i.metadata.generation;
            if i.status.node.as_ref().map(|n| n.as_str()) != Some(me) {
                self.once(uid, "wrong_node", &mut failures, || {
                    format!(
                        "{me}: got instance {uid} whose status names node {:?}",
                        i.status.node
                    )
                });
            }
            if next.insert(uid, generation).is_some() {
                self.once(uid, "duplicate", &mut failures, || {
                    format!("{me}: a set holds instance {uid} twice")
                });
            }
            match self.seen.get(&uid).copied() {
                Some(g) if generation < g => self.once(uid, "regress", &mut failures, || {
                    format!("{me}: got generation {generation} of {uid} after {g}")
                }),
                Some(g) if generation == g => {}
                old => {
                    self.seen.insert(uid, generation);
                    let changed = i.metadata.update_time.or(i.metadata.create_time);
                    let after = changed
                        .filter(|t| *t >= since)
                        .and_then(|t| std::time::Duration::try_from(now - t).ok());
                    delivered.push(Delivered {
                        created: old.is_none(),
                        after,
                    });
                }
            }
        }
        for uid in self.current.keys() {
            if !next.contains_key(uid) {
                self.dropped.insert(*uid);
            }
        }
        self.current = next;
        self.has_set = true;
        (delivered, failures)
    }

    /// Compares what the node received with the API's view. `Ok` if its latest set is the API's
    /// set for it; otherwise how it differs. Definite failures (above) go to `failures`.
    pub fn compare(
        &mut self,
        me: &str,
        api: &ApiView,
        failures: &mut Vec<String>,
    ) -> Result<(), String> {
        for uid in self.seen.keys().copied().collect::<Vec<_>>() {
            if let Some((Some(n), _)) = api.get(&uid)
                && n != me
            {
                self.once(uid, "other_node", failures, || {
                    format!("{me}: received instance {uid}, which the API places on {n}")
                });
            }
        }
        for uid in self.dropped.iter().copied().collect::<Vec<_>>() {
            if let Some((Some(n), _)) = api.get(&uid)
                && n == me
            {
                self.once(uid, "dropped", failures, || {
                    format!("{me}: a set left out instance {uid} while the API places it here")
                });
            }
        }
        // The API is read page by page while the scheduler places instances: one it still shows
        // unplaced may already be here (placement only ever goes from no node to one).
        let expected: BTreeMap<Uuid, u64> = api
            .iter()
            .filter_map(|(u, (n, g))| match n.as_deref() {
                Some(n) if n == me => Some((*u, *g)),
                None => self.current.get(u).map(|c| (*u, *c)),
                Some(_) => None,
            })
            .collect();
        if expected == self.current {
            return Ok(());
        }
        let missing = expected
            .keys()
            .filter(|u| !self.current.contains_key(u))
            .count();
        let extra = self
            .current
            .keys()
            .filter(|u| !expected.contains_key(u))
            .count();
        let stale = expected
            .iter()
            .filter(|(u, g)| self.current.get(u).is_some_and(|c| c != *g))
            .count();
        Err(format!(
            "{me}: {} instances, the API {}: {missing} missing, {extra} extra, {stale} at another generation",
            self.current.len(),
            expected.len()
        ))
    }

    fn once(
        &mut self,
        uid: Uuid,
        kind: &'static str,
        failures: &mut Vec<String>,
        text: impl FnOnce() -> String,
    ) {
        if self.reported.insert((uid, kind)) {
            failures.push(text());
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn inst(uid: u128, node: &str, generation: u64, changed: OffsetDateTime) -> Instance {
        let json = serde_json::json!({
            "metadata": {
                "name": format!("i{uid}"),
                "scope": {"kind": "project", "org": "o", "project": "p"},
                "uid": Uuid::from_u128(uid),
                "generation": generation,
                "update_time": changed.format(&time::format_description::well_known::Rfc3339).unwrap(),
            },
            "spec": {"vcpus": 1, "memory_mib": 64},
            "status": {"node": node},
        });
        serde_json::from_value(json).unwrap()
    }

    fn api(entries: &[(u128, &str, u64)]) -> ApiView {
        entries
            .iter()
            .map(|(u, n, g)| (Uuid::from_u128(*u), (Some((*n).to_owned()), *g)))
            .collect()
    }

    #[test]
    fn a_set_equal_to_the_api_view_passes() {
        let t0 = OffsetDateTime::now_utc();
        let mut v = NodeView::default();
        let (d, f) = v.take(
            "n1",
            &[inst(1, "n1", 1, t0)],
            t0 + Duration::from_millis(40),
            t0,
        );
        assert!(f.is_empty());
        assert_eq!(
            d,
            vec![Delivered {
                created: true,
                after: Some(Duration::from_millis(40))
            }]
        );
        let mut f = vec![];
        assert!(
            v.compare("n1", &api(&[(1, "n1", 1), (2, "n2", 1)]), &mut f)
                .is_ok()
        );
        assert!(f.is_empty());
    }

    #[test]
    fn missing_extra_and_stale_instances_are_mismatches() {
        let t = OffsetDateTime::now_utc();
        let mut v = NodeView::default();
        v.take("n1", &[inst(1, "n1", 1, t), inst(3, "n1", 1, t)], t, t);
        let mut f = vec![];
        let e = v
            .compare("n1", &api(&[(1, "n1", 2), (2, "n1", 1)]), &mut f)
            .unwrap_err();
        assert!(
            e.contains("1 missing, 1 extra, 1 at another generation"),
            "{e}"
        );
        assert!(f.is_empty(), "nothing definite: {f:?}");
    }

    #[test]
    fn definite_failures_are_reported_once() {
        let t = OffsetDateTime::now_utc();
        let mut v = NodeView::default();
        // Another node's instance, by its own status.
        let (_, f) = v.take("n1", &[inst(1, "n2", 1, t)], t, t);
        assert_eq!(f.len(), 1, "{f:?}");
        // A generation going back.
        let mut v = NodeView::default();
        v.take("n1", &[inst(1, "n1", 2, t)], t, t);
        let (_, f) = v.take("n1", &[inst(1, "n1", 1, t)], t, t);
        assert!(f[0].contains("generation 1"), "{f:?}");
        let (_, f) = v.take("n1", &[inst(1, "n1", 1, t)], t, t);
        assert!(f.is_empty(), "once only");
        // An instance left out that the API still places here, and one the API places elsewhere.
        let mut v = NodeView::default();
        v.take("n1", &[inst(1, "n1", 1, t), inst(2, "n1", 1, t)], t, t);
        v.take("n1", &[], t, t);
        let mut f = vec![];
        let view = api(&[(1, "n1", 1), (2, "n9", 1)]);
        assert!(v.compare("n1", &view, &mut f).is_err());
        assert_eq!(f.len(), 2, "{f:?}");
        let mut again = vec![];
        let _ = v.compare("n1", &view, &mut again);
        assert!(again.is_empty());
    }

    #[test]
    fn an_instance_the_api_still_shows_unplaced_may_already_be_here() {
        let t = OffsetDateTime::now_utc();
        let mut v = NodeView::default();
        v.take("n1", &[inst(1, "n1", 1, t)], t, t);
        let mut view = api(&[]);
        view.insert(Uuid::from_u128(1), (None, 1));
        let mut f = vec![];
        assert!(v.compare("n1", &view, &mut f).is_ok());
        // Unplaced and not here: nothing expected either.
        view.insert(Uuid::from_u128(2), (None, 1));
        assert!(v.compare("n1", &view, &mut f).is_ok());
        assert!(f.is_empty());
    }

    #[test]
    fn an_instance_deleted_through_the_api_may_leave_the_set() {
        let t = OffsetDateTime::now_utc();
        let mut v = NodeView::default();
        v.take("n1", &[inst(1, "n1", 1, t)], t, t);
        v.take("n1", &[], t, t);
        let mut f = vec![];
        assert!(v.compare("n1", &api(&[]), &mut f).is_ok());
        assert!(f.is_empty());
    }

    #[test]
    fn instances_from_before_the_run_are_not_timed() {
        let t = OffsetDateTime::now_utc();
        let mut v = NodeView::default();
        let (d, _) = v.take("n1", &[inst(1, "n1", 1, t - Duration::from_secs(60))], t, t);
        assert_eq!(
            d,
            vec![Delivered {
                created: true,
                after: None
            }]
        );
    }
}
