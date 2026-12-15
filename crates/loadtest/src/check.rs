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
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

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
    /// When its current session started (see [`NodeView::begin_session`]).
    session_started: Option<Instant>,
    /// When the session that gave it its latest set started.
    set_from: Option<Instant>,
}

/// How many instances the nodes hold: the fewest, the median (the lower of two middle values),
/// the most, and the skew, the most over the median (1 when they hold as many; `None` when the
/// median is 0).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Spread {
    pub nodes: usize,
    pub min: usize,
    pub median: usize,
    pub max: usize,
    pub skew: Option<f64>,
}

impl Spread {
    /// Of the instance counts of the nodes; `None` for no node.
    pub fn of(mut counts: Vec<usize>) -> Option<Self> {
        counts.sort_unstable();
        let (&min, &max) = (counts.first()?, counts.last()?);
        let median = counts[(counts.len() - 1) / 2];
        Some(Self {
            nodes: counts.len(),
            min,
            median,
            max,
            skew: (median > 0).then(|| max as f64 / median as f64),
        })
    }

    pub fn text(&self) -> String {
        let skew = self.skew.map_or("-".to_owned(), |s| format!("{s:.2}"));
        format!(
            "instances per node ({} nodes): min {}, median {}, max {}, skew {skew} (max over median)",
            self.nodes, self.min, self.median, self.max
        )
    }
}

/// How many of the nodes have no set from a session that started after `since`: a node whose
/// latest set came from an older session (one that may have been the dying controller's) is not
/// back from a controller killed at `since`.
pub fn without_new_set(views: &[(String, Arc<Mutex<NodeView>>)], since: Instant) -> usize {
    views
        .iter()
        .filter(|(_, v)| {
            let set_from = v.lock().unwrap_or_else(PoisonError::into_inner).set_from;
            !set_from.is_some_and(|t| t > since)
        })
        .count()
}

/// An instance that reached the node for the first time (or at a newer generation): how long
/// after its last change through the API.
#[derive(Debug, PartialEq)]
pub struct Delivered {
    pub created: bool,
    pub after: Option<std::time::Duration>,
}

impl NodeView {
    /// A session starts (its connection attempt): the sets it gives are from this moment.
    pub fn begin_session(&mut self, at: Instant) {
        self.session_started = Some(at);
    }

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
        self.set_from = self.session_started;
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
    fn instances_per_node_are_counted_with_their_skew() {
        let s = Spread::of(vec![10, 100, 10, 40, 10]).unwrap();
        assert_eq!(
            s,
            Spread {
                nodes: 5,
                min: 10,
                median: 10,
                max: 100,
                skew: Some(10.0)
            }
        );
        assert!(s.text().contains("min 10, median 10, max 100, skew 10.00"));
        // An even number of nodes: the lower middle value.
        let s = Spread::of(vec![2, 4, 6, 8]).unwrap();
        assert_eq!((s.min, s.median, s.max, s.skew), (2, 4, 8, Some(2.0)));
        // An even spread has a skew of 1; a median of 0 has none; no node has no spread.
        assert_eq!(Spread::of(vec![7, 7, 7]).unwrap().skew, Some(1.0));
        let s = Spread::of(vec![0, 0, 5]).unwrap();
        assert_eq!((s.median, s.skew), (0, None));
        assert!(s.text().contains("skew -"));
        assert!(Spread::of(vec![]).is_none());
    }

    #[test]
    fn a_node_is_back_only_with_a_set_from_a_session_after_the_kill() {
        let t = OffsetDateTime::now_utc();
        let views: Vec<(String, Arc<Mutex<NodeView>>)> = ["n1", "n2"]
            .map(|n| (n.to_owned(), Default::default()))
            .into();
        let begin_and_take = |i: usize, at: Instant| {
            let mut v = views[i].1.lock().unwrap();
            v.begin_session(at);
            v.take(&views[i].0, &[], t, t);
        };
        let now = Instant::now();
        let killed = now + Duration::from_secs(10);
        // Both nodes have a set, from sessions that started before the kill.
        begin_and_take(0, now);
        begin_and_take(1, now);
        assert_eq!(without_new_set(&views, killed), 2);
        // Another set of the same old session does not count.
        views[1].1.lock().unwrap().take("n2", &[], t, t);
        assert_eq!(without_new_set(&views, killed), 2);
        // A session that started after the kill, but has no set yet, does not either.
        views[0]
            .1
            .lock()
            .unwrap()
            .begin_session(killed + Duration::from_secs(1));
        assert_eq!(without_new_set(&views, killed), 2);
        begin_and_take(1, killed + Duration::from_secs(1));
        assert_eq!(without_new_set(&views, killed), 1);
        views[0].1.lock().unwrap().take("n1", &[], t, t);
        assert_eq!(without_new_set(&views, killed), 0);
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
