//! What the node was told of the operator's suspensions (#552 R3-12): the `HOLDS` object of its `Sync`
//! stream ([`torngat_api::node::NodeHolds`]), and whether an instance may run by it.
//!
//! The controller sends it before every instance of the same change, and first in a comparison. The
//! reader takes it as it comes, also during a comparison, so that a pass in flight sees it at its
//! next instance. In memory only, from the agent's start to its end, across its sessions: an agent
//! starts nothing before its first complete comparison, and that comparison brings the object. A
//! node told once and then served by a controller of an earlier release, which neither sends the
//! object nor takes it back, keeps the last one: it hears no resume and no later suspension.
//!
//! - **An instance starts only while the node holds the object, can read it, and it does not cover
//!   the instance.** None sent (a controller of an earlier release), or one that does not decode:
//!   nothing starts, and nothing is stopped for it either (one bad object would stop every
//!   customer of the node); what the last one taken suspended stays suspended.
//! - **A start is decided on the object the instance's view came with, and only while it is still
//!   the newest.** A newer one may have dropped a suspended project because its instance left the
//!   node, while the pass still works on a view that has the instance.

use std::sync::Arc;

use torngat_api::Scope;
use torngat_api::node::NodeHolds;

/// What the instances of a suspended organization or project are reported with. Fixed: no reason, no
/// name; a customer reads it.
pub const SUSPENDED: &str =
    "stopped by the platform's operator: the project or organization is suspended";

/// What an instance that waits for the node to be told of the suspensions is reported with.
pub const NOT_TOLD: &str = "waiting for the platform's controllers";

/// How many suspended instances are being stopped at once. A guest that ignores the request to shut
/// down holds its stop for `QemuConfig::stop_timeout` (10 s) and then its unit's stop, about 30 s
/// in all as measured, and one suspension can cover every instance of a node: one after the other,
/// the starts of the node's other customers would wait for the sum. Each stop asks systemd for its
/// unit's state four times a second, a process each time: 16 are at most about 64 a second.
pub const STOPS_AT_ONCE: usize = 16;

/// The suspensions the node was last told of. Cloned with each view.
#[derive(Debug, Clone, Default)]
pub(crate) struct Holds {
    /// The last object that could be read.
    last: Option<Arc<NodeHolds>>,
    /// The object it holds now does not decode: `last` is of an earlier one.
    unreadable: bool,
    /// Changes of the object taken: two of the same number are the same.
    number: u64,
    /// That none was sent was warned about.
    none_sent: bool,
}

/// Whether an instance may run, by the suspensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// It must not run.
    Suspended,
    /// It may start.
    Free,
    /// The node does not know: it is not started, and not stopped.
    Unknown,
    /// The node was told more since the view of the instance: the next view, which follows,
    /// decides whether it starts.
    Superseded,
}

impl Holds {
    /// Takes the object as the node holds it from now on (`None`: none).
    pub(crate) fn take(&mut self, json: Option<&[u8]>) {
        self.number += 1;
        self.unreadable = false;
        let Some(json) = json else {
            self.last = None;
            return;
        };
        match serde_json::from_slice::<NodeHolds>(json) {
            Ok(h) if h.validate().is_ok() => self.last = Some(Arc::new(h)),
            _ => {
                self.unreadable = true;
                tracing::error!(
                    changes = self.number,
                    "what the controller sent of the operator's suspensions cannot be read: no \
                     instance is started, and none is stopped, until it sends another"
                );
            }
        }
    }

    /// A comparison is complete: without the object, the controller is of an earlier release
    /// (warned once).
    pub(crate) fn compared(&mut self) {
        if self.last.is_none() && !self.unreadable && !self.none_sent {
            self.none_sent = true;
            tracing::warn!(
                "this controller does not say what is suspended: update the controllers (the node \
                 starts no instance until it is told; what runs keeps running)"
            );
        }
    }

    fn covers(&self, scope: &Scope) -> bool {
        self.last.as_ref().is_some_and(|h| h.covers(scope))
    }

    /// Whether an instance of `scope`, in a view that came with `self`, may run while the node
    /// was last told `now`.
    pub(crate) fn standing(&self, now: &Holds, scope: &Scope) -> Standing {
        if self.covers(scope) || now.covers(scope) {
            Standing::Suspended
        } else if self.number != now.number {
            Standing::Superseded
        } else if self.last.is_none() || self.unreadable {
            Standing::Unknown
        } else {
            Standing::Free
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn scope(org: &str) -> Scope {
        let name = |s: &str| torngat_api::Name::new(s).unwrap();
        Scope::Project {
            org: name(org),
            project: name("web"),
        }
    }

    fn of(org: &str) -> Vec<u8> {
        format!(r#"{{"v":1,"orgs":[{{"org":"{org}","level":"stopped"}}],"projects":[]}}"#).into()
    }

    const NONE: &[u8] = br#"{"v":1,"orgs":[],"projects":[]}"#;

    /// Nothing starts before the node was told, nor once what it was told is gone.
    #[test]
    fn a_node_that_was_told_nothing_does_not_know() {
        let mut h = Holds::default();
        assert_eq!(h.standing(&h, &scope("acme")), Standing::Unknown);
        h.take(Some(NONE));
        assert_eq!(h.standing(&h, &scope("acme")), Standing::Free);
        h.take(None);
        assert_eq!(h.standing(&h, &scope("acme")), Standing::Unknown);
    }

    /// A node told nothing by a complete comparison warns once; one that was told, or was sent what
    /// it cannot read (an error of its own), does not.
    #[test]
    fn a_node_told_no_suspensions_warns_once() {
        let mut h = Holds::default();
        for sent in [Some(b"not json".as_slice()), Some(NONE)] {
            h.take(sent);
            h.compared();
            assert!(!h.none_sent, "{sent:?}");
        }
        let mut h = Holds::default();
        h.compared();
        assert!(h.none_sent, "warned, and marked so");
    }

    /// An object that cannot be read, or is of another version, frees nothing: what was suspended
    /// stays so, and the rest is neither started nor stopped; the next one that reads decides.
    #[test]
    fn an_object_that_cannot_be_read_frees_and_suspensions_nothing() {
        let v2 = br#"{"v":2,"orgs":[],"projects":[]}"#.as_slice();
        for bad in [b"not json".as_slice(), b"{}", v2] {
            let mut h = Holds::default();
            h.take(Some(bad));
            assert_eq!(h.standing(&h, &scope("acme")), Standing::Unknown);
            h.take(Some(&of("acme")));
            h.take(Some(bad));
            assert_eq!(h.standing(&h, &scope("acme")), Standing::Suspended);
            assert_eq!(h.standing(&h, &scope("globex")), Standing::Unknown);
            h.take(Some(NONE));
            assert_eq!(h.standing(&h, &scope("acme")), Standing::Free);
        }
    }

    /// A view older than what the node was last told starts nothing, whatever both say; what
    /// either suspends is suspended.
    #[test]
    fn a_view_older_than_what_the_node_was_told_starts_nothing() {
        let mut now = Holds::default();
        now.take(Some(NONE));
        let view = now.clone();
        now.take(Some(&of("acme")));
        assert_eq!(view.standing(&now, &scope("acme")), Standing::Suspended);
        assert_eq!(view.standing(&now, &scope("globex")), Standing::Superseded);
        // The project's instance left the node: it is told nothing of the suspension any more.
        let suspended = now.clone();
        now.take(Some(NONE));
        assert_eq!(view.standing(&now, &scope("acme")), Standing::Superseded);
        assert_eq!(
            suspended.standing(&now, &scope("acme")),
            Standing::Suspended
        );
        assert_eq!(now.standing(&now, &scope("acme")), Standing::Free);
    }
}
