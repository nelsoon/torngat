//! What the node holds from the controller's `Sync` stream, across sessions, and how the session
//! uses it: the inventory it lists when a stream opens, what each message changes
//! ([`crate::sync::SyncState`]), the heartbeat's fields, and the lists the kinds' handlers work
//! from.
//!
//! The handlers act on lists (instances, storage, images, networks) built from what the node
//! holds, which after a complete comparison is exactly what the controller wants on this node:
//!
//! - **What the controller does not want here is not in the lists.** A `Remove` drops the object,
//!   and its handler does what it does with an object it is not sent: an instance is stopped and
//!   what the runtime keeps of it (console log, UEFI variables, definition) is removed, its disks
//!   are not touched; a volume, a pool or an image is left on the node as it is (storage deletes
//!   a volume only while the controller lists it as deleting, and closes the mapping of one it
//!   does not list). This is the same at a first connection, after an agent restart, after a
//!   restore, and at any later comparison.
//! - **The handlers run only on a complete comparison** ([`Synced::lists`] is `None` until the
//!   current stream's `Compared`), and then after each change: during a comparison the node holds
//!   only part of what it will hold, and a stream that ends before its `Compared` (an answer cut
//!   short, a controller that is no longer the confirmed leader) gives the handlers nothing. The
//!   controller sends an answer only while it is the confirmed leader.
//! - Storage is handed to its handlers only while the node holds the image settings (which the
//!   controller sends whenever it can read storage), and the networks only while it holds them.
//!   While the controller cannot read storage or the networks for a while, it sends nothing of
//!   them and removes nothing of them: the node keeps the last objects it received, and its
//!   storage pass goes on with them (a volume it was last told to delete included), and its
//!   networks stay as last sent, also after a reconnect. Before this protocol, the controller
//!   told the node to leave storage alone then (no storage pass at all).
//!
//! Still to come on the node: an inventory rebuilt from what really exists on the node after the
//! agent restarts (today a restarted agent lists nothing, is sent everything wanted, and stops
//! what it runs that is not).

use std::sync::{Arc, Mutex, PoisonError};

use torngat_proto::API_VERSION;
use torngat_proto::protocol::Speaks;
use torngat_proto::v1::{HeartbeatRequest, Kind, SyncDown, SyncUp};

use crate::sync::{Action, SyncError, SyncState};

/// The lists the handlers work from: what is wanted here.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lists {
    /// JSON of `torngat_api::compute::Instance`.
    pub instances: Vec<Vec<u8>>,
    /// `None`: storage is left as it is.
    pub storage: Option<crate::storage::Sent>,
    /// JSON of `torngat_api::network::NodeNetworks`; `None`: left as they are.
    pub networks: Option<Vec<u8>>,
    /// JSON of `torngat_api::node::MemberInstruction`; `None`: nothing to do about the node's
    /// membership of the store (the node keeps what it has).
    pub member: Option<Vec<u8>>,
    /// JSON of `torngat_api::node::ControllerList`; `None`: none sent (a controller of an earlier
    /// release, or one that cannot tell): the node keeps the list it has.
    pub controllers: Option<Vec<u8>>,
    /// JSON of `torngat_api::node::NodeRoles`; `None`: none sent (a controller of an earlier
    /// release, or one that cannot tell): the node keeps the roles it has ([`crate::roles`]).
    pub roles: Option<Vec<u8>>,
}

/// What a heartbeat carries about the stream.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Beat {
    stream: u64,
    seq: u64,
    digest: [u8; 16],
}

/// The node's side of the `Sync` protocol, kept across sessions.
#[derive(Debug, Default)]
pub struct Synced {
    state: SyncState,
    beat: Arc<Mutex<Beat>>,
    /// The revision of each object held, as of the last message applied, kept from the
    /// actions of each message (tests).
    #[cfg(any(test, feature = "test-util"))]
    held_revisions: Arc<Mutex<std::collections::BTreeMap<(Kind, String), u64>>>,
}

impl Synced {
    pub fn new() -> Self {
        Self::default()
    }

    /// Speaks the control protocol numbers `speaks` from now on (tests: a node of another
    /// release; [`crate::controllers::Follow::speaks`]).
    #[doc(hidden)]
    pub fn set_speaks(&mut self, speaks: Speaks) {
        self.state.set_speaks(speaks);
    }

    /// The state machine, for tests and the load tool.
    pub fn state(&self) -> &SyncState {
        &self.state
    }

    /// Sets the fence the node kept on disk ([`SyncState::set_fence`]).
    pub fn set_fence(&mut self, fence: Option<crate::controllers::Fence>) {
        self.state.set_fence(fence);
    }

    /// A new stream: its inventory pages, the first with what the node says of itself, the last
    /// marked.
    pub fn open(&mut self) -> Vec<SyncUp> {
        self.state.begin_stream();
        self.note_beat();
        let pages = self.state.inventory_pages();
        let n = pages.len();
        pages
            .into_iter()
            .enumerate()
            .map(|(i, held)| SyncUp {
                api_version: API_VERSION.into(),
                held,
                last: i + 1 == n,
                history: if i == 0 {
                    self.state.history().to_vec()
                } else {
                    Vec::new()
                },
                kinds: if i == 0 {
                    SyncState::handled_kinds()
                        .iter()
                        .map(|k| *k as i32)
                        .collect()
                } else {
                    Vec::new()
                },
                // First page only: judged by the controller that serves this stream.
                protocol: if i == 0 { self.state.speaks().own } else { 0 },
                protocol_oldest: if i == 0 {
                    self.state.speaks().oldest
                } else {
                    0
                },
            })
            .collect()
    }

    /// Applies one message; the actions for the kinds' handlers. Instances dropped are logged.
    pub fn apply(&mut self, down: SyncDown) -> Result<Vec<Action>, SyncError> {
        let actions = self.state.apply(down)?;
        #[cfg(any(test, feature = "test-util"))]
        {
            let mut held = self
                .held_revisions
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for a in &actions {
                match a {
                    Action::Apply(kind, id) => {
                        if let Some(o) = self.state.get(*kind, id) {
                            held.insert((*kind, id.clone()), o.revision);
                        }
                    }
                    Action::Removed(kind, id) => {
                        held.remove(&(*kind, id.clone()));
                    }
                }
            }
        }
        for a in &actions {
            if let Action::Removed(Kind::Instance, id) = a {
                tracing::info!(kind = ?Kind::Instance, id = %id,
                    "the controller does not want this instance here: it is stopped and removed, its disks stay");
            }
        }
        self.note_beat();
        Ok(actions)
    }

    fn note_beat(&self) {
        *self.beat.lock().unwrap_or_else(PoisonError::into_inner) = Beat {
            stream: self.state.stream(),
            seq: self.state.seq(),
            digest: self.state.digest(),
        };
    }

    /// The revision of the object of `kind` and `id` the node holds, read when called (tests).
    #[cfg(any(test, feature = "test-util"))]
    pub fn held_revisions(
        &self,
    ) -> impl Fn(Kind, &str) -> Option<u64> + Send + Sync + 'static + use<> {
        let held = self.held_revisions.clone();
        move |kind, id| {
            held.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&(kind, id.to_owned()))
                .copied()
        }
    }

    /// What the heartbeat task sends, read when it sends.
    pub fn heartbeats(&self) -> impl Fn() -> HeartbeatRequest + Send + Sync + 'static + use<> {
        let beat = self.beat.clone();
        move || {
            let b = *beat.lock().unwrap_or_else(PoisonError::into_inner);
            HeartbeatRequest {
                seq: b.seq,
                digest: b.digest.to_vec(),
                stream: b.stream,
            }
        }
    }

    /// The lists for the handlers; `None` until the current stream's comparison is complete.
    pub fn lists(&self) -> Option<Lists> {
        if !self.due() {
            return None;
        }
        let mut lists = Lists::default();
        let mut sent = crate::storage::Sent::default();
        let mut settings = None;
        for (kind, _, o) in self.state.iter() {
            let json = o.json.clone();
            match kind {
                Kind::Instance => lists.instances.push(json),
                Kind::Pool => sent.pools_json.push(json),
                Kind::Volume => sent.volumes_json.push(json),
                Kind::VolumeType => sent.volume_types_json.push(json),
                Kind::Image => sent.images_json.push(json),
                Kind::ImageSettings => settings = Some(json),
                Kind::Networks => lists.networks = Some(json),
                Kind::Member => lists.member = Some(json),
                Kind::Controllers => lists.controllers = Some(json),
                Kind::Roles => lists.roles = Some(json),
                // Taken as it comes, not with the lists ([`Synced::holds`]).
                Kind::Holds => {}
                Kind::Unspecified => {}
            }
        }
        lists.storage = settings.map(|s| crate::storage::Sent {
            image_settings_json: s,
            ..sent
        });
        Some(lists)
    }

    /// The operator's suspensions as the node holds them (JSON of `torngat_api::node::NodeHolds`),
    /// also during a comparison; `None`: none sent ([`crate::holds`]).
    pub fn holds(&self) -> Option<&[u8]> {
        self.state.get(Kind::Holds, "").map(|o| o.json.as_slice())
    }

    /// The handlers may run: the current stream's comparison is complete.
    pub fn due(&self) -> bool {
        self.state.compared()
    }
}

/// Whether a stream's end is the controller asking for a new comparison.
pub fn is_compare_again(s: &tonic::Status) -> bool {
    s.code() == tonic::Code::Aborted && s.message() == "compare again"
}
#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use torngat_proto::v1::sync_down::Msg;
    use torngat_proto::v1::{Compared, Put, Remove, Start};

    fn down(seq: u64, msg: Msg) -> SyncDown {
        SyncDown {
            seq,
            msg: Some(msg),
        }
    }

    fn put(kind: Kind, id: &str, revision: u64, json: &[u8]) -> Msg {
        Msg::Put(Put {
            kind: kind as i32,
            id: id.into(),
            revision,
            json: json.to_vec(),
        })
    }

    fn remove(kind: Kind, id: &str, revision: u64) -> Msg {
        Msg::Remove(Remove {
            kind: kind as i32,
            id: id.into(),
            revision,
        })
    }

    fn start(s: &mut Synced) {
        s.open();
        s.apply(down(
            1,
            Msg::Start(Start {
                history: vec![7],
                stream: 9,
                ..Default::default()
            }),
        ))
        .unwrap();
    }

    /// Replaces `nothing_reaches_the_handlers_before_a_comparison_ends`, whose last assertion
    /// (the lists of an earlier stream stay usable while a new one compares) no longer holds:
    /// a comparison in progress may already have dropped objects, so nothing is handed over until
    /// its `Compared`.
    #[test]
    fn nothing_reaches_the_handlers_before_a_comparison_ends() {
        let mut s = Synced::new();
        start(&mut s);
        s.apply(down(2, put(Kind::Instance, "a", 5, b"{}")))
            .unwrap();
        assert_eq!(s.lists(), None, "before Compared");
        s.apply(down(3, Msg::Compared(Compared { revision: 5 })))
            .unwrap();
        let l = s.lists().unwrap();
        assert_eq!(l.instances, vec![b"{}".to_vec()]);
        assert_eq!(l.storage, None, "no image settings: storage is left alone");
        assert_eq!(l.networks, None, "no networks: left as they are");
        // A new stream's comparison hands nothing over until its own Compared.
        start(&mut s);
        assert_eq!(s.lists(), None);
        s.apply(down(2, Msg::Compared(Compared { revision: 5 })))
            .unwrap();
        assert_eq!(s.lists().unwrap().instances.len(), 1, "still held");
    }

    /// Roles sent in a comparison that never completes (the stream cut before its `Compared`)
    /// reach nothing: the node's roles change only from a complete comparison and the changes
    /// after it.
    #[test]
    fn roles_of_a_comparison_cut_short_reach_nothing() {
        let roles = br#"{"version":1,"roles":["compute"]}"#;
        let mut s = Synced::new();
        start(&mut s);
        s.apply(down(2, put(Kind::Roles, "", 5, roles))).unwrap();
        assert_eq!(s.lists(), None, "before Compared");
        // The stream ends; the next one compares and is cut short too.
        start(&mut s);
        assert_eq!(s.lists(), None);
        s.apply(down(2, put(Kind::Roles, "", 6, roles))).unwrap();
        assert_eq!(s.lists(), None);
        // Only a complete comparison hands them over.
        s.apply(down(3, Msg::Compared(Compared { revision: 6 })))
            .unwrap();
        assert_eq!(s.lists().unwrap().roles, Some(roles.to_vec()));
    }

    /// Replaces `a_removed_object_leaves_the_lists_and_is_reported_once_done`: the object still
    /// leaves the lists at its `Remove`; nothing is reported any more.
    #[test]
    fn a_removed_object_leaves_the_lists() {
        let mut s = Synced::new();
        start(&mut s);
        s.apply(down(2, put(Kind::Instance, "a", 5, b"{}")))
            .unwrap();
        s.apply(down(3, put(Kind::ImageSettings, "", 4, b"{\"s\":1}")))
            .unwrap();
        s.apply(down(4, Msg::Compared(Compared { revision: 5 })))
            .unwrap();
        assert!(s.lists().unwrap().storage.is_some());
        s.apply(down(5, remove(Kind::Instance, "a", 8))).unwrap();
        assert!(s.lists().unwrap().instances.is_empty(), "taken away");
        assert!(s.state().get(Kind::Instance, "a").is_none());
    }

    #[test]
    fn the_first_page_says_what_the_node_is_and_the_last_is_marked() {
        let mut s = Synced::new();
        let pages = s.open();
        assert_eq!(pages.len(), 1);
        assert!(pages[0].last);
        assert_eq!(pages[0].api_version, API_VERSION);
        assert!(pages[0].history.is_empty());
        assert_eq!(pages[0].kinds.len(), torngat_proto::sync::KNOWN_KINDS.len());
        let hb = s.heartbeats()();
        assert_eq!((hb.stream, hb.seq), (0, 0));
    }

    #[test]
    fn compare_again_is_told_apart() {
        assert!(is_compare_again(&tonic::Status::aborted("compare again")));
        assert!(!is_compare_again(&tonic::Status::aborted("replaced")));
        assert!(!is_compare_again(&tonic::Status::unavailable(
            "compare again"
        )));
    }

    /// A reconnect that brings N differences runs the handlers once, at its `Compared`.
    #[test]
    fn a_comparison_hands_over_to_the_handlers_once() {
        let mut s = Synced::new();
        start(&mut s);
        s.apply(down(2, Msg::Compared(Compared { revision: 1 })))
            .unwrap();
        // Reconnect with ten differences.
        s.open();
        let mut due = 0;
        let mut seq = 1;
        let mut msgs = vec![Msg::Start(Start {
            history: vec![7],
            stream: 10,
            ..Default::default()
        })];
        msgs.extend((0..10).map(|i| put(Kind::Instance, &format!("i{i}"), 3, b"{}")));
        msgs.push(Msg::Compared(Compared { revision: 3 }));
        for m in msgs {
            s.apply(down(seq, m)).unwrap();
            seq += 1;
            if s.due() {
                due += 1;
            }
        }
        assert_eq!(due, 1);
        // After it, each change.
        s.apply(down(seq, put(Kind::Instance, "x", 4, b"{}")))
            .unwrap();
        assert!(s.due());
    }

    /// One complete stream of `history`: each of `msgs`, then `Compared`.
    fn stream(s: &mut Synced, history: u8, msgs: Vec<Msg>) {
        s.open();
        s.apply(down(
            1,
            Msg::Start(Start {
                history: vec![history],
                stream: 9,
                ..Default::default()
            }),
        ))
        .unwrap();
        let mut seq = 1;
        for m in msgs {
            seq += 1;
            s.apply(down(seq, m)).unwrap();
        }
        s.apply(down(seq + 1, Msg::Compared(Compared { revision: 50 })))
            .unwrap();
    }

    fn listed(s: &mut Synced) -> Vec<(i32, String)> {
        s.open()
            .into_iter()
            .flat_map(|p| p.held)
            .map(|h| (h.kind, h.id))
            .collect()
    }

    /// Replaces `a_restore_stops_the_unclaimed_instances_and_keeps_them`: after a restore (a
    /// rebase), what the restored store does not want is removed like anything else the
    /// controller does not want: the instance leaves the instance list (its runtime stops it and
    /// removes its state), the volume leaves the storage list (storage leaves it on the node as
    /// it is); neither is held or listed any more.
    #[test]
    fn a_restore_removes_what_the_restored_store_does_not_want() {
        let (a, b, v) = ("a", "b", "v");
        let mut s = Synced::new();
        stream(
            &mut s,
            7,
            vec![
                put(Kind::Instance, a, 5, b"a"),
                put(Kind::Instance, b, 6, b"b"),
                put(Kind::Volume, v, 7, b"v"),
                put(Kind::ImageSettings, "", 4, b"s"),
            ],
        );
        assert_eq!(s.lists().unwrap().instances.len(), 2);
        // Restored: `a` and the volume are unknown to the restored store, `b` is wanted.
        stream(
            &mut s,
            8,
            vec![
                put(Kind::Instance, b, 3, b"b"),
                put(Kind::ImageSettings, "", 2, b"s"),
                remove(Kind::Instance, a, 50),
                remove(Kind::Volume, v, 50),
            ],
        );
        let l = s.lists().unwrap();
        assert_eq!(l.instances, vec![b"b".to_vec()], "only b runs");
        assert!(l.storage.unwrap().volumes_json.is_empty());
        assert_eq!(
            listed(&mut s),
            vec![
                (Kind::Instance as i32, b.into()),
                (Kind::ImageSettings as i32, String::new())
            ]
        );
    }

    /// Replaces `a_same_history_comparison_stops_nothing`: one rule for every comparison, not
    /// only after a restore. A comparison of the same history that finds an instance the
    /// controller does not want removes it too.
    #[test]
    fn a_comparison_of_the_same_history_removes_what_is_not_wanted() {
        let mut s = Synced::new();
        stream(&mut s, 7, vec![put(Kind::Instance, "a", 5, b"a")]);
        stream(&mut s, 7, vec![remove(Kind::Instance, "a", 50)]);
        assert!(s.lists().unwrap().instances.is_empty());
        assert!(s.state().is_empty());
    }

    /// A volume the node was told to delete, that the controller no longer lists (a restore, or a
    /// store changed meanwhile), is not handed to storage again: the old order to delete it is
    /// not in the storage list any more. This covers the lists only; that storage then leaves the
    /// volume as it is, its file kept, is `an_unlisted_volume_that_was_deleting_is_not_deleted`
    /// (`crates/controller/tests/storage.rs`).
    #[test]
    fn an_old_delete_order_for_a_volume_no_longer_listed_is_dropped() {
        let deleting = br#"{"status":{"phase":"deleting"}}"#;
        let mut s = Synced::new();
        stream(
            &mut s,
            7,
            vec![
                put(Kind::Volume, "v", 5, deleting),
                put(Kind::ImageSettings, "", 4, b"s"),
            ],
        );
        assert_eq!(
            s.lists().unwrap().storage.unwrap().volumes_json,
            vec![deleting.to_vec()]
        );
        stream(&mut s, 7, vec![remove(Kind::Volume, "v", 50)]);
        let storage = s.lists().unwrap().storage.unwrap();
        assert!(storage.volumes_json.is_empty(), "no longer sent to storage");
    }

    /// A stream that ends before its `Compared` hands nothing over, also when its answer had
    /// begun to remove: the instance stays in the lists the handlers last had, and a later
    /// complete comparison decides.
    #[test]
    fn an_incomplete_comparison_hands_nothing_over() {
        let mut s = Synced::new();
        stream(&mut s, 7, vec![put(Kind::Instance, "a", 5, b"a")]);
        s.open();
        s.apply(down(
            1,
            Msg::Start(Start {
                history: vec![7],
                stream: 10,
                ..Default::default()
            }),
        ))
        .unwrap();
        s.apply(down(2, remove(Kind::Instance, "a", 50))).unwrap();
        assert!(!s.due());
        assert_eq!(s.lists(), None, "the handlers get nothing from it");
        // The next stream comes from a controller that wants it: it is sent again.
        stream(&mut s, 7, vec![put(Kind::Instance, "a", 5, b"a")]);
        assert_eq!(s.lists().unwrap().instances, vec![b"a".to_vec()]);
    }
}
