//! What the node holds from the controller's `Sync` stream, across sessions, and how the session
//! uses it: the inventory it lists when a stream opens, what each message changes
//! ([`crate::sync::SyncState`]), the heartbeat's fields, and the lists the kinds' handlers work
//! from.
//!
//! The handlers are still those of the full sets the controller sent before: they act on lists
//! (instances, storage, images, networks) and stop or release what a list no longer holds. So:
//!
//! - The lists are the objects the controller wants here, and the unclaimed ones (kept as they
//!   are), except the instances stopped after a restore (below). An object a `Remove` marked is
//!   left out of them, which is how its handler takes it away. It is dropped ([`Synced::settle`]) and its removal reported to the controller
//!   (`ReportRemoved`, again at every pass until the controller answered, across sessions) only
//!   on its handler's own evidence that it is gone ([`released`]): an instance no longer runs; a
//!   volume's mapping was found closed by a storage pass that ran to its end; an image is no
//!   longer imported; a pool or volume type after a storage pass that ran to its end (the
//!   controller removes those only once the node released them). A pass that did not run, or
//!   failed, is no evidence. A false report would let the controller drop its record while the
//!   node still holds the object.
//! - The handlers run only once the current stream reached `Compared` ([`Synced::due`]), and then
//!   after each change: during a comparison the node holds only part of what it will hold (all
//!   of it, for an agent that started with nothing), and a handler would stop the rest.
//! - **After a restore, unclaimed instances are stopped.** At the `Compared` of a rebase (the
//!   stream's history is not the one of the last stream that reached `Compared`: the
//!   controller's store was restored), every instance the node holds unclaimed is left out of
//!   the instance list ([`Lists::stopped`]): the runtime stops it as it stops any instance the
//!   list leaves out (its taps go with it), and storage closes its volumes' mappings unless
//!   something else uses them. Nothing is deleted: the instance stays held, unclaimed and in the
//!   inventory, its volumes and their blocks stay as they are, and its runtime state (console
//!   log, UEFI variables) is kept. It stays stopped while it stays unclaimed, also across later
//!   comparisons of the same history (one that is not a rebase stops nothing new); a `Put` that
//!   makes it wanted again starts it, a `Remove` takes it away. Only instances: volumes, pools
//!   and images the node holds unclaimed stay as they are.
//! - Storage is handed to its handlers only while the node holds the image settings (which the
//!   controller sends whenever it can read storage), and the networks only while it holds them:
//!   otherwise they are left as they are, as when the controller could not read them before.
//!
//! What is still to come on the node (the protocol allows it, these handlers do not do it yet):
//! an inventory rebuilt from what really exists on the node after the agent restarts (today a
//! restarted agent lists nothing, gets everything wanted, and stops what it runs that is not, as
//! before this protocol); handlers that take a `Remove` instead of an absence; unclaimed objects
//! shown to the operator by the node.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use tonic::transport::Channel;
use torngat_proto::API_VERSION;
use torngat_proto::v1::control_client::ControlClient;
use torngat_proto::v1::{HeartbeatRequest, Kind, RemovedReport, SyncDown, SyncUp};

use uuid::Uuid;

use crate::sync::{Action, Standing, SyncError, SyncState};

/// What the handlers' last pass says about what is gone from the node.
pub struct Pass<'a> {
    /// The storage handlers (pools, volumes, images) ran this pass, to their end, without an
    /// error, and listed the open mappings (`Storage::swept`).
    pub storage: bool,
    /// The runtime could tell which instances run (`Runtime::unsettled` was false after
    /// `running`).
    pub instances_known: bool,
    /// The instances that run.
    pub running: &'a BTreeSet<Uuid>,
    /// A volume's mapping was found closed by that pass.
    pub volume_closed: &'a dyn Fn(Uuid) -> bool,
    /// An image is still imported.
    pub importing: &'a dyn Fn(Uuid) -> bool,
}

/// Whether the storage pass ran; the closures are not shown.
impl std::fmt::Debug for Pass<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pass")
            .field("storage", &self.storage)
            .field("running", &self.running.len())
            .finish_non_exhaustive()
    }
}

/// Whether the object a `Remove` marked is gone from the node, on its handler's evidence:
///
/// - an instance: the runtime could list the instances, and it is not among those that run;
/// - a volume: a storage pass that ran to its end found its mapping closed;
/// - an image: a storage pass ran to its end, and it is no longer imported;
/// - a pool: a storage pass ran to its end (the controller removes a pool only once its node
///   reported it released, so nothing of it is left to take away);
/// - a volume type: a storage pass ran to its end. Nothing on the node holds a volume type but
///   that pass's list (its limits are given to the volumes it opens), so the pass that ran
///   without it is the evidence.
pub fn released(kind: Kind, id: &str, pass: &Pass<'_>) -> bool {
    let Ok(uid) = id.parse::<Uuid>() else {
        return false;
    };
    match kind {
        Kind::Instance => pass.instances_known && !pass.running.contains(&uid),
        Kind::Volume => pass.storage && (pass.volume_closed)(uid),
        Kind::Image => pass.storage && !(pass.importing)(uid),
        Kind::Pool | Kind::VolumeType => pass.storage,
        // Never removed (one object per node), or not known.
        Kind::ImageSettings | Kind::Networks | Kind::Unspecified => false,
    }
}

/// The lists the handlers work from: what is wanted here, and what is unclaimed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lists {
    /// JSON of `torngat_api::compute::Instance`.
    pub instances: Vec<Vec<u8>>,
    /// Unclaimed instances stopped after a restore: left out of `instances` (so they do not run),
    /// their runtime state kept.
    pub stopped: BTreeSet<Uuid>,
    /// `None`: storage is left as it is.
    pub storage: Option<crate::storage::Sent>,
    /// JSON of `torngat_api::network::NodeNetworks`; `None`: left as they are.
    pub networks: Option<Vec<u8>>,
}

/// What a heartbeat carries about the stream.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Beat {
    stream: u64,
    seq: u64,
    cursor: u64,
    digest: [u8; 16],
}

/// The node's side of the `Sync` protocol, kept across sessions.
#[derive(Debug, Default)]
pub struct Synced {
    state: SyncState,
    /// Removals done and not yet answered by the controller: (kind, id) → the `Remove`'s revision.
    reports: BTreeMap<(Kind, String), u64>,
    beat: Arc<Mutex<Beat>>,
    /// A stream of this process reached `Compared`.
    compared_once: bool,
    /// Removals not done yet: how many passes each has waited.
    waiting: BTreeMap<(Kind, String), u32>,
    /// When stuck removals were last logged.
    stuck_logged: Option<std::time::Instant>,
    /// Ids of the instances held unclaimed that the `Compared` of a rebase stopped; kept while
    /// they stay unclaimed (see the module docs).
    stopped: BTreeSet<String>,
}

/// Passes a removal may wait before it is logged as stuck.
pub const STUCK_PASSES: u32 = 30;

/// How often stuck removals are logged again.
pub const STUCK_LOG_EVERY: std::time::Duration = std::time::Duration::from_secs(3600);

impl Synced {
    pub fn new() -> Self {
        Self::default()
    }

    /// The state machine, for tests and the load tool.
    pub fn state(&self) -> &SyncState {
        &self.state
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
            })
            .collect()
    }

    /// Applies one message; the actions for the kinds' handlers. Unclaimed objects are logged.
    pub fn apply(&mut self, down: SyncDown) -> Result<Vec<Action>, SyncError> {
        let (comparing, rebase) = (!self.state.compared(), self.state.rebasing());
        let actions = self.state.apply(down)?;
        if self.state.compared() {
            self.compared_once = true;
        }
        if comparing && self.state.compared() {
            self.compared(rebase);
        }
        for a in &actions {
            if let Action::MarkUnclaimed(kind, id) = a {
                tracing::warn!(kind = ?kind, id = %id,
                    "unclaimed: the controller has no record of this object; it is kept");
            }
        }
        self.note_beat();
        Ok(actions)
    }

    /// At a `Compared`: after a rebase, the instances held unclaimed are stopped; otherwise those
    /// stopped before stay so while they stay unclaimed.
    fn compared(&mut self, rebase: bool) {
        let unclaimed: BTreeSet<String> = self
            .state
            .iter()
            .filter(|(kind, _, o)| *kind == Kind::Instance && o.standing == Standing::Unclaimed)
            .map(|(_, id, _)| id.to_owned())
            .collect();
        if rebase {
            for id in unclaimed.difference(&self.stopped) {
                tracing::warn!(kind = ?Kind::Instance, %id,
                    "unclaimed after a restore: stopped; its disks are kept");
            }
            self.stopped = unclaimed;
        } else {
            self.stopped.retain(|id| unclaimed.contains(id));
        }
    }

    fn note_beat(&self) {
        *self.beat.lock().unwrap_or_else(PoisonError::into_inner) = Beat {
            stream: self.state.stream(),
            seq: self.state.seq(),
            cursor: self.state.cursor(),
            digest: self.state.digest(),
        };
    }

    /// What the heartbeat task sends, read when it sends.
    pub fn heartbeats(&self) -> impl Fn() -> HeartbeatRequest + Send + Sync + 'static {
        let beat = self.beat.clone();
        move || {
            let b = *beat.lock().unwrap_or_else(PoisonError::into_inner);
            HeartbeatRequest {
                cursor: b.cursor,
                seq: b.seq,
                digest: b.digest.to_vec(),
                stream: b.stream,
            }
        }
    }

    /// The lists for the handlers; `None` before a stream of this process reached `Compared`.
    pub fn lists(&self) -> Option<Lists> {
        if !self.ready() {
            return None;
        }
        let mut lists = Lists::default();
        let mut sent = crate::storage::Sent::default();
        let mut settings = None;
        for (kind, id, o) in self.state.iter() {
            if matches!(o.standing, Standing::Removing { .. }) {
                continue;
            }
            if kind == Kind::Instance
                && o.standing == Standing::Unclaimed
                && self.stopped.contains(id)
            {
                lists.stopped.extend(id.parse::<Uuid>().ok());
                continue;
            }
            let json = o.json.clone();
            match kind {
                Kind::Instance => lists.instances.push(json),
                Kind::Pool => sent.pools_json.push(json),
                Kind::Volume => sent.volumes_json.push(json),
                Kind::VolumeType => sent.volume_types_json.push(json),
                Kind::Image => sent.images_json.push(json),
                Kind::ImageSettings => settings = Some(json),
                Kind::Networks => lists.networks = Some(json),
                Kind::Unspecified => {}
            }
        }
        lists.storage = settings.map(|s| crate::storage::Sent {
            image_settings_json: s,
            ..sent
        });
        Some(lists)
    }

    /// Objects being removed: kind, id, and the `Remove`'s revision.
    pub fn removing(&self) -> Vec<(Kind, String, u64)> {
        self.state
            .iter()
            .filter_map(|(kind, id, o)| match o.standing {
                Standing::Removing { revision, .. } => Some((kind, id.to_owned(), revision)),
                _ => None,
            })
            .collect()
    }

    /// Drops the objects being removed that `pass` shows gone, and queues their reports; how many.
    ///
    /// A removal that waits [`STUCK_PASSES`] passes (its object never shown gone: an id that is
    /// not a uid, a mapping that never closes, storage that cannot be read, a kind with no
    /// handler) is logged at warn, by kind with a count, then again every [`STUCK_LOG_EVERY`].
    pub fn settle(&mut self, pass: &Pass<'_>) -> usize {
        let (gone, left): (Vec<_>, Vec<_>) = self
            .removing()
            .into_iter()
            .partition(|(kind, id, _)| released(*kind, id, pass));
        for (kind, id, revision) in &gone {
            self.removed(*kind, id, *revision);
        }
        let mut waiting = BTreeMap::new();
        for (kind, id, _) in left {
            let n = self.waiting.get(&(kind, id.clone())).copied().unwrap_or(0);
            waiting.insert((kind, id), n.saturating_add(1));
        }
        self.waiting = waiting;
        let mut stuck: BTreeMap<Kind, usize> = BTreeMap::new();
        for ((kind, _), n) in &self.waiting {
            if *n >= STUCK_PASSES {
                *stuck.entry(*kind).or_default() += 1;
            }
        }
        if !stuck.is_empty()
            && self
                .stuck_logged
                .is_none_or(|t| t.elapsed() >= STUCK_LOG_EVERY)
        {
            self.stuck_logged = Some(std::time::Instant::now());
            for (kind, count) in &stuck {
                tracing::warn!(kind = ?kind, count, passes = STUCK_PASSES,
                    "removals asked by the controller are not done after many passes: their objects stay on this node");
            }
        }
        gone.len()
    }

    /// Removals that waited [`STUCK_PASSES`] passes or more.
    pub fn stuck(&self) -> usize {
        self.waiting
            .values()
            .filter(|n| **n >= STUCK_PASSES)
            .count()
    }

    /// The handlers may run: the current stream reached `Compared`.
    pub fn due(&self) -> bool {
        self.ready() && self.state.compared()
    }

    /// The work of a `Remove` is done: the object is dropped, and the removal is to be reported.
    pub fn removed(&mut self, kind: Kind, id: &str, revision: u64) {
        if self.state.removed(kind, id) {
            self.reports.insert((kind, id.to_owned()), revision);
        }
    }

    /// Reports the removals done that the controller has not answered yet. An answer, also a
    /// refusal of the report itself, ends a report; any other error keeps it for the next pass
    /// (and session), and ends this pass's reporting.
    pub async fn report(&mut self, client: &mut ControlClient<Channel>) {
        let pending: Vec<((Kind, String), u64)> =
            self.reports.iter().map(|(k, r)| (k.clone(), *r)).collect();
        for ((kind, id), revision) in pending {
            let r = client
                .report_removed(RemovedReport {
                    kind: kind as i32,
                    id: id.clone(),
                    revision,
                })
                .await;
            match r {
                Ok(_) => {}
                Err(s) if s.code() == tonic::Code::InvalidArgument => {
                    tracing::warn!(kind = ?kind, id = %id, status = %s, "a removal report is refused");
                }
                Err(s) => {
                    tracing::debug!(status = %s, "removal reports wait for the next pass");
                    return;
                }
            }
            self.reports.remove(&(kind, id));
        }
    }

    /// A stream of this process reached `Compared`: the lists can be used.
    pub fn ready(&self) -> bool {
        self.compared_once
    }

    /// Removals still to do or to report: the session comes back to them.
    pub fn pending(&self) -> bool {
        !self.reports.is_empty()
            || self
                .state
                .iter()
                .any(|(_, _, o)| matches!(o.standing, Standing::Removing { .. }))
    }

    /// Removals done and not yet answered.
    pub fn unreported(&self) -> usize {
        self.reports.len()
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
    use torngat_proto::v1::{Compared, Put, Remove, Start, remove::Reason};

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

    fn start(s: &mut Synced) {
        s.open();
        s.apply(down(
            1,
            Msg::Start(Start {
                history: vec![7],
                stream: 9,
            }),
        ))
        .unwrap();
    }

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
        // A new stream's comparison does not hide what the node holds.
        start(&mut s);
        assert_eq!(s.lists().unwrap().instances.len(), 1);
    }

    #[test]
    fn a_removed_object_leaves_the_lists_and_is_reported_once_done() {
        let mut s = Synced::new();
        start(&mut s);
        s.apply(down(2, put(Kind::Instance, "a", 5, b"{}")))
            .unwrap();
        s.apply(down(3, put(Kind::ImageSettings, "", 4, b"{\"s\":1}")))
            .unwrap();
        s.apply(down(4, Msg::Compared(Compared { revision: 5 })))
            .unwrap();
        assert!(s.lists().unwrap().storage.is_some());
        s.apply(down(
            5,
            Msg::Remove(Remove {
                kind: Kind::Instance as i32,
                id: "a".into(),
                revision: 8,
                reason: Reason::Deleted as i32,
            }),
        ))
        .unwrap();
        assert!(s.lists().unwrap().instances.is_empty(), "taken away");
        assert_eq!(s.removing(), vec![(Kind::Instance, "a".into(), 8)]);
        assert_eq!(s.unreported(), 0, "not done yet");
        s.removed(Kind::Instance, "a", 8);
        assert_eq!(s.unreported(), 1);
        assert!(s.removing().is_empty());
        // Not marked: nothing to report.
        s.removed(Kind::Instance, "b", 9);
        assert_eq!(s.unreported(), 1);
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
        assert_eq!((hb.stream, hb.seq, hb.cursor), (0, 0, 0));
    }

    #[test]
    fn compare_again_is_told_apart() {
        assert!(is_compare_again(&tonic::Status::aborted("compare again")));
        assert!(!is_compare_again(&tonic::Status::aborted("replaced")));
        assert!(!is_compare_again(&tonic::Status::unavailable(
            "compare again"
        )));
    }

    fn pass<'a>(
        storage: bool,
        running: &'a BTreeSet<Uuid>,
        closed: &'a dyn Fn(Uuid) -> bool,
        importing: &'a dyn Fn(Uuid) -> bool,
    ) -> Pass<'a> {
        Pass {
            storage,
            instances_known: true,
            running,
            volume_closed: closed,
            importing,
        }
    }

    /// A node holding `(kind, id)` that a `Remove` at revision 8 marked.
    fn removing(kind: Kind, id: &str) -> Synced {
        let mut s = Synced::new();
        start(&mut s);
        s.apply(down(2, put(kind, id, 5, b"{}"))).unwrap();
        s.apply(down(3, Msg::Compared(Compared { revision: 5 })))
            .unwrap();
        s.apply(down(
            4,
            Msg::Remove(Remove {
                kind: kind as i32,
                id: id.into(),
                revision: 8,
                reason: Reason::Deleted as i32,
            }),
        ))
        .unwrap();
        s
    }

    /// A volume still open after its `Remove` is not reported gone; it is once a storage pass
    /// found it closed; a pass that did not run reports nothing, of any kind.
    #[test]
    fn a_removal_is_reported_only_on_its_handler_s_evidence() {
        let v = Uuid::from_u128(1);
        let none = BTreeSet::new();
        let mut s = removing(Kind::Volume, &v.to_string());
        let open = |_| false;
        let closed = |_| true;
        let idle = |_| false;
        assert_eq!(s.settle(&pass(true, &none, &open, &idle)), 0, "still open");
        assert_eq!(s.settle(&pass(false, &none, &closed, &idle)), 0, "no pass");
        assert_eq!(s.unreported(), 0);
        assert_eq!(s.settle(&pass(true, &none, &closed, &idle)), 1, "closed");
        assert_eq!(s.unreported(), 1);
        for kind in [Kind::Pool, Kind::VolumeType, Kind::Image] {
            let mut s = removing(kind, &v.to_string());
            assert_eq!(s.settle(&pass(false, &none, &closed, &idle)), 0, "{kind:?}");
            assert_eq!(s.unreported(), 0, "{kind:?}");
        }
        let busy = |_| true;
        let mut s = removing(Kind::Image, &v.to_string());
        assert_eq!(
            s.settle(&pass(true, &none, &closed, &busy)),
            0,
            "still imported"
        );
        assert_eq!(s.settle(&pass(true, &none, &closed, &idle)), 1);
        // An instance: once it no longer runs, whatever else ran.
        let running = BTreeSet::from([v]);
        let mut s = removing(Kind::Instance, &v.to_string());
        assert_eq!(s.settle(&pass(false, &running, &open, &idle)), 0, "runs");
        assert_eq!(s.settle(&pass(false, &none, &open, &idle)), 1);
        // An id that is not a uid is never taken as gone.
        let mut s = removing(Kind::Pool, "not-a-uid");
        assert_eq!(s.settle(&pass(true, &none, &closed, &idle)), 0);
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

    /// A runtime that could not list its instances proves nothing: no removed instance is taken
    /// as gone then.
    #[test]
    fn an_instance_is_not_gone_while_the_runtime_cannot_tell() {
        let v = Uuid::from_u128(1);
        let none = BTreeSet::new();
        let (open, idle) = (|_| false, |_| false);
        let mut s = removing(Kind::Instance, &v.to_string());
        let unknown = Pass {
            instances_known: false,
            ..pass(true, &none, &open, &idle)
        };
        assert_eq!(s.settle(&unknown), 0);
        assert_eq!(s.unreported(), 0);
        assert_eq!(s.settle(&pass(true, &none, &open, &idle)), 1);
    }

    /// A removal that never completes is counted as stuck after its passes.
    #[test]
    fn a_removal_that_never_completes_is_stuck_after_its_passes() {
        let v = Uuid::from_u128(1);
        let none = BTreeSet::new();
        let (open, idle) = (|_| false, |_| false);
        let mut s = removing(Kind::Volume, &v.to_string());
        for _ in 0..STUCK_PASSES - 1 {
            s.settle(&pass(true, &none, &open, &idle));
        }
        assert_eq!(s.stuck(), 0);
        s.settle(&pass(true, &none, &open, &idle));
        assert_eq!(s.stuck(), 1);
        let closed = |_| true;
        s.settle(&pass(true, &none, &closed, &idle));
        assert_eq!(s.stuck(), 0, "done: no longer waiting");
    }

    /// One stream of `history`: a `Put` for each of `puts` (kind, id, revision), an `Unknown`
    /// for each of `unknown`, then `Compared`.
    fn stream(s: &mut Synced, history: u8, puts: &[(Kind, &str, u64)], unknown: &[(Kind, &str)]) {
        s.open();
        let mut seq = 1;
        s.apply(down(
            seq,
            Msg::Start(Start {
                history: vec![history],
                stream: 9,
            }),
        ))
        .unwrap();
        for (kind, id, revision) in puts {
            seq += 1;
            s.apply(down(seq, put(*kind, id, *revision, id.as_bytes())))
                .unwrap();
        }
        for (kind, id) in unknown {
            seq += 1;
            s.apply(down(
                seq,
                Msg::Unknown(torngat_proto::v1::Unknown {
                    kind: *kind as i32,
                    id: (*id).into(),
                }),
            ))
            .unwrap();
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

    /// After a restore (a rebase), the instances held unclaimed are stopped: out of the instance
    /// list, in `stopped`, still held and listed in the inventory. Other kinds stay as they are.
    #[test]
    fn a_restore_stops_the_unclaimed_instances_and_keeps_them() {
        let (a, b) = (Uuid::from_u128(0xa), Uuid::from_u128(0xb));
        let (a_id, b_id, v) = (
            a.to_string(),
            b.to_string(),
            Uuid::from_u128(0xc).to_string(),
        );
        let mut s = Synced::new();
        stream(
            &mut s,
            7,
            &[
                (Kind::Instance, &a_id, 5),
                (Kind::Instance, &b_id, 6),
                (Kind::Volume, &v, 7),
                (Kind::ImageSettings, "", 4),
            ],
            &[],
        );
        assert_eq!(s.lists().unwrap().instances.len(), 2);
        // Restored: `a` and the volume are unknown to the restored store, `b` is wanted.
        stream(
            &mut s,
            8,
            &[(Kind::Instance, &b_id, 3), (Kind::ImageSettings, "", 2)],
            &[(Kind::Instance, &a_id), (Kind::Volume, &v)],
        );
        let l = s.lists().unwrap();
        assert_eq!(l.instances, vec![b_id.as_bytes().to_vec()], "only b runs");
        assert_eq!(l.stopped, BTreeSet::from([a]));
        assert_eq!(
            l.storage.unwrap().volumes_json,
            vec![v.as_bytes().to_vec()],
            "an unclaimed volume stays in the storage list"
        );
        assert_eq!(
            s.state().get(Kind::Instance, &a_id).unwrap().standing,
            Standing::Unclaimed
        );
        assert!(s.removing().is_empty(), "nothing is removed");
        let held = listed(&mut s);
        assert!(
            held.contains(&(Kind::Instance as i32, a_id.clone())),
            "still listed"
        );
        assert!(held.contains(&(Kind::Volume as i32, v.clone())));

        // A comparison of the same history that finds it unclaimed again: it stays stopped.
        stream(&mut s, 8, &[], &[(Kind::Instance, &a_id)]);
        assert_eq!(s.lists().unwrap().stopped, BTreeSet::from([a]));
        assert_eq!(s.lists().unwrap().instances.len(), 1);
        // Wanted again (a later backup restored, say): it runs again, no longer stopped.
        stream(&mut s, 8, &[(Kind::Instance, &a_id, 40)], &[]);
        let l = s.lists().unwrap();
        assert!(l.stopped.is_empty());
        assert_eq!(l.instances.len(), 2);
    }

    /// A comparison of the same history that finds an instance unclaimed does not stop it.
    #[test]
    fn a_same_history_comparison_stops_nothing() {
        let a = Uuid::from_u128(0xa).to_string();
        let mut s = Synced::new();
        stream(&mut s, 7, &[(Kind::Instance, &a, 5)], &[]);
        stream(&mut s, 7, &[], &[(Kind::Instance, &a)]);
        let l = s.lists().unwrap();
        assert!(l.stopped.is_empty());
        assert_eq!(l.instances, vec![a.as_bytes().to_vec()], "kept as it is");
        // The first stream of a process (no history yet) is no rebase either.
        let mut fresh = Synced::new();
        stream(&mut fresh, 7, &[(Kind::Instance, &a, 5)], &[]);
        assert!(fresh.lists().unwrap().stopped.is_empty());
    }

    /// A stopped instance that a `Remove` then marks is taken away like any other, and leaves
    /// `stopped`.
    #[test]
    fn a_stopped_instance_can_still_be_removed() {
        let a = Uuid::from_u128(0xa).to_string();
        let mut s = Synced::new();
        stream(&mut s, 7, &[(Kind::Instance, &a, 5)], &[]);
        stream(&mut s, 8, &[], &[(Kind::Instance, &a)]);
        assert_eq!(s.lists().unwrap().stopped.len(), 1);
        s.open();
        s.apply(down(
            1,
            Msg::Start(Start {
                history: vec![8],
                stream: 10,
            }),
        ))
        .unwrap();
        s.apply(down(
            2,
            Msg::Remove(Remove {
                kind: Kind::Instance as i32,
                id: a.clone(),
                revision: 60,
                reason: Reason::Deleted as i32,
            }),
        ))
        .unwrap();
        s.apply(down(3, Msg::Compared(Compared { revision: 60 })))
            .unwrap();
        let l = s.lists().unwrap();
        assert!(l.stopped.is_empty() && l.instances.is_empty());
        assert_eq!(s.removing(), vec![(Kind::Instance, a, 60)]);
    }
}
