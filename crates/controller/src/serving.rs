//! The serving code's own value (#144 S2-6a, spec-144-s2-6 section 4): what the control service
//! and the clean-up of uploads are given. The serving handle and what the serving side keeps in
//! memory (liveness, the links to nodes, uploads, the leader as named, `Current`), the store's
//! cluster uid and the control protocol numbers. It names no store, no key, no CA and no boot
//! attestation (those are the controller program's, in [`crate::Controller`], which converts into this
//! value in a process that has both, until S2-6e takes the serving code into a process of its
//! own) and reaches the store only through its handle: the first form in one process (which
//! holds the store), the second after S2-6e. Its `Leader` and `Current` read through
//! `Leadership` trait objects, which in one process may be the store itself. The node index, the
//! `Sync` streams and the join endpoint already took only a handle.

#[cfg(any(test, feature = "test-util"))]
use std::sync::Arc;

use torngat_proto::protocol::Speaks;
use torngat_seam::Seam;

use crate::local_channel::FinishedUploads;
use crate::{Liveness, leader, links};

/// The serving code's value: built from a handle alone ([`Serving::new`]), of either form.
/// Clones share its tables (liveness, links, the leader's and `Current`'s state).
#[derive(Debug, Clone)]
pub struct Serving {
    /// The serving program's handle: what the control service and the node index reach the
    /// store through, each call checked against the serving program's lists (#144 S2-2).
    pub seam: Seam,
    /// The liveness table, written by the serving side's heartbeats (`service.rs`). In the
    /// controller's process the scheduling code reads it too, through a clone in its
    /// [`crate::Sched`] (#144 S2-4c).
    pub live: Liveness,
    /// Requests to the nodes connected to this controller (the consoles; the boot attestation's relay
    /// in the controller's process).
    pub links: links::Links,
    /// Image uploads, if this controller keeps them.
    pub uploads: Option<torngat_uploads::Uploads>,
    /// The customers' program's finished uploads (#571), if projects' images are read from that
    /// program; `None`: from [`Serving::uploads`], as the platform's.
    pub project_uploads: Option<FinishedUploads>,
    /// Who leads the store's group, as this replica sees it ([`leader::Leader`]).
    pub leader: leader::Leader,
    /// Whether this controller is current as the leader ([`leader::Current`]): recorded by its
    /// node index's confirmations.
    pub current: leader::Current,
    /// What the node index of the control service serving it says of the instances on a node, once one
    /// does: for the API of the same program.
    pub on_nodes: torngat_seam::InstancesByNode,
    /// The store's cluster uid: with it, nodes are told of their membership of the store's Raft
    /// group in their `Sync` stream.
    pub(crate) cluster: Option<torngat_store::ClusterUid>,
    /// The control protocol numbers this controller speaks (this release's, unless a test builds
    /// a controller of another number).
    pub(crate) control_protocol: Speaks,
    /// The node index of the control service serving it, once one does (tests only:
    /// [`Serving::sync_stream_of`]).
    #[cfg(any(test, feature = "test-util"))]
    served_index: ServedIndex,
    /// The write budget a test fixed, if any (tests only: [`Serving::with_enforced_write_budget`]).
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) enforced_budget: Option<(u32, std::time::Duration)>,
    /// `GetVolumeKey` calls, per volume uid (tests only: [`Serving::volume_key_asks`]).
    #[cfg(any(test, feature = "test-util"))]
    key_asks: Arc<std::sync::Mutex<std::collections::BTreeMap<uuid::Uuid, u32>>>,
    /// Holds `GetVolumeKey` answers (tests only: [`Serving::hold_key_answers`]).
    #[cfg(any(test, feature = "test-util"))]
    key_hold: Arc<KeyHold>,
}

/// A hold of `GetVolumeKey` answers, and the answers it holds now (tests only).
#[cfg(any(test, feature = "test-util"))]
#[derive(Debug, Default)]
struct KeyHold {
    hold: std::sync::Mutex<Option<Arc<tokio::sync::Semaphore>>>,
    holding: std::sync::atomic::AtomicUsize,
}

/// The node index of a controller's control service, set when the service starts (tests only).
#[cfg(any(test, feature = "test-util"))]
#[derive(Clone, Default)]
struct ServedIndex(Arc<std::sync::OnceLock<crate::node_index::NodeIndex>>);

#[cfg(any(test, feature = "test-util"))]
impl std::fmt::Debug for ServedIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ServedIndex")
    }
}

impl Serving {
    /// The value on `seam`, the serving caller's handle: an empty liveness table and no link, no
    /// uploads, the leader unnamed, no cluster uid, this release's control protocol numbers. The
    /// `with_` builders set the rest, so that it is set up whole without a controller.
    pub fn new(seam: Seam) -> Self {
        Self {
            live: Liveness::default(),
            links: links::Links::default(),
            uploads: None,
            project_uploads: None,
            leader: leader::Leader::unnamed(seam.clone()),
            current: leader::Current::new(seam.clone()),
            on_nodes: torngat_seam::InstancesByNode::default(),
            cluster: None,
            control_protocol: Speaks::THIS_RELEASE,
            #[cfg(any(test, feature = "test-util"))]
            served_index: ServedIndex::default(),
            #[cfg(any(test, feature = "test-util"))]
            enforced_budget: None,
            #[cfg(any(test, feature = "test-util"))]
            key_asks: Arc::default(),
            #[cfg(any(test, feature = "test-util"))]
            key_hold: Arc::default(),
            seam,
        }
    }

    /// Keeps image uploads in `uploads`.
    pub fn with_uploads(mut self, uploads: torngat_uploads::Uploads) -> Self {
        self.uploads = Some(uploads);
        self
    }

    /// Reads the uploads that other programs keep ([`FinishedUploads::keeps`]) with `from`.
    pub fn with_project_uploads(mut self, from: FinishedUploads) -> Self {
        self.project_uploads = Some(from);
        self
    }

    /// Names the leader with `leader` (its node and addresses, from the member records).
    pub fn with_leader(mut self, leader: leader::Leader) -> Self {
        self.leader = leader;
        self
    }

    /// Tells nodes of their membership of the store's Raft group, in the cluster `uid`.
    pub fn with_cluster(mut self, uid: torngat_store::ClusterUid) -> Self {
        self.cluster = Some(uid);
        self
    }

    /// Speaks the control protocol numbers `speaks` instead of this release's: for tests of a
    /// cluster of two releases.
    pub fn with_control_protocol(mut self, speaks: Speaks) -> Self {
        self.control_protocol = speaks;
        self
    }

    /// Makes the control service refuse a node's writes past a write budget of `burst`, refilled
    /// at one a `every`, whatever the setting says (tests of what enforcement does with small
    /// numbers: the product follows the setting `platform/settings/nodewrites`, whose bounds
    /// are larger, #158).
    #[cfg(any(test, feature = "test-util"))]
    pub fn with_enforced_write_budget(mut self, burst: u32, every: std::time::Duration) -> Self {
        self.enforced_budget = Some((burst, every));
        self
    }

    /// The control protocol numbers this controller speaks.
    pub fn control_protocol(&self) -> Speaks {
        self.control_protocol
    }

    /// The number of `node`'s open `Sync` stream on this controller, if it serves one (tests:
    /// which controller serves a node's stream).
    #[cfg(any(test, feature = "test-util"))]
    pub fn sync_stream_of(&self, node: &torngat_api::Name) -> Option<u64> {
        self.served_index.0.get()?.stream_of(node)
    }

    /// When this controller's node index last began a complete read of the node identities (or
    /// its build): as a voter that does not lead, it ends its streams once that read is 10 s old
    /// (tests: a window measured from the read, not from a later instant).
    #[cfg(any(test, feature = "test-util"))]
    pub fn index_identities_read(&self) -> Option<std::time::Instant> {
        self.served_index.0.get()?.identities_read()
    }

    /// Ends `node`'s open `Sync` stream on this controller with `status`, as the controller would
    /// end it (tests: a stream that ends with a given answer). Whether it served one.
    #[cfg(any(test, feature = "test-util"))]
    pub fn end_sync_stream_of(&self, node: &torngat_api::Name, status: tonic::Status) -> bool {
        self.served_index
            .0
            .get()
            .is_some_and(|index| index.end_stream_of(node, status))
    }

    /// The `seq` of the last message of `node`'s open `Sync` stream on this controller, if it
    /// serves one and has no change queued on it (tests: how far the controller sent).
    #[cfg(any(test, feature = "test-util"))]
    pub fn sync_quiet_seq_of(&self, node: &torngat_api::Name) -> Option<u64> {
        self.served_index.0.get()?.quiet_seq(node)
    }

    /// How many streams this controller ended with "compare again" (tests: a node taken for
    /// stalled, or found to differ).
    #[cfg(any(test, feature = "test-util"))]
    pub fn sync_compares_ordered(&self) -> u64 {
        self.served_index
            .0
            .get()
            .map_or(0, crate::node_index::NodeIndex::compares_ordered)
    }

    /// How many times a node asked this controller for the key of volume `uid`, whatever the
    /// answer (tests: what a node's passes cost in key calls).
    #[cfg(any(test, feature = "test-util"))]
    pub fn volume_key_asks(&self, uid: uuid::Uuid) -> u32 {
        self.key_asks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&uid)
            .copied()
            .unwrap_or(0)
    }

    /// Counts an ask for the key of volume `uid` (tests).
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn note_key_ask(&self, uid: uuid::Uuid) {
        *self
            .key_asks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(uid)
            .or_default() += 1;
    }

    /// From now on, each `GetVolumeKey` answered with a key waits for a permit of `hold` (taken
    /// for good) after the key is made or read, before it is answered (tests: a node's step held
    /// after its key call).
    #[cfg(any(test, feature = "test-util"))]
    pub fn hold_key_answers(&self, hold: Arc<tokio::sync::Semaphore>) {
        *self
            .key_hold
            .hold
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hold);
    }

    /// How many `GetVolumeKey` answers wait for a permit now (tests).
    #[cfg(any(test, feature = "test-util"))]
    pub fn key_answers_held(&self) -> usize {
        self.key_hold
            .holding
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Waits for a permit if answers are held (tests).
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) async fn key_answer_wait(&self) {
        use std::sync::atomic::Ordering::SeqCst;
        let hold = self
            .key_hold
            .hold
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(hold) = hold {
            self.key_hold.holding.fetch_add(1, SeqCst);
            if let Ok(p) = hold.acquire().await {
                p.forget();
            }
            self.key_hold.holding.fetch_sub(1, SeqCst);
        }
    }

    /// Notes the node index of the control service that serves this value (tests). Only the
    /// first is kept: a second control service on the same value (no test makes one) would not
    /// be seen by [`Serving::sync_stream_of`] nor [`Serving::end_sync_stream_of`].
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn note_index(&self, index: &crate::node_index::NodeIndex) {
        let _ = self.served_index.0.set(index.clone());
    }
}
