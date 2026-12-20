//! Torngat controller.
//!
//! - Serves the internal control protocol to node agents over mTLS.
//! - Keeps node liveness as soft state in memory (never in Raft); the leader records only a
//!   change of a node's reachability, after a minute (`reachability`).
//! - Schedules pending instances onto live compute nodes.
//! - Applies agent reports to instance status and completes create operations.
//! - Removes a deleted instance once its node reported it stopped (`deletes`).
//!
//! Agents are less trusted than controllers: every agent-reported value is validated, and an
//! agent may only report on instances assigned to it.

#![forbid(unsafe_code)]

pub mod boot;
pub mod controller_keys;
mod deletes;
mod disks;
pub mod identity;
mod images;
mod interfaces;
pub mod join;
pub mod join_pass;
pub mod join_service;
pub mod key_files;
pub mod keys;
pub mod leader;
pub mod level;
pub mod links;
pub mod member_certs;
pub mod membership;
mod node_index;
mod node_refs;
mod ops;
pub mod reachability;
pub mod removals;
mod scheduler;
mod service;
pub mod signing;
pub mod storage;
pub mod sync_history;
pub mod sync_plan;
mod sync_service;
pub mod tls;
pub mod tpm_roots;
pub mod uploads;
pub mod volume_keys;
mod write_budget;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use torngat_keys::PlatformKey;
use torngat_store::{Store, StoreError};
use uuid::Uuid;

pub use deletes::finish_deletes_once;
pub use disks::disks_once;
pub use images::images_once;
pub use join::expire_join_tokens_once;
pub use join_service::{JoinService, serve_join};
pub use scheduler::{ScheduleError, schedule_once};
pub use service::{ControlService, create_first_node};
pub use tls::CertSlot;
pub use volume_keys::destroy_volume_keys_once;

/// A node is considered alive if it sent a heartbeat within this window.
pub const LIVENESS_TIMEOUT: Duration = Duration::from_secs(10);

/// A node is recorded `offline` (`status.reachability`, #167 PR 7, owner's decision Q267 a) once
/// the leader has heard no heartbeat of it for this long, and has itself led for as long: shown to
/// people and scripts, never decided from ([`LIVENESS_TIMEOUT`] decides). At least three times
/// the agent's longest backoff between ordinary connection attempts (`Policy::AGENT.max`), so
/// that a controller restart or a change of leader, after which every node comes back spread over
/// that wait, shows no node offline. A round refused for the control protocol waits a minute
/// more (`Policy::AGENT.refused`), outside that bound: nodes refused for a protocol mismatch show
/// offline, which they are.
pub const REACHABILITY_OFFLINE_AFTER: Duration = Duration::from_secs(60);

/// How long, at most, the scheduler of a new lead waits for the nodes that take instances to be
/// heard in that lead before it places (#157 PR B2, owner's decision Q299 b): the agent's longest
/// backoff between ordinary connection attempts (`Policy::AGENT.max`), after which every node
/// that is up has come back to the new leader. Its liveness table starts empty: placing at once
/// would put everything on the first nodes back. `torngatd` sets it
/// ([`Controller::with_placement_hold`]); a controller made with [`Controller::new`] has none.
pub const PLACEMENT_HOLD: Duration = Duration::from_secs(20);

/// In-memory liveness table, by node id (#181): a node removed and joined again under its name is
/// a new node, heard only once it sends its own heartbeat. Rebuilt from heartbeats after a
/// controller restart or failover.
#[derive(Debug, Clone, Default)]
pub struct Liveness(Arc<Mutex<HashMap<Uuid, Instant>>>);

impl Liveness {
    /// Counts a heartbeat (or a registration) of the authenticated node `n`, now: by the id of
    /// the identity that admitted it.
    pub fn touch(&self, n: &identity::Caller) {
        self.touch_at(n.uid, Instant::now());
    }

    /// Counts a heartbeat of the node of id `node` as heard at `at`. For tests (a heartbeat on a
    /// controlled clock): the service counts with [`Liveness::touch`], now.
    pub fn touch_at(&self, node: Uuid, at: Instant) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(node, at);
    }

    /// Whether the node of id `node` was heard within [`LIVENESS_TIMEOUT`].
    pub fn is_live(&self, node: Uuid) -> bool {
        self.last_heard(node)
            .is_some_and(|t| t.elapsed() < LIVENESS_TIMEOUT)
    }

    /// When this controller last counted a heartbeat (or a registration) of the node of id
    /// `node`, if it did.
    pub fn last_heard(&self, node: Uuid) -> Option<Instant> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&node)
            .copied()
    }
}

#[derive(Debug, Clone)]
pub struct Controller {
    pub store: Store,
    /// The serving program's handle on [`Controller::store`] (#144 S2-2): what the control
    /// service and the node index reach the store through, each call checked against the
    /// serving program's lists.
    pub seam: torngat_seam::Seam,
    pub live: Liveness,
    /// Requests to the nodes connected to this controller.
    pub links: links::Links,
    /// The platform key: for the keys it gives a controller member (`controller_keys`). The
    /// control service reaches volume keys only through the operation that uses it, on
    /// [`Controller::seam`] (`Volume.Key`: [`volume_keys::VolumeKeys`], given by
    /// [`Controller::new`]).
    platform_key: Arc<PlatformKey>,
    /// Image uploads, if this controller keeps them.
    pub uploads: Option<torngat_uploads::Uploads>,
    /// The cluster CA, if this controller holds it: for the keys it gives a controller member
    /// (`controller_keys`). The control service reaches it only through the operations that sign,
    /// on [`Controller::seam`] ([`Controller::with_ca`]).
    ca: Option<Arc<torngat_pki::Ca>>,
    /// The store's cluster uid: with it, nodes are told of their membership of the store's Raft
    /// group in their `Sync` stream.
    cluster: Option<torngat_store::ClusterUid>,
    /// Nonces sent for boot proofs ([`boot::prove_boot`]), each used once and briefly.
    boot_nonces: Arc<torngat_attest::boot::Nonces>,
    /// Who leads the store's group, as this replica sees it ([`leader::Leader`]).
    pub leader: leader::Leader,
    /// Whether this controller is current as the leader ([`leader::Current`]): recorded by its
    /// node index's confirmations.
    pub current: leader::Current,
    /// The control protocol numbers this controller speaks (this release's, unless a test builds
    /// a controller of another number: [`Controller::with_control_protocol`]).
    control_protocol: torngat_proto::protocol::Speaks,
    /// The scheduler's placements in flight ([`scheduler::Placing`]).
    placing: scheduler::Placing,
    /// The scheduler's view, the `World` the round hands it, its state ([`scheduler::Views`]).
    views: scheduler::Views,
    /// The hold after a new lead ([`PLACEMENT_HOLD`]); none: the scheduler places at once.
    placement_hold: Option<Duration>,
    /// The node index of the control service serving it, once one does (tests only:
    /// [`Controller::sync_stream_of`]).
    #[cfg(any(test, feature = "test-util"))]
    served_index: ServedIndex,
    #[cfg(any(test, feature = "test-util"))]
    enforced_budget: Option<(u32, Duration)>,
    /// `GetVolumeKey` calls, per volume uid (tests only: [`Controller::volume_key_asks`]).
    #[cfg(any(test, feature = "test-util"))]
    key_asks: Arc<std::sync::Mutex<std::collections::BTreeMap<uuid::Uuid, u32>>>,
    /// Holds `GetVolumeKey` answers (tests only: [`Controller::hold_key_answers`]).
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
struct ServedIndex(Arc<std::sync::OnceLock<node_index::NodeIndex>>);

#[cfg(any(test, feature = "test-util"))]
impl std::fmt::Debug for ServedIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ServedIndex")
    }
}

impl Controller {
    pub fn new(store: Store, platform_key: Arc<PlatformKey>) -> Self {
        // The controller's own handle serves no node of its own: the API's is made with its node
        // (`torngatd`'s `serving_seam` and the controller's `AppState`). It has `Volume.Key`,
        // the operation that uses the platform key (#144 S2-3b), on every controller.
        let release = volume_keys::VolumeKeys::new(store.clone(), platform_key.clone());
        let seam = torngat_seam::Seam::serving(store.clone(), None)
            .with_platform_key_operations(Arc::new(release));
        Self {
            live: Liveness::default(),
            links: links::Links::default(),
            platform_key,
            uploads: None,
            ca: None,
            cluster: None,
            boot_nonces: Arc::default(),
            leader: leader::Leader::unnamed(seam.clone()),
            current: leader::Current::new(seam.clone()),
            control_protocol: torngat_proto::protocol::Speaks::THIS_RELEASE,
            placing: scheduler::Placing::default(),
            views: scheduler::Views::default(),
            placement_hold: None,
            #[cfg(any(test, feature = "test-util"))]
            served_index: ServedIndex::default(),
            seam,
            #[cfg(any(test, feature = "test-util"))]
            enforced_budget: None,
            #[cfg(any(test, feature = "test-util"))]
            key_asks: Arc::default(),
            #[cfg(any(test, feature = "test-util"))]
            key_hold: Arc::default(),
            store,
        }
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
            .map_or(0, node_index::NodeIndex::compares_ordered)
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

    /// Notes the node index of the control service that serves this controller (tests). Only the
    /// first is kept: a second control service on the same controller (no test makes one) would
    /// not be seen by [`Controller::sync_stream_of`] nor [`Controller::end_sync_stream_of`].
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn note_index(&self, index: &node_index::NodeIndex) {
        let _ = self.served_index.0.set(index.clone());
    }

    /// Makes the control service refuse a node's writes past a write budget of `burst`, refilled
    /// at one a `every`, whatever the setting says (tests of what enforcement does with small
    /// numbers: the product follows the setting `platform/settings/nodewrites`, whose bounds
    /// are larger, #158).
    #[cfg(any(test, feature = "test-util"))]
    pub fn with_enforced_write_budget(mut self, burst: u32, every: Duration) -> Self {
        self.enforced_budget = Some((burst, every));
        self
    }

    /// Speaks the control protocol numbers `speaks` instead of this release's: for tests of a
    /// cluster of two releases.
    pub fn with_control_protocol(mut self, speaks: torngat_proto::protocol::Speaks) -> Self {
        self.control_protocol = speaks;
        self
    }

    /// The control protocol numbers this controller speaks.
    pub fn control_protocol(&self) -> torngat_proto::protocol::Speaks {
        self.control_protocol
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

    /// Holds `ca`: its handle gets the controller program's operations that sign with it
    /// (`Node.RenewCertificate`, `Member.FirstCertificates`: [`signing::Signing`], #144 S2-3a-1;
    /// the join's five, S2-3a-2), with one table of open TPM challenges for every join endpoint
    /// that uses this handle.
    pub fn with_ca(mut self, ca: Arc<torngat_pki::Ca>) -> Self {
        let signing = signing::Signing::new(self.store.clone(), ca.clone());
        self.seam = self.seam.with_operations(Arc::new(signing));
        self.ca = Some(ca);
        self
    }

    /// After each new lead, places nothing until every `active` node that takes instances was
    /// heard in that lead, or for `hold` at most ([`PLACEMENT_HOLD`]; #157 PR B2, owner's
    /// decisions Q299 b, Q359 a). Off unless set: `torngatd` sets it.
    pub fn with_placement_hold(mut self, hold: Duration) -> Self {
        self.placement_hold = Some(hold);
        self
    }

    /// The scheduler's state as the API shows it on this controller's node (`status.scheduler`,
    /// #157 PR B2): told by the scheduler while this controller leads, empty otherwise.
    pub fn scheduler_status(&self) -> torngat_seam::SchedulerStatusHandle {
        self.views.shown()
    }

    /// Keeps image uploads in `uploads`.
    pub fn with_uploads(mut self, uploads: torngat_uploads::Uploads) -> Self {
        self.uploads = Some(uploads);
        self
    }

    /// Runs the reconcile loops forever: the leader's rounds (deletes, disks, storage and the other
    /// passes, housekeeping), a round every `every`, and the scheduler's own loop
    /// ([`scheduler::run`], #157 PR B1), which places instances and completes their operations
    /// (#157 PR B2); each only
    /// while this controller is the confirmed leader. A round starts only once
    /// [`Store::confirm_leader`] has confirmed it (a quorum acknowledged it after the call), and
    /// stops before its next pass once this replica no longer takes itself for the leader; the
    /// scheduler confirms before each of its passes and pins every placement to the lead it
    /// confirmed. Every pass reads linearizably (refused on a replica that does not lead) and
    /// writes with a compare-and-swap through Raft (refused on a replica that no longer leads,
    /// and never committed from one whose term has passed), so a pass still running when
    /// leadership is lost writes nothing that lands.
    ///
    /// Both loops end when this future is dropped (its task aborted); a panic of the scheduler's
    /// loop ends it too, as a panic of a round does.
    pub async fn run_scheduler(self, every: Duration) {
        /// The scheduler's loop, aborted when `run_scheduler` is dropped.
        struct Placer(tokio::task::JoinHandle<()>);
        impl Drop for Placer {
            fn drop(&mut self) {
                self.0.abort();
            }
        }
        let mut placer = Placer(tokio::spawn(scheduler::run(self.clone(), every)));
        let rounds = async {
            let mut rounds = Rounds::default();
            loop {
                self.scheduler_tick(&mut rounds, &Instant::now).await;
                tokio::time::sleep(every).await;
            }
        };
        tokio::select! {
            ended = &mut placer.0 => {
                if let Err(e) = ended
                    && e.is_panic()
                {
                    std::panic::resume_unwind(e.into_panic());
                }
            }
            () = rounds => {}
        }
    }

    /// The scheduler's state on this controller: none unless it is the confirmed leader's
    /// (#157 PR B1; shown in `api/` by PR B2).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn scheduler_state(&self) -> Option<scheduler::SchedulerState> {
        self.views.state()
    }

    /// One tick of [`Controller::run_scheduler`]: the confirmation, then a round if it succeeded.
    /// `clock` is this process's clock (a test's: a controlled one), for the lead and the
    /// reachability pass.
    async fn scheduler_tick(&self, rounds: &mut Rounds, clock: &(dyn Fn() -> Instant + Sync)) {
        use openraft::async_runtime::WatchReceiver as _;
        let confirmed = self.store.confirm_leader().await;
        // The term after the confirmation: one that moved during it is a new lead.
        let term = self.store.raft().metrics().borrow_watched().current_term;
        // The lead the round's `World` is handed with (spec #157 B, 4.6).
        let lead = confirmed
            .as_ref()
            .ok()
            .and_then(|()| self.store.lead_token().ok());
        rounds.led = led_since(rounds.led, confirmed.as_ref().map(|()| term), clock());
        match confirmed {
            Ok(()) => {
                if rounds.unanswered.take().is_some() {
                    tracing::info!("confirmed as the leader again: scheduler rounds resume");
                }
                // The lead as of this round's start (its confirmation), for the whole round.
                let since = rounds.led.map_or_else(clock, |(_, since)| since);
                self.round(&mut rounds.last, since, lead, clock).await;
            }
            // Another controller leads, or none does yet; or this one is stopping.
            Err(StoreError::NotLeader { .. } | StoreError::Closed) => {}
            Err(e) => {
                if let Some(for_) = Unanswered::due(&mut rounds.unanswered, clock()) {
                    tracing::warn!(error = %e, for_s = for_.as_secs(),
                        "not confirmed as the leader: no scheduler round until it is");
                }
            }
        }
    }

    /// One round of [`Controller::run_scheduler`], started by the confirmed leader, in `lead`
    /// (none: its token could not be taken, and no `World` is handed).
    async fn round(
        &self,
        last: &mut Housekeeping,
        led_since: Instant,
        lead: Option<torngat_store::LeadToken>,
        clock: &(dyn Fn() -> Instant + Sync),
    ) {
        let leads = || self.store.believes_leader();
        // First, so that this round's disks and interface passes release what it held.
        if let Err(e) = finish_deletes_once(self).await {
            tracing::warn!(error = %e, "instance delete pass failed");
        }
        if !leads() {
            return;
        }
        // At every round, not with the housekeeping: a renewal or a role given back waits for it.
        let now = time::OffsetDateTime::now_utc();
        match removals::members_once(&self.store, self.cluster.as_ref(), now).await {
            Ok(_) | Err(membership::ReconcileError::NotLeader) => {}
            Err(e) => tracing::warn!(error = %e, "member removal pass failed"),
        }
        if !leads() {
            return;
        }
        // Before the disks pass: what it takes off a node is placed by the scheduler's next pass
        // with this round's `World`.
        match removals::compute_once(&self.store, now).await {
            Ok(_) | Err(membership::ReconcileError::NotLeader) => {}
            Err(e) => tracing::warn!(error = %e, "compute removal pass failed"),
        }
        if !leads() {
            return;
        }
        let world = match disks::disks_once(self).await {
            Ok((w, 0)) => w,
            // What it changed (such as a boot disk it made) is read again.
            Ok(_) => disks::World::read(&self.store).await.unwrap_or_else(|e| {
                tracing::warn!(error = %e, "cannot read instances and volumes");
                None
            }),
            Err(e) => {
                tracing::warn!(error = %e, "disks pass failed");
                None
            }
        };
        // Moved to the scheduler's loop, one decider for every instance (spec #157 B, 4.6, owner's
        // decision Q342 a): its next pass takes it, if it is of its own lead.
        if let (Some(lead), Some(world)) = (lead, world) {
            self.views.hand_world(lead, world);
        }
        if !leads() {
            return;
        }
        if let Err(e) = storage::storage_once(self).await {
            tracing::warn!(error = %e, "storage pass failed");
        }
        if !leads() {
            return;
        }
        if let Err(e) = interfaces::interfaces_once(self).await {
            tracing::warn!(error = %e, "interface pass failed");
        }
        if !leads() {
            return;
        }
        if let Err(e) = images::images_once(self).await {
            tracing::warn!(error = %e, "image pass failed");
        }
        // Operations are completed by the scheduler's loop, from its view (#157 PR B2).
        if !leads() {
            return;
        }
        let at = clock();
        if last
            .reachability
            .is_none_or(|t| at.saturating_duration_since(t) >= reachability::EVERY)
        {
            let now = (at, time::OffsetDateTime::now_utc());
            last.reachability = Some(at);
            if let Err(e) = reachability::reachability_once(self, led_since, now).await {
                tracing::warn!(error = %e, "reachability pass failed");
            }
        }
        if !leads()
            || last
                .housekeeping
                .is_some_and(|t| t.elapsed() < HOUSEKEEPING_EVERY)
        {
            return;
        }
        last.housekeeping = Some(Instant::now());
        // Expired tokens are already refused.
        if let Err(e) = expire_join_tokens_once(&self.store).await {
            tracing::warn!(error = %e, "join token expiry pass failed");
        }
        // Also so that the previous version can read those identities again.
        let now = time::OffsetDateTime::now_utc();
        let max = identity::MAX_TOKEN_EXPIRIES;
        if let Err(e) = identity::expire_renewal_tokens_once(&self.store, now, max).await {
            tracing::warn!(error = %e, "renewal token expiry pass failed");
        }
        if let Err(e) = destroy_volume_keys_once(&self.store).await {
            tracing::warn!(error = %e, "volume key pass failed");
        }
        match controller_keys::ready_once(self, time::OffsetDateTime::now_utc()).await {
            Ok(ids) if !ids.is_empty() => tracing::info!(?ids, "controller members ready"),
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "controller members' ready pass failed"),
        }
        if let Some(own) = level::own() {
            match level::level_once(&self.store, own).await {
                Ok(Some(to)) => tracing::info!(level = %to, "the cluster level was raised"),
                Ok(None) => {}
                Err(e) => tracing::warn!(error = %e, "cluster level pass failed"),
            }
        }
        // Once a day: nodes whose certificate renewal has not succeeded.
        if last
            .certificates
            .is_none_or(|t| t.elapsed() >= CERTIFICATES_EVERY)
        {
            last.certificates = Some(Instant::now());
            let now = time::OffsetDateTime::now_utc();
            if let Err(e) = identity::warn_expiring_once(&self.store, now).await {
                tracing::warn!(error = %e, "certificate expiry pass failed");
            }
        }
    }
}

/// Since when this controller leads, after a confirmation `confirmed` (the term after it, or why
/// it failed) at `now`, from `prev`, what it was before: the same term keeps its start, another
/// one starts now, and the minute restarts after any failed confirmation (the reachability pass
/// calls no node offline before [`REACHABILITY_OFFLINE_AFTER`] of a lead). A heartbeat counts
/// only once a quorum confirmed this leader for it (the index's sync, or the store's linearizable
/// reads), so while confirmations fail heartbeats may have been refused, not heard.
fn led_since(
    prev: Option<(u64, Instant)>,
    confirmed: Result<u64, &StoreError>,
    now: Instant,
) -> Option<(u64, Instant)> {
    match confirmed {
        Ok(term) => Some(match prev {
            Some((t, since)) if t == term => (t, since),
            _ => (term, now),
        }),
        Err(_) => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod led_tests {
    use super::*;

    /// #167 PR 7, round 1 (M1): the same term keeps the start of the lead, a new term restarts
    /// it, and every failed confirmation forgets it: a leader that lost its quorum and got it back
    /// in the same term may have refused heartbeats meanwhile, so it starts its minute again.
    #[test]
    fn a_lead_is_counted_from_its_last_unbroken_confirmation() {
        let t0 = Instant::now();
        let later = t0 + Duration::from_secs(90);
        let prev = Some((4, t0));
        assert_eq!(led_since(prev, Ok(4), later), Some((4, t0)));
        assert_eq!(led_since(prev, Ok(5), later), Some((5, later)));
        assert_eq!(led_since(None, Ok(4), later), Some((4, later)));
        let not_leader = StoreError::NotLeader { leader: Some(2) };
        assert_eq!(led_since(prev, Err(&not_leader), later), None);
        assert_eq!(led_since(prev, Err(&StoreError::Closed), later), None);
        assert_eq!(led_since(prev, Err(&StoreError::Unavailable), later), None);
        // The quorum back in the same term: the minute starts again.
        let back = led_since(None, Ok(4), later + Duration::from_secs(1));
        assert_eq!(back, Some((4, later + Duration::from_secs(1))));
    }

    /// #205 C3b: confirmations that keep failing are warned of at the first failure, then once
    /// a minute with how long they have failed (ticks every 5 s for 130 s: three lines, at 0,
    /// 60 and 120 s); the first success after them gives the one "resume" line.
    #[test]
    fn a_confirmation_that_keeps_failing_is_warned_of_once_a_minute() {
        let t0 = Instant::now();
        let mut unanswered = None;
        let lines: Vec<u64> = (0..=26)
            .filter_map(|i| Unanswered::due(&mut unanswered, t0 + Duration::from_secs(5 * i)))
            .map(|d| d.as_secs())
            .collect();
        assert_eq!(lines, [0, 60, 120]);
        // The success: `scheduler_tick` logs "resume" when it takes a failure, once.
        assert!(unanswered.take().is_some());
        assert!(unanswered.take().is_none());
        // A new failure after it starts again from 0.
        let later = t0 + Duration::from_secs(200);
        assert_eq!(
            Unanswered::due(&mut unanswered, later),
            Some(Duration::ZERO)
        );
    }

    /// #167 PR 7, round 2: the scheduler's ticks, on a controlled clock, keep the lead as
    /// [`led_since`] says. A leader that has led 70 s with a node silent since its 50th second has
    /// one confirmation refused, then confirmed again in the same term: the node is not called
    /// `offline` before a full minute after that, even when it has been silent for more.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_refused_confirmation_restarts_the_minute_of_the_scheduler() {
        use openraft::async_runtime::WatchReceiver as _;
        use torngat_api::node::Node;
        use torngat_api::node::ReachabilityState::{Offline, Online};
        let (_dir, s) = crate::node_index::tests::store().await;
        let ctl = Controller::new(
            s.clone(),
            Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
        );
        let n1 = torngat_api::Name::new("n1").unwrap();
        let key = keys::node(&n1).unwrap();
        let uid = Uuid::now_v7();
        let node = serde_json::json!({"metadata": {"name": "n1", "scope": {"kind": "platform"}, "uid": uid},
            "spec": {"roles": []},
            "status": {"phase": "active",
                       "reachability": {"state": "online", "since": "2026-12-14T10:00:00Z"}}});
        let value = serde_json::to_vec(&node).unwrap();
        s.put(key.clone(), value, torngat_store::Precondition::Absent)
            .await
            .unwrap();
        let reachability = || async {
            let v = s.get(&key).await.unwrap().unwrap();
            let node: Node = serde_json::from_slice(&v.value).unwrap();
            node.status.reachability.unwrap()
        };
        let t0 = Instant::now();
        let clock = Mutex::new(t0);
        let now = || *clock.lock().unwrap_or_else(PoisonError::into_inner);
        let term = || s.raft().metrics().borrow_watched().current_term;
        let first = term();
        let mut rounds = Rounds::default();
        // Its last heartbeat, 50 s into the lead.
        ctl.live.touch_at(uid, t0 + Duration::from_secs(50));
        // A tick at each second given, its confirmation refused or not, and the state after it:
        // led 70 s; refused at 80 s; back at 90 s: silent 61 s at 111 s but led only 21 s, and
        // led 60 s at 150 s. The ticks are at least the pass's 5 s apart.
        for (at, refused, state) in [
            (0, false, Online),
            (70, false, Online),
            (80, true, Online),
            (90, false, Online),
            (111, false, Online),
            (145, false, Online),
            (150, false, Offline),
        ] {
            *clock.lock().unwrap_or_else(PoisonError::into_inner) = t0 + Duration::from_secs(at);
            s.refuse_confirmations(refused);
            ctl.scheduler_tick(&mut rounds, &now).await;
            assert_eq!(reachability().await.state, state, "{at} s");
        }
        assert_eq!(term(), first, "the same term");
        // Its last heartbeat was before this lead: not shown.
        assert_eq!(reachability().await.last_seen, None);
        s.shutdown().await.unwrap();
    }
}

/// How often the scheduler's housekeeping passes run (token expiry, destroyed volume keys,
/// controller members that hold the keys, the cluster level).
const HOUSEKEEPING_EVERY: Duration = Duration::from_secs(60);
/// How often the scheduler warns of nodes whose certificate renewal has not succeeded.
const CERTIFICATES_EVERY: Duration = Duration::from_secs(24 * 3600);

/// What [`Controller::run_scheduler`] keeps from one tick to the next.
#[derive(Debug, Default)]
struct Rounds {
    last: Housekeeping,
    /// Since when the confirmations have failed for want of an answer, if the last one did:
    /// logged at the first, then once a minute until one succeeds, not at every tick.
    unanswered: Option<Unanswered>,
    /// Since when this controller leads, by its term: the reachability pass calls no node offline
    /// before it has led for `REACHABILITY_OFFLINE_AFTER` (its table starts empty).
    led: Option<(u64, Instant)>,
}

/// Confirmations that keep failing for want of an answer: since when, and when it was last
/// logged.
#[derive(Debug)]
struct Unanswered {
    since: Instant,
    logged: Instant,
}

impl Unanswered {
    /// How often the warning is given again while confirmations keep failing.
    const AGAIN_EVERY: Duration = Duration::from_secs(60);

    /// A failure at `now`: how long confirmations have failed, when a line is due (the first
    /// failure, then once a minute).
    fn due(state: &mut Option<Self>, now: Instant) -> Option<Duration> {
        match state {
            None => {
                *state = Some(Self {
                    since: now,
                    logged: now,
                });
                Some(Duration::ZERO)
            }
            Some(u) if now.saturating_duration_since(u.logged) >= Self::AGAIN_EVERY => {
                u.logged = now;
                Some(now.saturating_duration_since(u.since))
            }
            Some(_) => None,
        }
    }
}

/// When the scheduler's periodic passes last ran.
#[derive(Debug, Default)]
struct Housekeeping {
    housekeeping: Option<Instant>,
    certificates: Option<Instant>,
    reachability: Option<Instant>,
}

/// TLS for the control endpoint.
#[derive(Debug, Clone)]
pub struct TlsConfig {
    /// The controller's certificate, also for the join endpoint; replaced when it is renewed.
    pub cert: Arc<tls::CertSlot>,
    /// CA that signs node certificates (PEM); clients must present one.
    pub client_ca_pem: Vec<u8>,
}

/// Pending connections on the control endpoint ([`tls::listen`]): every node of a cluster of
/// 5,000 can come back at once (after a controller restart or a network cut) and still find room,
/// with headroom; the accept loop takes them as fast as the runtime lets it, but handshakes keep
/// the runtime busy while a fleet reconnects. With the 128 that `TcpListener::bind` gives, the
/// kernel dropped SYNs and nodes came back in waves. The kernel caps it at `net.core.somaxconn`
/// (4096 by default), which the image raises to this value (`80-torngat.conf`).
pub const CONTROL_BACKLOG: u32 = 8192;

/// TLS handshakes in progress on the control endpoint: at most 1024 at once (more connections
/// are closed, and their nodes try again), 10 seconds each.
pub const CONTROL_HANDSHAKES: tls::Handshakes = tls::Handshakes {
    max: 1024,
    timeout: std::time::Duration::from_secs(10),
};

#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error(transparent)]
    Tls(#[from] tls::TlsError),
    #[error(transparent)]
    Transport(#[from] tonic::transport::Error),
}

/// When a server stops ([`serve`], [`join_service::serve_join`]): at once it stops accepting (its
/// listening socket is closed, so new connections are refused by the kernel), then it ends once its
/// connections have closed, or [`STOP_GRACE`] after the stop at the latest. Calls still running
/// then (a node's sync stream) go on with the process, and end with the store.
#[derive(Debug, Clone)]
pub struct Stop(tokio::sync::watch::Receiver<bool>);

/// How long a stopping server lets its calls in progress finish.
pub const STOP_GRACE: std::time::Duration = std::time::Duration::from_secs(1);

impl Stop {
    /// A stop, and what requests it (`send(true)`). Dropping the sender never requests it.
    pub fn new() -> (tokio::sync::watch::Sender<bool>, Self) {
        let (tx, rx) = tokio::sync::watch::channel(false);
        (tx, Self(rx))
    }

    /// A stop that is never requested.
    pub fn never() -> Self {
        Self::new().1
    }

    /// Returns once the stop is requested.
    async fn requested(mut self) {
        if self.0.wait_for(|stop| *stop).await.is_err() {
            std::future::pending::<()>().await;
        }
    }

    /// Runs `server` (which stops accepting on this stop) until it ends, or [`STOP_GRACE`] after
    /// the stop.
    async fn bound(
        self,
        server: impl std::future::Future<Output = Result<(), tonic::transport::Error>>,
    ) -> Result<(), ServeError> {
        tokio::select! {
            r = server => Ok(r?),
            () = async {
                self.requested().await;
                tokio::time::sleep(STOP_GRACE).await;
            } => Ok(()),
        }
    }
}

/// What bounds a connection to the control endpoint (#158).
#[derive(Debug, Clone, Copy)]
struct ControlLimits {
    /// Longest a call may take to be answered. A streaming call is answered when its stream
    /// starts: the stream itself is not bounded by it.
    timeout: Duration,
}

/// A store write gives up at 10 s and a read at 5 s: 30 s is the join endpoint's too. There is no
/// limit of calls in flight on the connection: it would make a heartbeat wait behind slow
/// reports. The writing calls are limited per node instead ([`write_budget::WriteSlots`]).
const CONTROL_LIMITS: ControlLimits = ControlLimits {
    timeout: Duration::from_secs(30),
};

/// The server of the control endpoint, with its per-connection limits.
fn control_server(limits: ControlLimits) -> tonic::transport::Server {
    tonic::transport::Server::builder()
        .timeout(limits.timeout)
        // Per connection; a node has one sync stream at a time.
        .max_concurrent_streams(32)
}

/// Serves the control protocol on a bound listener, with mandatory client certificates signed
/// by `tls.client_ca_pem`, until `stop` ([`Stop`]). Every call passes the gate first ([`Gated`],
/// [`leader::admit`]): refused unless this replica takes itself for the leader, but for a node's
/// `Sync` stream and its `Heartbeat` on a voting controller that serves them (#144 7d); callers
/// must also be enrolled (see [`identity::authenticate`]).
pub async fn serve(
    ctl: Controller,
    listener: tokio::net::TcpListener,
    tls: TlsConfig,
    stop: Stop,
) -> Result<(), ServeError> {
    let config = tls::server_config(tls.cert, Some(&tls.client_ca_pem))?;
    let incoming = tls::incoming(listener, config, CONTROL_HANDSHAKES);
    let leader = ctl.leader.clone();
    let service = ControlService::new(ctl);
    let index = service.index().clone();
    let inner = torngat_proto::v1::control_server::ControlServer::new(service)
        .max_decoding_message_size(sync_service::MAX_UP_MESSAGE);
    let server = control_server(CONTROL_LIMITS)
        .add_service(Gated {
            inner,
            leader,
            index,
        })
        .serve_with_incoming_shutdown(incoming, stop.clone().requested());
    stop.bound(server).await
}

/// The control endpoint's gate ([`leader::admit`]), in front of the service: it sees which call
/// is made (its path), and refuses it before its body is read, so before any handler and any
/// store read. What a replica that does not lead may serve comes from its node index
/// ([`node_index::NodeIndex::off_leader`]).
#[derive(Clone)]
struct Gated<S> {
    inner: S,
    leader: leader::Leader,
    index: node_index::NodeIndex,
}

impl<S: tonic::server::NamedService> tonic::server::NamedService for Gated<S> {
    const NAME: &'static str = S::NAME;
}

/// The call made at `path` to `service`, only from its exact form `/<service>/<method>`: any other
/// path names no call (and so passes the gate only on the leader).
fn gated_method<'a>(service: &str, path: &'a str) -> &'a str {
    path.strip_prefix('/')
        .and_then(|p| p.strip_prefix(service))
        .and_then(|p| p.strip_prefix('/'))
        .filter(|m| !m.contains('/'))
        .unwrap_or_default()
}

impl<S> tower::Service<tonic::codegen::http::Request<tonic::body::Body>> for Gated<S>
where
    S: tonic::server::NamedService,
    S: tower::Service<
            tonic::codegen::http::Request<tonic::body::Body>,
            Response = tonic::codegen::http::Response<tonic::body::Body>,
            Error = std::convert::Infallible,
        >,
    S::Future: Send + 'static,
{
    type Response = tonic::codegen::http::Response<tonic::body::Body>;
    type Error = std::convert::Infallible;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: tonic::codegen::http::Request<tonic::body::Body>) -> Self::Future {
        let leading = self.leader.leading();
        let method = gated_method(S::NAME, req.uri().path());
        // The index is asked only for a call it may serve, on a replica that does not take
        // itself for the leader.
        let off =
            if leading != leader::Leading::Me && leader::SERVED_OFF_THE_LEADER.contains(&method) {
                self.index.off_leader()
            } else {
                leader::OffLeader::Off
            };
        match leader::admit(&leading, method, off) {
            Ok(()) => Box::pin(self.inner.call(req)),
            Err(refused) => Box::pin(std::future::ready(Ok(refused.into_http()))),
        }
    }
}

/// The control service of a controller that has no store (one that stood down after its store's
/// recovery was refused, #234): every call refused as a controller that does not lead does, naming
/// `leader` ([`leader::not_leader`]), before its body is read. Nodes dial that leader next.
#[derive(Clone)]
struct Pointing(Arc<leader::Known>);

impl tonic::server::NamedService for Pointing {
    const NAME: &'static str = torngat_proto::v1::control_server::SERVICE_NAME;
}

impl tower::Service<tonic::codegen::http::Request<tonic::body::Body>> for Pointing {
    type Response = tonic::codegen::http::Response<tonic::body::Body>;
    type Error = std::convert::Infallible;
    type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: tonic::codegen::http::Request<tonic::body::Body>) -> Self::Future {
        let leading = leader::Leading::Other((*self.0).clone());
        std::future::ready(Ok(leader::not_leader(&leading).into_http()))
    }
}

/// Serves the control endpoint of a controller with no store on `listener` until `stop`: TLS as
/// [`serve`] (the controller's certificate, client certificates of the cluster CA), and every call
/// refused with a hint to `leader` ([`Pointing`]).
pub async fn serve_pointing(
    leader: leader::Known,
    listener: tokio::net::TcpListener,
    tls: TlsConfig,
    stop: Stop,
) -> Result<(), ServeError> {
    let config = tls::server_config(tls.cert, Some(&tls.client_ca_pem))?;
    let incoming = tls::incoming(listener, config, CONTROL_HANDSHAKES);
    let server = tonic::transport::Server::builder()
        .max_concurrent_streams(32)
        .add_service(Pointing(Arc::new(leader)))
        .serve_with_incoming_shutdown(incoming, stop.clone().requested());
    stop.bound(server).await
}

#[cfg(test)]
mod control_limits_tests;
#[cfg(test)]
mod write_budget_calls;

#[cfg(test)]
mod pointing_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use torngat_proto::leader::{LEADER, LEADER_ADDRESS, NOT_LEADER};

    /// #144 7d, review round 3 (N2): the gate takes a call's method from its exact path only; a
    /// path of another service, or with more segments, names no call it may serve off the leader.
    #[test]
    fn the_gate_reads_the_method_from_the_exact_path() {
        let service = torngat_proto::v1::control_server::SERVICE_NAME;
        let path = |m: &str| format!("/{service}/{m}");
        assert_eq!(gated_method(service, &path("Sync")), "Sync");
        assert_eq!(gated_method(service, &path("Heartbeat")), "Heartbeat");
        for other in [
            "/other.Service/Sync".to_owned(),
            format!("/{service}/x/Sync"),
            format!("/{service}x/Sync"),
            format!("{service}/Sync"),
            "/Sync".to_owned(),
            path(""),
        ] {
            assert_eq!(gated_method(service, &other), "", "{other}");
        }
    }

    /// The control service of a controller with no store (one that stood down after its store's
    /// recovery was refused, #234) refuses every call, whatever its path and before its body is
    /// read, as a controller that does not lead, naming the leader it was given and its control
    /// endpoint.
    #[tokio::test]
    async fn a_controller_with_no_store_refuses_every_call_naming_the_leader() {
        use tower::Service as _;
        let mut p = Pointing(Arc::new(leader::Known {
            id: 2,
            node: Some(torngat_api::Name::new("c2").unwrap()),
            control: Some("192.0.2.2:7443".parse().unwrap()),
            api: None,
            join: None,
        }));
        for path in [
            "/torngat.control.v1.Control/Sync",
            "/torngat.control.v1.Control/GetVolumeKey",
            "/torngat.control.v1.Control/Anything",
        ] {
            let req = tonic::codegen::http::Request::builder()
                .uri(path)
                .body(tonic::body::Body::empty())
                .unwrap();
            let resp = p.call(req).await.unwrap();
            let s = tonic::Status::from_header_map(resp.headers()).unwrap();
            assert_eq!(s.code(), tonic::Code::Unavailable, "{path}");
            let get = |k: &str| {
                resp.headers()
                    .get(k)
                    .map(|v| v.to_str().unwrap().to_owned())
            };
            assert_eq!(get(NOT_LEADER).as_deref(), Some("1"), "{path}");
            assert_eq!(get(LEADER).as_deref(), Some("c2"), "{path}");
            assert_eq!(
                get(LEADER_ADDRESS).as_deref(),
                Some("192.0.2.2:7443"),
                "{path}"
            );
        }
    }
}
