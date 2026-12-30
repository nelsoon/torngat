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
mod housekeeping;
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
pub mod local_channel;
pub mod member_certs;
pub mod membership;
mod node_index;
mod node_refs;
mod one_uid;
mod ops;
pub mod provider_secrets;
pub mod reachability;
pub mod removals;
mod sched;
mod scheduler;
mod service;
mod serving;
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
pub use sched::Sched;
pub use scheduler::{ScheduleError, schedule_once};
pub use service::{ControlService, create_first_node};
pub use serving::Serving;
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

/// Where the scheduling code reads liveness (#144 S2-4c, spec-144-s2-4 5.1, owner's decision
/// Q311 a): when each node was last heard, and since when the source has listened without a
/// break. In the scheduling program the source is the liveness stream from the serving
/// program ([`Streamed`], S2-8); in one process it is the serving side's table ([`Liveness`]).
/// The scheduling code only reads it, and counts nothing heard before [`Heard::since`]: a source that just opened, or
/// cannot tell, delays `offline` and placements, with the placement hold, and widens nothing
/// (`listening_since`).
pub trait Heard: Send + Sync + std::fmt::Debug {
    /// Whether the node of id `node` was heard within [`LIVENESS_TIMEOUT`].
    fn is_live(&self, node: Uuid) -> bool;
    /// When the node of id `node` was last heard, if it was.
    fn last_heard(&self, node: Uuid) -> Option<Instant>;
    /// Since when this source has listened without a break; `None` while it cannot tell.
    ///
    /// The contract a source keeps: the opening is an instant of the reader's clock (this
    /// process's `Instant`) and never moves back. A source that may have missed a heartbeat (a
    /// break, or a time it could not tell, `None`) answers afterwards with an opening after that
    /// gap, never its old one: `Some(a)`, then `None`, then `Some(a)` again would count what was
    /// missed as heard. The readers rely on it: the hold starts again only at a later opening.
    fn since(&self) -> Option<Instant>;
}

/// In-memory liveness table, by node id (#181): a node removed and joined again under its name is
/// a new node, heard only once it sends its own heartbeat. Rebuilt from heartbeats after a
/// controller restart or failover. Clones share the table and its opening. Each heartbeat is
/// counted, so that the liveness stream's server sends the nodes heard since its last batch
/// (`torngat_seam::heard::Table`, #144 S2-8a).
#[derive(Debug, Clone)]
pub struct Liveness {
    heard: Arc<Mutex<Counted>>,
    /// When the table was made: it has listened since then, without a break ([`Heard::since`]).
    opened: Instant,
}

/// Each node's last heartbeat and its count, and the count of the last one.
#[derive(Debug, Default)]
struct Counted {
    by_node: HashMap<Uuid, (Instant, u64)>,
    last: u64,
}

impl Default for Liveness {
    fn default() -> Self {
        Self {
            heard: Arc::default(),
            opened: Instant::now(),
        }
    }
}

impl Liveness {
    /// Counts a heartbeat (or a registration) of the authenticated node `n`, now: by the id of
    /// the identity that admitted it.
    pub fn touch(&self, n: &identity::Caller) {
        self.touch_at(n.uid, Instant::now());
    }

    /// Counts a heartbeat of the node of id `node` as heard at `at`. For tests (a heartbeat on a
    /// controlled clock): the service counts with [`Liveness::touch`], now.
    pub fn touch_at(&self, node: Uuid, at: Instant) {
        let mut heard = self.heard.lock().unwrap_or_else(PoisonError::into_inner);
        heard.last += 1;
        let count = heard.last;
        heard.by_node.insert(node, (at, count));
    }

    /// Whether the node of id `node` was heard within [`LIVENESS_TIMEOUT`].
    pub fn is_live(&self, node: Uuid) -> bool {
        self.last_heard(node)
            .is_some_and(|t| t.elapsed() < LIVENESS_TIMEOUT)
    }

    /// When this controller last counted a heartbeat (or a registration) of the node of id
    /// `node`, if it did.
    pub fn last_heard(&self, node: Uuid) -> Option<Instant> {
        self.heard
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .by_node
            .get(&node)
            .map(|(at, _)| *at)
    }
}

/// What the liveness stream's server sends (#144 S2-8a): the nodes counted after a mark.
impl torngat_seam::heard::Table for Liveness {
    fn heard_after(&self, mark: u64) -> (Vec<(Uuid, Instant)>, u64) {
        let heard = self.heard.lock().unwrap_or_else(PoisonError::into_inner);
        let after = heard
            .by_node
            .iter()
            .filter(|(_, (_, count))| *count > mark)
            .map(|(node, (at, _))| (*node, *at));
        (after.collect(), heard.last)
    }

    fn since(&self) -> Option<Instant> {
        Heard::since(self)
    }
}

/// The liveness source of a scheduling program apart from the serving program (#144 S2-8a,
/// spec-144-s2-8 3.4): the client of the liveness stream ([`torngat_seam::heard::Listener`]).
/// Without a stream, or before its opening is whole, it cannot tell: `since` is `None` and no
/// node is live or heard; its opening is later after every gap. The
/// scheduling program's (S2-8c).
#[derive(Debug, Clone)]
pub struct Streamed(pub torngat_seam::heard::Listener);

impl Heard for Streamed {
    fn is_live(&self, node: Uuid) -> bool {
        self.0
            .last_heard(node)
            .is_some_and(|t| t.elapsed() < LIVENESS_TIMEOUT)
    }

    fn last_heard(&self, node: Uuid) -> Option<Instant> {
        self.0.last_heard(node)
    }

    fn since(&self) -> Option<Instant> {
        self.0.since()
    }
}

/// The table of the controller's own process: it has listened since it was made (the
/// controller's start, never later than a lead it confirmed).
impl Heard for Liveness {
    fn is_live(&self, node: Uuid) -> bool {
        Liveness::is_live(self, node)
    }

    fn last_heard(&self, node: Uuid) -> Option<Instant> {
        Liveness::last_heard(self, node)
    }

    fn since(&self) -> Option<Instant> {
        Some(self.opened)
    }
}

/// The controller: the store, the keys it holds, the boot attestation's nonces and relay, the
/// scheduling code's context ([`Sched`]), and the serving code's value ([`Serving`]), which it
/// derefs to (read only) and converts into (`From`) while both run in one process (#144 S2-6a; S2-6e takes
/// the serving code into a process of its own). The control service and the clean-up of uploads
/// are given the [`Serving`] value only, never this one.
#[derive(Debug, Clone)]
pub struct Controller {
    pub store: Store,
    /// The serving code's value: its handle on [`Controller::store`] (`seam`), liveness, the
    /// links, uploads, the leader, `Current`, the cluster uid and the control protocol numbers.
    /// The boot attestation's relay is a clone of its links taken in [`Controller::new`]
    /// (`boot_relay`): do not replace them afterwards.
    serving: Serving,
    /// What carries a boot attestation's nonce to its node and the quote back (#144 S2-4c,
    /// [`boot::BootRelay`]): the serving value's links in this process. The boot attestation's code
    /// names no link; it makes the nonce and checks the quote itself. A clone of `links` taken in
    /// [`Controller::new`], sharing its table: a `links` replaced later would leave the boot
    /// attestation on the old table.
    boot_relay: Arc<dyn boot::BootRelay>,
    /// The platform key: for the keys it gives a controller member (`controller_keys`). The
    /// control service reaches volume keys only through the operation that uses it, on the
    /// serving handle (`Volume.Key`: [`volume_keys::VolumeKeys`], given by [`Controller::new`]).
    platform_key: Arc<PlatformKey>,
    /// The cluster CA, if this controller holds it: for the keys it gives a controller member
    /// (`controller_keys`). The control service reaches it only through the operations that sign,
    /// on the serving handle ([`Controller::with_ca`]).
    ca: Option<Arc<torngat_pki::Ca>>,
    /// Nonces sent for boot attestations ([`boot::prove_boot`]), each used once and briefly.
    boot_nonces: Arc<torngat_attest::boot::Nonces>,
    /// The scheduling code's context (#144 S2-4b): the scheduling caller's handle on
    /// [`Controller::store`], and the scheduler's placements in flight, view and hold
    /// ([`Sched`]).
    pub(crate) sched: Sched,
}

/// The serving value's fields read as the controller's own (`ctl.seam`, `ctl.live`, ...) while
/// both are in one process; read only: the controller's builders set them.
impl std::ops::Deref for Controller {
    type Target = Serving;

    fn deref(&self) -> &Serving {
        &self.serving
    }
}

/// What the serving code is given in a process that has both (#144 S2-6a): the controller's own
/// value, whose clones share its tables (liveness, links, the leader's and `Current`'s state).
impl From<Controller> for Serving {
    fn from(ctl: Controller) -> Self {
        ctl.serving
    }
}

impl Controller {
    pub fn new(store: Store, platform_key: Arc<PlatformKey>) -> Self {
        // The controller's own handle serves no node of its own: the API's is made with its node
        // (`torngatd`'s `serving_seam` and the controller's `AppState`). It has the
        // operations that use the platform key, on every controller: `Volume.Key` (#144 S2-3b) and the
        // two on the client secrets of identity providers (#558).
        let release = volume_keys::VolumeKeys::new(store.clone(), platform_key.clone());
        let secrets = provider_secrets::ProviderSecrets::new(store.clone(), platform_key.clone());
        let seam = torngat_seam::Seam::serving(store.clone(), None)
            .with_platform_key_operations(Arc::new(release))
            .with_provider_secret_operations(Arc::new(secrets));
        // The scheduling code's handle (#144 S2-4b), with the one question it may ask (Q459 a).
        let questions = volume_keys::VolumeKeyQuestions::new(store.clone());
        let scheduling = torngat_seam::Seam::scheduling(store.clone())
            .with_scheduling_questions(Arc::new(questions));
        let serving = Serving::new(seam);
        Self {
            sched: Sched::new(scheduling, Arc::new(serving.live.clone())),
            boot_relay: Arc::new(serving.links.clone()),
            serving,
            platform_key,
            ca: None,
            boot_nonces: Arc::default(),
            store,
        }
    }

    /// Makes the control service refuse a node's writes past a write budget of `burst`, refilled
    /// at one a `every`, whatever the setting says (tests of what enforcement does with small
    /// numbers: the product follows the setting `platform/settings/nodewrites`, whose bounds
    /// are larger, #158).
    #[cfg(any(test, feature = "test-util"))]
    pub fn with_enforced_write_budget(mut self, burst: u32, every: Duration) -> Self {
        self.serving = self.serving.with_enforced_write_budget(burst, every);
        self
    }

    /// Speaks the control protocol numbers `speaks` instead of this release's: for tests of a
    /// cluster of two releases.
    pub fn with_control_protocol(mut self, speaks: torngat_proto::protocol::Speaks) -> Self {
        self.serving = self.serving.with_control_protocol(speaks);
        self
    }

    /// Names the leader with `leader` (its node and addresses, from the member records).
    pub fn with_leader(mut self, leader: leader::Leader) -> Self {
        self.serving = self.serving.with_leader(leader);
        self
    }

    /// Tells nodes of their membership of the store's Raft group, in the cluster `uid`.
    pub fn with_cluster(mut self, uid: torngat_store::ClusterUid) -> Self {
        self.serving = self.serving.with_cluster(uid);
        self
    }

    /// Holds `ca`: its handle gets the controller program's operations that sign with it
    /// (`Node.RenewCertificate`, `Member.FirstCertificates`: [`signing::Signing`], #144 S2-3a-1;
    /// the join's five, S2-3a-2), with one table of open TPM challenges for every join endpoint
    /// that uses this handle.
    pub fn with_ca(mut self, ca: Arc<torngat_pki::Ca>) -> Self {
        let signing = signing::Signing::new(self.store.clone(), ca.clone());
        self.serving.seam = self.serving.seam.with_operations(Arc::new(signing));
        self.ca = Some(ca);
        self
    }

    /// [`Sched::with_placement_hold`] on its scheduling code's context (tests: `torngatd`'s
    /// scheduling program sets it on its own).
    pub fn with_placement_hold(mut self, hold: Duration) -> Self {
        self.sched = self.sched.with_placement_hold(hold);
        self
    }

    /// Carries its boot attestations on `relay` in place of its own links: the controller program's,
    /// whose nodes are connected to the serving program
    /// ([`torngat_seam::relay::RelayOverSeam`], #144 S2-6e).
    pub fn with_boot_relay(mut self, relay: Arc<dyn boot::BootRelay>) -> Self {
        self.boot_relay = relay;
        self
    }

    /// The scheduling code's handle (its [`Sched`]'s, with the one question it may ask): what the
    /// controller program serves on its scheduling socket (#144 S2-6d). A clone shares its fence.
    pub fn scheduling_seam(&self) -> torngat_seam::Seam {
        self.sched.seam.clone()
    }

    /// [`Sched::status`] of its scheduling code's context.
    pub fn scheduler_status(&self) -> torngat_seam::SchedulerStatusHandle {
        self.sched.status()
    }

    /// The scheduling code's context: what the passes over resources and the scheduler are
    /// given (#144 S2-4b).
    pub fn sched(&self) -> &Sched {
        &self.sched
    }

    /// Keeps image uploads in `uploads`.
    pub fn with_uploads(mut self, uploads: torngat_uploads::Uploads) -> Self {
        self.serving = self.serving.with_uploads(uploads);
        self
    }

    /// Runs the reconcile loops forever, each only while this controller is the confirmed leader
    /// (#144 S2-4b: three loops, one side each): the scheduling round ([`sched::tick`]: deletes,
    /// disks, storage and the other passes over resources), a round every `every`; the scheduler's
    /// own loop ([`scheduler::run`], #157 PR B1), which places instances and completes their
    /// operations (#157 PR B2); both through the scheduling caller's handle ([`Sched`]); and the
    /// controller's own loop ([`housekeeping::run`]: the member removals, token expiry, destroyed
    /// volume keys, controller members' keys, the cluster level, certificate warnings), a round
    /// every `every`, on its own store. Each round starts only once a confirmation of the lead
    /// (`confirm_leader`: a quorum acknowledged it after the call) succeeded, its own, and stops
    /// before its next pass once this replica no longer takes itself for the leader; the
    /// scheduler confirms before each of its passes and pins every placement to the lead it
    /// confirmed. Every pass reads linearizably (refused on a replica that does not lead) and
    /// writes with a compare-and-swap through Raft (refused on a replica that no longer leads,
    /// and never committed from one whose term has passed), so a pass still running when
    /// leadership is lost writes nothing that lands.
    ///
    /// The loops end when this future is dropped (its task aborted); a panic of the scheduler's
    /// loop or of the controller's own ends it too, as a panic of a round does.
    ///
    /// The three together, in one process: the crates' tests. `torngatd` runs them apart, each in
    /// its program ([`Sched::run`], [`Controller::run_own_loop`], #144 S2-6e).
    pub async fn run_scheduler(self, every: Duration) {
        let sched = self.sched.clone();
        let mut own = Loop::spawn(self.run_own_loop(every));
        tokio::select! {
            () = own.ended() => {}
            () = sched.run(every) => {}
        }
    }

    /// The controller's own loop alone ([`housekeeping::run`]), a round every `every`, forever:
    /// what the controller program runs (#144 S2-6e).
    pub async fn run_own_loop(self, every: Duration) {
        housekeeping::run(self, every).await;
    }

    /// The scheduler's state on this controller: none unless it is the confirmed leader's
    /// (#157 PR B1; shown in `api/` by PR B2).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn scheduler_state(&self) -> Option<scheduler::SchedulerState> {
        self.sched.views.state()
    }
}

/// A loop's task, aborted when dropped.
pub(crate) struct Loop(tokio::task::JoinHandle<()>);

impl Loop {
    pub(crate) fn spawn(run: impl Future<Output = ()> + Send + 'static) -> Self {
        Self(tokio::spawn(run))
    }

    /// Once it ended: its panic goes on.
    pub(crate) async fn ended(&mut self) {
        if let Err(e) = (&mut self.0).await
            && e.is_panic()
        {
            std::panic::resume_unwind(e.into_panic());
        }
    }
}

impl Drop for Loop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Since when this controller leads, after a confirmation `confirmed` (the lead after it, or why
/// it failed) at `now`, from `prev`, what it was before: the same lead keeps its start, another
/// one starts now, and the minute restarts after any failed confirmation (the reachability pass
/// calls no node offline before [`REACHABILITY_OFFLINE_AFTER`] of a lead). A heartbeat counts
/// only once a quorum confirmed this leader for it (the index's sync, or the store's linearizable
/// reads), so while confirmations fail heartbeats may have been refused, not heard. The scheduling
/// round tells a lead by its token (#144 S2-4b: the term and this replica; Raft's term before).
fn led_since<L: Copy + PartialEq>(
    prev: Option<(L, Instant)>,
    confirmed: Result<L, &StoreError>,
    now: Instant,
) -> Option<(L, Instant)> {
    match confirmed {
        Ok(lead) => Some(match prev {
            Some((l, since)) if l == lead => (l, since),
            _ => (lead, now),
        }),
        Err(_) => None,
    }
}

/// A liveness source of a test (#144 S2-4c): the heartbeats of `table`, and the opening the test
/// sets (`None`: it cannot tell), as a source fed from another program would give them.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct OpenedAt {
    table: Liveness,
    since: Mutex<Option<Instant>>,
}

#[cfg(test)]
impl OpenedAt {
    /// The heartbeats `table` counts, opened at `since`.
    pub(crate) fn new(table: &Liveness, since: Option<Instant>) -> Arc<Self> {
        Arc::new(Self {
            table: table.clone(),
            since: Mutex::new(since),
        })
    }

    /// Opened again at `since` (`None`: it can no longer tell).
    pub(crate) fn set(&self, since: Option<Instant>) {
        *self.since.lock().unwrap_or_else(PoisonError::into_inner) = since;
    }
}

#[cfg(test)]
impl Heard for OpenedAt {
    fn is_live(&self, node: Uuid) -> bool {
        self.table.is_live(node)
    }

    fn last_heard(&self, node: Uuid) -> Option<Instant> {
        self.table.last_heard(node)
    }

    fn since(&self) -> Option<Instant> {
        *self.since.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The liveness source a test runs over (#144 S2-8a): a source the test opens itself
/// ([`OpenedAt`]), or the liveness stream, over a socket, from the serving side's table to a
/// [`Streamed`] source whose openings are read on the test's clock.
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub(crate) enum Over {
    Table,
    Stream,
}

/// A liveness source of a test, of either kind ([`Over`]): opened again and given heartbeats by
/// the test, each step done once the source says so.
#[cfg(test)]
pub(crate) enum TestSource {
    Table(Liveness, Arc<OpenedAt>),
    Stream(Box<StreamTest>),
}

/// The liveness stream of a test: its server, the client, and the clock the client's openings
/// are read on.
#[cfg(test)]
pub(crate) struct StreamTest {
    table: Liveness,
    server: tokio::sync::Mutex<torngat_seam::testing::HeardOverSocket>,
    clock: Arc<Mutex<Instant>>,
    listener: torngat_seam::heard::Listener,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
impl TestSource {
    /// The heartbeats `table` counts, opened at `since` (`None`: it cannot tell).
    pub(crate) async fn new(over: Over, table: &Liveness, since: Option<Instant>) -> Self {
        let source = match over {
            Over::Table => return Self::Table(table.clone(), OpenedAt::new(table, since)),
            Over::Stream => {
                use torngat_seam::testing::{HEARD_TIMING, HeardOverSocket};
                let server = HeardOverSocket::new(
                    Arc::new(table.clone()),
                    torngat_seam::SchedulerStatusHandle::default(),
                    HEARD_TIMING,
                );
                let clock = Arc::new(Mutex::new(Instant::now()));
                let read = clock.clone();
                let listener = torngat_seam::heard::Listener::start_with_clock(
                    server.config(),
                    torngat_seam::SchedulerStatusHandle::default(),
                    HEARD_TIMING,
                    Arc::new(move || *read.lock().unwrap()),
                );
                Self::Stream(Box::new(StreamTest {
                    table: table.clone(),
                    server: tokio::sync::Mutex::new(server),
                    clock,
                    listener,
                }))
            }
        };
        source.set(since).await;
        source
    }

    /// The source, as the scheduling code reads it.
    pub(crate) fn heard(&self) -> Arc<dyn Heard> {
        match self {
            Self::Table(_, s) => s.clone(),
            Self::Stream(s) => Arc::new(Streamed(s.listener.clone())),
        }
    }

    /// Opened again at `since` (`None`: it can no longer tell), once the source says so. Over the
    /// stream: the serving side started again, and the client's opening read at `since`.
    pub(crate) async fn set(&self, since: Option<Instant>) {
        let s = match self {
            Self::Table(_, s) => return s.set(since),
            Self::Stream(s) => s,
        };
        if s.listener.since() == since {
            return;
        }
        let mut server = s.server.lock().await;
        server.stop().await;
        if let Some(at) = since {
            *s.clock.lock().unwrap() = at;
            server.start();
        }
        until(|| s.listener.since() == since).await;
    }

    /// A heartbeat of `node` at `at`, counted by the table and, while it can tell, by the source.
    pub(crate) async fn touch_at(&self, node: Uuid, at: Instant) {
        match self {
            Self::Table(t, _) => t.touch_at(node, at),
            Self::Stream(s) => {
                s.table.touch_at(node, at);
                if s.listener.since().is_some() {
                    until(|| s.listener.last_heard(node) == Some(at)).await;
                }
            }
        }
    }
}

/// Waits, at most 10 s, until `done` holds.
#[cfg(test)]
#[allow(clippy::panic)]
async fn until(done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        if Instant::now() > deadline {
            panic!("the liveness stream did not say so in time");
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Since when this controller both leads and hears its nodes without a break (#144 S2-4c, owner's
/// decision Q311 a): the later of `led`, the start of its lead, and `heard`, the opening of its
/// liveness source ([`Heard::since`]); `None` while either cannot tell. The reachability pass
/// counts its minute from it, and the placement hold its time: a source that opened after the lead
/// only delays both.
pub fn listening_since(led: Option<Instant>, heard: Option<Instant>) -> Option<Instant> {
    Some(led?.max(heard?))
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

    /// #144 S2-4c: the later of the lead's start and the liveness source's opening, and nothing
    /// while either cannot tell.
    #[test]
    fn listening_since_is_the_later_of_the_two() {
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_secs(5);
        assert_eq!(listening_since(Some(t0), Some(t1)), Some(t1));
        assert_eq!(listening_since(Some(t1), Some(t0)), Some(t1));
        assert_eq!(listening_since(Some(t0), Some(t0)), Some(t0));
        assert_eq!(listening_since(None, Some(t0)), None);
        assert_eq!(listening_since(Some(t0), None), None);
        assert_eq!(listening_since(None, None), None);
        // This process's table has listened since it was made.
        let live = Liveness::default();
        assert!(Heard::since(&live).is_some_and(|t| t >= t0 && t <= Instant::now()));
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
        // The success: `sched::tick` logs "resume" when it takes a failure, once.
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
        let mut rounds = sched::Rounds::default();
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
            sched::tick(&ctl.sched, &mut rounds, &now).await;
            assert_eq!(reachability().await.state, state, "{at} s");
        }
        assert_eq!(term(), first, "the same term");
        // Its last heartbeat was before this lead: not shown.
        assert_eq!(reachability().await.last_seen, None);
        s.shutdown().await.unwrap();
    }

    /// #144 S2-4c (spec-144-s2-4 5.1, owner's decision Q311 a; fails first: the pass counted the
    /// minute from the lead alone): a liveness source that opened after the lead began, as one fed
    /// from another program that started again, has heard nothing before its opening. A leader
    /// that has led two minutes, its source opened a second ago, calls no silent node `offline`
    /// before the source has listened a minute.
    async fn a_liveness_source_that_just_opened_calls_no_node_offline_over(over: Over) {
        use torngat_api::node::Node;
        use torngat_api::node::ReachabilityState::{Offline, Online};
        let (_dir, s) = crate::node_index::tests::store().await;
        let mut ctl = Controller::new(
            s.clone(),
            Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
        );
        let key = keys::node(&torngat_api::Name::new("n1").unwrap()).unwrap();
        let node = serde_json::json!({"metadata": {"name": "n1", "scope": {"kind": "platform"}, "uid": Uuid::now_v7()},
            "spec": {"roles": []},
            "status": {"phase": "active",
                       "reachability": {"state": "online", "since": "2026-12-14T10:00:00Z"}}});
        let value = serde_json::to_vec(&node).unwrap();
        s.put(key.clone(), value, torngat_store::Precondition::Absent)
            .await
            .unwrap();
        let state = || async {
            let v = s.get(&key).await.unwrap().unwrap();
            let node: Node = serde_json::from_slice(&v.value).unwrap();
            node.status.reachability.unwrap().state
        };
        let t0 = Instant::now();
        let at = |secs| t0 + Duration::from_secs(secs);
        let source = TestSource::new(over, &ctl.live, Some(t0)).await;
        ctl.sched.live = source.heard();
        let clock = Mutex::new(t0);
        let now = || *clock.lock().unwrap_or_else(PoisonError::into_inner);
        let mut rounds = sched::Rounds::default();
        // The lead begins at 0; the source opens again at 119 s (the node silent throughout).
        // The ticks are at least the pass's 5 s apart.
        for (secs, opened, want) in [
            (0, 0, Online),
            (119, 119, Online),
            (125, 119, Online),
            (178, 119, Online),
            (184, 119, Offline),
        ] {
            *clock.lock().unwrap_or_else(PoisonError::into_inner) = at(secs);
            source.set(Some(at(opened))).await;
            sched::tick(&ctl.sched, &mut rounds, &now).await;
            assert_eq!(state().await, want, "{secs} s");
        }
        s.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_liveness_source_that_just_opened_calls_no_node_offline() {
        a_liveness_source_that_just_opened_calls_no_node_offline_over(Over::Table).await;
    }

    /// The same over the liveness stream (#144 S2-8a, spec-144-s2-8 S2-8a: the tests of a
    /// source opened by the test pass a second time over the streamed source).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_liveness_source_that_just_opened_calls_no_node_offline_over_the_stream() {
        a_liveness_source_that_just_opened_calls_no_node_offline_over(Over::Stream).await;
    }

    /// #144 S2-8a (spec-144-s2-8 S6): the same heartbeats through the table and through the
    /// liveness stream give the same `is_live` and `last_heard` (to the nanosecond, in one
    /// process; across two, to the read of the clock).
    #[tokio::test(flavor = "multi_thread")]
    async fn the_streamed_source_answers_as_the_table() {
        let table = Liveness::default();
        let now = Instant::now();
        let nodes: Vec<Uuid> = (0..4).map(|_| Uuid::now_v7()).collect();
        table.touch_at(nodes[0], now - Duration::from_secs(15));
        table.touch_at(nodes[1], now - Duration::from_secs(5));
        table.touch_at(nodes[2], now);
        let source = TestSource::new(Over::Stream, &table, Some(now)).await;
        let streamed = source.heard();
        let same = |what: &str| {
            for n in &nodes {
                assert_eq!(streamed.is_live(*n), table.is_live(*n), "{what}: is_live");
                assert_eq!(
                    streamed.last_heard(*n),
                    table.last_heard(*n),
                    "{what}: last_heard"
                );
            }
        };
        same("the opening");
        source.touch_at(nodes[0], Instant::now()).await;
        source.touch_at(nodes[3], Instant::now()).await;
        same("a batch");
        assert!(streamed.is_live(nodes[0]) && streamed.is_live(nodes[3]));
        assert!(!streamed.is_live(nodes[1]) || table.is_live(nodes[1]));
    }

    /// #144 S2-8a (spec-144-s2-8 E12; fails first when a source that opened again kept its first
    /// opening): a serving program started again on a leader that led for an hour, its new table
    /// empty, calls no node `offline`: the minute counts from the stream's new opening, and the
    /// node is `offline` only a minute after it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_source_that_opened_again_calls_no_node_offline_for_a_minute() {
        use torngat_api::node::Node;
        use torngat_api::node::ReachabilityState::{Offline, Online};
        use torngat_seam::testing::{HEARD_TIMING, HeardOverSocket};
        let (_dir, s) = crate::node_index::tests::store().await;
        let mut ctl = Controller::new(
            s.clone(),
            Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
        );
        let key = keys::node(&torngat_api::Name::new("n1").unwrap()).unwrap();
        let uid = Uuid::now_v7();
        let node = serde_json::json!({"metadata": {"name": "n1", "scope": {"kind": "platform"}, "uid": uid},
            "spec": {"roles": []},
            "status": {"phase": "active",
                       "reachability": {"state": "online", "since": "2026-12-14T10:00:00Z"}}});
        let value = serde_json::to_vec(&node).unwrap();
        s.put(key.clone(), value, torngat_store::Precondition::Absent)
            .await
            .unwrap();
        let state = || async {
            let v = s.get(&key).await.unwrap().unwrap();
            let node: Node = serde_json::from_slice(&v.value).unwrap();
            node.status.reachability.unwrap().state
        };
        let t0 = Instant::now();
        let at = |secs| t0 + Duration::from_secs(secs);
        // The serving program's first table, streamed; the stream's openings on the test's clock.
        let first = Liveness::default();
        let mut server = HeardOverSocket::new(
            Arc::new(first.clone()),
            torngat_seam::SchedulerStatusHandle::default(),
            HEARD_TIMING,
        );
        server.start();
        let opens = Arc::new(Mutex::new(t0));
        let read = opens.clone();
        let listener = torngat_seam::heard::Listener::start_with_clock(
            server.config(),
            torngat_seam::SchedulerStatusHandle::default(),
            HEARD_TIMING,
            Arc::new(move || *read.lock().unwrap()),
        );
        until(|| listener.since().is_some()).await;
        ctl.sched.live = Arc::new(Streamed(listener.clone()));
        // Heard now, just after 0 (the stream refuses a time ahead of the reader's clock).
        let heard = Instant::now();
        first.touch_at(uid, heard);
        until(|| listener.last_heard(uid) == Some(heard)).await;
        let clock = Mutex::new(t0);
        let now = || *clock.lock().unwrap_or_else(PoisonError::into_inner);
        let mut rounds = sched::Rounds::default();
        // Led from 0; the node heard just after it. The ticks are at least the pass's 5 s apart.
        for (secs, want) in [(0, Online), (55, Online)] {
            *clock.lock().unwrap_or_else(PoisonError::into_inner) = at(secs);
            sched::tick(&ctl.sched, &mut rounds, &now).await;
            assert_eq!(state().await, want, "{secs} s");
        }
        // The serving program starts again at 3,600 s: a new, empty table. The minute from it
        // ends at 3,660 s; the next pass, at least 5 s after the last, writes `offline`.
        server.stop().await;
        until(|| listener.since().is_none()).await;
        server.set_table(Arc::new(Liveness::default()));
        *opens.lock().unwrap() = at(3600);
        server.start();
        until(|| listener.since().is_some()).await;
        for (secs, want) in [(3630, Online), (3659, Online), (3664, Offline)] {
            *clock.lock().unwrap_or_else(PoisonError::into_inner) = at(secs);
            sched::tick(&ctl.sched, &mut rounds, &now).await;
            assert_eq!(state().await, want, "{secs} s");
        }
        s.shutdown().await.unwrap();
    }

    /// A liveness source that breaks at the `reads`-th read of a node's time: from that read on
    /// its table is `after` and its opening `opening` (`None`: it cannot tell).
    #[derive(Debug)]
    struct BreaksAt {
        before: Liveness,
        opened: Instant,
        after: Liveness,
        opening: Option<Instant>,
        reads: usize,
        read: std::sync::atomic::AtomicUsize,
    }

    impl BreaksAt {
        fn broken(&self) -> bool {
            self.read.load(std::sync::atomic::Ordering::SeqCst) >= self.reads
        }
    }

    impl Heard for BreaksAt {
        fn is_live(&self, node: Uuid) -> bool {
            if self.broken() {
                self.after.is_live(node)
            } else {
                self.before.is_live(node)
            }
        }

        fn last_heard(&self, node: Uuid) -> Option<Instant> {
            self.read.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.broken() {
                self.after.last_heard(node)
            } else {
                self.before.last_heard(node)
            }
        }

        fn since(&self) -> Option<Instant> {
            if self.broken() {
                self.opening
            } else {
                Some(self.opened)
            }
        }
    }

    /// One reachability pass, the lead and the source since `t0`, at 120 s, over two active
    /// `online` nodes both heard at 110 s, the source breaking between them into `after` and
    /// `opening`: what it wrote, and the second node's state.
    async fn a_pass_across_a_break(
        after: impl FnOnce(Uuid, Instant) -> (Liveness, Option<Instant>),
    ) -> (usize, torngat_api::node::ReachabilityState) {
        use torngat_api::node::Node;
        let (_dir, s) = crate::node_index::tests::store().await;
        let mut ctl = Controller::new(
            s.clone(),
            Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
        );
        let t0 = Instant::now();
        let before = Liveness::default();
        let mut uids = Vec::new();
        for name in ["n1", "n2"] {
            let uid = Uuid::now_v7();
            uids.push(uid);
            let key = keys::node(&torngat_api::Name::new(name).unwrap()).unwrap();
            let node = serde_json::json!({"metadata": {"name": name, "scope": {"kind": "platform"}, "uid": uid},
                "spec": {"roles": []},
                "status": {"phase": "active",
                           "reachability": {"state": "online", "since": "2026-12-14T10:00:00Z"}}});
            s.put(
                key,
                serde_json::to_vec(&node).unwrap(),
                torngat_store::Precondition::Absent,
            )
            .await
            .unwrap();
            before.touch_at(uid, t0 + Duration::from_secs(110));
        }
        let (after, opening) = after(uids[0], t0);
        ctl.sched.live = Arc::new(BreaksAt {
            before,
            opened: t0,
            after,
            opening,
            reads: 2,
            read: std::sync::atomic::AtomicUsize::new(0),
        });
        let now = (
            t0 + Duration::from_secs(120),
            time::OffsetDateTime::now_utc(),
        );
        let written = reachability::reachability_once(&ctl.sched, t0, now)
            .await
            .unwrap();
        let key = keys::node(&torngat_api::Name::new("n2").unwrap()).unwrap();
        let v = s.get(&key).await.unwrap().unwrap();
        let n2: Node = serde_json::from_slice(&v.value).unwrap();
        s.shutdown().await.unwrap();
        (written, n2.status.reachability.unwrap().state)
    }

    /// #144 S2-8a round 1 (fails first while the pass read the source's opening once, before it
    /// awaited the store: the second node, read from the empty table after the break, was written
    /// `offline`): a source that cannot tell from between two nodes ends the pass; nothing is
    /// written after the break.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_source_that_goes_blind_during_the_pass_ends_it() {
        let (written, n2) = a_pass_across_a_break(|_, _| (Liveness::default(), None)).await;
        assert_eq!(written, 0);
        assert_eq!(n2, torngat_api::node::ReachabilityState::Online);
    }

    /// #144 S2-8a round 1 (fails first as above): a source that opened again between two nodes,
    /// on a table that heard only the first, ends the pass; nothing is written after it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_source_that_opens_again_during_the_pass_ends_it() {
        let (written, n2) = a_pass_across_a_break(|n1, t0| {
            let after = Liveness::default();
            after.touch_at(n1, t0 + Duration::from_secs(116));
            (after, Some(t0 + Duration::from_secs(115)))
        })
        .await;
        assert_eq!(written, 0);
        assert_eq!(n2, torngat_api::node::ReachabilityState::Online);
    }

    /// #144 S2-8a round 1: the liveness stream's client holds as many nodes as this controller
    /// remembers per node elsewhere.
    #[test]
    fn the_streamed_table_is_bounded_as_the_write_budget() {
        assert_eq!(torngat_seam::heard::MAX_TABLE, write_budget::MAX_NODES);
    }
}

/// Confirmations that keep failing for want of an answer: since when, and when it was last
/// logged. Kept by each loop [`Controller::run_scheduler`] starts that confirms (the scheduling
/// round, the controller's own loop).
#[derive(Debug)]
pub(crate) struct Unanswered {
    since: Instant,
    logged: Instant,
}

impl Unanswered {
    /// How often the warning is given again while confirmations keep failing.
    const AGAIN_EVERY: Duration = Duration::from_secs(60);

    /// A failure at `now`: how long confirmations have failed, when a line is due (the first
    /// failure, then once a minute).
    pub(crate) fn due(state: &mut Option<Self>, now: Instant) -> Option<Duration> {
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

/// When a server stops ([`serve`], [`join_service::serve_join`], the API's listeners): at once it
/// takes the connections already queued, a bounded number, and closes its listening socket, so new
/// connections are refused by the kernel; the TLS handshakes in progress have [`STOP_HANDSHAKES`] to
/// end and are served ([`tls::incoming_diverted`]); then its connections are told to end once their
/// calls in progress are answered. It ends once they have closed, or [`STOP_GRACE`] after the stop
/// at the latest. Calls still running then (a node's sync stream) go on with the process, and end
/// with the store.
#[derive(Debug, Clone)]
pub struct Stop(tokio::sync::watch::Receiver<bool>);

/// How long a stopping server lets its calls in progress finish.
pub const STOP_GRACE: std::time::Duration = std::time::Duration::from_secs(1);

/// How long a stopping server waits for the TLS handshakes in progress, within [`STOP_GRACE`]: the
/// rest is left to answer the requests that come with them.
pub const STOP_HANDSHAKES: std::time::Duration = std::time::Duration::from_millis(500);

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
    pub async fn requested(mut self) {
        if self.0.wait_for(|stop| *stop).await.is_err() {
            std::future::pending::<()>().await;
        }
    }

    /// Whether the stop is requested.
    pub fn is_requested(&self) -> bool {
        *self.0.borrow()
    }

    /// Returns [`STOP_HANDSHAKES`] after the stop is requested: when a server drops its connections
    /// ([`tls::incoming_diverted`]), unless they ended before, with no handshake left.
    pub async fn handshakes_over(self) {
        self.requested().await;
        tokio::time::sleep(STOP_HANDSHAKES).await;
    }

    /// Runs `server` (which stops accepting on this stop) until it ends, or [`STOP_GRACE`] after
    /// the stop (`Ok`).
    pub async fn bound<E>(
        self,
        server: impl std::future::Future<Output = Result<(), E>>,
    ) -> Result<(), E> {
        tokio::select! {
            r = server => r,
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

/// What a call may have sent that its handler has not read yet, and what all calls of a connection
/// may: 32 streams (below) that nobody reads fill 2 MiB of the 4, so that they never hold back
/// another call of the connection, a node's heartbeat first (#571). With hyper's defaults (1 MiB
/// both) one console whose client does not read does. Data from the node only: what it reads, an
/// upload, is bounded by its own windows.
const CONTROL_STREAM_WINDOW: u32 = 64 << 10;
const CONTROL_CONNECTION_WINDOW: u32 = 4 << 20;

/// The server of the control endpoint, with its per-connection limits.
fn control_server(limits: ControlLimits) -> tonic::transport::Server {
    tonic::transport::Server::builder()
        .timeout(limits.timeout)
        .initial_stream_window_size(CONTROL_STREAM_WINDOW)
        .initial_connection_window_size(CONTROL_CONNECTION_WINDOW)
        // Per connection; a node has one sync stream at a time.
        .max_concurrent_streams(32)
}

/// Serves the control protocol on a bound listener, with mandatory client certificates signed
/// by `tls.client_ca_pem`, until `stop` ([`Stop`]). Every call passes the gate first ([`Gated`],
/// [`leader::admit`]): refused unless this replica takes itself for the leader, but for a node's
/// `Sync` stream and its `Heartbeat` on a voting controller that serves them (#144 7d); callers
/// must also be enrolled (see [`identity::authenticate`]).
pub async fn serve(
    ctl: impl Into<Serving>,
    listener: tokio::net::TcpListener,
    tls: TlsConfig,
    stop: Stop,
) -> Result<(), ServeError> {
    let ctl = ctl.into();
    let config = tls::server_config(tls.cert, Some(&tls.client_ca_pem))?;
    let incoming = tls::incoming_diverted(listener, config, CONTROL_HANDSHAKES, None, stop.clone());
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
        .serve_with_incoming_shutdown(incoming, stop.clone().handshakes_over());
    Ok(stop.bound(server).await?)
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
    let incoming = tls::incoming_diverted(listener, config, CONTROL_HANDSHAKES, None, stop.clone());
    let server = tonic::transport::Server::builder()
        .max_concurrent_streams(32)
        .add_service(Pointing(Arc::new(leader)))
        .serve_with_incoming_shutdown(incoming, stop.clone().handshakes_over());
    Ok(stop.bound(server).await?)
}

#[cfg(test)]
mod control_limits_tests;
#[cfg(test)]
mod suspension_tests;
#[cfg(test)]
mod lose_answer;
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
