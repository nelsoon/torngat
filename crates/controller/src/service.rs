//! The control service agents talk to.

use std::collections::{BTreeSet, HashMap};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use time::OffsetDateTime;
use tokio_stream::{Stream, StreamExt as _};
use tonic::{Request, Response, Status};
use torngat_api::compute::{Instance, InstancePhase, Runtime};
use torngat_api::image::ImageFormat;
use torngat_api::meta::Cell;
use torngat_api::node::{Node, NodePhase, NodeSpec, NodeStatus, Role};
use torngat_api::{Name, Object, ObjectMeta, Scope};
use torngat_hostupdate::status::StatusFault;
use torngat_proto::API_VERSION;
use torngat_proto::protocol::{NOT_OF_FORM, Speaks};
use torngat_proto::v1::control_server::Control;
use torngat_proto::v1::*;
use torngat_seam::channel::uploads::ReadError;
use torngat_seam::record::Record;
use torngat_seam::{OpError, Seam};
use torngat_store::{Kv, Precondition, StoreError};
use uuid::Uuid;

use torngat_api::storage::StorageCapabilities;

use crate::node_index::{As, NodeIndex};
use crate::{Serving, identity, images, keys, storage};

/// Retries for compare-and-swap loops.
const CAS_RETRIES: usize = 8;
/// Longest status message accepted from an agent.
const MAX_MESSAGE: usize = 1024;

/// A node asks for a new certificate at most this often.
pub const RENEWAL_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct ControlService {
    /// The serving code's value (#144 S2-6a): no store, no key, no CA.
    ctl: Serving,
    /// What its `Sync` streams share: how often each node may open one, how many are compared
    /// at once.
    sync: crate::sync_service::SyncCtx,
    /// When each node last asked for a certificate.
    renewals: Arc<RenewalLimit>,
    /// When each node last asked for its member certificates.
    member_certs: Arc<RenewalLimit>,
    /// Why each node's host status was last not accepted, to warn once per cause.
    host_faults: Arc<HostFaults>,
    /// Whether each node's compute report was last dropped, to warn once until it is accepted.
    compute_faults: Arc<Faults<&'static str>>,
    /// The control protocol numbers each node was last refused for, to warn once per pair and at
    /// most once a minute per node.
    protocol_faults: Arc<Faults<Speaks>>,
    /// The store writes each node's calls cause, counted against its budget and refused past it
    /// as the setting says (#158).
    budget: Arc<crate::write_budget::WriteBudget>,
    /// The places of each node's writing calls in flight.
    slots: Arc<crate::write_budget::WriteSlots>,
    /// What reaches each node, from which its streams' sets are built.
    index: NodeIndex,
}

/// Nodes whose last host-status fault [`HostFaults`] remembers at most.
const MAX_HOST_FAULTS: usize = 4096;

/// The last fault of each node (why its host status was not accepted, or the control protocol
/// numbers it was refused for), by the node's id (#181: a new node of an old name starts with
/// none): a warning is logged when it changes, not at every `Register`, and at most once per
/// `every` for one node (one that changes its fault at every call is not said at every call).
/// Bounded: past [`MAX_HOST_FAULTS`] nodes an arbitrary one is forgotten (it may be warned about
/// again), so deleted nodes cannot pile up.
#[derive(Debug)]
pub(crate) struct Faults<V> {
    max: usize,
    every: Duration,
    /// Each node's fault last warned about, and when.
    last: Mutex<HashMap<Uuid, (V, Instant)>>,
}

/// Why each node's host status was last not accepted.
pub(crate) type HostFaults = Faults<&'static str>;

/// How often a node refused for its control protocol numbers is warned about at most.
const PROTOCOL_FAULT_EVERY: Duration = Duration::from_secs(60);

impl<V: Copy + PartialEq> Default for Faults<V> {
    fn default() -> Self {
        Self::with_max(MAX_HOST_FAULTS)
    }
}

impl<V: Copy + PartialEq> Faults<V> {
    pub(crate) fn with_max(max: usize) -> Self {
        Self {
            max: max.max(1),
            every: Duration::ZERO,
            last: Mutex::default(),
        }
    }

    /// Warns about one node at most once per `every`.
    pub(crate) fn spaced(self, every: Duration) -> Self {
        Self { every, ..self }
    }

    /// Records `fault` (`None`: accepted) for `node`; true when it is a new one to warn about.
    pub(crate) fn note(&self, node: Uuid, fault: Option<V>) -> bool {
        self.note_at(node, fault, Instant::now())
    }

    /// [`Faults::note`] at `now`. A new fault within `every` of the last warning is not
    /// recorded: it is warned about once that time has passed, if it is still the node's.
    pub(crate) fn note_at(&self, node: Uuid, fault: Option<V>, now: Instant) -> bool {
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(f) = fault else {
            last.remove(&node);
            return false;
        };
        match last.get(&node) {
            Some((held, _)) if *held == f => false,
            Some((_, said)) if now.saturating_duration_since(*said) < self.every => false,
            Some(_) => {
                last.insert(node, (f, now));
                true
            }
            None => {
                if last.len() >= self.max {
                    let evict = last.keys().next().copied();
                    if let Some(k) = evict {
                        last.remove(&k);
                    }
                }
                last.insert(node, (f, now));
                true
            }
        }
    }
}

/// A node's report as `Register` decodes it: [`NodeStatus`]'s fields, the host status as raw
/// JSON text (never built into a tree: its size is checked first). Every other field is decoded (and refused) exactly as [`NodeStatus`] decodes it; the host
/// status is decoded on its own (`accept_host`), so that one this controller cannot accept (a
/// newer agent's state, a stricter rule) never refuses the rest of the report.
#[derive(serde::Deserialize)]
struct Report {
    #[serde(default)]
    phase: NodePhase,
    #[serde(default)]
    agent_version: Option<String>,
    #[serde(default)]
    peer_protocol: Option<u32>,
    #[serde(default)]
    inventory: torngat_api::node::Inventory,
    #[serde(default)]
    certificate: Option<torngat_api::node::NodeCertificate>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    held_certificate_expire_time: Option<time::OffsetDateTime>,
    #[serde(default)]
    controller_keys: Option<torngat_api::node::ControllerKeys>,
    #[serde(default)]
    runs_controller: Option<bool>,
    #[serde(default)]
    controller_refusal: Option<String>,
    #[serde(default)]
    member_fault: Option<String>,
    #[serde(default)]
    membership: Option<torngat_api::node::MembershipReport>,
    #[serde(default)]
    compute: Option<torngat_api::node::ComputeReport>,
    // decides-nothing: begin
    #[serde(default)]
    host: Option<Box<serde_json::value::RawValue>>,
    // decides-nothing: end
}

impl Report {
    /// The status without the host status, and the host status as sent, a report of the
    /// membership stamped `now` (the registration's arrival). Every field is named: a field added
    /// to [`NodeStatus`] does not compile here until it is decoded.
    fn split(self, now: OffsetDateTime) -> (NodeStatus, Option<Box<serde_json::value::RawValue>>) {
        let status = NodeStatus {
            phase: self.phase,
            agent_version: self.agent_version,
            peer_protocol: self.peer_protocol,
            inventory: self.inventory,
            certificate: self.certificate,
            held_certificate_expire_time: self.held_certificate_expire_time,
            // Server-set: what the controller saw of the connection, and the member record.
            control_address: None,
            // Server-set: from the registration's own field.
            control_protocol: None,
            member: None,
            member_error: None,
            // Server-set: shown from the controller's record of the node's last boot check.
            boot: None,
            // Untrusted, validated with the rest: compared by the leader with its own keys' ids.
            controller_keys: self.controller_keys,
            // Untrusted too: only lets the leader try to make this node's member a voter.
            runs_controller: self.runs_controller,
            // Untrusted too, validated with the rest: shown, acted on by nothing.
            controller_refusal: self.controller_refusal,
            // Untrusted too, validated with the rest (#141): shown in the member role's health,
            // acted on by nothing.
            member_fault: self.member_fault,
            // Server-set: stamped by `register` when the member fault changes.
            member_fault_since: None,
            // Server-set, never from the agent: when this report was received (#240, Q116 b), on
            // the leader's clock (only a leader writes). The member gate believes a report that
            // holds nothing only if it was stored after an administrator ended a removal's wait;
            // `register` keeps the stored time of an unchanged report unless such an end came
            // since ([`ControlService::keeps_report_time`]).
            membership_time: self.membership.is_some().then_some(now),
            // Untrusted, validated with the rest: stored in the caller's own node record and read
            // from there only, by the leader's removal pass and the member gate (role removal).
            membership: self.membership,
            // Untrusted, validated with the rest (#240 RR-5): stored in the caller's own node
            // record. The removal of `compute` reads it there (RR-6), and the scheduler, which
            // places on the node only while it says `active` with no `error` (#167 PR 6).
            compute: self.compute,
            // Server-set: stamped by `register` when the report's state or error changes.
            compute_since: None,
            // Server-set: computed at each read by the API, never stored.
            role_removals: Vec::new(),
            roles: Vec::new(),
            // Server-set (#167 PR 7): `register` writes it `online`, or carries the stored one.
            reachability: None,
            // Server-set (#157 PR B2): the API fills it from the leader's memory, never stored.
            scheduler: None,
            // decides-nothing: begin
            host: None,
        };
        (status, self.host)
        // decides-nothing: end
    }
}

/// At most one certificate request per node (by its id, #181) or member per [`RENEWAL_INTERVAL`],
/// refused or not: a refused one costs the node its minute too.
#[derive(Debug)]
pub(crate) struct RenewalLimit<K = Uuid>(Mutex<HashMap<K, Instant>>);

impl<K> Default for RenewalLimit<K> {
    fn default() -> Self {
        Self(Mutex::new(HashMap::new()))
    }
}

impl<K: std::hash::Hash + Eq + Clone> RenewalLimit<K> {
    /// Takes `node`'s attempt at `now`, unless it had one less than [`RENEWAL_INTERVAL`] before.
    pub(crate) fn allow(&self, node: &K, now: Instant) -> bool {
        let mut last = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        last.retain(|_, t| now.saturating_duration_since(*t) < RENEWAL_INTERVAL);
        if last.contains_key(node) {
            return false;
        }
        last.insert(node.clone(), now);
        true
    }

    /// Gives back `node`'s attempt taken at `at`: a call that had no answer to give (the store
    /// did not answer), so that the node can ask again without waiting its minute.
    pub(crate) fn give_back(&self, node: &K, at: Instant) {
        let mut last = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if last.get(node) == Some(&at) {
            last.remove(node);
        }
    }
}

/// The write budget a test fixed ([`crate::Controller::with_enforced_write_budget`]), if any.
#[cfg(any(test, feature = "test-util"))]
fn fixed_budget(ctl: &Serving) -> Option<crate::write_budget::WriteBudget> {
    ctl.enforced_budget.map(|(burst, every)| {
        crate::write_budget::WriteBudget::with(
            crate::write_budget::Mode::Enforce,
            burst,
            every,
            crate::write_budget::MAX_NODES,
            crate::write_budget::LOG_EVERY,
        )
    })
}

/// None in a release build: the product's budget follows the setting (#158).
#[cfg(not(any(test, feature = "test-util")))]
fn fixed_budget(_: &Serving) -> Option<crate::write_budget::WriteBudget> {
    None
}

impl ControlService {
    /// The service of `ctl` (a [`Serving`] value, or a controller in a process that has both).
    /// Starts its node index on the current runtime.
    pub fn new(ctl: impl Into<Serving>) -> Self {
        let ctl: Serving = ctl.into();
        let index = NodeIndex::start_for(ctl.seam.clone(), ctl.current.clone());
        if let Some(uid) = ctl.cluster {
            index.tell_members(uid);
        }
        index.follow_leader(ctl.leader.clone());
        let on = index.clone();
        ctl.on_nodes.told_by(move |nodes| {
            let on = on.clone();
            async move { on.instances_on(&nodes).await }
        });
        #[cfg(any(test, feature = "test-util"))]
        ctl.note_index(&index);
        // The product's budget follows the setting through the index (#158); a test may fix
        // its parameters instead.
        let fixed = fixed_budget(&ctl);
        let follows = fixed.is_none();
        let budget = Arc::new(fixed.unwrap_or_default());
        if follows {
            crate::write_budget::follow_setting(&budget, index.node_writes());
        }
        crate::write_budget::log_every_minute(&budget);
        Self {
            sync: crate::sync_service::SyncCtx::new(index.clone(), ctl.seam.clone())
                .speaking(ctl.control_protocol()),
            ctl,
            renewals: Arc::default(),
            member_certs: Arc::default(),
            host_faults: Arc::default(),
            compute_faults: Arc::default(),
            protocol_faults: Arc::new(Faults::default().spaced(PROTOCOL_FAULT_EVERY)),
            budget,
            slots: Arc::default(),
            index,
        }
    }

    /// Whether storing `new` over `stored` takes the step that ends the wait of a removal of
    /// `me`'s controller role that the leader holds: from the leader's own view of the member
    /// records (a record of `me`, removed, with no cleared mark) and the shared step check of the
    /// removal pass ([`crate::removals::step_of_removal`]): the stored report was not at the step
    /// and the new one is. So it cannot be repeated without a charged write in between. Only for
    /// the write budget (#158, Q319 a): a view that cannot be read says no, and the write is
    /// charged.
    async fn takes_a_removal_step(
        &self,
        me: &identity::Caller,
        new: &NodeStatus,
        stored: &NodeStatus,
    ) -> bool {
        use crate::removals::{membership_report_changed, step_of_removal};
        // The same membership report answers the same for both: no step, and no read.
        if !membership_report_changed(new, stored) {
            return false;
        }
        // The member view and the pins, never `platform/raft` whole (the serving program's read
        // list, #144 S2-2; the pins as the node index reads them).
        let (Ok(view), Ok(pins)) = (
            torngat_members::view_prefixes(),
            torngat_members::pins_prefix(),
        ) else {
            return false;
        };
        let mut prefixes = view.to_vec();
        prefixes.push(pins);
        let Ok((rows, _)) = self.ctl.seam.read_prefixes(&prefixes).await else {
            return false;
        };
        let members = torngat_members::Members::from_rows(rows);
        let cluster = self.ctl.cluster.as_ref().map(ToString::to_string);
        let uid = cluster.as_deref();
        members.records().any(|(id, record)| {
            record.node == me.name
                && !record.is_current()
                && matches!(members.cleared(id), Ok(None))
                && members.pinned(id).is_ok_and(|pinned| {
                    step_of_removal(id, record, pinned, new, uid).is_some()
                        && step_of_removal(id, record, pinned, stored, uid).is_none()
                })
        })
    }

    /// A place for a writing call of `me`, waiting for one if 16 of its calls hold them: kept
    /// until the call ends (#158). By the node's id, so it holds with any number of connections.
    /// The `None` is unreachable (it means the semaphore was closed, which nothing does): the
    /// call then goes on without a place.
    async fn slot(&self, me: &identity::Caller) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.slots.take(me.uid).await
    }

    /// What the writes of a call of `me` are spent from (#158).
    fn spend<'a>(&'a self, me: &'a identity::Caller) -> crate::write_budget::Spend<'a> {
        crate::write_budget::Spend {
            budget: &self.budget,
            node: me,
        }
    }

    /// Its node index (the control endpoint's gate asks it what may be served off the leader).
    pub(crate) fn index(&self) -> &NodeIndex {
        &self.index
    }

    /// The node `me`'s control protocol numbers as its `Register` announces them, judged against
    /// this controller's: of their form (else `INVALID_ARGUMENT`) and sharing a number with it
    /// (else the refusal of [`torngat_proto::protocol::refusal`]). A refusal is logged once per
    /// node and announced pair, as numbers only.
    fn judge(&self, me: &identity::Caller, own: u32, oldest: u32) -> Result<Speaks, Status> {
        let mine = self.ctl.control_protocol();
        let node = match Speaks::checked(own, oldest) {
            Ok(n) => n,
            Err(e) => {
                if self.protocol_faults.note(me.uid, Some(e.0)) {
                    tracing::warn!(node = %me, node_protocol = own, node_oldest = oldest,
                        "control protocol refused: this node's numbers are not of their form");
                }
                return Err(Status::invalid_argument(NOT_OF_FORM));
            }
        };
        match torngat_proto::protocol::agree(node, mine) {
            Ok(session) => {
                self.protocol_faults.note(me.uid, None);
                tracing::debug!(node = %me, session, "control protocol of a registration");
                Ok(node)
            }
            Err(_) => {
                if self.protocol_faults.note(me.uid, Some(node)) {
                    tracing::warn!(node = %me, node_protocol = node.own, node_oldest = node.oldest,
                        controller_protocol = mine.own, controller_oldest = mine.oldest,
                        "control protocol refused: no number in common with this node");
                }
                Err(torngat_proto::protocol::refusal(mine, node))
            }
        }
    }

    /// The answer of an accepted `Register`: this controller's numbers.
    fn registered(&self) -> Response<RegisterResponse> {
        let mine = self.ctl.control_protocol();
        Response::new(RegisterResponse {
            protocol: mine.own,
            protocol_oldest: mine.oldest,
        })
    }
}

pub(crate) fn internal(e: impl std::fmt::Display) -> Status {
    tracing::error!(error = %e, "control service internal error");
    Status::internal("internal error")
}

pub(crate) fn store_err(e: StoreError) -> Status {
    match e {
        StoreError::NotLeader { .. } => Status::unavailable("retry"),
        // The controller is stopping (`torngatd run` stops the store last): the node tries again,
        // and a stop is no error worth a line per call.
        StoreError::Closed => {
            tracing::debug!("store closed: the controller is stopping");
            Status::unavailable("controller stopping, retry")
        }
        // No quorum, or no answer within the store's bound: the node tries again (a write it
        // made may still be committed; its next report or comparison shows which).
        StoreError::Unavailable => {
            tracing::debug!("store unavailable: no answer within its bound");
            Status::unavailable("store unavailable, retry")
        }
        e => internal(e),
    }
}

/// The answer to a node for a named operation of the controller program that refused or failed
/// (`torngat_seam::OpError`): its refusal as `FAILED_PRECONDITION`, a conflict as `ABORTED` (try
/// again), the store's errors as [`store_err`]; the refusals of the operations that sign with the
/// codes and messages the control service (#144 S2-3a-1) and the join endpoint (S2-3a-2) gave
/// before them, and `Volume.Key`'s (S2-3b) likewise: a key lost for good as `INTERNAL` with its
/// text, which the node shows.
pub(crate) fn op_status(e: OpError) -> Status {
    match e {
        e @ (OpError::Refused(_) | OpError::Holds(_)) => Status::failed_precondition(e.to_string()),
        OpError::Conflict(m) => Status::aborted(m),
        OpError::Denied(m) => Status::permission_denied(m),
        OpError::Invalid(m) => Status::invalid_argument(m),
        OpError::Unavailable(m) => Status::unavailable(m),
        OpError::Unimplemented(m) => Status::unimplemented(m),
        OpError::Exists(m) => Status::already_exists(m),
        OpError::NotFound(m) => Status::not_found(m),
        OpError::Exhausted(m) => Status::resource_exhausted(m),
        OpError::Store(e) => store_err(e),
        e @ (OpError::Member(_) | OpError::Internal(_)) => internal(e),
        // The node shows it (`Volume.Key`'s key gone for good): its own text.
        OpError::Lost(m) => Status::internal(m),
        // Of the API's operations only.
        e @ OpError::ProofMoved => Status::aborted(e.to_string()),
    }
}

pub(crate) fn check_version(v: &str) -> Result<(), Status> {
    if v == API_VERSION {
        Ok(())
    } else {
        Err(Status::failed_precondition(format!(
            "unsupported api_version {v:?}, controller speaks {API_VERSION}"
        )))
    }
}

/// A node's host status as the controller stores it: the one check the agent also runs before
/// it sends it (`torngat_hostupdate::status::check`: the API's structural rules, then release
/// versions and a failed update newer than the running version). Only what passes is stored, to
/// be shown: nothing is decided from it.
// decides-nothing: begin
fn host_versions(h: &torngat_api::node::HostStatus) -> Result<(), StatusFault> {
    torngat_hostupdate::status::check(h)
}
// decides-nothing: end

/// What the controller stores, as the last update, in place of a host status it does not accept.
pub const HOST_NOT_ACCEPTED: &str = "not_accepted";

/// The longest host status text the controller parses, in bytes. The largest valid one is about
/// 400 bytes in compact JSON (see `the_largest_valid_host_status_is_under_the_cap`).
const MAX_HOST_LEN: usize = 4096;

/// The host status to store from what a node sent (`None`: it sent none), and why what it sent
/// was not accepted: it is longer than [`MAX_HOST_LEN`] (`too_large`, not parsed), does not
/// decode (a state or a shape this controller does not know) or does not pass [`host_versions`].
/// Then the controller stores only `unknown`, [`HOST_NOT_ACCEPTED`].
// decides-nothing: begin
fn accept_host(
    sent: Option<Box<serde_json::value::RawValue>>,
) -> (Option<torngat_api::node::HostStatus>, Option<&'static str>) {
    use torngat_api::node::HostStatus;
    let fault = match sent.as_deref().map(serde_json::value::RawValue::get) {
        None => return (None, None),
        Some(raw) if raw.len() > MAX_HOST_LEN => "too_large",
        Some(raw) => match serde_json::from_str::<Option<HostStatus>>(raw) {
            Ok(None) => return (None, None),
            Err(_) => "does_not_decode",
            Ok(Some(h)) => match host_versions(&h) {
                Ok(()) => return (Some(h), None),
                Err(e) => e.class(),
            },
        },
    };
    (Some(HostStatus::unknown(HOST_NOT_ACCEPTED)), Some(fault))
}
// decides-nothing: end

/// An agent's message, or `None` if empty.
fn message(m: String) -> Result<Option<String>, Status> {
    if m.len() > MAX_MESSAGE || m.chars().any(torngat_api::is_hidden) {
        return Err(bad("message"));
    }
    Ok((!m.is_empty()).then_some(m))
}

/// Of a ready pool, as its node reports it.
fn pool_health(
    h: torngat_proto::storage::v1::PoolHealth,
) -> Result<torngat_api::storage::PoolHealth, Status> {
    use torngat_api::storage::{MAX_SCRUB_AHEAD_SECS, PoolHealthState, PoolScan, ScanKind};
    use torngat_proto::storage::v1::{pool_health::State as S, scan::Kind as K};
    let scan = match &h.scan {
        None => None,
        Some(s) => {
            let percent = u8::try_from(s.percent)
                .ok()
                .filter(|p| *p <= 100)
                .ok_or_else(|| bad("scan percent"))?;
            let kind = match s.kind() {
                K::Unspecified => None,
                K::Scrub => Some(ScanKind::Scrub),
                K::Resilver => Some(ScanKind::Resilver),
            };
            kind.map(|kind| PoolScan { kind, percent })
        }
    };
    let ahead =
        OffsetDateTime::now_utc() + Duration::from_secs(MAX_SCRUB_AHEAD_SECS.unsigned_abs());
    let last = match h.last_scrub_end {
        0 => None,
        t => Some(OffsetDateTime::from_unix_timestamp(t).map_err(|_| bad("last scrub"))?)
            .filter(|t| *t <= ahead),
    };
    Ok(torngat_api::storage::PoolHealth {
        state: match h.state() {
            S::Unspecified => PoolHealthState::Unknown,
            S::Healthy => PoolHealthState::Healthy,
            S::Degraded => PoolHealthState::Degraded,
            S::Faulted => PoolHealthState::Faulted,
        },
        read_errors: h.read_errors,
        write_errors: h.write_errors,
        checksum_errors: h.checksum_errors,
        scan,
        last_scrub_time: last,
        last_scrub_errors: last.map_or(0, |_| h.last_scrub_errors),
        message: message(h.message)?,
    })
}

fn bad(what: &str) -> Status {
    Status::invalid_argument(format!("invalid {what}"))
}

/// The platform or project object that a request is about: empty org and project are the
/// platform's.
fn scoped_object(
    org: String,
    project: String,
    name: String,
    uid: &str,
) -> Result<(Scope, Name, Uuid), Status> {
    if org.is_empty() && project.is_empty() {
        let name = Name::new(name).map_err(|_| bad("name"))?;
        let uid = Uuid::parse_str(uid).map_err(|_| bad("uid"))?;
        return Ok((Scope::Platform, name, uid));
    }
    project_object(org, project, name, uid)
}

/// The project object that a request is about.
fn project_object(
    org: String,
    project: String,
    name: String,
    uid: &str,
) -> Result<(Scope, Name, Uuid), Status> {
    let scope = Scope::Project {
        org: Name::new(org).map_err(|_| bad("org"))?,
        project: Name::new(project).map_err(|_| bad("project"))?,
    };
    let name = Name::new(name).map_err(|_| bad("name"))?;
    let uid = Uuid::parse_str(uid).map_err(|_| bad("uid"))?;
    Ok((scope, name, uid))
}

/// The caller's certificate (DER), kept to re-check its enrollment while a stream is open.
fn client_cert<T>(req: &Request<T>) -> Result<Vec<u8>, Status> {
    req.peer_certs()
        .and_then(|c| c.first().map(|c| c.as_ref().to_vec()))
        .ok_or_else(|| Status::unauthenticated("no client certificate"))
}

/// Sends on a node's stream; `false` if it is closed or the node did not read for a while.
async fn send_bounded<T>(
    tx: &tokio::sync::mpsc::Sender<Result<T, Status>>,
    m: Result<T, Status>,
) -> bool {
    matches!(
        tokio::time::timeout(ENROLLMENT_CHECK, tx.send(m)).await,
        Ok(Ok(()))
    )
}

/// Ends once the node is no longer enrolled (checked every [`ENROLLMENT_CHECK`]), with why: its
/// identity no longer admits the certificate, or is of another enrollment (#181).
async fn revoked(seam: &Seam, me: &identity::Caller, cert: &[u8]) -> Status {
    loop {
        tokio::time::sleep(ENROLLMENT_CHECK).await;
        match identity::check_enrolled(seam, me, cert).await {
            Err(e) => return e,
            Ok(uid) if uid != me.uid => return another_enrollment(),
            Ok(_) => {}
        }
    }
}

/// The refusal of a caller whose name's record or identity is of another enrollment (#181): the
/// node it was is gone, and nothing of the new one is its.
pub(crate) fn another_enrollment() -> Status {
    Status::permission_denied("node is not enrolled")
}

/// Why a node gets no more of an upload read from the program that keeps it: `RESOURCE_EXHAUSTED`
/// and `UNAVAILABLE` may work later, the rest does not.
fn upload_unread(e: ReadError) -> Status {
    match e {
        ReadError::Busy => Status::resource_exhausted(e.to_string()),
        ReadError::Broken | ReadError::Version | ReadError::WrongServer => {
            Status::unavailable(e.to_string())
        }
        ReadError::TooLarge
        | ReadError::Offset
        | ReadError::NotThere
        | ReadError::Size
        | ReadError::Checksum => Status::failed_precondition(e.to_string()),
    }
}

type UploadStream = Pin<Box<dyn Stream<Item = Result<UploadChunk, Status>> + Send>>;
type SyncDownStream = Pin<Box<dyn Stream<Item = Result<SyncDown, Status>> + Send>>;
type ConsoleStream = Pin<Box<dyn Stream<Item = Result<ConsoleDown, Status>> + Send>>;
type RequestStream = Pin<Box<dyn Stream<Item = Result<NodeRequest, Status>> + Send>>;

/// How long after a node ended a console's stream its link is looked at. An agent that ends all its
/// streams does so in one moment and on one connection, but this one may be seen before the link's.
const LINK_SETTLE: Duration = Duration::from_millis(200);

/// How often an open `Requests` stream re-checks that its node is still enrolled.
const ENROLLMENT_CHECK: Duration = Duration::from_secs(5);

/// A new node record. `roles` come from an administrator (through the API, or `torngatd init` for
/// the first node), never from what a node reports. Made only by the join's write (phase
/// `joining`, [`crate::join`]) and by [`create_first_node`]; `Register` makes none (#167). `uid`
/// is the node's unique id, made by whoever enrolls the node and written into its identity too
/// (#181): this makes none.
pub(crate) fn new_node(name: &Name, uid: Uuid, roles: BTreeSet<Role>, status: NodeStatus) -> Node {
    let now = OffsetDateTime::now_utc();
    Object {
        metadata: ObjectMeta {
            name: name.clone(),
            scope: Scope::Platform,
            uid,
            cell: Some(Cell::default_cell()),
            labels: Default::default(),
            generation: 1,
            etag: None,
            create_time: Some(now),
            update_time: Some(now),
            delete_time: None,
        },
        spec: NodeSpec {
            roles,
            ..Default::default()
        },
        status,
    }
}

/// Records the first node of a cluster (the controller's own machine) with the roles the
/// operator chose at `torngatd init`, and the unique id `uid` its identity holds (#181). Its
/// agent's registration then finds the record and keeps its spec.
pub async fn create_first_node(
    store: &torngat_store::Store,
    name: &Name,
    uid: Uuid,
    roles: BTreeSet<Role>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let node = new_node(name, uid, roles, NodeStatus::default());
    let value = serde_json::to_vec(&node)?;
    store
        .put(keys::node(name)?, value, Precondition::Absent)
        .await?;
    Ok(())
}

impl ControlService {
    /// Whether `status`, as `register` would store it, differs from the `stored` status only by
    /// the report's time, and the stored time may stay: not after this registration's arrival
    /// (a time a leader's clock put ahead is replaced, so that force and forget, which refuse a
    /// report far ahead of their clock, work again once the clocks are right: owner's decision
    /// Q127 b), and no `forced` or `forgotten` mark of node `me` at or after it (#240, Q116 b).
    /// Then the registration writes nothing; otherwise the report is stamped again, so that the
    /// member gate can believe it after such a mark. A view of the members that cannot be read
    /// stamps it again.
    async fn keeps_report_time(&self, me: &Name, status: &NodeStatus, stored: &NodeStatus) -> bool {
        let arrived = status.membership_time;
        let Some(kept) = stored
            .membership_time
            .filter(|k| arrived.is_some_and(|a| *k <= a))
        else {
            return false;
        };
        let same = NodeStatus {
            membership_time: Some(kept),
            ..status.clone()
        };
        if same != *stored {
            return false;
        }
        torngat_members::read_view(&self.ctl.seam)
            .await
            .and_then(|m| Ok(m.ended_by_administrator(me)?.map(|(_, mark)| mark.time)))
            .is_ok_and(|latest| latest.is_none_or(|t| t < kept))
    }
}

#[tonic::async_trait]
impl Control for ControlService {
    async fn register(
        &self,
        req: Request<RegisterRequest>,
    ) -> Result<Response<RegisterResponse>, Status> {
        let me = identity::authenticate(&self.ctl.seam, &req).await?;
        let _slot = self.slot(&me).await;
        // When it arrived (once its caller is known): the time a report it carries is stamped with.
        let now = OffsetDateTime::now_utc();
        // Where the node's control connection comes from (the default of its peer address, if it
        // becomes a member): the controller's view of the connection, never the node's report.
        let seen = req.remote_addr().map(|a| a.ip().to_canonical());
        let req = req.into_inner();
        // The control protocol first: refused, nothing of the report is read, nothing written,
        // and the node is not counted live.
        let speaks = self.judge(&me, req.protocol, req.protocol_oldest)?;
        check_version(&req.api_version)?;
        let (mut reported, sent_host) = serde_json::from_slice::<Report>(&req.node_status_json)
            .map_err(|_| Status::invalid_argument("malformed node status"))?
            .split(now);
        // Server-set: from the registration's own field, never from the report ("none": absent).
        reported.control_protocol = (speaks.own != 0).then_some(speaks.own);
        // Untrusted (#240 RR-5, owner's decision Q262 a): a compute report that fails its checks
        // is dropped, not the registration, as a host status not accepted is. None is stored:
        // none reads as "not swept", so nothing is ever released from a report dropped.
        let compute_fault = reported.compute.as_ref().and_then(|c| c.validate().err());
        if compute_fault.is_some() {
            reported.compute = None;
        }
        if self.compute_faults.note(
            me.uid,
            compute_fault.as_ref().map(|_| "does_not_pass_its_checks"),
        ) && let Some(e) = &compute_fault
        {
            tracing::warn!(node = %me, reason = %e, "compute report not accepted: dropped");
        }
        reported
            .validate()
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        // decides-nothing: begin (checked and stored as it is, never read for a decision)
        let (host, fault) = accept_host(sent_host);
        reported.host = host;
        if self.host_faults.note(me.uid, fault) {
            tracing::warn!(node = %me, cause = fault.unwrap_or_default(),
                "host status not accepted: stored as unknown (not_accepted)");
        }
        // decides-nothing: end
        // Server-set: shown from the node's identity, never taken from the agent.
        reported.certificate = None;
        // Untrusted: a node cannot hold a certificate expiring after the newest one issued.
        if let Some(held) = reported.held_certificate_expire_time {
            // The caller's identity only (#181): one of another enrollment of the name gives no
            // bound, and the time is dropped.
            let newest = identity::identity_record(&self.ctl.seam, &me)
                .await
                .ok()
                .and_then(|v| serde_json::from_slice::<torngat_pki::NodeIdentity>(&v.value).ok())
                .filter(|i| i.node_uid == Some(me.uid))
                .map(|i| i.not_after);
            if newest.is_none_or(|n| held > n) {
                reported.held_certificate_expire_time = None;
            }
        }
        let key = keys::node(&me).map_err(internal)?;

        for _ in 0..CAS_RETRIES {
            // The record is made by the node's join (or `init`), never here (#167, owner's
            // decision Q263 a): with none (an identity an earlier release enrolled, or a node
            // removed while this call was on its way), the node is not enrolled.
            let Some(v) = self.ctl.seam.get(&key).await.map_err(store_err)? else {
                return Err(Status::permission_denied("node is not enrolled"));
            };
            let mut node: Node = serde_json::from_slice(&v.value).map_err(internal)?;
            // One node, one uid (#181): the record must be of the caller's enrollment. One of
            // another (the name removed and joined again while this call was on its way) is not
            // the caller's and is left as it is. The write below is conditional on this record's
            // revision, so the record written is the one compared.
            if node.metadata.uid != me.uid {
                return Err(another_enrollment());
            }
            // Lifecycle phase is server-set, never taken from the agent.
            let phase = match node.status.phase {
                NodePhase::Provisioning | NodePhase::Joining => NodePhase::Active,
                p => p,
            };
            // Server-set (#167 PR 6): when the report's state or error last changed, its absence
            // included; carried over otherwise, as the phase is.
            let decides = |s: &NodeStatus| s.compute.as_ref().map(|c| (c.state, c.error.clone()));
            let compute_since = if decides(&reported) == decides(&node.status) {
                node.status.compute_since
            } else {
                Some(now)
            };
            // Server-set (#141): when the member fault last changed, its absence included.
            let member_fault_since = if reported.member_fault == node.status.member_fault {
                node.status.member_fault_since
            } else {
                Some(now)
            };
            let status = NodeStatus {
                phase,
                compute_since,
                member_fault_since,
                // Server-set (#167 PR 7): the node is heard, so `online`, in this same write when
                // it was not; carried over otherwise, as the phase is.
                reachability: Some(crate::reachability::online(
                    node.status.reachability.as_ref(),
                    now,
                )),
                control_address: control_address(seen, node.status.control_address),
                ..reported.clone()
            };
            // Nothing new: nothing is written (nor its update time moved). The same report keeps
            // its stored time while no administrator ended a wait since.
            if status == node.status || self.keeps_report_time(&me, &status, &node.status).await {
                self.ctl.live.touch(&me);
                return Ok(self.registered());
            }
            // One token per write proposed, a lost try included. Never refused: the node's first
            // write (it becomes `active`), and the one that takes the step ending the wait of a
            // removal of its controller role that the leader holds (#158, Q319 a): a throttled
            // node must still be able to finish it. Any other change of the compute or the
            // membership report is charged like every other write.
            let exempt = matches!(
                node.status.phase,
                NodePhase::Provisioning | NodePhase::Joining
            ) || self.takes_a_removal_step(&me, &status, &node.status).await;
            self.spend(&me).write(exempt)?;
            node.status = status;
            node.metadata.update_time = Some(OffsetDateTime::now_utc());
            match self
                .ctl
                .seam
                .put(
                    key.clone(),
                    serde_json::to_vec(&node).map_err(internal)?,
                    Precondition::Revision(v.revision),
                )
                .await
            {
                Ok(_) => {
                    self.ctl.live.touch(&me);
                    return Ok(self.registered());
                }
                Err(StoreError::PreconditionFailed { .. }) => continue,
                Err(e) => return Err(store_err(e)),
            }
        }
        Err(Status::aborted("concurrent node update, retry"))
    }

    async fn heartbeat(
        &self,
        req: Request<HeartbeatRequest>,
    ) -> Result<Response<HeartbeatResponse>, Status> {
        let (me, der) = identity::presented(&req)?;
        let (served, uid) = heartbeat_check(&self.index, &self.ctl.seam, &me, &der).await?;
        // By the id of the identity that admitted it, as every other call's caller (#181).
        let me = identity::Caller { name: me, uid };
        // Liveness is the leader's: a member that does not lead counts the heartbeat for the
        // node's stream only (7d), so it places nothing on a node it only heard there once it
        // leads. The path is the check's, decided once: a replica that takes itself for the
        // leader after the check counts nothing it checked as a follower.
        if served == As::Leader {
            self.ctl.live.touch(&me);
        }
        // Its stream, seq and digest, together: checked against the node's stream.
        self.index.heartbeat_sync(&me, req.get_ref());
        // No interval to impose.
        Ok(Response::new(HeartbeatResponse { interval_ms: 0 }))
    }

    type SyncStream = SyncDownStream;

    async fn sync(
        &self,
        req: Request<tonic::Streaming<SyncUp>>,
    ) -> Result<Response<Self::SyncStream>, Status> {
        let me = stream_caller(&self.index, &self.ctl.seam, &req).await?;
        // Each stream costs a full comparison: rate-limited per authenticated node.
        if let Err(wait) = self.sync.limit.admit(me.uid) {
            tracing::debug!(node = %me, ?wait, "a node opens sync streams too often");
            return Err(crate::sync_service::retry_after(
                Status::resource_exhausted("too many sync streams, retry later"),
                wait,
            ));
        }
        // Kept to re-check enrollment while the stream is open: revoking a node ends it.
        let cert = client_cert(&req)?;
        let (tx, rx) = tokio::sync::mpsc::channel(crate::sync_service::SEND_QUEUE);
        tokio::spawn(crate::sync_service::run(
            self.sync.clone(),
            me,
            cert,
            req.into_inner(),
            tx,
        ));
        Ok(Response::new(Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(rx),
        )))
    }

    async fn report_instance(
        &self,
        req: Request<InstanceReport>,
    ) -> Result<Response<ReportResponse>, Status> {
        let me = identity::authenticate(&self.ctl.seam, &req).await?;
        let _slot = self.slot(&me).await;
        let r = req.into_inner();
        let (scope, name, uid) = project_object(r.org, r.project, r.name, &r.uid)?;
        let phase = match r.phase.as_str() {
            "starting" => InstancePhase::Starting,
            "running" => InstancePhase::Running,
            "stopping" => InstancePhase::Stopping,
            "stopped" => InstancePhase::Stopped,
            "failed" => InstancePhase::Failed,
            _ => return Err(bad("phase")),
        };
        let runtime = match r.runtime.as_str() {
            "" => None,
            "qemu" => Some(Runtime::Qemu),
            "cloud_hypervisor" => Some(Runtime::CloudHypervisor),
            _ => return Err(bad("runtime")),
        };
        let msg = message(r.message)?;
        let key = keys::instance(&scope, &name).map_err(internal)?;

        for _ in 0..CAS_RETRIES {
            let (stored, revision) = assigned_instance(&self.ctl.seam, &key, &me, uid).await?;
            // A generation the instance never had says nothing of the delete's: capped, it would
            // pass for a confirmation (`crate::deletes`). Refused for that instance only, which the
            // agent logs and reports again at its next pass (an honest node reports what it was
            // sent, which a restore can have made higher: it is sent the lower one again).
            if stored.metadata.delete_time.is_some()
                && r.observed_generation > stored.metadata.generation
            {
                return Err(Status::invalid_argument(
                    "observed_generation is above the instance's generation",
                ));
            }
            let mut inst = stored.clone();
            inst.status.phase = phase;
            inst.status.runtime = runtime;
            inst.status.observed_generation = r.observed_generation.min(inst.metadata.generation);
            inst.status.message = msg.clone();
            inst.metadata.etag = None;
            // Nothing new: nothing is written.
            if inst == stored {
                return Ok(Response::new(ReportResponse {}));
            }
            // A delete confirmed gives back: never refused (#158).
            self.spend(&me).write(confirms_delete(&stored, &inst))?;
            match self
                .ctl
                .seam
                .put(
                    key.clone(),
                    serde_json::to_vec(&inst).map_err(internal)?,
                    Precondition::Revision(revision),
                )
                .await
            {
                // Operations are completed by the controller's reconcile pass, from state.
                Ok(_) => return Ok(Response::new(ReportResponse {})),
                Err(StoreError::PreconditionFailed { .. }) => continue,
                Err(e) => return Err(store_err(e)),
            }
        }
        Err(Status::aborted("concurrent instance update, retry"))
    }

    async fn report_pool(
        &self,
        req: Request<PoolReport>,
    ) -> Result<Response<ReportResponse>, Status> {
        let me = identity::authenticate(&self.ctl.seam, &req).await?;
        let _slot = self.slot(&me).await;
        let r = req.into_inner();
        let name = Name::new(r.name).map_err(|_| bad("name"))?;
        let state = storage::PoolState {
            uid: Uuid::parse_str(&r.uid).map_err(|_| bad("uid"))?,
            ready: r.ready,
            capacity_bytes: r.capacity_bytes,
            allocation_unit_bytes: r.allocation_unit_bytes,
            capabilities: StorageCapabilities {
                snapshots: r.snapshots,
                checksums: r.checksums,
            },
            message: message(r.message)?,
            released: r.released,
            health: r.health.map(pool_health).transpose()?,
        };
        storage::report_pool(&self.ctl.seam, &me, &name, state, self.spend(&me)).await?;
        Ok(Response::new(ReportResponse {}))
    }

    async fn report_volume(
        &self,
        req: Request<VolumeReport>,
    ) -> Result<Response<ReportResponse>, Status> {
        let me = identity::authenticate(&self.ctl.seam, &req).await?;
        let _slot = self.slot(&me).await;
        let r = req.into_inner();
        let (scope, name, uid) = scoped_object(r.org, r.project, r.name, &r.uid)?;
        let state = storage::VolumeState {
            uid,
            created: r.created,
            size_bytes: r.size_bytes,
            deleted: r.deleted,
            formatted: r.formatted,
            format_started: r.format_started,
            open: r.open,
            filled: r.filled,
            message: message(r.message)?,
        };
        storage::report_volume(&self.ctl.seam, &me, &scope, &name, state, self.spend(&me)).await?;
        Ok(Response::new(ReportResponse {}))
    }

    async fn report_image(
        &self,
        req: Request<ImageReport>,
    ) -> Result<Response<ReportResponse>, Status> {
        let me = identity::authenticate(&self.ctl.seam, &req).await?;
        let _slot = self.slot(&me).await;
        let r = req.into_inner();
        let (scope, name, uid) = scoped_object(r.org, r.project, r.name, &r.uid)?;
        let format = match r.format.as_str() {
            "" => None,
            f => Some(ImageFormat::parse(f).ok_or_else(|| bad("format"))?),
        };
        let state = images::ImageState {
            uid,
            download_bytes: Some(r.download_bytes).filter(|b| *b > 0),
            format,
            size_bytes: Some(r.size_bytes).filter(|b| *b > 0),
            done: r.done,
            failed: r.failed,
            message: message(r.message)?,
        };
        images::report_image(&self.ctl.seam, &me, &scope, &name, state, self.spend(&me)).await?;
        Ok(Response::new(ReportResponse {}))
    }

    type ReadUploadStream = UploadStream;

    async fn read_upload(
        &self,
        req: Request<ReadUploadRequest>,
    ) -> Result<Response<Self::ReadUploadStream>, Status> {
        let me = identity::authenticate(&self.ctl.seam, &req).await?;
        let r = req.into_inner();
        let (scope, name, uid) = scoped_object(r.org, r.project, r.name, &r.uid)?;
        let key = keys::image(&scope, &name).map_err(internal)?;
        let image = match self.ctl.seam.get(&key).await.map_err(store_err)? {
            Some(v) => Some(torngat_api::image::Image::decode(&key, &v.value).map_err(internal)?),
            None => None,
        };
        let may = |i: &torngat_api::image::Image| images::may_read_upload(i, &me, uid);
        let image = image
            .filter(may)
            .ok_or_else(|| Status::permission_denied("the image is not imported by this node"))?;
        let elsewhere = self.ctl.project_uploads.as_ref();
        if let Some(from) = elsewhere.filter(|from| from.keeps(&scope)) {
            let limits = images::settings(&self.ctl.seam).await.map_err(internal)?;
            let most = limits.max_image_gib.saturating_mul(1 << 30);
            // Answered at once: the wait for a turn is the stream's, which no limit of the call
            // cuts.
            let reading = from.read(me.uid, &scope, &image, r.offset, most);
            return Ok(Response::new(Box::pin(
                reading.map_err(upload_unread)?.map(|part| {
                    let chunk = part.map(|data| UploadChunk { data });
                    chunk.map_err(upload_unread)
                }),
            )));
        }
        let uploads = self
            .ctl
            .uploads
            .clone()
            .ok_or_else(|| Status::unavailable("this controller keeps no uploads"))?;
        let mut file = uploads.open(uid, r.offset).await.map_err(|e| {
            tracing::warn!(image = %uid, error = %e, "cannot open an upload");
            Status::failed_precondition("the upload is not there")
        })?;
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let mut buf = vec![0u8; 1 << 20];
            loop {
                match file.read(&mut buf).await {
                    Ok(0) => return,
                    Ok(n) => {
                        let chunk = UploadChunk {
                            data: buf[..n].to_vec(),
                        };
                        if tx.send(Ok(chunk)).await.is_err() {
                            return;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(internal(e))).await;
                        return;
                    }
                }
            }
        });
        Ok(Response::new(Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(rx),
        )))
    }

    type RequestsStream = RequestStream;
    type ConsoleStream = ConsoleStream;

    async fn console(
        &self,
        req: Request<tonic::Streaming<ConsoleUp>>,
    ) -> Result<Response<Self::ConsoleStream>, Status> {
        use crate::links::{CONSOLE_CHUNK, ConsoleSession};
        use torngat_seam::channel::consoles::Cut;
        let me = identity::authenticate(&self.ctl.seam, &req).await?;
        let cert = client_cert(&req)?;
        let mut up = req.into_inner();
        let first = tokio::time::timeout(ENROLLMENT_CHECK, up.message())
            .await
            .map_err(|_| bad("console session"))??
            .ok_or_else(|| bad("console session"))?;
        // Only the node that was asked can open it.
        let waiting = self
            .ctl
            .links
            .console_waiting(&me, first.session)
            .ok_or_else(|| Status::not_found("no such console session"))?;
        let (input, mut input_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
        let (output_tx, output) = tokio::sync::mpsc::channel(64);
        let cut = Cut::unless_the_node_ends_it();
        let links = self.ctl.links.clone();
        let link = links.stream_of(me.uid);
        waiting
            .send(ConsoleSession {
                input,
                output,
                cut: cut.clone(),
            })
            .map_err(|_| Status::aborted("the console session was given up"))?;
        let seam = self.ctl.seam.clone();
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        // Each direction on its own: a slow end never stops the other one, nor the checks.
        tokio::spawn(async move {
            // Whether the node ended the stream.
            let output = async {
                // Waits while the client is slow: then the node closes the session.
                while let Ok(m) = up.message().await {
                    let Some(m) = m else { return true };
                    if m.data.len() > CONSOLE_CHUNK || output_tx.send(m.data).await.is_err() {
                        break;
                    }
                }
                false
            };
            let typed = async {
                while let Some(data) = input_rx.recv().await {
                    if !send_bounded(&tx, Ok(ConsoleDown { data })).await {
                        return;
                    }
                }
            };
            let ended = tokio::select! {
                ended = output => ended,
                () = typed => false,
                e = revoked(&seam, &me, &cert) => {
                    send_bounded(&tx, Err(e)).await;
                    false
                }
            };
            // The end of the stream is no proof that the node ended the session: tonic reads one that
            // was only dropped (reset with CANCEL) as ended too, and an agent that stops or leaves this
            // controller ends all its streams. Only its link, gone too then, tells them apart.
            if ended {
                tokio::time::sleep(LINK_SETTLE).await;
                if link.is_some() && links.stream_of(me.uid) == link {
                    cut.ended_by_the_node();
                }
            }
        });
        Ok(Response::new(Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(rx),
        )))
    }

    async fn requests(
        &self,
        req: Request<tonic::Streaming<NodeAnswer>>,
    ) -> Result<Response<Self::RequestsStream>, Status> {
        let me = identity::authenticate(&self.ctl.seam, &req).await?;
        // Kept to re-check enrollment while the stream is open: revoking a node ends it.
        let cert = client_cert(&req)?;
        let mut answers = req.into_inner();
        let (opened, mut requests) = self.ctl.links.open(&me);
        let seam = self.ctl.seam.clone();
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tokio::spawn(async move {
            // `opened` is held until the stream ends: then the link closes.
            // Just checked by `authenticate`.
            let answered = async {
                while let Ok(Some(a)) = answers.message().await {
                    opened.answer(a);
                }
            };
            let asked = async {
                while let Some(r) = requests.recv().await {
                    // A node that stops reading loses its stream.
                    if !send_bounded(&tx, Ok(r)).await {
                        return;
                    }
                }
                // Replaced by a newer stream.
                send_bounded(&tx, Err(Status::aborted("replaced by a newer stream"))).await;
            };
            tokio::select! {
                () = answered => {}
                () = asked => {}
                e = revoked(&seam, &me, &cert) => { send_bounded(&tx, Err(e)).await; }
            }
        });
        Ok(Response::new(Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(rx),
        )))
    }

    async fn get_guest_config(
        &self,
        req: Request<GuestConfigRequest>,
    ) -> Result<Response<GuestConfig>, Status> {
        let me = identity::authenticate(&self.ctl.seam, &req).await?;
        let r = req.into_inner();
        let (scope, name, uid) = project_object(r.org, r.project, r.name, &r.uid)?;
        let g = guest_config(&self.ctl.seam, &me, &scope, &name, uid).await;
        match &g {
            Ok(_) => tracing::info!(node = %me, instance = %uid, "guest configuration given"),
            Err(e) => {
                tracing::warn!(node = %me, instance = %uid, error = %e.message(), "guest configuration refused")
            }
        }
        Ok(Response::new(g?))
    }

    async fn get_host_target(
        &self,
        req: Request<HostTargetRequest>,
    ) -> Result<Response<HostTarget>, Status> {
        // Only the caller's own record: the request carries nothing that names a node.
        let me = identity::authenticate(&self.ctl.seam, &req).await?;
        let key = keys::node(&me).map_err(internal)?;
        let node: Option<Node> = match self.ctl.seam.get(&key).await.map_err(store_err)? {
            Some(v) => Some(serde_json::from_slice(&v.value).map_err(internal)?),
            None => None,
        };
        // As for a volume key: a node that is not registered, or not in service, gets nothing.
        // Of the caller's enrollment (#181).
        let node = node
            .filter(|n| n.metadata.uid == me.uid && identity::in_service(n.status.phase))
            .ok_or_else(|| Status::failed_precondition("node is not active"))?;
        Ok(Response::new(HostTarget {
            version: node.spec.host_version.unwrap_or_default(),
            generation: node.metadata.generation,
        }))
    }

    async fn renew_certificate(
        &self,
        req: Request<RenewCertificateRequest>,
    ) -> Result<Response<JoinResponse>, Status> {
        let me = identity::authenticate(&self.ctl.seam, &req).await?;
        let r = req.into_inner();
        check_version(&r.api_version)?;
        self.ctl.seam.renews_certificates().map_err(op_status)?;
        if !self.renewals.allow(&me.uid, Instant::now()) {
            return Err(Status::resource_exhausted(
                "a certificate was asked for less than a minute ago",
            ));
        }
        // `Node.RenewCertificate` (#144 S2-3a-1): not while the node is being removed, for the
        // caller's enrollment only (#181) and its recorded key, on the controller program's reads.
        let issued = self
            .ctl
            .seam
            .renew_certificate(me.name.clone(), me.uid, r.csr_der)
            .await
            .map_err(op_status)?;
        tracing::info!(node = %me, not_after = %issued.not_after, "node certificate renewed");
        Ok(Response::new(JoinResponse {
            cert_chain_pem: issued.chain_pem,
        }))
    }

    async fn issue_member_certificates(
        &self,
        req: Request<MemberCertificatesRequest>,
    ) -> Result<Response<MemberCertificates>, Status> {
        let me = identity::authenticate(&self.ctl.seam, &req).await?;
        // The node key this connection authenticated with, which the member record names; the
        // peer certificate is for the key of the request's peer CSR, pinned for the member.
        let der = client_cert(&req)?;
        let r = req.into_inner();
        check_version(&r.api_version)?;
        if !r.node.is_empty() && r.node != me.as_str() {
            return Err(Status::permission_denied(
                "member certificates are issued to the caller's own node only",
            ));
        }
        self.ctl
            .seam
            .issues_member_certificates()
            .map_err(op_status)?;
        // Taken before the records are read, so that calls at once cannot pass it together.
        let taken = Instant::now();
        if !self.member_certs.allow(&me.uid, taken) {
            return Err(Status::resource_exhausted(
                "member certificates were asked for less than a minute ago",
            ));
        }
        // `Member.FirstCertificates` (#144 S2-3a-1), on the controller program's reads.
        let issued = self
            .ctl
            .seam
            .first_certificates(me.name.clone(), der, r.peer_csr_der, r.controller_csr_der)
            .await
            .map_err(op_status);
        if let Err(e) = &issued {
            // No answer from the store is neither a certificate nor a refusal.
            if e.code() == tonic::Code::Unavailable {
                self.member_certs.give_back(&me.uid, taken);
            }
            tracing::warn!(node = %me, error = %e.message(), "member certificates refused");
        }
        let issued = issued?;
        tracing::info!(node = %me, member = issued.member, not_after = %issued.peer.not_after,
            controller = issued.controller.is_some(), "member certificates issued");
        Ok(Response::new(MemberCertificates {
            peer_chain_pem: issued.peer.chain_pem,
            member_id: issued.member,
            controller_chain_pem: issued.controller.map(|c| c.chain_pem).unwrap_or_default(),
        }))
    }

    async fn get_volume_key(
        &self,
        req: Request<VolumeKeyRequest>,
    ) -> Result<Response<VolumeKeyResponse>, Status> {
        let me = identity::authenticate(&self.ctl.seam, &req).await?;
        let _slot = self.slot(&me).await;
        let r = req.into_inner();
        let (scope, name, uid) = scoped_object(r.org, r.project, r.name, &r.uid)?;
        #[cfg(any(test, feature = "test-util"))]
        self.ctl.note_key_ask(uid);
        // `Volume.Key`, the controller program's operation (#144 S2-3b). Its writes are made:
        // charged after the call, whatever its answer, and never refused (Q367 a).
        let answer = self
            .ctl
            .seam
            .volume_key(me.name.clone(), me.uid, scope, name, uid)
            .await;
        self.spend(&me).made(answer.writes);
        let key = answer.key.map_err(op_status)?;
        #[cfg(any(test, feature = "test-util"))]
        self.ctl.key_answer_wait().await;
        Ok(Response::new(VolumeKeyResponse {
            key: key.expose().to_vec(),
        }))
    }
}

/// Whether writing `new` over `stored` confirms the instance's delete (`crate::deletes`): it is
/// marked, `new` is stopped at the generation that carries the delete or later, and `stored` was
/// not already. Once confirmed, a report cannot confirm again before it reports the instance
/// otherwise, so the exemption cannot be repeated for free (#158).
pub(crate) fn confirms_delete(stored: &Instance, new: &Instance) -> bool {
    let confirmed = |i: &Instance| {
        i.status.phase == InstancePhase::Stopped
            && i.status.observed_generation >= i.metadata.generation
    };
    stored.metadata.delete_time.is_some() && confirmed(new) && !confirmed(stored)
}

/// The instance at `key`, and its revision, if it is this incarnation (`uid`) and assigned to
/// `me`, by the node's id (#181): a node may only see and report on what is assigned to it. Same
/// answer for "missing" and "not yours": no existence oracle for other nodes.
async fn assigned_instance(
    seam: &Seam,
    key: &torngat_store::Key,
    me: &identity::Caller,
    uid: Uuid,
) -> Result<(Instance, u64), Status> {
    let denied = || Status::permission_denied("instance is not assigned to this node");
    let Some(v) = seam.get(key).await.map_err(store_err)? else {
        return Err(denied());
    };
    let inst = Instance::decode(key, &v.value).map_err(internal)?;
    if inst.metadata.uid != uid || !me.holds(inst.status.node.as_ref(), inst.status.node_uid) {
        return Err(denied());
    }
    Ok((inst, v.revision))
}

/// What the guest of an instance assigned to `me` gets at its first boot.
async fn guest_config(
    seam: &Seam,
    me: &identity::Caller,
    scope: &Scope,
    name: &Name,
    uid: Uuid,
) -> Result<GuestConfig, Status> {
    let key = keys::instance(scope, name).map_err(internal)?;
    let (inst, _) = assigned_instance(seam, &key, me, uid).await?;
    Ok(GuestConfig {
        ssh_keys: inst.spec.ssh_keys,
        user_data: inst.spec.user_data,
        generation: inst.metadata.generation,
    })
}

/// How long a new `Sync` stream waits for the node index before its comparison (then it ends
/// with `UNAVAILABLE`).
pub(crate) const STREAM_SYNC: Duration = Duration::from_secs(5);

/// The caller of `Sync` (7d, Q122 a, Q146 a): on a replica that takes itself for the leader,
/// `identity::authenticate` against the store, as every control call; on a member that does not
/// lead (which the gate let through only while it serves), the same checks and a node record
/// against the node index as of a read index of the leader asked after the call (a heartbeat's
/// checks, `NodeIndex::heartbeat`), and a refusal when the index cannot tell ([`not_served`]):
/// never a pass, never a store read.
pub(crate) async fn stream_caller<T>(
    index: &NodeIndex,
    seam: &impl Kv,
    req: &Request<T>,
) -> Result<identity::Caller, Status> {
    if index.believes_leader() {
        return identity::authenticate(seam, req).await;
    }
    let (me, der) = identity::presented(req)?;
    match index.heartbeat(&me, &der).await {
        Some(checked) => checked.map(|uid| identity::Caller { name: me, uid }),
        None => Err(not_served(index)),
    }
}

/// The refusal of a member that does not lead and cannot answer a node's call from its index: as
/// not current while the setting is `voters` (7d); with it `leader`, as before 7d (the refusal of a
/// store read on a controller that does not lead, [`store_err`]), never marked not current.
fn not_served(index: &NodeIndex) -> Status {
    if index.off_leader() == crate::leader::OffLeader::Off {
        store_err(StoreError::NotLeader { leader: None })
    } else {
        crate::leader::not_current()
    }
}

/// A heartbeat's checks: those of `identity::authenticate` (certificate valid on the controller's
/// clock, the key enrolled for its name, compared in constant time) and a node record that shows
/// the node registered (past `joining` and `provisioning`, or not decoding: owner's decision
/// Q272 b, [`identity::registered`]; otherwise "register first"), against
/// the node index's copy of the identity and node records while it can tell (ready, serving
/// streams, holding every write this controller answered before, or on a member that does not
/// lead every write the leader acknowledged before a read index asked after the call); otherwise,
/// on the leader, against the store, through `identity::check_enrolled` and a linearizable read
/// of the node record, refused (`UNAVAILABLE`) if the store does not answer within
/// [`HEARTBEAT_STORE`]; on a member that does not lead, refused ([`not_served`]; 7d: it never
/// reads the store for a node). Its answer says under whose rule it was checked (only the leader's
/// counts for liveness), and the node's id, of the identity that admitted it (#181: liveness is
/// counted by it).
pub(crate) async fn heartbeat_check(
    index: &NodeIndex,
    seam: &impl Kv,
    me: &Name,
    der: &[u8],
) -> Result<(As, Uuid), Status> {
    if let Some(checked) = index.heartbeat_served(me, der).await {
        return checked;
    }
    if !index.believes_leader() {
        return Err(not_served(index));
    }
    // Bounded: the store answers a read within its own bound (`READ_TIMEOUT`, 5 s; a leader cut
    // off from its quorum answers `Unavailable` after openraft's lease), and the heartbeat keeps
    // its own limit over both reads together.
    let read = async {
        let uid = identity::check_enrolled(seam, me, der).await?;
        let key = keys::node(me).map_err(internal)?;
        // Registered, as the index tells it (`World::registered`, owner's decision Q272 b): a
        // record past `joining` and `provisioning`, or one that does not decode; and of the
        // caller's enrollment (#181: the record's uid is the identity's).
        let registered = seam.get(&key).await.map_err(store_err)?.is_some_and(|v| {
            serde_json::from_slice::<Node>(&v.value).map_or(true, |n| {
                n.metadata.uid == uid && identity::registered(n.status.phase)
            })
        });
        if !registered {
            return Err(Status::failed_precondition("register first"));
        }
        Ok((As::Leader, uid))
    };
    tokio::time::timeout(HEARTBEAT_STORE, read)
        .await
        .unwrap_or_else(|_| Err(Status::unavailable("retry")))
}

/// The control address a registration records: `seen`, the source of its connection as the
/// controller sees it, unless it is loopback (the agent of the controller's own node, which no
/// other member can reach there) or unknown; then the node keeps `kept`, the one it had, or none
/// (#141 F-8).
fn control_address(
    seen: Option<std::net::IpAddr>,
    kept: Option<std::net::IpAddr>,
) -> Option<std::net::IpAddr> {
    seen.filter(|ip| !ip.is_loopback()).or(kept)
}

/// How long a heartbeat that the node index cannot answer waits for the store.
const HEARTBEAT_STORE: Duration = Duration::from_secs(5);

/// Serialized instances currently assigned to `node`, in key order, by a full read: what the
/// node index ([`crate::node_index`]) must always equal (its tests' oracle). An instance that
/// does not decode holds it back unless it is plainly on another node: a node is never sent a
/// set without one of its instances (it would remove its state).
#[cfg(test)]
pub(crate) async fn assigned_to(
    store: &torngat_store::Store,
    node: &Name,
) -> Result<Result<Vec<Vec<u8>>, crate::node_index::Held>, torngat_store::StoreError> {
    let prefix = keys::all_instances()
        .map_err(|e| torngat_store::StoreError::Raft(format!("prefix: {e}")))?;
    // On the node by the id of its record (#181).
    let me = match crate::node_refs::node_uid(store, node).await {
        Ok(u) => u,
        Err(crate::scheduler::ScheduleError::Store(e)) => return Err(e),
        Err(e) => return Err(torngat_store::StoreError::Raft(e.to_string())),
    };
    let rows = crate::scheduler::list_all(store, &prefix).await?;
    let mut out = Vec::new();
    let uid = |k: &torngat_store::Key, v: &torngat_store::Versioned| {
        Some(Instance::decode(k, &v.value).ok()?.metadata.uid)
    };
    let mut said = std::collections::BTreeMap::<_, Vec<_>>::new();
    for (k, v) in &rows {
        said.entry(uid(k, v)).or_default().push(k.clone());
    }
    for (k, v) in rows {
        let on = match Instance::decode(&k, &v.value) {
            Ok(i) => me.is_some_and(|u| {
                crate::node_refs::is_on(i.status.node.as_ref(), i.status.node_uid, (node, u))
            }),
            // Only the node it may be on is held back.
            Err(e) => {
                let elsewhere = serde_json::from_slice::<serde_json::Value>(&v.value)
                    .ok()
                    .and_then(|j| {
                        j.pointer("/status/node")
                            .map(|n| n.as_str().map(str::to_owned))
                    })
                    .is_some_and(|n| n.as_deref() != Some(node.as_str()));
                if elsewhere {
                    continue;
                }
                tracing::error!(key = k.as_str(), error = %e, "an instance does not decode: this node's set is held");
                return Ok(Err(crate::node_index::Held));
            }
        };
        // Of those with its uid (#571), the one used; the node is held when there is none.
        match torngat_seam::record::used(&said[&uid(&k, &v)]) {
            _ if !on => {}
            None => return Ok(Err(crate::node_index::Held)),
            Some(used) if *used == k => out.push(for_node(&v.value)),
            Some(_) => {}
        }
    }
    Ok(Ok(out))
}

/// An instance as its node gets it, without what only its guest needs (SSH keys, user data: up
/// to about 320 KiB per instance, which would push a node's whole assignment past gRPC's message
/// limit). The node is to fetch those per instance, for its metadata service (M1.5b).
pub(crate) fn for_node(stored: &[u8]) -> Vec<u8> {
    let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(stored) else {
        return stored.to_vec();
    };
    if let Some(spec) = v.get_mut("spec").and_then(serde_json::Value::as_object_mut) {
        spec.remove("ssh_keys");
        spec.remove("user_data");
    }
    serde_json::to_vec(&v).unwrap_or_else(|_| stored.to_vec())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use torngat_api::node::{HostStatus, HostUpdate};

    /// A store that cannot answer in time (no quorum, a stalled disk), has no leader here or is
    /// stopping tells the node to try again; a Raft fault stays internal.
    #[test]
    fn store_errors_that_mean_try_again_are_unavailable() {
        for e in [
            StoreError::Unavailable,
            StoreError::NotLeader { leader: None },
            StoreError::Closed,
        ] {
            assert_eq!(store_err(e).code(), tonic::Code::Unavailable);
        }
        let s = store_err(StoreError::Raft("raft stopped".into()));
        assert_eq!(s.code(), tonic::Code::Internal);
    }

    /// #141 F-8: a registration from a real address records it; one
    /// from loopback (IPv4, IPv6, or IPv4 mapped in IPv6 once made canonical as `register` does)
    /// or from no known address leaves the address the node had, or none.
    #[test]
    fn a_loopback_source_is_not_recorded_as_the_control_address() {
        let ip = |s: &str| Some(s.parse::<std::net::IpAddr>().unwrap());
        let kept = ip("192.0.2.7");
        assert_eq!(control_address(ip("192.0.2.9"), kept), ip("192.0.2.9"));
        assert_eq!(control_address(ip("2001:db8::9"), None), ip("2001:db8::9"));
        let mapped = "::ffff:127.0.0.1"
            .parse::<std::net::IpAddr>()
            .unwrap()
            .to_canonical();
        for seen in [
            ip("127.0.0.1"),
            ip("127.0.0.2"),
            ip("::1"),
            Some(mapped),
            None,
        ] {
            assert_eq!(control_address(seen, kept), kept, "{seen:?}");
            assert_eq!(control_address(seen, None), None, "{seen:?}");
        }
    }

    /// RR-5 (#240): the most instances a node may report it keeps is what one kind of the sync
    /// holds (the API crate cannot name the protocol's constant).
    #[test]
    fn the_kept_instances_bound_is_the_syncs() {
        assert_eq!(
            usize::try_from(torngat_api::node::MAX_KEPT_INSTANCES).unwrap(),
            torngat_proto::sync::MAX_OBJECTS_PER_KIND
        );
    }

    /// RR-5 (#240): a node's compute report is decoded from its registration and kept with the
    /// rest of its status as sent (untrusted: `register` validates it with the rest).
    #[test]
    fn a_compute_report_is_kept_from_the_registration() {
        let json = br#"{"agent_version":"2026.1.0","compute":{"state":"held","instances":2,"removal":3,"swept":3}}"#;
        let (status, _) = serde_json::from_slice::<Report>(json)
            .unwrap()
            .split(OffsetDateTime::now_utc());
        let want = torngat_api::node::ComputeReport {
            state: torngat_api::node::ComputeState::Held,
            instances: Some(2),
            removal: Some(3),
            swept: Some(3),
            unfinished: None,
            error: None,
        };
        assert_eq!(status.compute, Some(want));
        let (none, _) = serde_json::from_slice::<Report>(br#"{"agent_version":"2026.1.0"}"#)
            .unwrap()
            .split(OffsetDateTime::now_utc());
        assert_eq!(none.compute, None);
    }

    /// #141 PR 2, the compatibility of `status.member_fault`: a node's report is read without
    /// refusing a field this controller does not know (`Report` does not deny unknown fields), so a
    /// field a later agent adds, as `member_fault` was to the previous controller, is skipped and
    /// the rest of the report read.
    #[test]
    fn a_report_with_a_field_of_a_later_release_is_read() {
        let json =
            br#"{"agent_version":"2026.1.0","a_later_field":{"x":1},"runs_controller":true}"#;
        let (status, _) = serde_json::from_slice::<Report>(json)
            .unwrap()
            .split(OffsetDateTime::now_utc());
        assert_eq!(status.agent_version.as_deref(), Some("2026.1.0"));
        assert_eq!(status.runs_controller, Some(true));
        assert_eq!(status.validate(), Ok(()));
    }

    /// RR-5 (#240, round 1): a compute state a later release adds is read and kept (it refuses
    /// no registration). The only compute state the code of the controller or of the API server
    /// names is `off` (RR-6: a removal ends `done` on it), so a later release's state is read there
    /// as one that is not `off` (a scan of their sources). The scan is not the proof that nothing
    /// else decides: since #167 PR 6 a second state does, `active`, which alone lets the scheduler
    /// place on the node; that rule is one function of `api/` (`Node::takes_instances`), so a
    /// later state closes the node and releases nothing
    /// (`a_later_compute_state_closes_and_releases_nothing`).
    #[test]
    fn a_later_compute_state_is_kept_and_decides_nothing() {
        let json = br#"{"agent_version":"2026.1.0","compute":{"state":"draining","removal":3}}"#;
        let (status, _) = serde_json::from_slice::<Report>(json)
            .unwrap()
            .split(OffsetDateTime::now_utc());
        assert_eq!(status.validate(), Ok(()));
        assert_eq!(
            status.compute.map(|c| c.state),
            Some(torngat_api::node::ComputeState::Unknown)
        );
        let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut files = Vec::new();
        for dir in ["controller/src", "apiserver/src"] {
            let mut todo = vec![crates.join(dir)];
            while let Some(d) = todo.pop() {
                for e in std::fs::read_dir(&d).unwrap() {
                    let p = e.unwrap().path();
                    if p.is_dir() {
                        todo.push(p);
                    } else if p.extension().is_some_and(|x| x == "rs") {
                        files.push(p);
                    }
                }
            }
        }
        assert!(files.len() > 10, "{files:?}");
        for f in files {
            let text = std::fs::read_to_string(&f).unwrap();
            // The code, not its tests (this one names the state).
            let code = text.split("#[cfg(test)]").next().unwrap_or_default();
            let mut uses = code.split("ComputeState").skip(1);
            assert!(
                uses.all(|rest| rest.starts_with("::Off")),
                "{} looks at a compute state other than off",
                f.display()
            );
        }
    }

    #[test]
    fn host_versions_are_release_versions() {
        let host = |os: &str, failed: &str| HostStatus {
            os_version: Some(os.into()),
            last_update: HostUpdate::Failed {
                version: failed.into(),
                reason: "not_marked_good".into(),
            },
            ..Default::default()
        };
        assert_eq!(host_versions(&host("2026.1.0", "2026.2.0")), Ok(()));
        assert_eq!(host_versions(&host("2026.1.9", "2026.1.10")), Ok(()));
        // Version text the API accepts, but not a release version: leading zeros, release 0, a
        // year of three digits, parts out of range.
        for bad in [
            "2026.01.0",
            "2026.0.0",
            "2026.1.00",
            "202.1.0",
            "2026.1000.0",
            "2026.1.10000",
        ] {
            assert!(host_versions(&host(bad, "2027.1.0")).is_err(), "{bad}");
            assert!(host_versions(&host("2026.1.0", bad)).is_err(), "{bad}");
            let h = HostStatus {
                platform_version: Some(bad.into()),
                ..Default::default()
            };
            assert_eq!(
                h.validate(),
                Ok(()),
                "{bad}: only the controller refuses it"
            );
            assert!(host_versions(&h).is_err(), "{bad}");
        }
        // A failed update older than the running version (an operator told the update failed
        // when it is the old one that runs), or of the running one.
        assert!(host_versions(&host("2026.2.0", "2026.1.0")).is_err());
        assert!(host_versions(&host("2026.2.0", "2026.2.0")).is_err());
        // Without a running version, a failed update is shown as it is.
        let h = HostStatus {
            last_update: HostUpdate::Failed {
                version: "2026.2.0".into(),
                reason: "not_marked_good".into(),
            },
            ..Default::default()
        };
        assert_eq!(host_versions(&h), Ok(()));
    }

    #[test]
    fn a_host_fault_is_warned_once_per_cause() {
        let f = HostFaults::default();
        let n1 = Uuid::now_v7();
        let n2 = Uuid::now_v7();
        assert!(f.note(n1, Some("form")));
        assert!(!f.note(n1, Some("form")), "the same cause again");
        assert!(f.note(n2, Some("form")), "per node");
        assert!(f.note(n1, Some("does_not_decode")), "another cause");
        assert!(!f.note(n1, None));
        assert!(f.note(n1, Some("does_not_decode")), "after an accepted one");
    }

    #[test]
    fn a_host_status_that_is_not_accepted_becomes_unknown() {
        let not_accepted = HostStatus::unknown(HOST_NOT_ACCEPTED);
        for (sent, fault) in [
            (
                serde_json::json!({"last_update": {"state": "rebooting", "version": "2026.2.0"}}),
                "does_not_decode",
            ),
            (serde_json::json!([1, 2]), "does_not_decode"),
            (
                serde_json::json!({"os_version": "2026.01.0"}),
                "not_a_release",
            ),
            (serde_json::json!({"os_version": "x\u{1b}"}), "form"),
        ] {
            assert_eq!(
                accept_host(Some(raw(&sent))),
                (Some(not_accepted.clone()), Some(fault)),
                "{sent}"
            );
        }
        assert_eq!(accept_host(None), (None, None));
        assert_eq!(
            accept_host(Some(raw(&serde_json::Value::Null))),
            (None, None)
        );
        let good = serde_json::json!({"os_version": "2026.1.0"});
        assert_eq!(
            accept_host(Some(raw(&good))).0.and_then(|h| h.os_version),
            Some("2026.1.0".into())
        );
        // A key twice inside the host status is refused by the typed decode (a tree would keep
        // the last one).
        let twice = r#"{"os_version": "2026.1.0", "os_version": "2026.1.1"}"#;
        assert_eq!(
            accept_host(Some(text(twice))),
            (
                Some(HostStatus::unknown(HOST_NOT_ACCEPTED)),
                Some("does_not_decode")
            )
        );
    }

    fn text(t: &str) -> Box<serde_json::value::RawValue> {
        serde_json::value::RawValue::from_string(t.into()).unwrap()
    }

    fn raw(v: &serde_json::Value) -> Box<serde_json::value::RawValue> {
        text(&v.to_string())
    }

    /// A host status of `len` bytes of valid JSON (a padded version string), or as near as it gets.
    fn padded(len: usize) -> Box<serde_json::value::RawValue> {
        let fixed = r#"{"os_version":""}"#.len();
        text(&format!(
            r#"{{"os_version":"{}"}}"#,
            "9".repeat(len - fixed)
        ))
    }

    #[test]
    fn an_oversized_host_status_is_not_parsed_and_not_accepted() {
        let not_accepted = (
            Some(HostStatus::unknown(HOST_NOT_ACCEPTED)),
            Some("too_large"),
        );
        assert_eq!(accept_host(Some(padded(MAX_HOST_LEN + 1))), not_accepted);
        // A huge array is not parsed: the length decides.
        let junk = format!("[{}1]", "1,".repeat(MAX_HOST_LEN));
        assert_eq!(accept_host(Some(text(&junk))), not_accepted);
        // Exactly the cap is parsed (here: refused by the check, not by the size).
        assert_eq!(
            accept_host(Some(padded(MAX_HOST_LEN))),
            (Some(HostStatus::unknown(HOST_NOT_ACCEPTED)), Some("form"))
        );
        // A valid one of the largest size is accepted.
        let big = largest_valid_host_status();
        let len = serde_json::to_string(&big).unwrap().len();
        assert!(len < MAX_HOST_LEN / 4, "{len} bytes");
        assert_eq!(
            accept_host(Some(raw(&serde_json::to_value(&big).unwrap()))).1,
            None
        );
    }

    /// The largest host status that passes the check: every version at its longest, a reason at
    /// its longest (32 bytes).
    fn largest_valid_host_status() -> HostStatus {
        use torngat_api::node::{HostSlots, HostUpdate, SlotContents, SlotName};
        let running = "2026.999.9998"; // the longest release version is 13 bytes
        let failed = "2026.999.9999";
        HostStatus {
            os_version: Some(running.into()),
            platform_version: Some(running.into()),
            slots: Some(HostSlots {
                booted: SlotName::A,
                a: SlotContents::Image {
                    version: running.into(),
                },
                b: SlotContents::Image {
                    version: failed.into(),
                },
            }),
            last_update: HostUpdate::Failed {
                version: failed.into(),
                reason: format!("a{}", "b".repeat(31)),
            },
        }
    }

    #[test]
    fn host_faults_are_bounded() {
        let f = HostFaults::with_max(2);
        let nodes: Vec<_> = (0..5).map(|_| Uuid::now_v7()).collect();
        for n in &nodes {
            assert!(f.note(*n, Some("form")));
        }
        assert_eq!(f.last.lock().unwrap().len(), 2);
        // One already held is not a newcomer: nothing is evicted for it.
        let held: Vec<_> = f.last.lock().unwrap().keys().copied().collect();
        assert!(!f.note(held[0], Some("form")));
        assert_eq!(f.last.lock().unwrap().len(), 2);
    }

    /// #181: the limits and fault notes of a node's calls are kept by its id, as the handlers key
    /// them (`me.uid`): a new node of an old name is neither held back by the old node's limits nor
    /// kept quiet by its fault notes.
    #[test]
    fn limits_and_fault_notes_are_per_node_uid() {
        let name = Name::new("n1").unwrap();
        let old = identity::Caller {
            name: name.clone(),
            uid: Uuid::now_v7(),
        };
        let new = identity::Caller {
            name,
            uid: Uuid::now_v7(),
        };
        let now = Instant::now();
        // Renewals.
        let renewals = RenewalLimit::default();
        assert!(renewals.allow(&old.uid, now));
        assert!(!renewals.allow(&old.uid, now), "the old node is held back");
        assert!(renewals.allow(&new.uid, now), "the new node is not");
        // Sync streams: the old node penalized.
        let sync = crate::sync_service::SyncLimit::default();
        sync.penalize(old.uid);
        assert!(sync.admit(old.uid).is_err(), "the old node is held back");
        assert_eq!(sync.admit(new.uid), Ok(()), "the new node is not");
        // Inventories: the old node's, still read, does not keep the new node's out.
        let reading = Arc::default();
        let held = crate::sync_service::Reading::take(&reading, old.uid);
        assert!(held.is_some());
        assert!(
            crate::sync_service::Reading::take(&reading, old.uid).is_none(),
            "one per node"
        );
        assert!(
            crate::sync_service::Reading::take(&reading, new.uid).is_some(),
            "the new node's own"
        );
        // Fault notes: the old node's fault said once, the new node's said too.
        let faults = Faults::<u32>::default();
        assert!(faults.note_at(old.uid, Some(1), now));
        assert!(!faults.note_at(old.uid, Some(1), now), "said once");
        assert!(faults.note_at(new.uid, Some(1), now), "the new node's own");
    }

    /// A node that changes its control protocol numbers at every call is warned about at most
    /// once per spacing; a pair still its own once that time passed is then said, and an
    /// accepted registration forgets it.
    #[test]
    fn protocol_faults_of_one_node_are_spaced() {
        let f = Faults::with_max(2).spaced(PROTOCOL_FAULT_EVERY);
        let n1 = Uuid::now_v7();
        let n2 = Uuid::now_v7();
        let t0 = Instant::now();
        let pair = |own| Speaks { own, oldest: own };
        assert!(f.note_at(n1, Some(pair(3)), t0));
        for own in 4..100 {
            assert!(!f.note_at(n1, Some(pair(own)), t0 + Duration::from_secs(1)));
        }
        assert!(f.note_at(n2, Some(pair(5)), t0), "per node");
        let later = t0 + PROTOCOL_FAULT_EVERY;
        assert!(!f.note_at(n1, Some(pair(3)), later), "the pair said");
        assert!(
            f.note_at(n1, Some(pair(7)), later),
            "another, a minute later"
        );
        assert!(
            !f.note_at(n1, Some(pair(8)), later),
            "and not again at once"
        );
        assert!(!f.note_at(n1, None, later));
        assert!(f.note_at(n1, Some(pair(8)), later), "after an accepted one");
        assert_eq!(f.last.lock().unwrap().len(), 2, "the bound holds");
    }

    /// `src` before its first inline test module (`#[cfg(test)]` on a `mod` with its body, not a `mod x;`); an item of its
    /// own under `#[cfg(test)]` (a constant, a function) is kept, read like the rest.
    fn before_test_module(src: &str) -> &str {
        const MARK: &str = "#[cfg(test)]";
        let mut from = 0;
        while let Some(i) = src[from..].find(MARK) {
            let at = from + i;
            let item = src[at + MARK.len()..].trim_start();
            let line = item.lines().next().unwrap_or_default().trim_end();
            if line.split_whitespace().any(|w| w == "mod") && !line.ends_with(';') {
                return &src[..at];
            }
            from = at + MARK.len();
        }
        src
    }

    /// The scan's cut: a test module ends the code, a single item under `#[cfg(test)]` does not.
    #[test]
    fn only_a_test_module_ends_the_scanned_code() {
        let src = "fn a() {}\n#[cfg(test)]\nconst Q: u8 = 1;\nfn b() { x.key_pem(); }\n\
                   #[cfg(test)]\nmod tests;\nfn c() {}\n#[cfg(test)]\npub(crate) mod tests {\n}\n";
        let code = before_test_module(src);
        assert!(code.contains("fn b() { x.key_pem(); }"));
        assert!(code.contains("fn c() {}"));
        assert!(!code.contains("pub(crate) mod tests"));
        assert_eq!(before_test_module("fn a() {}\n"), "fn a() {}\n");
    }

    /// `src` without its comments (`//` to the end of the line, `/* */`), string and character
    /// literals kept as they are: what the compiler reads.
    fn without_comments(src: &str) -> String {
        let c: Vec<char> = src.chars().collect();
        let mut out = String::with_capacity(src.len());
        let mut i = 0;
        while i < c.len() {
            match c[i] {
                '/' if c.get(i + 1) == Some(&'/') => {
                    while i < c.len() && c[i] != '\n' {
                        i += 1;
                    }
                }
                '/' if c.get(i + 1) == Some(&'*') => {
                    i += 2;
                    while i < c.len() && !(c[i] == '*' && c.get(i + 1) == Some(&'/')) {
                        i += 1;
                    }
                    i += 2;
                }
                '"' => {
                    out.push('"');
                    i += 1;
                    while i < c.len() && c[i] != '"' {
                        if c[i] == '\\' {
                            out.push(c[i]);
                            i += 1;
                        }
                        if let Some(&ch) = c.get(i) {
                            out.push(ch);
                        }
                        i += 1;
                    }
                    out.push('"');
                    i += 1;
                }
                // A character literal (`'x'`, `'\x'`); a lifetime is copied as it is.
                '\'' if c.get(i + 2) == Some(&'\'') || c.get(i + 1) == Some(&'\\') => {
                    // The closing quote: right after one character, or after an escape.
                    let from = if c.get(i + 1) == Some(&'\\') {
                        i + 3
                    } else {
                        i + 2
                    };
                    let end = (from..c.len()).find(|j| c[*j] == '\'').unwrap_or(i);
                    out.extend(&c[i..=end]);
                    i = end + 1;
                }
                ch => {
                    out.push(ch);
                    i += 1;
                }
            }
        }
        out
    }

    /// `CamelCase` as `snake_case`.
    fn snake(name: &str) -> String {
        let mut s = String::new();
        for (i, ch) in name.chars().enumerate() {
            if ch.is_ascii_uppercase() {
                if i > 0 {
                    s.push('_');
                }
                s.push(ch.to_ascii_lowercase());
            } else {
                s.push(ch);
            }
        }
        s
    }

    /// Only the calls that write take a place of the node's writing calls (#158), right after
    /// they authenticate: `Register`, the four reports and `GetVolumeKey`. Never `Heartbeat`, the
    /// streams or the reads, which must not wait behind them.
    #[test]
    fn only_the_writing_calls_take_a_place() {
        let src = without_comments(include_str!("service.rs"));
        let src = &src[src
            .find("impl Control for ControlService {")
            .expect("the service's impl")..];
        let src = &src[..src.find("\n}\n").expect("its end")];
        let writing = [
            "register",
            "report_instance",
            "report_pool",
            "report_volume",
            "report_image",
            "get_volume_key",
        ];
        let handlers: Vec<&str> = src.split("    async fn ").skip(1).collect();
        assert_eq!(handlers.len(), 15);
        for h in handlers {
            let name = h.split('(').next().unwrap_or_default();
            assert_eq!(
                h.contains("let _slot = self.slot(&me).await;"),
                writing.contains(&name),
                "{name}"
            );
        }
    }

    /// #158: the control service of a release build runs the product's budget, which enforces
    /// ([`crate::write_budget::WriteBudget::default`]: the setting's defaults, `enforce`, pinned by
    /// `the_constants_are_the_settings_defaults`) and follows the setting through the node index.
    /// Only a test build may fix other parameters (`with_enforced_write_budget`), and no build
    /// makes a count-only budget of its own: `count` comes only from the stored setting. A scan of
    /// the source, as no test runs a release build; `the_setting_changes_the_budget_once_the_index_applies_it`
    /// (`tests/write_budget.rs`) runs the same path in a test build.
    #[test]
    fn the_product_enforces() {
        let src = without_comments(before_test_module(include_str!("service.rs")));
        let new = &src[src
            .find("pub fn new(ctl: impl Into<Serving>) -> Self {")
            .expect("ControlService::new")..];
        let new = &new[..new.find("\n    }\n").expect("its end")];
        let release = "#[cfg(not(any(test, feature = \"test-util\")))]\nfn fixed_budget(_: &Serving) \
                       -> Option<crate::write_budget::WriteBudget> {\n    None\n}";
        assert!(src.contains(release), "a release build fixes nothing");
        assert_eq!(
            src.matches("fn fixed_budget(").count(),
            2,
            "one for tests, one release"
        );
        // The only other branch: the test's note of its index.
        assert_eq!(new.matches("#[cfg(").count(), 1);
        assert!(new.contains(
            "#[cfg(any(test, feature = \"test-util\"))]\n        ctl.note_index(&index);"
        ));
        let at = |s: &str| new.find(s).expect(s);
        assert!(at("let fixed = fixed_budget(&ctl);") < at("let follows = fixed.is_none();"));
        let built = at("let budget = Arc::new(fixed.unwrap_or_default());");
        let follows = at("crate::write_budget::follow_setting(&budget, index.node_writes());");
        assert!(at("let follows = fixed.is_none();") < built && built < follows);
        // Nothing else builds a budget for the service, and nothing builds one count-only: the
        // only `CountOnly` value made is the setting's `count`.
        let budget = without_comments(before_test_module(include_str!("write_budget.rs")));
        assert!(!src.contains("CountOnly") && !src.contains("count_only("));
        assert!(!budget.contains("count_only("));
        assert_eq!(budget.matches("Mode::CountOnly,").count(), 1);
        assert!(budget.contains("BudgetMode::Count => Mode::CountOnly,"));
        assert_eq!(
            src.matches("WriteBudget::with(").count(),
            1,
            "the test's only"
        );
        assert!(budget.contains(
            "impl Default for WriteBudget {\n    fn default() -> Self {\n        \
             Self::with(MODE, BURST, EVERY, MAX_NODES, LOG_EVERY)"
        ));
    }

    /// Every store write that a control handler can reach passes the node's write budget (#158):
    /// each function of the files a handler runs in that makes one (`put`, `delete`, `modify`,
    /// `create_or_get`, a transaction of any of the store's forms) is either on `SPENDING` and
    /// names `spend` in its body, or on `OTHER` with its reason. A write in a function on neither
    /// list fails this test until it is classified. `sync_service`, `links` and `member_certs`
    /// (the `Sync`, `Requests`, `Console` tasks and the member certificates) make none: the scan
    /// finds none there, and a new one fails it too.
    ///
    /// Not covered: that a function on `SPENDING` spends at every one of its writes (its own tests
    /// do), and writes through a helper outside these files.
    #[test]
    fn every_store_write_of_a_control_call_passes_the_budget() {
        // (file, function): spends from the node's budget.
        const SPENDING: [(&str, &str); 7] = [
            ("service.rs", "register"),
            ("service.rs", "report_instance"),
            ("service.rs", "get_volume_key"),
            ("storage.rs", "report_pool"),
            ("storage.rs", "report_volume"),
            ("storage.rs", "remove_volume"),
            ("images.rs", "report_image"),
        ];
        // (file, function, why it does not spend).
        const OTHER: [(&str, &str, &str); 18] = [
            (
                "service.rs",
                "create_first_node",
                "`torngatd init`, no node's call",
            ),
            (
                "storage.rs",
                "modify",
                "the helper: its callers spend in their closures",
            ),
            ("storage.rs", "place_volume", "the leader's scheduling"),
            ("storage.rs", "finish_placing", "the leader's scheduling"),
            ("storage.rs", "pool_step", "the leader's pool pass"),
            ("storage.rs", "grow", "the leader's growth of a volume"),
            ("storage.rs", "sweep", "the leader's sweep of reservations"),
            ("images.rs", "step", "the leader's image pass"),
            ("images.rs", "modify_image", "the leader's image pass"),
            (
                "volume_keys.rs",
                "load_platform_key",
                "startup of the controller",
            ),
            (
                "volume_keys.rs",
                "write_if",
                "the helper: it counts its writes, for `get_volume_key` to charge (Q367 a)",
            ),
            (
                "volume_keys.rs",
                "platform_scope_key",
                "`Volume.Key`: it answers its writes, `get_volume_key` charges them after (Q367 a)",
            ),
            (
                "volume_keys.rs",
                "check_and_get",
                "`Volume.Key`: it answers its writes, `get_volume_key` charges them after (Q367 a)",
            ),
            (
                "volume_keys.rs",
                "project_key",
                "`Volume.Key`: it answers its writes, `get_volume_key` charges them after (Q367 a)",
            ),
            // `destroy` is `Volume.DestroyKey` since #144 S2-2 (`crates/seam`, outside these
            // files): `remove_volume` spends exempt before it asks.
            ("volume_keys.rs", "destroy_if_gone", "the leader's pass"),
            ("identity.rs", "enroll", "the join, not a control call"),
            ("identity.rs", "expire_renewal_token", "the leader's pass"),
            (
                "identity.rs",
                "reissue_if",
                "`RenewCertificate`: one a minute per node (`RenewalLimit`)",
            ),
        ];
        let files = [
            ("service.rs", include_str!("service.rs")),
            ("storage.rs", include_str!("storage.rs")),
            ("images.rs", include_str!("images.rs")),
            ("volume_keys.rs", include_str!("volume_keys.rs")),
            ("identity.rs", include_str!("identity.rs")),
            ("member_certs.rs", include_str!("member_certs.rs")),
            ("links.rs", include_str!("links.rs")),
            ("sync_service.rs", include_str!("sync_service.rs")),
        ];
        let writes = [
            ".put(",
            ".delete(",
            "modify(",
            "create_or_get(",
            "write_if(",
            ".txn(",
            ".transaction(",
            TRANSACT,
            ".destroy_volume_key(",
            ".volume_key(",
        ];
        let mut found: Vec<(&str, String, bool)> = Vec::new();
        for (file, src) in files {
            let code = without_comments(before_test_module(src));
            let mut starts: Vec<(usize, String)> = Vec::new();
            let lines: Vec<&str> = code.lines().collect();
            for (i, l) in lines.iter().enumerate() {
                let t = l.trim_start();
                let t = t
                    .strip_prefix("pub(crate) ")
                    .or(t.strip_prefix("pub "))
                    .unwrap_or(t);
                let t = t.strip_prefix("async ").unwrap_or(t);
                if let Some(f) = t.strip_prefix("fn ") {
                    starts.push((i, f.split(['(', '<']).next().unwrap_or_default().to_owned()));
                }
            }
            for (k, (from, name)) in starts.iter().enumerate() {
                let to = starts.get(k + 1).map_or(lines.len(), |s| s.0);
                let body = lines[*from..to].join("\n");
                let calls = body
                    .lines()
                    .skip(1)
                    .any(|l| writes.iter().any(|w| l.contains(w)));
                if calls {
                    found.push((file, name.clone(), body.contains("spend")));
                }
            }
        }
        for (file, name, spends) in &found {
            let spending = SPENDING.contains(&(*file, name.as_str()));
            let other = OTHER.iter().any(|(f, n, _)| f == file && n == name);
            assert!(
                spending || other,
                "{file}: `{name}` writes to the store and is on neither list"
            );
            assert!(
                !spending || *spends,
                "{file}: `{name}` does not name `spend`"
            );
        }
        for (file, name) in SPENDING {
            assert!(
                found.iter().any(|(f, n, _)| *f == file && n == name),
                "{file}: `{name}` is listed but writes nothing"
            );
        }
        for (file, name, why) in OTHER {
            assert!(
                found.iter().any(|(f, n, _)| *f == file && n == name),
                "{file}: `{name}` is listed ({why}) but writes nothing"
            );
        }
        // The matcher itself: the scan sees a write, a transaction of the store or its serving
        // handle included.
        assert!(writes.iter().any(|w| "store.put(k, v)".contains(w)));
        assert!(
            writes
                .iter()
                .any(|w| format!("store{TRANSACT}t)").contains(w))
        );
    }

    /// The store's and the serving handle's transaction call, written with an escape: as a word
    /// it would put this file on the store's pin of that method's callers
    /// (`transact_is_called_only_where_allowed`, `crates/store/tests/store.rs`).
    const TRANSACT: &str = ".trans\u{61}ct(";

    /// `ca }`, written with an escape: a brace alone in a string would unbalance the naive brace
    /// count of other source scans (`tests/controller_key_report.rs`).
    const CA_CLOSE: &str = "ca \u{7d}";

    /// Whether `code` names the cluster CA, and how: the type (`torngat_pki::Ca`, or `Ca` as a
    /// whole word, as a brace import names it), a field or binding reached as `.ca` or taken in a
    /// struct pattern (`ca,`, `ca }`), the module that hands the CA's key on
    /// (`controller_keys::`), or a call of one of the CA's signing methods (`sign_..`). Each
    /// starts a word; `Ca` and `.ca` also end one.
    fn names_the_ca(code: &str) -> Vec<&'static str> {
        let ident = |c: char| c.is_alphanumeric() || c == '_';
        let found = |what: &str, starts_word: bool, ends_word: bool| {
            code.match_indices(what).any(|(i, _)| {
                let before = code[..i].chars().next_back();
                let after = code[i + what.len()..].chars().next();
                !(starts_word && before.is_some_and(ident))
                    && !(ends_word && after.is_some_and(ident))
            })
        };
        let forms: [(&'static str, bool, bool); 7] = [
            ("torngat_pki::Ca", true, true),
            ("Ca", true, true),
            (".ca", false, true),
            ("controller_keys::", true, false),
            ("ca,", true, false),
            (CA_CLOSE, true, false),
            ("sign_", true, false),
        ];
        forms
            .into_iter()
            .filter(|(what, s, e)| found(what, *s, *e))
            .map(|(what, _, _)| what)
            .collect()
    }

    /// #144 S2-3a-1: the serving side's control code (the control service, its `Sync` streams and
    /// the node index) names no CA. It reaches the certificates through the controller program's
    /// operations (`Node.RenewCertificate`, `Member.FirstCertificates`) on its handle, which signs
    /// on the other side. A source check, on the code without its comments and tests: a CA
    /// reached under another name would pass it.
    #[test]
    fn the_serving_control_code_names_no_ca() {
        let files = [
            ("service.rs", include_str!("service.rs")),
            ("sync_service.rs", include_str!("sync_service.rs")),
            ("node_index.rs", include_str!("node_index.rs")),
            ("node_index/sync.rs", include_str!("node_index/sync.rs")),
            // #144 S2-3a-2: the join endpoint's serving half, and the pass of a join's
            // connection to the leader, which it uses.
            ("join_service.rs", include_str!("join_service.rs")),
            ("join_pass.rs", include_str!("join_pass.rs")),
        ];
        let named: Vec<(&str, Vec<&str>)> = files
            .iter()
            .map(|(f, src)| (*f, names_the_ca(&without_comments(before_test_module(src)))))
            .filter(|(_, n)| !n.is_empty())
            .collect();
        assert!(
            named.is_empty(),
            "serving control code names the CA: {named:?}"
        );
        // The matcher itself: each form is seen, and only where it starts (or is) a word.
        assert_eq!(
            names_the_ca(
                "let a: &torngat_pki::Ca = x; let C { ca, s } = c; let D { s, ca } = c; \
                 crate::controller_keys::send(); self.ctl.ca.as_ref(); k.sign_peer(p)"
            ),
            [
                "torngat_pki::Ca",
                "Ca",
                ".ca",
                "controller_keys::",
                "ca,",
                CA_CLOSE,
                "sign_"
            ]
        );
        assert_eq!(names_the_ca("use torngat_pki::{Ca, Issued};"), ["Ca"]);
        assert!(
            names_the_ca(
                "self.cancelled; resign_status(e); torngat_pki::CaError; x.cab; Cargo; \
                 my_controller_keys::x; { orca, data } { ecca }"
            )
            .is_empty()
        );
    }

    /// The words of `words` that `code` names as whole words (no letter, digit or `_` right
    /// before or after; `crate::service` and `volume_keys` are found after `::` too).
    fn names_words<'w>(code: &str, words: &[&'w str]) -> Vec<&'w str> {
        let ident = |c: char| c.is_alphanumeric() || c == '_';
        words
            .iter()
            .copied()
            .filter(|w| {
                code.match_indices(w).any(|(i, _)| {
                    !code[..i].chars().next_back().is_some_and(ident)
                        && !code[i + w.len()..].chars().next().is_some_and(ident)
                })
            })
            .collect()
    }

    /// #144 S2-3b: the serving side's control code (the files of
    /// `the_serving_control_code_names_no_ca`) reaches the release of volume keys and the platform
    /// key only through the operation `Volume.Key` on its handle: it names no `volume_keys`, no
    /// `torngat_keys`, no `PlatformKey`, no `platform_key`. A source check, on the code without its
    /// comments and tests: the key reached under another name would pass it.
    #[test]
    fn the_serving_control_code_reaches_the_platform_key_only_through_its_handle() {
        const WORDS: [&str; 4] = ["volume_keys", "torngat_keys", "PlatformKey", "platform_key"];
        let files = [
            ("service.rs", include_str!("service.rs")),
            ("sync_service.rs", include_str!("sync_service.rs")),
            ("node_index.rs", include_str!("node_index.rs")),
            ("node_index/sync.rs", include_str!("node_index/sync.rs")),
            ("join_service.rs", include_str!("join_service.rs")),
            ("join_pass.rs", include_str!("join_pass.rs")),
        ];
        let named: Vec<(&str, Vec<&str>)> = files
            .iter()
            .map(|(f, src)| {
                let code = without_comments(before_test_module(src));
                (*f, names_words(&code, &WORDS))
            })
            .filter(|(_, n)| !n.is_empty())
            .collect();
        assert!(
            named.is_empty(),
            "serving control code names the platform key or its release: {named:?}"
        );
        // The matcher itself: each word is seen, and only as a whole word.
        assert_eq!(
            names_words(
                "use crate::{keys, volume_keys}; let k: torngat_keys::Secret; \
                 Arc<PlatformKey>; self.ctl.platform_key.id()",
                &WORDS
            ),
            WORDS
        );
        assert!(
            names_words(
                "destroy_volume_keys_once(); load_platform_key(); PlatformKeyRecord; \
                 my_torngat_keys",
                &WORDS
            )
            .is_empty()
        );
    }

    /// #144 S2-6a (spec-144-s2-6 7, fails first: the control service was built from the
    /// `Controller`, with its store, CA and platform key in it): the control service is given
    /// the serving value only. It is built from a handle of the second form alone (over a
    /// socket: no store in this process's value, no operation of its own) and serves: a call is
    /// refused for its missing certificate, as on any controller. The value's file names no
    /// store, no key, no CA and no boot attestation (a source check, on the code without its comments
    /// and tests). Not shown: in one process its handle is the first form, which holds the
    /// store, and its `Leader` may read the store's view (docs/SECURITY-NOTES.md).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_control_service_holds_no_store_and_no_key() {
        let (_dir, store) = crate::node_index::tests::store().await;
        let over = torngat_seam::testing::over_socket(
            Seam::serving(store.clone(), None),
            Arc::new(torngat_seam::testing::LeaderReads(store.clone())),
            Arc::new(|_| None),
            torngat_store::ClusterUid::from_bytes([7; 16]),
            "the CA's certificate".into(),
        )
        .await;
        assert!(over.seam.client().is_some(), "a handle of the second form");
        let service = ControlService::new(Serving::new(over.seam.clone()));
        let refused = Control::heartbeat(&service, Request::new(HeartbeatRequest::default()))
            .await
            .err()
            .unwrap();
        assert_eq!(refused.code(), tonic::Code::Unauthenticated);
        const WORDS: [&str; 10] = [
            "Store",
            "Controller",
            "torngat_keys",
            "PlatformKey",
            "platform_key",
            "torngat_pki",
            "Ca",
            "ca",
            "boot_relay",
            "boot_nonces",
        ];
        let code = without_comments(include_str!("serving.rs"));
        assert_eq!(
            names_words(&code, &WORDS),
            Vec::<&str>::new(),
            "the serving value names them"
        );
        drop(service);
        drop(over);
        store.shutdown().await.unwrap();
    }

    /// #144 S2-3b: the operation `Volume.Key` (`volume_keys.rs`, the controller program's side)
    /// holds no transport and no budget: no `tonic`, no `Status`, nothing of `crate::service`, no
    /// `write_budget`, no `Spend`, no `Controller`. It answers an `OpError` and the writes it
    /// proposed; the control service charges them and makes the node's answer. A source check, on
    /// the code without its comments and tests.
    #[test]
    fn the_volume_key_s_operation_holds_no_transport_and_no_budget() {
        const WORDS: [&str; 6] = [
            "tonic",
            "Status",
            "crate::service",
            "write_budget",
            "Spend",
            "Controller",
        ];
        let code = without_comments(before_test_module(include_str!("volume_keys.rs")));
        assert_eq!(
            names_words(&code, &WORDS),
            Vec::<&str>::new(),
            "the volume key's operation names them"
        );
        // The matcher itself.
        assert_eq!(
            names_words(
                "use tonic::Status; use crate::service::{internal}; \
                 crate::write_budget::Spend<'_>; ctl: &Controller",
                &WORDS
            ),
            WORDS
        );
        assert!(names_words("volume.status.phase; NodeStatus; ControllerKeys", &WORDS).is_empty());
    }

    /// #144 S2-3a-2: the join endpoint's serving half (`join_service.rs`) holds nothing the join's
    /// operations check with: no TPM vendor root, no join token's record, no identity, no
    /// enrollment, and of the attestation only the size of a boot log (which bounds its
    /// messages). It moves the request to the operation on its handle and the answer back. A
    /// source check, on the code without its comments and tests.
    #[test]
    fn the_join_service_holds_nothing_the_join_checks_with() {
        let code = without_comments(before_test_module(include_str!("join_service.rs")));
        for word in [
            "tpm_roots",
            "JoinTokenRecord",
            "NodeIdentity",
            "identity::",
            "enroll_",
            "Store",
            "boot::at_join",
            "boot::policy",
        ] {
            assert!(!code.contains(word), "the join service names {word}");
        }
        let attest: Vec<&str> = code
            .match_indices("torngat_attest::")
            .map(|(i, w)| {
                let rest = &code[i + w.len()..];
                &rest[..rest
                    .find(|c: char| !(c.is_alphanumeric() || c == '_' || c == ':'))
                    .unwrap_or(rest.len())]
            })
            .collect();
        assert!(
            attest.iter().all(|a| *a == "boot::MAX_LOG_BYTES"),
            "the join service names the attestation: {attest:?}"
        );
    }

    /// #144 S2-3a-2: the join's operations (`join.rs`, the controller program's side) hold no
    /// transport: no request of the endpoint, no peer address read from a connection, no server,
    /// no limit of the endpoint, no version check. The serving half makes those before it asks.
    /// A source check, on the code without its comments and tests.
    #[test]
    fn the_join_s_operations_hold_no_transport() {
        let code = without_comments(before_test_module(include_str!("join.rs")));
        for word in [
            "tonic::Request",
            "Request<",
            "remote_addr",
            "join_server",
            "SourceLimit",
            "api_version",
            "serve_join",
        ] {
            assert!(!code.contains(word), "the join's operations name {word}");
        }
    }

    /// Every control RPC authenticates its caller first, with
    /// `identity::authenticate(&self.ctl.seam, &req).await?`, but `Heartbeat`, the one named
    /// exception, which makes the same checks through `heartbeat_check(..).await?` (the node
    /// index's copy, or the store's `identity::check_enrolled`), and `Sync` (7d, the second), which
    /// goes through `stream_caller(..).await?`: `identity::authenticate` on the leader, else the
    /// heartbeat's checks against the index, a refusal when it cannot tell (both functions'
    /// bodies pinned in order below). A source check, on the code
    /// without its comments: the handlers must be exactly the RPCs of the `Control` service in
    /// `control.proto` (a new RPC fails it until it is classified here), each a recognised
    /// `async fn` item of the service's impl whose first statements are these. One such impl
    /// only, and no raw string in it (comments are found outside string literals only).
    ///
    /// Not covered: what a handler does with `me` afterwards (that it acts for that node only),
    /// which each handler's own tests check.
    #[test]
    fn every_control_rpc_authenticates_its_caller() {
        let proto = without_comments(include_str!("../../proto/proto/control.proto"));
        let service = &proto[proto
            .find("service Control {")
            .expect("the Control service")..];
        let service = &service[..service.find('}').expect("its end")];
        let rpcs: BTreeSet<String> = service
            .split("rpc ")
            .skip(1)
            .map(|r| snake(r.split('(').next().unwrap_or_default().trim()))
            .collect();
        assert_eq!(rpcs.len(), 15, "the Control service's RPCs: {rpcs:?}");

        let src = without_comments(include_str!("service.rs"));
        let start = src
            .find("impl Control for ControlService {")
            .expect("the service's impl");
        // In the service's code, not in this test's own strings.
        let code = &src[..src.find("#[cfg(test)]\nmod tests").expect("the tests")];
        assert_eq!(
            code.matches("impl Control for").count(),
            1,
            "one impl of the Control service"
        );
        let body = &src[start..];
        let body = &body[..body.find("\n}\n").expect("its end")];
        // A raw string (`r"`, `r#"`) could hide what looks like a comment from the check above.
        let b: Vec<char> = body.chars().collect();
        let raw = (1..b.len()).any(|i| {
            b[i - 1] == 'r'
                && (b[i] == '"' || b[i] == '#')
                && !(i >= 2 && (b[i - 2].is_alphanumeric() || b[i - 2] == '_'))
        });
        assert!(!raw, "a raw string in the Control service's impl");
        // Items at the impl's indentation: an `async fn` handler, a `type`, or the closing lines
        // of a handler's signature and body. Anything else is not recognised.
        let mut handlers: Vec<(String, Vec<&str>)> = Vec::new();
        for line in body.lines().skip(1) {
            let item = line.strip_prefix("    ").filter(|l| !l.starts_with(' '));
            match item {
                Some(l) if l.starts_with("async fn ") => {
                    let name = l["async fn ".len()..].split('(').next().unwrap_or_default();
                    handlers.push((name.to_owned(), vec![line]));
                }
                Some(l) if l.starts_with("type ") => {
                    handlers.push((String::new(), vec![]));
                }
                Some(l) if l.starts_with('}') || l.starts_with(')') => {
                    if let Some((_, lines)) = handlers.last_mut() {
                        lines.push(line);
                    }
                }
                Some(l) if !l.trim().is_empty() => {
                    panic!("an item of the impl is not recognised: {l:?}")
                }
                _ => {
                    if let Some((_, lines)) = handlers.last_mut() {
                        lines.push(line);
                    }
                }
            }
        }
        handlers.retain(|(name, _)| !name.is_empty());
        let names: BTreeSet<String> = handlers.iter().map(|(n, _)| n.clone()).collect();
        assert_eq!(names, rpcs, "the handlers are exactly the RPCs");
        assert_eq!(names.len(), handlers.len(), "each RPC handled once");
        for (name, lines) in &handlers {
            // The statements after the signature (the first line that opens a block).
            let open = lines
                .iter()
                .position(|l| l.trim_end().ends_with('{'))
                .unwrap_or_else(|| panic!("{name}: no body"));
            let first: Vec<&str> = lines[open + 1..]
                .iter()
                .map(|l| l.trim())
                // A `use` declaration runs nothing.
                .filter(|l| !l.is_empty() && !l.starts_with("use "))
                .take(2)
                .collect();
            let want: &[&str] = match name.as_str() {
                "heartbeat" => &[
                    "let (me, der) = identity::presented(&req)?;",
                    "let (served, uid) = heartbeat_check(&self.index, &self.ctl.seam, &me, &der).await?;",
                ],
                "sync" => &["let me = stream_caller(&self.index, &self.ctl.seam, &req).await?;"],
                _ => &["let me = identity::authenticate(&self.ctl.seam, &req).await?;"],
            };
            assert_eq!(
                &first[..want.len()],
                want,
                "{name} does not authenticate its caller first"
            );
        }
        // The exceptions' checks, in order: the index's answer, or the store's on the leader,
        // propagated; a refusal, and no store read, on a member that does not lead.
        let body = |f: &str| {
            let at = src.find(f).unwrap_or_else(|| panic!("{f}"));
            let b = &src[at..];
            b[..b.find("\n}\n").expect("its end")].to_owned()
        };
        let in_order = |f: &str, order: &[&str]| {
            let check = body(f);
            let mut at = 0;
            for step in order {
                at += check[at..]
                    .find(step)
                    .unwrap_or_else(|| panic!("{f} lacks {step:?} in its place"));
            }
        };
        in_order(
            "pub(crate) async fn heartbeat_check(",
            &[
                "if let Some(checked) = index.heartbeat_served(me, der).await {",
                "return checked;",
                "if !index.believes_leader()",
                "return Err(not_served(index));",
                "identity::check_enrolled(seam, me, der).await?;",
                "Ok((As::Leader, uid))",
            ],
        );
        in_order(
            "pub(crate) async fn stream_caller<T>(",
            &[
                "if index.believes_leader()",
                "return identity::authenticate(seam, req).await;",
                "let (me, der) = identity::presented(req)?;",
                "match index.heartbeat(&me, &der).await",
                "Some(checked) => checked.map(|uid| identity::Caller { name: me, uid }),",
                "None => Err(not_served(index)),",
            ],
        );
        // Off the leader (after the leader's return), nothing of the store but the read index
        // behind the index's batch: no key read, list or enrollment check.
        let caller = body("pub(crate) async fn stream_caller<T>(");
        let off = &caller[caller
            .find("return identity::authenticate(seam, req).await;")
            .expect("the leader's path")..];
        let off = &off[off.find('\n').expect("its line")..];
        for read in [
            "check_enrolled",
            "store.get",
            "store.list",
            "store.read",
            "seam.get",
            "seam.list",
            "seam.read",
            "read_prefixes",
            "authenticate",
        ] {
            assert!(!off.contains(read), "no {read} off the leader");
        }
        // Liveness: the heartbeat's path is decided once, by its check, and only the leader's
        // counts (a replica that takes itself for the leader between the check and the touch
        // counts nothing heard as a follower).
        let heartbeat = &code[code.find("async fn heartbeat(").expect("the handler")..];
        // It ends where the next item of the impl, the stream type of `Sync`, begins.
        let heartbeat = &heartbeat[..heartbeat.find("type SyncStream").expect("its end")];
        let guard = heartbeat
            .find("if served == As::Leader")
            .unwrap_or_else(|| panic!("{heartbeat}"));
        assert_eq!(heartbeat.matches("live.touch(").count(), 1, "{heartbeat}");
        let touch = heartbeat
            .find("self.ctl.live.touch(&me);")
            .expect("the touch");
        assert!(
            guard < touch && !heartbeat[guard..touch].contains(';'),
            "the touch is the guard's: {heartbeat}"
        );
        assert!(!heartbeat.contains("believes_leader"), "{heartbeat}");
    }

    /// The cluster keys reach a controller member on its own peer connection, never through the
    /// agent (#144, S1-4; SECURITY-NOTES, **controller keys**): no message of the control
    /// protocol has a field for them, no call of the `Control` service carries them, in this
    /// crate's code only `controller_keys::send` reads the CA's key or encodes the platform key,
    /// and in the node's other crates (`torngatd`, the peer transport, the agent) only the backup
    /// does (`torngatd`'s `backup.rs`, into the backup). A source check, on the code without its
    /// comments and tests: a key reached another way (a renamed method, a field named otherwise)
    /// would pass it.
    #[test]
    fn no_control_rpc_carries_the_cluster_keys() {
        let proto = without_comments(include_str!("../../proto/proto/control.proto"));
        for name in [
            "ca_key",
            "platform_key",
            "ControllerSecrets",
            "ControllerKeys",
        ] {
            assert!(!proto.contains(name), "control.proto names {name}");
        }
        let peer = without_comments(include_str!("../../proto/proto/peer.proto"));
        assert!(peer.contains("rpc TakeControllerKeys(ControllerKeysRequest)"));
        // Where the keys are read or encoded, by file: (`.key_pem()`, `platform_key.encode()`).
        let allowed = std::collections::BTreeMap::from([
            ("controller/src/controller_keys.rs", (1, 1)),
            ("torngatd/src/backup.rs", (2, 1)),
        ]);
        let crates = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/.."));
        let mut found = std::collections::BTreeMap::new();
        let mut scanned = 0;
        // `local`: the agent's socket (#144 step 1, S1-6), which carries no key either. `seam`
        // and `apiserver`: the serving program's handle and the API (#144 S2-3a-1), which reach
        // the controller program's operations and never read a key.
        for krate in [
            "controller",
            "torngatd",
            "peer",
            "agent",
            "local",
            "seam",
            "apiserver",
        ] {
            let mut dirs = vec![crates.join(krate).join("src")];
            while let Some(dir) = dirs.pop() {
                for e in std::fs::read_dir(&dir).unwrap() {
                    let p = e.unwrap().path();
                    // Test modules of their own (`src/tests/`, `tests.rs`) are tests.
                    if p.ends_with("tests") || p.ends_with("tests.rs") {
                        continue;
                    }
                    if p.is_dir() {
                        dirs.push(p);
                        continue;
                    }
                    if p.extension().is_none_or(|x| x != "rs") {
                        continue;
                    }
                    scanned += 1;
                    let src = without_comments(&std::fs::read_to_string(&p).unwrap());
                    let code = before_test_module(&src);
                    let reads = code.matches(".key_pem()").count();
                    let encodes = code.matches("platform_key.encode()").count();
                    if (reads, encodes) != (0, 0) {
                        let rel = p.strip_prefix(crates).unwrap().to_string_lossy();
                        found.insert(rel.into_owned(), (reads, encodes));
                    }
                }
            }
        }
        let found: std::collections::BTreeMap<&str, _> =
            found.iter().map(|(f, n)| (f.as_str(), *n)).collect();
        assert_eq!(found, allowed);
        assert!(scanned > 50, "{scanned} files scanned");
    }

    /// An attempt given back is free again; only the attempt that was taken is given back.
    #[test]
    fn an_attempt_without_an_answer_is_given_back() {
        let limit = RenewalLimit::default();
        let n1 = Name::new("n1").unwrap();
        let t0 = Instant::now();
        assert!(limit.allow(&n1, t0));
        // Another attempt's time gives nothing back.
        limit.give_back(&n1, t0 + Duration::from_secs(1));
        assert!(!limit.allow(&n1, t0 + Duration::from_secs(2)));
        limit.give_back(&n1, t0);
        let t1 = t0 + Duration::from_secs(3);
        assert!(limit.allow(&n1, t1));
        assert!(!limit.allow(&n1, t1));
    }

    #[test]
    fn one_certificate_request_a_minute_per_node() {
        let limit = RenewalLimit::default();
        let n1 = Name::new("n1").unwrap();
        let n2 = Name::new("n2").unwrap();
        let t0 = Instant::now();
        assert!(limit.allow(&n1, t0));
        assert!(!limit.allow(&n1, t0 + RENEWAL_INTERVAL - Duration::from_secs(1)));
        assert!(limit.allow(&n2, t0), "per node");
        // Once the minute has passed, the next one goes through.
        assert!(limit.allow(&n1, t0 + RENEWAL_INTERVAL));
        assert!(!limit.allow(&n1, t0 + RENEWAL_INTERVAL));
    }
}
