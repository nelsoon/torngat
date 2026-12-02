//! The control service agents talk to.

use std::collections::{BTreeSet, HashMap};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use time::OffsetDateTime;
use tokio_stream::Stream;
use tonic::{Request, Response, Status};
use torngat_api::compute::{Instance, InstancePhase, Runtime};
use torngat_api::image::ImageFormat;
use torngat_api::meta::Cell;
use torngat_api::node::{Node, NodePhase, NodeSpec, NodeStatus, Role};
use torngat_api::{Name, Object, ObjectMeta, Scope};
use torngat_hostupdate::status::StatusFault;
use torngat_proto::API_VERSION;
use torngat_proto::v1::control_server::Control;
use torngat_proto::v1::*;
use torngat_store::{Precondition, StoreError};
use uuid::Uuid;

use crate::scheduler::list_all;
use torngat_api::storage::StorageCapabilities;

use crate::{Controller, identity, images, interfaces, keys, storage, volume_keys};

/// How often an agent's assignment set is recomputed.
const ASSIGNMENT_POLL: Duration = Duration::from_millis(500);
/// Retries for compare-and-swap loops.
const CAS_RETRIES: usize = 8;
/// Longest status message accepted from an agent.
const MAX_MESSAGE: usize = 1024;

/// A node asks for a new certificate at most this often.
pub const RENEWAL_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct ControlService {
    ctl: Controller,
    /// The newest assignment stream of each node.
    streams: Arc<Mutex<HashMap<Name, u64>>>,
    /// When each node last asked for a certificate.
    renewals: Arc<RenewalLimit>,
    /// Why each node's host status was last not accepted, to warn once per cause.
    host_faults: Arc<HostFaults>,
}

/// Nodes whose last host-status fault [`HostFaults`] remembers at most.
const MAX_HOST_FAULTS: usize = 4096;

/// The last reason each node's host status was not accepted: a warning is logged when it
/// changes, not at every `Register`. Bounded: past [`MAX_HOST_FAULTS`] nodes an arbitrary one is
/// forgotten (it may be warned about again), so deleted nodes cannot pile up.
#[derive(Debug)]
pub(crate) struct HostFaults {
    max: usize,
    last: Mutex<HashMap<Name, &'static str>>,
}

impl Default for HostFaults {
    fn default() -> Self {
        Self::with_max(MAX_HOST_FAULTS)
    }
}

impl HostFaults {
    pub(crate) fn with_max(max: usize) -> Self {
        Self {
            max: max.max(1),
            last: Mutex::default(),
        }
    }

    /// Records `fault` (`None`: accepted) for `node`; true when it is a new one to warn about.
    pub(crate) fn note(&self, node: &Name, fault: Option<&'static str>) -> bool {
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        match fault {
            None => {
                last.remove(node);
                false
            }
            Some(f) => {
                if last.len() >= self.max && !last.contains_key(node) {
                    let evict = last.keys().next().cloned();
                    if let Some(k) = evict {
                        last.remove(&k);
                    }
                }
                last.insert(node.clone(), f) != Some(f)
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
    inventory: torngat_api::node::Inventory,
    #[serde(default)]
    certificate: Option<torngat_api::node::NodeCertificate>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    held_certificate_expire_time: Option<time::OffsetDateTime>,
    // decides-nothing: begin
    #[serde(default)]
    host: Option<Box<serde_json::value::RawValue>>,
    // decides-nothing: end
}

impl Report {
    /// The status without the host status, and the host status as sent. Every field is named: a
    /// field added to [`NodeStatus`] does not compile here until it is decoded.
    fn split(self) -> (NodeStatus, Option<Box<serde_json::value::RawValue>>) {
        let status = NodeStatus {
            phase: self.phase,
            agent_version: self.agent_version,
            inventory: self.inventory,
            certificate: self.certificate,
            held_certificate_expire_time: self.held_certificate_expire_time,
            // decides-nothing: begin
            host: None,
        };
        (status, self.host)
        // decides-nothing: end
    }
}

/// At most one certificate request per node per [`RENEWAL_INTERVAL`], refused or not: a refused
/// one costs the node its minute too.
#[derive(Debug, Default)]
pub(crate) struct RenewalLimit(Mutex<HashMap<Name, Instant>>);

impl RenewalLimit {
    /// Takes `node`'s attempt at `now`, unless it had one less than [`RENEWAL_INTERVAL`] before.
    pub(crate) fn allow(&self, node: &Name, now: Instant) -> bool {
        let mut last = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        last.retain(|_, t| now.saturating_duration_since(*t) < RENEWAL_INTERVAL);
        if last.contains_key(node) {
            return false;
        }
        last.insert(node.clone(), now);
        true
    }
}

impl ControlService {
    pub fn new(ctl: Controller) -> Self {
        Self {
            ctl,
            streams: Arc::default(),
            renewals: Arc::default(),
            host_faults: Arc::default(),
        }
    }
}

fn resign_status(e: identity::ResignError) -> Status {
    use identity::ResignError as E;
    match e {
        E::NotEnrolled => Status::permission_denied("node is not enrolled with this key"),
        E::OtherKey => {
            Status::permission_denied("the CSR is not for the key this node is enrolled with")
        }
        E::Changed => Status::aborted("the node's identity changed, retry"),
        E::Pki(e @ (torngat_pki::PkiError::BadCsr | torngat_pki::PkiError::UnsupportedKey)) => {
            Status::invalid_argument(e.to_string())
        }
        E::Store(e) => store_err(e),
        e => internal(e),
    }
}

pub(crate) fn internal(e: impl std::fmt::Display) -> Status {
    tracing::error!(error = %e, "control service internal error");
    Status::internal("internal error")
}

pub(crate) fn store_err(e: StoreError) -> Status {
    match e {
        StoreError::NotLeader { .. } | StoreError::Closed => Status::unavailable("retry"),
        e => internal(e),
    }
}

fn check_version(v: &str) -> Result<(), Status> {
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

/// Ends once the node is no longer enrolled (checked every [`ENROLLMENT_CHECK`]), with why.
async fn revoked(store: &torngat_store::Store, me: &Name, cert: &[u8]) -> Status {
    loop {
        tokio::time::sleep(ENROLLMENT_CHECK).await;
        if let Err(e) = identity::check_enrolled(store, me, cert).await {
            return e;
        }
    }
}

type UploadStream = Pin<Box<dyn Stream<Item = Result<UploadChunk, Status>> + Send>>;
type AssignmentStream = Pin<Box<dyn Stream<Item = Result<AssignmentSet, Status>> + Send>>;
type ConsoleStream = Pin<Box<dyn Stream<Item = Result<ConsoleDown, Status>> + Send>>;
type RequestStream = Pin<Box<dyn Stream<Item = Result<NodeRequest, Status>> + Send>>;

/// How often an open `Requests` stream re-checks that its node is still enrolled.
const ENROLLMENT_CHECK: Duration = Duration::from_secs(5);

#[tonic::async_trait]
impl Control for ControlService {
    async fn register(
        &self,
        req: Request<RegisterRequest>,
    ) -> Result<Response<RegisterResponse>, Status> {
        let me = identity::authenticate(&self.ctl.store, &req).await?;
        let req = req.into_inner();
        check_version(&req.api_version)?;
        let (mut reported, sent_host) = serde_json::from_slice::<Report>(&req.node_status_json)
            .map_err(|_| Status::invalid_argument("malformed node status"))?
            .split();
        reported
            .validate()
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        // decides-nothing: begin (checked and stored as it is, never read for a decision)
        let (host, fault) = accept_host(sent_host);
        reported.host = host;
        if self.host_faults.note(&me, fault) {
            tracing::warn!(node = %me, cause = fault.unwrap_or_default(),
                "host status not accepted: stored as unknown (not_accepted)");
        }
        // decides-nothing: end
        // Server-set: shown from the node's identity, never taken from the agent.
        reported.certificate = None;
        // Untrusted: a node cannot hold a certificate expiring after the newest one issued.
        if let Some(held) = reported.held_certificate_expire_time {
            let newest = identity::identity_record(&self.ctl.store, &me)
                .await
                .ok()
                .and_then(|v| serde_json::from_slice::<torngat_pki::NodeIdentity>(&v.value).ok())
                .map(|i| i.not_after);
            if newest.is_none_or(|n| held > n) {
                reported.held_certificate_expire_time = None;
            }
        }
        let key = keys::node(&me).map_err(internal)?;

        for _ in 0..CAS_RETRIES {
            let cur = self.ctl.store.get(&key).await.map_err(store_err)?;
            let (node, pre) = match cur {
                None => {
                    // Lifecycle phase is server-set, never taken from the agent.
                    reported.phase = NodePhase::Active;
                    let now = OffsetDateTime::now_utc();
                    let node: Node = Object {
                        metadata: ObjectMeta {
                            name: me.clone(),
                            scope: Scope::Platform,
                            uid: Uuid::now_v7(),
                            cell: Some(Cell::default_cell()),
                            labels: Default::default(),
                            generation: 1,
                            etag: None,
                            create_time: Some(now),
                            update_time: Some(now),
                            delete_time: None,
                        },
                        spec: NodeSpec {
                            roles: BTreeSet::from([Role::Compute]),
                            ..Default::default()
                        },
                        status: reported.clone(),
                    };
                    (node, Precondition::Absent)
                }
                Some(v) => {
                    let mut node: Node = serde_json::from_slice(&v.value).map_err(internal)?;
                    let phase = match node.status.phase {
                        NodePhase::Provisioning | NodePhase::Joining => NodePhase::Active,
                        p => p,
                    };
                    node.status = NodeStatus {
                        phase,
                        ..reported.clone()
                    };
                    node.metadata.update_time = Some(OffsetDateTime::now_utc());
                    (node, Precondition::Revision(v.revision))
                }
            };
            let created = matches!(pre, Precondition::Absent);
            match self
                .ctl
                .store
                .put(
                    key.clone(),
                    serde_json::to_vec(&node).map_err(internal)?,
                    pre,
                )
                .await
            {
                Ok(_) => {
                    // Removed while this call was on its way: the record is not made again.
                    let ikey = keys::node_identity(&me).map_err(internal)?;
                    if created
                        && self
                            .ctl
                            .store
                            .get(&ikey)
                            .await
                            .map_err(store_err)?
                            .is_none()
                    {
                        let _ = self.ctl.store.delete(key, Precondition::None).await;
                        return Err(Status::permission_denied("node is not enrolled"));
                    }
                    self.ctl.live.touch(&me);
                    return Ok(Response::new(RegisterResponse {}));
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
        let me = identity::authenticate(&self.ctl.store, &req).await?;
        // Only registered nodes count as live.
        let key = keys::node(&me).map_err(internal)?;
        if self.ctl.store.get(&key).await.map_err(store_err)?.is_none() {
            return Err(Status::failed_precondition("register first"));
        }
        self.ctl.live.touch(&me);
        Ok(Response::new(HeartbeatResponse {}))
    }

    type AssignmentsStream = AssignmentStream;

    async fn assignments(
        &self,
        req: Request<AssignmentsRequest>,
    ) -> Result<Response<Self::AssignmentsStream>, Status> {
        let me = identity::authenticate(&self.ctl.store, &req).await?;
        // One stream per node: each reads every instance, pool and volume twice a second.
        let generation = {
            let mut s = self.streams.lock().unwrap_or_else(PoisonError::into_inner);
            let g = s.entry(me.clone()).or_default();
            *g += 1;
            *g
        };
        let streams = self.streams.clone();
        // Kept to re-check enrollment while the stream is open: revoking a node ends it.
        let cert = client_cert(&req)?;
        let store = self.ctl.store.clone();
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tokio::spawn(async move {
            let mut last = None;
            loop {
                let current = streams
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&me)
                    == Some(&generation);
                if !current {
                    let _ = tx
                        .send(Err(Status::aborted("replaced by a newer stream")))
                        .await;
                    return;
                }
                if let Err(e) = identity::check_enrolled(&store, &me, &cert).await {
                    let _ = tx.send(Err(e)).await;
                    return;
                }
                let set = match assigned_to(&store, &me).await {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = tx.send(Err(e)).await;
                        return;
                    }
                };
                // Instances keep flowing when storage objects cannot be read: then the node is
                // told to ignore the storage lists, never given a partial one.
                let storage = match storage::assigned_storage(&store, &me).await {
                    Ok(st) => match images::assigned_images(&store, &me).await {
                        Ok((images, settings)) => Some((st, images, settings)),
                        Err(e) => {
                            tracing::error!(node = %me, error = %e, "image assignments unavailable");
                            None
                        }
                    },
                    Err(e) => {
                        tracing::error!(node = %me, error = %e, "storage assignments unavailable");
                        None
                    }
                };
                let networks = interfaces::assigned_networks(&store, &me)
                    .await
                    .map_err(|e| tracing::error!(node = %me, error = %e, "network assignments unavailable"))
                    .ok();
                let set = (set, storage, networks);
                if last.as_ref() != Some(&set) {
                    let msg = AssignmentSet {
                        api_version: API_VERSION.into(),
                        instances_json: set.0.clone(),
                        pools_json: set
                            .1
                            .as_ref()
                            .map(|s| s.0.pools.clone())
                            .unwrap_or_default(),
                        volumes_json: set
                            .1
                            .as_ref()
                            .map(|s| s.0.volumes.clone())
                            .unwrap_or_default(),
                        images_json: set.1.as_ref().map(|s| s.1.clone()).unwrap_or_default(),
                        image_settings_json: set
                            .1
                            .as_ref()
                            .map(|s| s.2.clone())
                            .unwrap_or_default(),
                        volume_types_json: set
                            .1
                            .as_ref()
                            .map(|s| s.0.volume_types.clone())
                            .unwrap_or_default(),
                        storage_unavailable: set.1.is_none(),
                        networks_json: set.2.clone().unwrap_or_default(),
                        networks_unavailable: set.2.is_none(),
                    };
                    if tx.send(Ok(msg)).await.is_err() {
                        return; // agent went away
                    }
                    last = Some(set);
                }
                tokio::select! {
                    _ = tokio::time::sleep(ASSIGNMENT_POLL) => {}
                    _ = tx.closed() => return, // agent disconnected
                }
            }
        });
        Ok(Response::new(Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(rx),
        )))
    }

    async fn report_instance(
        &self,
        req: Request<InstanceReport>,
    ) -> Result<Response<ReportResponse>, Status> {
        let me = identity::authenticate(&self.ctl.store, &req).await?;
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
            let (mut inst, revision) = assigned_instance(&self.ctl.store, &key, &me, uid).await?;
            inst.status.phase = phase;
            inst.status.runtime = runtime;
            inst.status.observed_generation = r.observed_generation.min(inst.metadata.generation);
            inst.status.message = msg.clone();
            inst.metadata.etag = None;
            match self
                .ctl
                .store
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
        let me = identity::authenticate(&self.ctl.store, &req).await?;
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
        storage::report_pool(&self.ctl.store, &me, &name, state).await?;
        Ok(Response::new(ReportResponse {}))
    }

    async fn report_volume(
        &self,
        req: Request<VolumeReport>,
    ) -> Result<Response<ReportResponse>, Status> {
        let me = identity::authenticate(&self.ctl.store, &req).await?;
        let r = req.into_inner();
        let (scope, name, uid) = scoped_object(r.org, r.project, r.name, &r.uid)?;
        let state = storage::VolumeState {
            uid,
            created: r.created,
            size_bytes: r.size_bytes,
            deleted: r.deleted,
            formatted: r.formatted,
            open: r.open,
            filled: r.filled,
            message: message(r.message)?,
        };
        storage::report_volume(&self.ctl.store, &me, &scope, &name, state).await?;
        Ok(Response::new(ReportResponse {}))
    }

    async fn report_image(
        &self,
        req: Request<ImageReport>,
    ) -> Result<Response<ReportResponse>, Status> {
        let me = identity::authenticate(&self.ctl.store, &req).await?;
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
        images::report_image(&self.ctl.store, &me, &scope, &name, state).await?;
        Ok(Response::new(ReportResponse {}))
    }

    type ReadUploadStream = UploadStream;

    async fn read_upload(
        &self,
        req: Request<ReadUploadRequest>,
    ) -> Result<Response<Self::ReadUploadStream>, Status> {
        let me = identity::authenticate(&self.ctl.store, &req).await?;
        let r = req.into_inner();
        let (scope, name, uid) = scoped_object(r.org, r.project, r.name, &r.uid)?;
        let uploads = self
            .ctl
            .uploads
            .clone()
            .ok_or_else(|| Status::unavailable("this controller keeps no uploads"))?;
        let key = keys::image(&scope, &name).map_err(internal)?;
        let image: Option<torngat_api::image::Image> =
            match self.ctl.store.get(&key).await.map_err(store_err)? {
                Some(v) => Some(serde_json::from_slice(&v.value).map_err(internal)?),
                None => None,
            };
        if !image.is_some_and(|i| images::may_read_upload(&i, &me, uid)) {
            return Err(Status::permission_denied(
                "the image is not imported by this node",
            ));
        }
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
        let me = identity::authenticate(&self.ctl.store, &req).await?;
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
        waiting
            .send(ConsoleSession { input, output })
            .map_err(|_| Status::aborted("the console session was given up"))?;
        let store = self.ctl.store.clone();
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        // Each direction on its own: a slow end never stops the other one, nor the checks.
        tokio::spawn(async move {
            let output = async {
                // Waits while the client is slow: then the node closes the session.
                while let Ok(Some(m)) = up.message().await {
                    if m.data.len() > CONSOLE_CHUNK || output_tx.send(m.data).await.is_err() {
                        return;
                    }
                }
            };
            let typed = async {
                while let Some(data) = input_rx.recv().await {
                    if !send_bounded(&tx, Ok(ConsoleDown { data })).await {
                        return;
                    }
                }
            };
            tokio::select! {
                () = output => {}
                () = typed => {}
                e = revoked(&store, &me, &cert) => { send_bounded(&tx, Err(e)).await; }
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
        let me = identity::authenticate(&self.ctl.store, &req).await?;
        // Kept to re-check enrollment while the stream is open: revoking a node ends it.
        let cert = client_cert(&req)?;
        let mut answers = req.into_inner();
        let (opened, mut requests) = self.ctl.links.open(&me);
        let store = self.ctl.store.clone();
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
                e = revoked(&store, &me, &cert) => { send_bounded(&tx, Err(e)).await; }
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
        let me = identity::authenticate(&self.ctl.store, &req).await?;
        let r = req.into_inner();
        let (scope, name, uid) = project_object(r.org, r.project, r.name, &r.uid)?;
        let g = guest_config(&self.ctl.store, &me, &scope, &name, uid).await;
        match &g {
            Ok(_) => tracing::info!(node = %me, instance = %uid, "guest configuration given"),
            Err(e) => {
                tracing::warn!(node = %me, instance = %uid, error = %e.message(), "guest configuration refused")
            }
        }
        Ok(Response::new(g?))
    }

    async fn renew_certificate(
        &self,
        req: Request<RenewCertificateRequest>,
    ) -> Result<Response<JoinResponse>, Status> {
        let me = identity::authenticate(&self.ctl.store, &req).await?;
        let r = req.into_inner();
        check_version(&r.api_version)?;
        let ca =
            self.ctl.ca.as_ref().ok_or_else(|| {
                Status::unimplemented("this controller does not renew certificates")
            })?;
        if !self.renewals.allow(&me, Instant::now()) {
            return Err(Status::resource_exhausted(
                "a certificate was asked for less than a minute ago",
            ));
        }
        // Not while it is being removed (decommissioned first, then its identity goes).
        let key = keys::node(&me).map_err(internal)?;
        if let Some(v) = self.ctl.store.get(&key).await.map_err(store_err)? {
            let node: Node = serde_json::from_slice(&v.value).map_err(internal)?;
            if node.status.phase == NodePhase::Decommissioned {
                return Err(Status::permission_denied("node is decommissioned"));
            }
        }
        let store = &self.ctl.store;
        let current = identity::identity_record(store, &me)
            .await
            .map_err(resign_status)?;
        let now = OffsetDateTime::now_utc();
        let issued = identity::reissue(store, ca, &me, &r.csr_der, current, now)
            .await
            .map_err(resign_status)?;
        tracing::info!(node = %me, not_after = %issued.not_after, "node certificate renewed");
        Ok(Response::new(JoinResponse {
            cert_chain_pem: issued.chain_pem,
        }))
    }

    async fn get_volume_key(
        &self,
        req: Request<VolumeKeyRequest>,
    ) -> Result<Response<VolumeKeyResponse>, Status> {
        let me = identity::authenticate(&self.ctl.store, &req).await?;
        let r = req.into_inner();
        let (scope, name, uid) = scoped_object(r.org, r.project, r.name, &r.uid)?;
        let key = volume_keys::volume_key(&self.ctl, &me, &scope, &name, uid).await?;
        Ok(Response::new(VolumeKeyResponse {
            key: key.expose().to_vec(),
        }))
    }
}

/// The instance at `key`, and its revision, if it is this incarnation (`uid`) and assigned to
/// `me`: a node may only see and report on what is assigned to it. Same answer for "missing" and
/// "not yours": no existence oracle for other nodes.
async fn assigned_instance(
    store: &torngat_store::Store,
    key: &torngat_store::Key,
    me: &Name,
    uid: Uuid,
) -> Result<(Instance, u64), Status> {
    let denied = || Status::permission_denied("instance is not assigned to this node");
    let Some(v) = store.get(key).await.map_err(store_err)? else {
        return Err(denied());
    };
    let inst: Instance = serde_json::from_slice(&v.value).map_err(internal)?;
    if inst.metadata.uid != uid || inst.status.node.as_ref() != Some(me) {
        return Err(denied());
    }
    Ok((inst, v.revision))
}

/// What the guest of an instance assigned to `me` gets at its first boot.
async fn guest_config(
    store: &torngat_store::Store,
    me: &Name,
    scope: &Scope,
    name: &Name,
    uid: Uuid,
) -> Result<GuestConfig, Status> {
    let key = keys::instance(scope, name).map_err(internal)?;
    let (inst, _) = assigned_instance(store, &key, me, uid).await?;
    Ok(GuestConfig {
        ssh_keys: inst.spec.ssh_keys,
        user_data: inst.spec.user_data,
        generation: inst.metadata.generation,
    })
}

/// Serialized instances currently assigned to `node`, in key order. An instance that does not
/// decode fails it unless it is plainly on another node: a node is never sent a set without one
/// of its instances (it would remove its state).
async fn assigned_to(store: &torngat_store::Store, node: &Name) -> Result<Vec<Vec<u8>>, Status> {
    let rows = list_all(store, &keys::all_instances().map_err(internal)?)
        .await
        .map_err(store_err)?;
    let mut out = Vec::new();
    for (k, v) in rows {
        let on = match serde_json::from_slice::<Instance>(&v.value) {
            Ok(i) => i.status.node.as_ref() == Some(node),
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
                tracing::error!(key = ?k, error = %e, "an instance does not decode: this node's assignments are held");
                return Err(Status::internal("an instance does not decode"));
            }
        };
        if on {
            out.push(for_node(&v.value));
        }
    }
    Ok(out)
}

/// An instance as its node gets it, without what only its guest needs (SSH keys, user data: up
/// to about 320 KiB per instance, which would push a node's whole assignment past gRPC's message
/// limit). The node is to fetch those per instance, for its metadata service (M1.5b).
fn for_node(stored: &[u8]) -> Vec<u8> {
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
    #![allow(clippy::unwrap_used)]
    use super::*;
    use torngat_api::node::{HostStatus, HostUpdate};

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
        let n1 = Name::new("n1").unwrap();
        let n2 = Name::new("n2").unwrap();
        assert!(f.note(&n1, Some("form")));
        assert!(!f.note(&n1, Some("form")), "the same cause again");
        assert!(f.note(&n2, Some("form")), "per node");
        assert!(f.note(&n1, Some("does_not_decode")), "another cause");
        assert!(!f.note(&n1, None));
        assert!(
            f.note(&n1, Some("does_not_decode")),
            "after an accepted one"
        );
    }

    #[test]
    fn a_host_status_that_is_not_accepted_becomes_unknown() {
        let not_accepted = HostStatus::unknown(HOST_NOT_ACCEPTED);
        for (sent, fault) in [
            (
                serde_json::json!({"last_update": {"state": "staged", "version": "2026.2.0"}}),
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
        let names: Vec<_> = (0..5)
            .map(|i| Name::new(format!("n{i}")).unwrap())
            .collect();
        for n in &names {
            assert!(f.note(n, Some("form")));
        }
        assert_eq!(f.last.lock().unwrap().len(), 2);
        // One already held is not a newcomer: nothing is evicted for it.
        let held: Vec<_> = f.last.lock().unwrap().keys().cloned().collect();
        assert!(!f.note(&held[0], Some("form")));
        assert_eq!(f.last.lock().unwrap().len(), 2);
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
