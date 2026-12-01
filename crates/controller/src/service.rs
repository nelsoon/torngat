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
use torngat_proto::API_VERSION;
use torngat_proto::v1::control_server::Control;
use torngat_proto::v1::*;
use torngat_store::{Precondition, StoreError};
use uuid::Uuid;

use torngat_api::storage::StorageCapabilities;

use crate::node_index::{NodeIndex, NodeSet, View};
use crate::{Controller, identity, images, keys, storage, volume_keys};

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
    /// What reaches each node, from which its streams' sets are built.
    index: NodeIndex,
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
    /// The service of `ctl`. Starts its node index on the current runtime.
    pub fn new(ctl: Controller) -> Self {
        let index = NodeIndex::start(ctl.store.clone());
        Self {
            ctl,
            streams: Arc::default(),
            renewals: Arc::default(),
            index,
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
        let mut reported: NodeStatus = serde_json::from_slice(&req.node_status_json)
            .map_err(|_| Status::invalid_argument("malformed node status"))?;
        reported
            .validate()
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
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
                    let status = NodeStatus {
                        phase,
                        ..reported.clone()
                    };
                    // Nothing new: nothing is written (nor its update time moved).
                    if status == node.status {
                        self.ctl.live.touch(&me);
                        return Ok(Response::new(RegisterResponse {}));
                    }
                    node.status = status;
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
        // The enrollment check of `identity::authenticate`, against the node index's copy of the
        // identities (as of every write made before this call), and only registered nodes count
        // as live: no store read. The store is read when the index cannot tell.
        let (me, der) = identity::presented(&req)?;
        match self.index.heartbeat(&me, &der).await {
            Some(checked) => checked?,
            None => {
                identity::check_enrolled(&self.ctl.store, &me, &der).await?;
                let key = keys::node(&me).map_err(internal)?;
                if self.ctl.store.get(&key).await.map_err(store_err)?.is_none() {
                    return Err(Status::failed_precondition("register first"));
                }
            }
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
        // One stream per node.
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
        let index = self.index.clone();
        let mut wake = index.watch(&me);
        // The older stream sees it is replaced.
        index.wake(&me);
        // Woken once the certificate has expired (it is also checked every ENROLLMENT_CHECK).
        let expiry = torngat_pki::Validity::of(&cert)
            .ok()
            .and_then(|v| Duration::try_from(v.not_after - OffsetDateTime::now_utc()).ok())
            .map(|d| tokio::time::Instant::now() + d + Duration::from_secs(1));
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tokio::spawn(async move {
            let unavailable = || Status::unavailable("assignments are unavailable, retry");
            // The first set holds every write made before the stream was asked for.
            if !index.sync().await {
                let _ = tx.send(Err(unavailable())).await;
                return;
            }
            let mut last: Option<NodeSet> = None;
            let mut recheck = tokio::time::interval_at(
                tokio::time::Instant::now() + ENROLLMENT_CHECK,
                ENROLLMENT_CHECK,
            );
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
                wake.seen();
                match index.view(&me, &cert) {
                    // Being built: nothing is sent until it is ready, never a partial set.
                    View::Wait => {}
                    View::Unavailable => {
                        let _ = tx.send(Err(unavailable())).await;
                        return;
                    }
                    View::Refused(e) => {
                        let _ = tx.send(Err(e)).await;
                        return;
                    }
                    View::Ready(set) => {
                        if set.instances.is_err() {
                            let _ = tx
                                .send(Err(Status::internal("an instance does not decode")))
                                .await;
                            return;
                        }
                        if last.as_ref() != Some(&set) {
                            if tx.send(Ok(assignment_set(&set))).await.is_err() {
                                return; // agent went away
                            }
                            last = Some(set);
                        }
                    }
                }
                tokio::select! {
                    woken = wake.changed() => if !woken {
                        let _ = tx.send(Err(unavailable())).await;
                        return;
                    },
                    _ = recheck.tick() => {
                        if let Err(e) = identity::check_enrolled(&store, &me, &cert).await {
                            let _ = tx.send(Err(e)).await;
                            return;
                        }
                    }
                    // Checked by `view` once woken.
                    () = async {
                        match expiry {
                            Some(t) => tokio::time::sleep_until(t).await,
                            None => std::future::pending().await,
                        }
                    } => {}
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
            let (stored, revision) = assigned_instance(&self.ctl.store, &key, &me, uid).await?;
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

/// What a node is sent of `set` (whose instances are not held).
fn assignment_set(set: &NodeSet) -> AssignmentSet {
    let storage = set.storage.as_ref();
    AssignmentSet {
        api_version: API_VERSION.into(),
        instances_json: set.instances.clone().unwrap_or_default(),
        pools_json: storage.map(|s| s.0.pools.clone()).unwrap_or_default(),
        volumes_json: storage.map(|s| s.0.volumes.clone()).unwrap_or_default(),
        images_json: storage.map(|s| s.1.clone()).unwrap_or_default(),
        image_settings_json: storage.map(|s| s.2.clone()).unwrap_or_default(),
        volume_types_json: storage
            .map(|s| s.0.volume_types.clone())
            .unwrap_or_default(),
        storage_unavailable: storage.is_none(),
        networks_json: set.networks.clone().unwrap_or_default(),
        networks_unavailable: set.networks.is_none(),
    }
}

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
    let rows = crate::scheduler::list_all(store, &prefix).await?;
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
                return Ok(Err(crate::node_index::Held));
            }
        };
        if on {
            out.push(for_node(&v.value));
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
    #![allow(clippy::unwrap_used)]
    use super::*;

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
