//! Request handlers.

use std::collections::BTreeMap;
use std::sync::PoisonError;

use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use torngat_api::compute::{Instance, InstancePhase, InstanceSpec, InstanceStatus};
use torngat_api::meta::Cell;
use torngat_api::node::{Node, NodePhase, NodeSpec, NodeStatus, Role};
use torngat_api::operation::Operation;
use torngat_api::{Etag, Name, Object, ObjectMeta, Scope};
use torngat_store::{Key, Precondition, Prefix, StoreError, Versioned};
use uuid::Uuid;

use crate::crud::{CAS_RETRIES, Kind, Update};
use crate::revision::{check_etag, etag};
use crate::{ApiError, AppState};

const DEFAULT_PAGE: usize = 100;
const MAX_PAGE: usize = 1000;

pub(crate) fn name(kind: &str, s: &str) -> Result<Name, ApiError> {
    Name::new(s).map_err(|e| ApiError::InvalidArgument(format!("invalid {kind} name: {e}")))
}

pub(crate) fn body<T>(b: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    b.map(|Json(t)| t)
        .map_err(|e| ApiError::InvalidArgument(format!("invalid request body: {}", e.body_text())))
}

pub(crate) fn query<T>(q: Result<Query<T>, QueryRejection>) -> Result<T, ApiError> {
    q.map(|Query(t)| t)
        .map_err(|e| ApiError::InvalidArgument(format!("invalid query: {}", e.body_text())))
}

pub(crate) fn store_key(keyspace: &str, segs: &[&str]) -> Result<Key, ApiError> {
    Key::new(keyspace, segs.iter().copied()).map_err(|e| ApiError::Internal(e.to_string()))
}

fn instance_key(scope: &Scope, n: &Name) -> Result<Key, ApiError> {
    let mut segs = scope.segments();
    segs.extend(["instances", n.as_str()]);
    store_key("compute", &segs)
}

pub(crate) fn instances_prefix(scope: &Scope) -> Result<Prefix, ApiError> {
    let mut segs = scope.segments();
    segs.push("instances");
    Prefix::new("compute", segs).map_err(|e| ApiError::Internal(e.to_string()))
}

/// An object read from the store, its etag the token of its revision ([`crate::revision`]).
pub(crate) fn decode<S, St>(st: &AppState, v: Versioned) -> Result<Object<S, St>, ApiError>
where
    S: serde::de::DeserializeOwned,
    St: serde::de::DeserializeOwned + Default,
{
    let mut o: Object<S, St> = serde_json::from_slice(&v.value)?;
    o.metadata.etag = Some(etag(st.cluster, v.revision));
    Ok(o)
}

pub(crate) fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

// ---------- instances ----------

/// Client-writable part of an instance: everything else is server-set and ignored if sent.
#[derive(Debug, Deserialize)]
pub struct InstanceInput {
    #[serde(default)]
    labels: BTreeMap<String, String>,
    spec: InstanceSpec,
}

#[derive(Debug, Deserialize)]
pub struct CreateQuery {
    instance_id: String,
    request_id: Option<Uuid>,
}

#[derive(Debug, Deserialize, Serialize)]
struct RequestRecord {
    target: String,
    operation: Uuid,
}

pub(crate) fn project_scope(org: &str, project: &str) -> Result<Scope, ApiError> {
    Ok(Scope::Project {
        org: name("organization", org)?,
        project: name("project", project)?,
    })
}

pub(crate) fn resource_path(scope: &Scope, kind: &str, n: &Name) -> String {
    format!("{}/{kind}/{n}", scope.segments().join("/"))
}

pub async fn create_instance(
    State(st): State<AppState>,
    Path((org, project)): Path<(String, String)>,
    q: Result<Query<CreateQuery>, QueryRejection>,
    b: Result<Json<InstanceInput>, JsonRejection>,
) -> Result<Json<Operation>, ApiError> {
    let scope = project_scope(&org, &project)?;
    let q = query(q)?;
    let input = body(b)?;
    let n = name("instance", &q.instance_id)?;
    input.spec.validate()?;
    input.spec.boot_volume(&n)?;
    if let Some(b) = &input.spec.boot_disk {
        crate::storage::require_type(&st, &b.volume_type).await?;
    }
    let target = resource_path(&scope, "instances", &n);

    let op = Operation {
        id: Uuid::now_v7(),
        target: target.clone(),
        done: false,
        error: None,
        message: None,
    };

    // Idempotency (AIP-155): claim the request_id *before* creating anything, so concurrent or
    // crashed-and-retried duplicates always converge on the same operation.
    let mut claimed: Option<Key> = None;
    if let Some(rid) = q.request_id {
        // Namespaced by scope, so tenants cannot observe each other's request ids.
        let rid = rid.hyphenated().to_string();
        let mut segs = vec!["requests"];
        segs.extend(scope.segments());
        segs.push(&rid);
        let k = store_key("ops", &segs)?;
        let rec = RequestRecord {
            target: target.clone(),
            operation: op.id,
        };
        match st
            .store
            .put(k.clone(), serde_json::to_vec(&rec)?, Precondition::Absent)
            .await
        {
            Ok(_) => claimed = Some(k),
            Err(StoreError::PreconditionFailed { .. }) => {
                return replay(&st, &k, &target).await.map(Json);
            }
            Err(e) => return Err(e.into()),
        }
    }

    let metadata = ObjectMeta {
        name: n.clone(),
        scope: scope.clone(),
        uid: Uuid::now_v7(),
        cell: Some(Cell::default_cell()),
        labels: input.labels,
        generation: 1,
        etag: None,
        create_time: Some(now()),
        update_time: Some(now()),
        delete_time: None,
    };
    let created = async {
        metadata
            .validate()
            .map_err(|e| ApiError::InvalidArgument(e.to_string()))?;
        let obj: Instance = Object {
            metadata,
            spec: input.spec,
            status: InstanceStatus {
                pending_operation: Some(op.id),
                ..InstanceStatus::default()
            },
        };
        st.store
            .put(
                instance_key(&scope, &n)?,
                serde_json::to_vec(&obj)?,
                Precondition::Absent,
            )
            .await
            .map_err(|e| match e {
                StoreError::PreconditionFailed { .. } => ApiError::AlreadyExists(target.clone()),
                e => e.into(),
            })
    }
    .await;
    if let Err(e) = created {
        // Only a definite rejection releases the claim; on an unknown outcome (store error) the
        // claim stays so a retry replays instead of creating twice.
        if let (Some(k), ApiError::AlreadyExists(_) | ApiError::InvalidArgument(_)) = (&claimed, &e)
            && let Err(release) = st.store.delete(k.clone(), Precondition::None).await
        {
            tracing::warn!(error = %release, "could not release request_id claim");
        }
        return Err(e);
    }
    put_op_if_absent(&st, &op).await?;
    Ok(Json(op))
}

/// Writes `op` unless it already exists.
async fn put_op_if_absent(st: &AppState, op: &Operation) -> Result<(), ApiError> {
    let k = store_key("ops", &["operations", &op.id.hyphenated().to_string()])?;
    match st
        .store
        .put(k, serde_json::to_vec(op)?, Precondition::Absent)
        .await
    {
        Ok(_) | Err(StoreError::PreconditionFailed { .. }) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Answers a create whose request_id was already claimed.
async fn replay(st: &AppState, k: &Key, target: &str) -> Result<Operation, ApiError> {
    let v = st.store.get(k).await?.ok_or(ApiError::Unavailable)?; // released concurrently: let the client retry
    let rec: RequestRecord = serde_json::from_slice(&v.value)?;
    if rec.target != target {
        return Err(ApiError::InvalidArgument(
            "request_id was already used for a different request".into(),
        ));
    }
    match get_op(st, rec.operation).await {
        Ok(op) => Ok(op),
        Err(ApiError::NotFound(_)) => {
            // The first attempt claimed the id but has not (or never will) finish. If the
            // resource exists, complete the bookkeeping; otherwise the first attempt is still in
            // flight or failed with an unknown outcome: ask the client to retry.
            let exists = target_exists(st, target).await?;
            if !exists {
                return Err(ApiError::Unavailable);
            }
            let op = Operation {
                id: rec.operation,
                target: target.to_owned(),
                done: false,
                error: None,
                message: None,
            };
            put_op_if_absent(st, &op).await?;
            get_op(st, rec.operation).await
        }
        Err(e) => Err(e),
    }
}

async fn target_exists(st: &AppState, target: &str) -> Result<bool, ApiError> {
    // `target` was built by `resource_path` from validated names.
    let segs: Vec<&str> = target.split('/').collect();
    let k = store_key("compute", &segs)?;
    Ok(st.store.get(&k).await?.is_some())
}

pub async fn get_instance(
    State(st): State<AppState>,
    Path((org, project, instance)): Path<(String, String, String)>,
) -> Result<Json<Instance>, ApiError> {
    load_instance(&st, &org, &project, &instance)
        .await
        .map(|i| Json(shown(i)))
}

/// An instance as the API shows it: `deleting` while its delete waits for its node.
fn shown(mut i: Instance) -> Instance {
    if i.metadata.delete_time.is_some() {
        i.status.phase = InstancePhase::Deleting;
    }
    i
}

pub(crate) async fn load_instance(
    st: &AppState,
    org: &str,
    project: &str,
    instance: &str,
) -> Result<Instance, ApiError> {
    let scope = project_scope(org, project)?;
    let n = name("instance", instance)?;
    let v = st
        .store
        .get(&instance_key(&scope, &n)?)
        .await?
        .ok_or_else(|| ApiError::NotFound(resource_path(&scope, "instances", &n)))?;
    decode(st, v)
}

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    pub(crate) page_size: Option<usize>,
    pub(crate) page_token: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ListResponse<T> {
    pub(crate) items: Vec<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) next_page_token: Option<String>,
}

pub async fn list_instances(
    State(st): State<AppState>,
    Path((org, project)): Path<(String, String)>,
    q: Result<Query<ListQuery>, QueryRejection>,
) -> Result<Json<ListResponse<Instance>>, ApiError> {
    let scope = project_scope(&org, &project)?;
    let q = query(q)?;
    let Json(mut page) = list(&st, q, &instances_prefix(&scope)?, |n| {
        instance_key(&scope, n)
    })
    .await?;
    page.items = page.items.into_iter().map(shown).collect();
    Ok(Json(page))
}

/// One page of the objects directly below `prefix`. `key` is the key of a name under it.
pub(crate) async fn list<S, So>(
    st: &AppState,
    q: ListQuery,
    prefix: &Prefix,
    key: impl Fn(&Name) -> Result<Key, ApiError>,
) -> Result<Json<ListResponse<Object<S, So>>>, ApiError>
where
    S: serde::de::DeserializeOwned,
    So: serde::de::DeserializeOwned + Default,
{
    let size = q.page_size.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE);
    // The page token is the last returned name; it is validated like any name.
    let after = q
        .page_token
        .as_deref()
        .map(|t| name("page_token", t).and_then(|n| key(&n)))
        .transpose()?;
    let rows = st.store.list(prefix, after.as_ref(), size).await?;
    let next_page_token = (rows.len() == size)
        .then(|| {
            rows.last()
                .map(|(k, _)| k.as_str().rsplit('/').next().unwrap_or_default().to_owned())
        })
        .flatten();
    let items = rows
        .into_iter()
        .map(|(_, v)| decode(st, v))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(ListResponse {
        items,
        next_page_token,
    }))
}

/// Client-writable fields for update. `etag`, if given, must match (AIP-154).
#[derive(Debug, Deserialize)]
pub struct InstanceUpdate {
    etag: Option<Etag>,
    labels: Option<BTreeMap<String, String>>,
    spec: Option<InstanceSpec>,
}

pub async fn update_instance(
    State(st): State<AppState>,
    Path((org, project, instance)): Path<(String, String, String)>,
    b: Result<Json<InstanceUpdate>, JsonRejection>,
) -> Result<Json<Instance>, ApiError> {
    let scope = project_scope(&org, &project)?;
    let n = name("instance", &instance)?;
    let upd = body(b)?;
    let key = instance_key(&scope, &n)?;
    // Without an etag the update is read-modify-write: a status the controller writes in between
    // is read again and the update made on it, as `crud::Kind::update` does. A change of spec or
    // labels in between (another client's) is refused. With an etag, one attempt.
    let mut first: Option<(InstanceSpec, BTreeMap<String, String>)> = None;
    let mut attempts = if upd.etag.is_some() { 1 } else { CAS_RETRIES };
    loop {
        attempts -= 1;
        let cur = st
            .store
            .get(&key)
            .await?
            .ok_or_else(|| ApiError::NotFound(resource_path(&scope, "instances", &n)))?;
        let rev = cur.revision;
        check_etag(st.cluster, upd.etag.as_ref(), &cur)?;
        let mut obj: Instance = decode(&st, cur)?;
        let seen = first.get_or_insert_with(|| (obj.spec.clone(), obj.metadata.labels.clone()));
        if (&seen.0, &seen.1) != (&obj.spec, &obj.metadata.labels) {
            return Err(ApiError::Aborted("the object changed; retry".into()));
        }
        // As for every kind deleted in steps: nothing changes it once its delete started.
        if obj.metadata.delete_time.is_some() {
            return Err(ApiError::FailedPrecondition("being deleted".into()));
        }
        if let Some(labels) = &upd.labels {
            obj.metadata.labels.clone_from(labels);
        }
        if let Some(spec) = &upd.spec {
            obj.spec.validate_update(&obj.status, spec)?;
            if *spec != obj.spec {
                obj.spec = spec.clone();
                obj.metadata.generation += 1;
            }
        }
        obj.metadata
            .validate()
            .map_err(|e| ApiError::InvalidArgument(e.to_string()))?;
        obj.metadata.update_time = Some(now());
        obj.metadata.etag = None;
        // Compare-and-swap on the revision we read: concurrent writers cannot be lost.
        let put = st
            .store
            .put(
                key.clone(),
                serde_json::to_vec(&obj)?,
                Precondition::Revision(rev),
            )
            .await;
        match put {
            Ok(new_rev) => {
                obj.metadata.etag = Some(etag(st.cluster, new_rev));
                return Ok(Json(obj));
            }
            Err(StoreError::PreconditionFailed { .. }) if attempts > 0 => {}
            Err(e) => return Err(e.into()),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct DeleteQuery {
    pub(crate) etag: Option<String>,
}

/// Deletes an instance in two steps. One that has a node is marked (`metadata.delete_time`, a new
/// generation that its node sees) and stays, holding its addresses and volumes, until its node
/// reports it stopped at that generation; the controller then removes it
/// (`torngat_controller::deletes`). One without a node runs nowhere and is removed at once. The
/// answer is the delete's operation; a second delete answers the same one.
pub async fn delete_instance(
    State(st): State<AppState>,
    Path((org, project, instance)): Path<(String, String, String)>,
    q: Result<Query<DeleteQuery>, QueryRejection>,
) -> Result<Json<Operation>, ApiError> {
    let scope = project_scope(&org, &project)?;
    let n = name("instance", &instance)?;
    let q = query(q)?;
    let key = instance_key(&scope, &n)?;
    let target = resource_path(&scope, "instances", &n);
    let sent = q.etag.map(Etag);
    let mut attempts = if sent.is_some() { 1 } else { CAS_RETRIES };
    loop {
        attempts -= 1;
        let cur = st
            .store
            .get(&key)
            .await?
            .ok_or_else(|| ApiError::NotFound(target.clone()))?;
        let rev = cur.revision;
        let etag = check_etag(st.cluster, sent.as_ref(), &cur);
        // One that does not decode may run somewhere: it is not removed blindly.
        let mut inst: Instance = decode(&st, cur)?;
        // Already being deleted: whatever etag, nothing changes.
        if inst.metadata.delete_time.is_some() {
            return deleting(&st, &inst, target).await.map(Json);
        }
        etag?;
        // A create still in flight ends now, cancelled: before the write that replaces its link,
        // so that no outcome of that write leaves it pending (again on a retry: it is idempotent).
        if let Some(id) = inst.status.pending_operation {
            cancel(&st, id, &target).await?;
        }
        let written = match inst.status.node.clone() {
            None => {
                st.store
                    .delete(key.clone(), Precondition::Revision(rev))
                    .await
            }
            Some(_) => {
                inst.metadata.delete_time = Some(now());
                inst.metadata.update_time = inst.metadata.delete_time;
                // The generation its node sees, and reports stopped at.
                inst.metadata.generation += 1;
                inst.metadata.etag = None;
                inst.status.pending_operation = Some(Uuid::now_v7());
                st.store
                    .put(
                        key.clone(),
                        serde_json::to_vec(&inst)?,
                        Precondition::Revision(rev),
                    )
                    .await
            }
        };
        match written {
            Ok(_) => {}
            Err(StoreError::PreconditionFailed { current: None }) => {
                return Err(ApiError::NotFound(target));
            }
            // Changed meanwhile (placed, reported on): read again.
            Err(StoreError::PreconditionFailed { .. }) if attempts > 0 => continue,
            Err(e) => return Err(e.into()),
        }
        if inst.status.node.is_none() {
            let op = Operation {
                id: Uuid::now_v7(),
                target,
                done: true,
                error: None,
                message: None,
            };
            put_op_if_absent(&st, &op).await?;
            return Ok(Json(op));
        }
        return deleting(&st, &inst, target).await.map(Json);
    }
}

/// What a delete's operation says while it waits. It does not name the node: tenants are not told
/// where their instances run.
const WAITING: &str = "waiting for the instance's node to stop it";

/// The operation of `inst`'s delete, under way. Read; written only if it is missing (a first
/// delete that could not write it).
async fn deleting(st: &AppState, inst: &Instance, target: String) -> Result<Operation, ApiError> {
    let Some(id) = inst.status.pending_operation else {
        return Err(ApiError::Internal("a delete without its operation".into()));
    };
    match get_op(st, id).await {
        Err(ApiError::NotFound(_)) => {}
        found => return found,
    }
    let op = Operation {
        id,
        target,
        done: false,
        error: None,
        message: inst.status.node.as_ref().map(|_| WAITING.to_owned()),
    };
    put_op_if_absent(st, &op).await?;
    get_op(st, id).await
}

/// Ends the create operation `id` as cancelled, unless it already finished.
async fn cancel(st: &AppState, id: Uuid, target: &str) -> Result<(), ApiError> {
    let op = Operation {
        id,
        target: target.to_owned(),
        done: true,
        error: Some(torngat_api::operation::OperationError {
            code: "CANCELLED".into(),
            message: "the instance was deleted".into(),
        }),
        message: None,
    };
    let k = store_key("ops", &["operations", &id.hyphenated().to_string()])?;
    // Never overwrite an operation that already finished.
    let pre = match st.store.get(&k).await? {
        Some(v) if serde_json::from_slice::<Operation>(&v.value).is_ok_and(|o| o.done) => None,
        Some(v) => Some(Precondition::Revision(v.revision)),
        None => Some(Precondition::Absent),
    };
    if let Some(pre) = pre
        && let Err(e) = st.store.put(k, serde_json::to_vec(&op)?, pre).await
    {
        tracing::warn!(error = %e, "could not cancel operation of deleted instance");
    }
    Ok(())
}

// ---------- operations ----------

async fn get_op(st: &AppState, id: Uuid) -> Result<Operation, ApiError> {
    let k = store_key("ops", &["operations", &id.hyphenated().to_string()])?;
    let v = st
        .store
        .get(&k)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("operations/{id}")))?;
    Ok(serde_json::from_slice(&v.value)?)
}

pub async fn get_operation(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Operation>, ApiError> {
    let id = Uuid::parse_str(&id)
        .map_err(|_| ApiError::InvalidArgument("invalid operation id".into()))?;
    get_op(&st, id).await.map(Json)
}

// ---------- nodes (operator API: agents register through the controller) ----------

pub(crate) fn node_key(n: &Name) -> Result<Key, ApiError> {
    store_key("platform", &["nodes", n.as_str()])
}

const NODES: Kind = Kind {
    keyspace: "platform",
    segment: "nodes",
    path: "nodes",
};

/// Changes a node's roles and target host version, the only parts of its spec that an
/// administrator sets here. They come from this call alone, never from what the node reports.
pub async fn update_node(
    State(st): State<AppState>,
    Path(node): Path<String>,
    b: Result<Json<Update<NodeSpec>>, JsonRejection>,
) -> Result<Json<Node>, ApiError> {
    let n = name("node", &node)?;
    let mut upd = body(b)?;
    if upd.sets_labels() {
        return Err(ApiError::InvalidArgument(
            "only the roles and the host version of a node can change".into(),
        ));
    }
    // The explicit clear is `"host_version": ""` (`null` stays refused as an unknown field by the
    // strict reader): it is read here, once, and the spec checked and stored has no target.
    let mut clears = false;
    if let Some(spec) = upd.spec_mut()
        && spec.host_version.as_deref() == Some("")
    {
        spec.host_version = None;
        clears = true;
    }
    let has_etag = upd.has_etag();
    // The target before and after, when a check let a change of it through; logged once the
    // write has succeeded.
    let changed = std::sync::Mutex::new(None::<(Option<String>, Option<String>)>);
    // The spec this update replaces, when it writes one: undone if its peer address is refused
    // after the write (`members::follow_roles`).
    let before = std::sync::Mutex::new(None::<NodeSpec>);
    let check = async |old: Node, new: NodeSpec| {
        if let Ok(mut b) = before.lock() {
            *b = Some(old.spec.clone());
        }
        if old.status.phase == NodePhase::Decommissioned {
            return Err(ApiError::FailedPrecondition(format!(
                "node {} is being removed",
                old.metadata.name
            )));
        }
        if (&old.spec.profile, old.spec.unschedulable) != (&new.profile, new.unschedulable) {
            return Err(ApiError::InvalidArgument(
                "only the roles and the host version of a node can change".into(),
            ));
        }
        // Leaving the target out never clears it: a request that sets only the roles must not
        // drop a setting it did not mean to touch.
        if old.spec.host_version.is_some() && new.host_version.is_none() && !clears {
            return Err(ApiError::InvalidArgument(
                "host_version is set on this node: send it back to keep it, or send \
                 \"host_version\": \"\" (with the etag) to clear it"
                    .into(),
            ));
        }
        // The syntax `api/` can check, then the release grammar its callers share.
        new.validate()
            .map_err(|e| ApiError::InvalidArgument(e.to_string()))?;
        if let Some(v) = &new.host_version
            && torngat_hostupdate::Version::parse(v).is_none()
        {
            return Err(ApiError::InvalidArgument(
                "host_version is not a release version (year.release.revision)".into(),
            ));
        }
        // A change of the target is made on what the administrator saw: an etag is required, so
        // that a stale view cannot replace or clear a newer setting.
        if old.spec.host_version != new.host_version {
            if !has_etag {
                return Err(ApiError::FailedPrecondition(
                    "changing the host version needs the etag of the node (read it first)".into(),
                ));
            }
            if let Ok(mut c) = changed.lock() {
                *c = Some((old.spec.host_version.clone(), new.host_version.clone()));
            }
        }
        // Taking `compute` away means draining the node, which does not exist yet: refused while
        // an instance is on it. The check runs before the write, which is conditional on the
        // node's record alone: an instance the scheduler places in between is not seen, and
        // stays on the node (it keeps running, as it would after a drain that missed it).
        if old.spec.roles.contains(&Role::Compute) && !new.roles.contains(&Role::Compute) {
            let node = &old.metadata.name;
            let count = std::sync::atomic::AtomicUsize::new(0);
            let instances =
                Prefix::new("compute", ["orgs"]).map_err(|e| ApiError::Internal(e.to_string()))?;
            crate::crud::any(&st, &instances, |i: &Instance| {
                if i.status.node.as_ref() == Some(node) {
                    count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                false
            })
            .await?;
            let count = count.into_inner();
            if count > 0 {
                return Err(ApiError::FailedPrecondition(format!(
                    "node {node} still has {} instance(s): moving work away is not implemented yet; \
                     delete them or wait for drain",
                    count
                )));
            }
        }
        crate::members::check_roles(&st, &old, &new).await
    };
    let Json(mut node) = NODES.update(&st, &Scope::Platform, &n, upd, check).await?;
    let change = changed.into_inner().unwrap_or_else(PoisonError::into_inner);
    if let Some((old, new)) = change {
        let text = |v: Option<String>| v.unwrap_or_else(|| "none".into());
        tracing::info!(node = %n, old = %text(old), new = %text(new), "host target changed");
    }
    // The member record follows the roles written (and any written since).
    let undo = before
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner)
        .map(|before| crate::members::Undo {
            before,
            generation: node.metadata.generation,
        });
    let members = crate::members::follow_roles(&st, &n, undo.as_ref()).await?;
    with_server_status(&st, &mut node, &members).await?;
    Ok(Json(node))
}

pub async fn get_node(
    State(st): State<AppState>,
    Path(node): Path<String>,
) -> Result<Json<Node>, ApiError> {
    let n = name("node", &node)?;
    let v = st
        .store
        .get(&node_key(&n)?)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("platform/nodes/{n}")))?;
    let mut node: Node = decode(&st, v)?;
    with_server_status(&st, &mut node, &crate::members::read(&st).await?).await?;
    Ok(Json(node))
}

/// Shows what the server keeps of a node apart from its record: its certificate, from its
/// identity (the newest certificate issued to it), its member record of the store and the removals
/// of its member roles that are not over (from `members` and the node's own report), and the last
/// check of its boot, whatever the stored status says.
async fn with_server_status(
    st: &AppState,
    node: &mut Node,
    members: &torngat_members::Members,
) -> Result<(), ApiError> {
    (node.status.member, node.status.member_error) =
        crate::members::status(members, &node.metadata.name);
    node.status.role_removals = crate::members::removals(
        members,
        &node.metadata.name,
        node.status.membership.as_ref(),
        time::OffsetDateTime::now_utc(),
    );
    node.status.boot = st
        .store
        .get(&boot_record_key(&node.metadata.name)?)
        .await?
        .and_then(|v| torngat_pki::BootRecord::decode(&v.value).ok())
        .map(|r| r.check());
    with_certificate(st, node).await
}

/// The last check of a node's boot (`torngat_pki::BootRecord`). Same layout as the controller's
/// `keys::boot_record`.
pub(crate) fn boot_record_key(n: &Name) -> Result<Key, ApiError> {
    let (keyspace, path) = torngat_pki::boot_record_path(n);
    store_key(keyspace, &path)
}

/// Shows the node's certificate from its identity (the newest certificate issued to it): server
/// state, whatever the stored status says.
async fn with_certificate(st: &AppState, node: &mut Node) -> Result<(), ApiError> {
    let ident = st.store.get(&identity_key(&node.metadata.name)?).await?;
    let held = node.status.held_certificate_expire_time;
    let now = time::OffsetDateTime::now_utc();
    node.status.certificate = ident
        .and_then(|v| serde_json::from_slice::<torngat_pki::NodeIdentity>(&v.value).ok())
        .map(|i| i.certificate_status(now, held));
    Ok(())
}

/// What is still on node `n`, by kind: a node is removed only once it has nothing.
async fn on_node(st: &AppState, n: &Name) -> Result<Vec<&'static str>, ApiError> {
    use crate::crud::any;
    use torngat_api::image::{Image, ImagePhase};
    use torngat_api::network::HostNetwork;
    use torngat_api::storage::StoragePool;
    let mut found = Vec::new();
    let pools = crate::storage::POOLS.prefix(&Scope::Platform)?;
    if any(st, &pools, |p: &StoragePool| p.spec.node == *n).await? {
        found.push("storage pools");
    }
    let instances =
        Prefix::new("compute", ["orgs"]).map_err(|e| ApiError::Internal(e.to_string()))?;
    if any(st, &instances, |i: &Instance| {
        i.status.node.as_ref() == Some(n)
    })
    .await?
    {
        found.push("instances");
    }
    let networks = crate::networks::HOST_NETWORKS.prefix(&Scope::Platform)?;
    if any(st, &networks, |h: &HostNetwork| h.spec.node == *n).await? {
        found.push("host networks");
    }
    // Ready ones are in its pools; failed ones hold nothing.
    if any(st, &crate::images::IMAGES.all()?, |i: &Image| {
        i.status.node.as_ref() == Some(n)
            && matches!(i.status.phase, ImagePhase::Pending | ImagePhase::Importing)
    })
    .await?
    {
        found.push("images being imported");
    }
    // A member of the store's Raft group leaves it first (its record removed, kept for good), and
    // the removal of its role is over (its records cleared: the node reported it, role removal).
    let members = crate::members::read(st).await?;
    let hint = match crate::members::member_kind(&members, n)? {
        Some(torngat_api::node::MemberKind::NonVoting) => {
            Some("a member record of the store (take its standby-controller role away)")
        }
        Some(torngat_api::node::MemberKind::Controller) => Some(
            "a member record of the store (take its controller role away; the store's last \
             voter is not removed)",
        ),
        None => None,
    };
    found.extend(hint);
    let waits = match members.uncleared(n) {
        Ok(waiting) if waiting.is_empty() => None,
        Ok(_) => Some(
            "a removal of a member role that is not over (its node has not reported the \
             membership cleared, see `torngat node removals`: wait for it, run `torngatd member \
             reset` on the node, or end the wait from here with `torngat member forget`, which \
             erases nothing on the node)",
        ),
        Err(_) => Some(
            "a removal of a member role that cannot be told (a cleared mark that cannot be read)",
        ),
    };
    found.extend(waits);
    Ok(found)
}

/// The record of an enrolled node's key (`torngat_pki::NodeIdentity`); deleting it revokes the
/// node. Same layout as the controller's `keys::node_identity`.
pub(crate) fn identity_key(n: &Name) -> Result<Key, ApiError> {
    store_key("platform", &["nodeidentities", n.as_str()])
}

/// Deletes `key`, gone already or not.
async fn remove(st: &AppState, key: Key) -> Result<(), ApiError> {
    match st.store.delete(key, Precondition::None).await {
        Ok(_) | Err(StoreError::PreconditionFailed { current: None }) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Puts back a node's phase and `unschedulable` after a refused removal, if it is still as the
/// removal left it (its agent's reports keep the phase, so they are retried over).
async fn undecommission(store: torngat_store::Store, key: Key, before: (NodePhase, bool)) {
    for _ in 0..5 {
        let Ok(Some(cur)) = store.get(&key).await else {
            break;
        };
        let Ok(mut node) = serde_json::from_slice::<Node>(&cur.value) else {
            break;
        };
        if node.status.phase != NodePhase::Decommissioned || !node.spec.unschedulable {
            return;
        }
        (node.status.phase, node.spec.unschedulable) = before;
        let Ok(v) = serde_json::to_vec(&node) else {
            break;
        };
        match store
            .put(key.clone(), v, Precondition::Revision(cur.revision))
            .await
        {
            Ok(_) => return,
            Err(StoreError::PreconditionFailed { .. }) => continue,
            Err(_) => break,
        }
    }
    tracing::error!(key = ?key, "a node is left decommissioned after a refused removal");
}

/// Refuses a reference to node `n` unless it exists and is not being removed.
pub(crate) async fn require_node(st: &AppState, n: &Name) -> Result<(), ApiError> {
    let v = st
        .store
        .get(&node_key(n)?)
        .await?
        .ok_or_else(|| ApiError::InvalidArgument(format!("there is no node {n}")))?;
    let node: Node = decode(st, v)?;
    if node.status.phase == NodePhase::Decommissioned {
        return Err(ApiError::FailedPrecondition(format!(
            "node {n} is being removed"
        )));
    }
    Ok(())
}

fn still_has(n: &Name, left: &[&str]) -> ApiError {
    ApiError::FailedPrecondition(format!(
        "{n} still has {}: move or delete them first",
        left.join(", ")
    ))
}

/// The end of [`delete_node`], once nothing was found on the node: decommissioned, checked again
/// (put back if something came), revoked, removed.
async fn remove_node(
    st: AppState,
    n: Name,
    key: Key,
    identity: Key,
    cur: Option<Versioned>,
    enrolled: bool,
) -> Result<(), ApiError> {
    // Nothing is placed on a decommissioned node; the check is done again after.
    if let Some(c) = &cur {
        let mut node: Node = decode(&st, c.clone())?;
        let before = (node.status.phase, node.spec.unschedulable);
        node.status.phase = NodePhase::Decommissioned;
        node.spec.unschedulable = true;
        node.metadata.etag = None;
        st.store
            .put(
                key.clone(),
                serde_json::to_vec(&node).map_err(|e| ApiError::Internal(e.to_string()))?,
                Precondition::Revision(c.revision),
            )
            .await
            .map_err(|e| match e {
                StoreError::PreconditionFailed { .. } => {
                    ApiError::Aborted("the node changed; re-read it and retry".into())
                }
                e => e.into(),
            })?;
        match on_node(&st, &n).await {
            Ok(l) if l.is_empty() => {}
            other => {
                // Put back as it was.
                undecommission(st.store.clone(), key.clone(), before).await;
                return Err(match other {
                    Ok(l) => still_has(&n, &l),
                    Err(e) => e,
                });
            }
        }
    }
    if enrolled {
        remove(&st, identity).await?;
        tracing::info!(node = %n, "node identity revoked");
    }
    // A node that joins again under this name starts without a check of its boot.
    remove(&st, boot_record_key(&n)?).await?;
    remove(&st, key).await?;
    tracing::info!(node = %n, "node removed");
    Ok(())
}

/// Removes node `n`: once nothing is on it, it is decommissioned (nothing more is placed there),
/// checked again, revoked (it can no longer connect, and its name can join again), and its record
/// goes.
pub async fn delete_node(
    State(st): State<AppState>,
    Path(node): Path<String>,
    q: Result<Query<DeleteQuery>, QueryRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let n = name("node", &node)?;
    let q = query(q)?;
    if st.controller_node.as_ref() == Some(&n) {
        return Err(ApiError::FailedPrecondition(format!(
            "{n} runs the controller: it cannot be removed"
        )));
    }
    let key = node_key(&n)?;
    let identity = identity_key(&n)?;
    let cur = st.store.get(&key).await?;
    let enrolled = st.store.get(&identity).await?.is_some();
    let missing = || ApiError::NotFound(format!("platform/nodes/{n}"));
    if cur.is_none() && !enrolled {
        return Err(missing());
    }
    match &cur {
        Some(c) => check_etag(st.cluster, q.etag.clone().map(Etag).as_ref(), c)?,
        // Only its identity is left: there is nothing an etag could name.
        None if q.etag.is_some() => return Err(missing()),
        None => {}
    }
    let left = on_node(&st, &n).await?;
    if !left.is_empty() {
        return Err(still_has(&n, &left));
    }
    // From here on in a task of its own: the caller going away does not leave it half done.
    tokio::spawn(remove_node(st, n, key, identity, cur, enrolled))
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))??;
    Ok(Json(serde_json::json!({})))
}

pub async fn get_version() -> Json<torngat_api::version::VersionInfo> {
    Json(torngat_api::version::VersionInfo::current())
}

pub async fn list_nodes(
    State(st): State<AppState>,
    q: Result<Query<ListQuery>, QueryRejection>,
) -> Result<Json<ListResponse<Node>>, ApiError> {
    let q = query(q)?;
    let prefix =
        Prefix::new("platform", ["nodes"]).map_err(|e| ApiError::Internal(e.to_string()))?;
    let Json(mut page) = list::<NodeSpec, NodeStatus>(&st, q, &prefix, node_key).await?;
    let members = crate::members::read(&st).await?;
    for node in &mut page.items {
        with_server_status(&st, node, &members).await?;
    }
    Ok(Json(page))
}
