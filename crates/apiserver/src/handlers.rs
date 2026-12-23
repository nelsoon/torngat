//! Request handlers.

use std::collections::BTreeMap;
use std::sync::PoisonError;

use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Extension, Path, Query, State};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use torngat_api::compute::{Instance, InstancePhase, InstanceSpec, InstanceStatus};
use torngat_api::node::{Node, NodePhase, NodeSpec, NodeStatus, Placement, Role};
use torngat_api::operation::Operation;
use torngat_api::{Etag, Name, Object, Scope};
use torngat_iam::{Permission, Principal};
use torngat_seam::OpError;
use torngat_store::{
    Condition, Key, Operation as Write, Precondition, Prefix, StoreError, Transaction, Versioned,
};
use uuid::Uuid;

use crate::auth::Authorized;
use crate::creates::{NotMade, RequestId, create_in};
use crate::crud::{CAS_RETRIES, Input, Kind, Update, new_object, retry_wait};
use crate::node_records::NodeRecords;
use crate::revision::{check_etag, etag};
use crate::tenancy::{Resolved, uid_now};
use crate::{ApiError, AppState};

pub(crate) const DEFAULT_PAGE: usize = 100;
pub(crate) const MAX_PAGE: usize = 1000;

pub(crate) fn name(kind: &str, s: &str) -> Result<Name, ApiError> {
    Name::new(s).map_err(|e| ApiError::InvalidArgument(format!("invalid {kind} name: {e}")))
}

/// Said of a request body that does not read. Fixed: the parser's text can repeat a value or a
/// field name of the body, which may be key text sent by mistake (owner's decision Q452 a, #257).
const UNREADABLE_BODY: &str =
    "invalid request body: it is not the JSON this request takes (what was sent is not repeated)";

/// The body of a request, or [`UNREADABLE_BODY`]. A refusal that is not about what the body holds
/// (no JSON content type, a body over the size limit) keeps axum's own text, which names none of it.
pub(crate) fn body<T>(b: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    b.map(|Json(t)| t).map_err(|e| match e {
        JsonRejection::MissingJsonContentType(_) | JsonRejection::BytesRejection(_) => {
            ApiError::InvalidArgument(format!("invalid request body: {}", e.body_text()))
        }
        _ => ApiError::InvalidArgument(UNREADABLE_BODY.into()),
    })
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

/// Runs `work` in a task of its own and returns its result: hyper drops a request's future when
/// its client goes away, which does not stop `work` halfway. A panic in it is an internal error
/// (its text is logged, never sent). It keeps the request's place ([`crate::places`]) until it
/// ends. An error that no client waits for any more is logged; one handed over before its client
/// left is not (it is answered as any other).
pub(crate) async fn in_own_task<T: Send + 'static>(
    work: impl Future<Output = Result<T, ApiError>> + Send + 'static,
) -> Result<T, ApiError> {
    let (answer, answered) = tokio::sync::oneshot::channel();
    let work = crate::places::carry(work);
    tokio::spawn(async move {
        let done = tokio::spawn(work)
            .await
            .unwrap_or_else(|e| Err(ApiError::Internal(e.to_string())));
        if let Err(Err(e)) = answer.send(done) {
            e.log_unanswered();
        }
    });
    answered.await.unwrap_or_else(|_| {
        Err(ApiError::Internal(
            "a request's task ended without its result".into(),
        ))
    })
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

/// What the request id of an instance's create was used for: what was asked, and its operation.
/// Written with the instance, and never after: the instance may change since.
///
/// The user data is kept as its SHA-256 only: the record goes only with its project, and it must not
/// hold what a tenant wrote there once the instance is deleted.
#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct RequestRecord {
    target: String,
    operation: Uuid,
    /// Without its `user_data`.
    spec: InstanceSpec,
    labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    user_data_sha256: Option<String>,
}

impl RequestRecord {
    pub(crate) fn new(target: String, operation: Uuid, input: &InstanceInput) -> Self {
        let mut spec = input.spec.clone();
        let user_data = spec.user_data.take();
        Self {
            target,
            operation,
            spec,
            labels: input.labels.clone(),
            user_data_sha256: user_data.map(|u| torngat_pki::hex(&Sha256::digest(u))),
        }
    }

    /// Whether both ask for the same.
    pub(crate) fn asks_as(&self, other: &Self) -> bool {
        (&self.target, &self.spec, &self.labels) == (&other.target, &other.spec, &other.labels)
            && self.user_data_sha256 == other.user_data_sha256
    }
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
    Extension(authorized): Extension<Authorized>,
    q: Result<Query<CreateQuery>, QueryRejection>,
    b: Result<Json<InstanceInput>, JsonRejection>,
) -> Result<Json<Operation>, ApiError> {
    let q = query(q)?;
    let input = body(b)?;
    let n = name("instance", &q.instance_id)?;
    input.spec.validate()?;
    input.spec.boot_volume(&n)?;
    let within = authorized.within()?;
    // In a task of its own (#157, owner's decision Q352 a): the create runs to its end when its
    // client goes away.
    in_own_task(create(st, within, n, input, q.request_id))
        .await
        .map(Json)
}

/// The rest of [`create_instance`], once its request is checked, in its project as resolved.
pub(crate) async fn create(
    st: AppState,
    within: Resolved,
    n: Name,
    input: InstanceInput,
    request_id: Option<Uuid>,
) -> Result<Operation, ApiError> {
    let scope = &within.of;
    let target = resource_path(scope, "instances", &n);
    let id = Uuid::now_v7();
    let mut op = Operation::in_project(scope, Some(within.uid), id, target.clone(), now());
    op.request_id = request_id;
    let status = InstanceStatus {
        pending_operation: Some(id),
        ..InstanceStatus::default()
    };
    let key = instance_key(scope, &n)?;
    let mut request = request_id.map(|request| {
        let asked = RequestRecord::new(target.clone(), id, &input);
        (RequestId::new("requests", &within, request), asked)
    });
    let input = Input {
        labels: input.labels,
        spec: input.spec,
    };
    let obj: Instance = new_object((scope.clone(), n, Uuid::now_v7()), input, status)?;
    let volume_type = obj.spec.boot_disk.as_ref().map(|b| &b.volume_type);
    // The instance, its operation and the record of the request id in one write (#157, owner's
    // decision Q297 a+; #555): concurrent and repeated creates with one id (AIP-155) all answer
    // the operation of the one that made the instance.
    let object = (key, serde_json::to_vec(&obj)?);
    let operation = Write::Put {
        key: op_key(scope, id)?,
        value: serde_json::to_vec(&op)?,
    };
    for _ in 0..CAS_RETRIES {
        let claim = request.as_ref().map(|(r, asked)| r.claim(asked));
        let claim = claim.transpose()?;
        let (object, operation) = (object.clone(), Some(operation.clone()));
        match create_in(&st, &within, object, operation, claim, volume_type).await? {
            Ok(_) => return Ok(op),
            Err(NotMade::NameTaken) => return Err(ApiError::AlreadyExists(target)),
            Err(NotMade::IdUsed) => {}
        }
        if let Some((r, asked)) = &mut request
            && let Some((earlier, _)) = r.earlier(&st).await?
        {
            return replay(&st, scope, earlier, asked).await;
        }
    }
    Err(ApiError::Aborted("the request id changed; retry".into()))
}

/// The key of the operation `id` of `scope`.
fn op_key(scope: &Scope, id: Uuid) -> Result<Key, ApiError> {
    torngat_seam::operation_key(scope, id).map_err(|e| ApiError::Internal(e.to_string()))
}

/// Answers the create `asked`, whose request id was used by an earlier one in the same project,
/// `rec` its record.
///
/// Its reads must stay linearizable (`Store::get`): with a stale read, the operation's second read
/// could miss an operation written with an instance already seen, and answer a false
/// `AlreadyExists` to the request that made it.
async fn replay(
    st: &AppState,
    scope: &Scope,
    rec: RequestRecord,
    asked: &RequestRecord,
) -> Result<Operation, ApiError> {
    if !rec.asks_as(asked) {
        return Err(ApiError::InvalidArgument(
            "request_id was already used for a different request".into(),
        ));
    }
    match get_op(st, scope, rec.operation).await {
        Ok(op) => Ok(op),
        Err(ApiError::NotFound(_)) => {
            // Not expected: the record, the operation and the instance are written together (#157,
            // #555). The id is never taken for unused then, which could make the instance twice.
            // No instance: the client is asked to retry. One whose operation is still missing
            // after it was seen is not this request's: its name is taken.
            if !target_exists(st, &rec.target).await? {
                return Err(ApiError::Unavailable);
            }
            match get_op(st, scope, rec.operation).await {
                Err(ApiError::NotFound(_)) => Err(ApiError::AlreadyExists(rec.target)),
                found => found,
            }
        }
        Err(e) => Err(e),
    }
}

async fn target_exists(st: &AppState, target: &str) -> Result<bool, ApiError> {
    // `target` was built by `resource_path` from validated names.
    let segs: Vec<&str> = target.split('/').collect();
    let k = store_key("compute", &segs)?;
    Ok(st.seam.get(&k).await?.is_some())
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
pub(crate) fn shown(mut i: Instance) -> Instance {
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
        .seam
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
    Extension(authorized): Extension<Authorized>,
    q: Result<Query<ListQuery>, QueryRejection>,
) -> Result<Json<ListResponse<Instance>>, ApiError> {
    let scope = authorized.there()?;
    let q = query(q)?;
    let Json(mut page) = list(&st, q, &instances_prefix(scope)?, |n| {
        instance_key(scope, n)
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
    let (rows, next_page_token) = page(st, q, prefix, key).await?;
    let items = rows
        .into_iter()
        .map(|(_, v)| decode(st, v))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(ListResponse {
        items,
        next_page_token,
    }))
}

/// The name of the object at `key`.
pub(crate) fn last_segment(key: &Key) -> &str {
    key.as_str().rsplit('/').next().unwrap_or_default()
}

/// What [`list`] reads, not decoded: the page's keys and values, and the next page's token.
pub(crate) async fn page(
    st: &AppState,
    q: ListQuery,
    prefix: &Prefix,
    key: impl Fn(&Name) -> Result<Key, ApiError>,
) -> Result<(Vec<(Key, Versioned)>, Option<String>), ApiError> {
    let size = q.page_size.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE);
    // The page token is the last returned name; it is validated like any name.
    let after = q
        .page_token
        .as_deref()
        .map(|t| name("page_token", t).and_then(|n| key(&n)))
        .transpose()?;
    let rows = st.seam.list(prefix, after.as_ref(), size).await?;
    let next_page_token = (rows.len() == size)
        .then(|| rows.last().map(|(k, _)| last_segment(k).to_owned()))
        .flatten();
    Ok((rows, next_page_token))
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
    update_then(&st, &scope, &n, body(b)?, async || {})
        .await
        .map(Json)
}

/// [`update_instance`] of the instance `n` in `scope`, with `between` run in each attempt after its
/// read and before the write (a test's seam for what changes there).
async fn update_then(
    st: &AppState,
    scope: &Scope,
    n: &Name,
    upd: InstanceUpdate,
    mut between: impl AsyncFnMut(),
) -> Result<Instance, ApiError> {
    let key = instance_key(scope, n)?;
    // Without an etag the update is read-modify-write: a status the controller writes in between
    // is read again and the update made on it, as `crud::Kind::update` does. A change of spec or
    // labels in between (another client's), or another instance made under the name, is refused.
    // With an etag, one attempt.
    let mut first: Option<(Uuid, InstanceSpec, BTreeMap<String, String>)> = None;
    let mut attempts = if upd.etag.is_some() { 1 } else { CAS_RETRIES };
    loop {
        attempts -= 1;
        let cur = st
            .seam
            .get(&key)
            .await?
            .ok_or_else(|| ApiError::NotFound(resource_path(scope, "instances", n)))?;
        let rev = cur.revision;
        check_etag(st.cluster, upd.etag.as_ref(), &cur)?;
        let mut obj: Instance = decode(st, cur)?;
        let meta = &obj.metadata;
        let seen = first.get_or_insert_with(|| (meta.uid, obj.spec.clone(), meta.labels.clone()));
        if (&seen.0, &seen.1, &seen.2) != (&meta.uid, &obj.spec, &meta.labels) {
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
        between().await;
        // Compare-and-swap on the revision we read: concurrent writers cannot be lost.
        let put = st
            .seam
            .put(
                key.clone(),
                serde_json::to_vec(&obj)?,
                Precondition::Revision(rev),
            )
            .await;
        match put {
            Ok(new_rev) => {
                obj.metadata.etag = Some(etag(st.cluster, new_rev));
                return Ok(obj);
            }
            Err(StoreError::PreconditionFailed { .. }) if attempts > 0 => {
                retry_wait(CAS_RETRIES - attempts).await;
            }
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
/// (`torngat_controller::deletes`). One without a node runs nowhere and is removed at once. In
/// both cases the write that removes it settles its boot disk by its `boot_disk.keep`
/// ([`torngat_seam::remove_instance`]). The answer is the delete's operation; a second delete
/// answers the same one.
///
/// The instance's change, the delete's operation and the end of a create still in flight are one
/// transaction, on the condition that the instance (and that create's operation) is as read: a
/// delete cut short, or whose answer is lost, did all of it or nothing.
pub async fn delete_instance(
    State(st): State<AppState>,
    Path((org, project, instance)): Path<(String, String, String)>,
    q: Result<Query<DeleteQuery>, QueryRejection>,
) -> Result<Json<Operation>, ApiError> {
    let scope = project_scope(&org, &project)?;
    let n = name("instance", &instance)?;
    let sent = query(q)?.etag.map(Etag);
    delete_then(&st, &scope, &n, sent, async || {})
        .await
        .map(Json)
}

/// [`delete_instance`] of the instance `n` in `scope`, with `between` run in each attempt after its
/// reads and before the write (a test's seam for what changes there).
async fn delete_then(
    st: &AppState,
    scope: &Scope,
    n: &Name,
    sent: Option<Etag>,
    mut between: impl AsyncFnMut(),
) -> Result<Operation, ApiError> {
    let key = instance_key(scope, n)?;
    let target = resource_path(scope, "instances", n);
    // Also with an etag: it is checked at each attempt, and the write also fails when only the
    // boot volume changed (its node's report), which the etag does not cover.
    let mut attempts = CAS_RETRIES;
    let mut asked = None;
    loop {
        attempts -= 1;
        let cur = st
            .seam
            .get(&key)
            .await?
            .ok_or_else(|| ApiError::NotFound(target.clone()))?;
        let rev = cur.revision;
        let etag = check_etag(st.cluster, sent.as_ref(), &cur);
        // One that does not decode may run somewhere: it is not removed blindly.
        let mut inst: Instance = decode(st, cur)?;
        // Deleted and made again under its name since the first read: not the one asked for.
        if *asked.get_or_insert(inst.metadata.uid) != inst.metadata.uid {
            return Err(ApiError::NotFound(target));
        }
        // Already being deleted: whatever etag, nothing changes.
        if inst.metadata.delete_time.is_some() {
            let Some(id) = inst.status.pending_operation else {
                return Err(ApiError::Internal("a delete without its operation".into()));
            };
            return get_op(st, scope, id).await;
        }
        etag?;
        let now = now();
        // Read after the instance, which is written on its revision: a project is deleted only once
        // it is empty, so this is the uid of the project the instance is in. That project may be
        // being deleted, or there may be none (an instance from before projects were objects).
        let project = uid_now(st, scope).await?;
        // The id is new: nothing else writes its key.
        let mut op = Operation::in_project(scope, project, Uuid::now_v7(), target.clone(), now);
        if inst.status.node.is_some() {
            op.message = Some(WAITING.to_owned());
        } else {
            op = op.ended(None, now);
        }
        // What is written with the instance: the end of a create still in flight, cancelled, and
        // the delete's operation.
        let pending = inst.status.pending_operation;
        let with = async {
            let cancelled = match pending {
                Some(id) => cancelled(st, scope, id, &target, now).await?,
                None => None,
            };
            let (conditions, mut writes): (Vec<_>, Vec<_>) = cancelled.into_iter().unzip();
            writes.push(Write::Put {
                key: op_key(scope, op.id)?,
                value: serde_json::to_vec(&op)?,
            });
            between().await;
            Ok::<_, ApiError>((conditions, writes))
        };
        let written = match inst.status.node {
            // With what becomes of its boot disk (#602).
            None => torngat_seam::remove_instance(&st.seam, &inst, rev, with).await,
            Some(_) => {
                let (mut conditions, mut writes) = with.await?;
                inst.metadata.delete_time = Some(now);
                inst.metadata.update_time = inst.metadata.delete_time;
                // The generation its node sees, and reports stopped at.
                inst.metadata.generation += 1;
                inst.metadata.etag = None;
                inst.status.pending_operation = Some(op.id);
                conditions.push(Condition::Revision {
                    key: key.clone(),
                    revision: rev,
                });
                writes.push(Write::Put {
                    key: key.clone(),
                    value: serde_json::to_vec(&inst)?,
                });
                let written = st.seam.transact(Transaction::new(conditions, writes)).await;
                written.map_err(|e| match e {
                    StoreError::ConditionFailed { .. } => {
                        ApiError::Aborted("the object changed; re-read it and retry".into())
                    }
                    e => e.into(),
                })
            }
        };
        match written {
            Ok(_) => return Ok(op),
            // It, its boot volume or its create's operation changed meanwhile (placed, reported
            // on, completed, gone): read again.
            Err(ApiError::Aborted(_)) if attempts > 0 => {
                retry_wait(CAS_RETRIES - attempts).await;
            }
            Err(e) => return Err(e),
        }
    }
}

/// What a delete's operation says while it waits. It does not name the node: tenants are not told
/// where their instances run.
const WAITING: &str = "waiting for the instance's node to stop it";

/// What a delete writes to end the create operation `id` as cancelled, on the condition that it is
/// as read; nothing if it already finished. One that is missing (recorded by an earlier version, at
/// another key) or does not decode is made again, with no project uid: neither holds up the delete.
async fn cancelled(
    st: &AppState,
    scope: &Scope,
    id: Uuid,
    target: &str,
    now: OffsetDateTime,
) -> Result<Option<(Condition, Write)>, ApiError> {
    let key = op_key(scope, id)?;
    let read = st.seam.get(&key).await?;
    let stored = read
        .as_ref()
        .and_then(|v| serde_json::from_slice::<Operation>(&v.value).ok());
    if stored.as_ref().is_some_and(|op| op.done) {
        return Ok(None);
    }
    if read.is_some() && stored.is_none() {
        tracing::warn!(operation = %id, "a create's operation does not decode: made again, cancelled");
    }
    let as_read = torngat_seam::allocations::as_read(&key, read.as_ref());
    let error = torngat_api::operation::OperationError {
        code: "CANCELLED".into(),
        message: "the instance was deleted".into(),
    };
    let op = stored
        .unwrap_or_else(|| Operation::in_project(scope, None, id, target.to_owned(), now))
        .ended(Some(error), now);
    let value = serde_json::to_vec(&op)?;
    Ok(Some((as_read, Write::Put { key, value })))
}

// ---------- operations ----------

fn no_operation(id: Uuid) -> ApiError {
    ApiError::NotFound(format!("operations/{id}"))
}

async fn get_op(st: &AppState, scope: &Scope, id: Uuid) -> Result<Operation, ApiError> {
    let v = st
        .seam
        .get(&op_key(scope, id)?)
        .await?
        .ok_or_else(|| no_operation(id))?;
    Ok(serde_json::from_slice(&v.value)?)
}

/// `GET /v1/operations/{id}`, whose path does not say the operation's owner: the id is looked for
/// under every project, page by page, for the administrator's key alone (the route's scope). An
/// operation recorded by an earlier version, under no project, is not found.
///
/// R3-4b deletes this with its route, which gives way to one under the project (#555). Nothing
/// else may call it.
pub async fn get_operation(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Operation>, ApiError> {
    let id = Uuid::parse_str(&id)
        .map_err(|_| ApiError::InvalidArgument("invalid operation id".into()))?;
    let segment = id.hyphenated().to_string();
    let all = Prefix::new("ops", ["operations", "orgs"])
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let mut after = None;
    loop {
        let rows = st.seam.list(&all, after.as_ref(), MAX_PAGE).await?;
        after = Some(rows.last().ok_or_else(|| no_operation(id))?.0.clone());
        if let Some((_, v)) = rows.iter().find(|(k, _)| last_segment(k) == segment) {
            return Ok(Json(serde_json::from_slice(&v.value)?));
        }
    }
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

/// Changes a node's roles, target host version and placement (#167 PR 5), the only parts of its
/// spec that an administrator sets here, and its labels (#167, owner's decision Q254 b; checked
/// as every object's, read by nothing in this release). They come from this call alone, never
/// from what the node reports. A node being removed takes no change.
pub async fn update_node(
    State(st): State<AppState>,
    Path(node): Path<String>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    b: Result<Json<serde_json::Value>, JsonRejection>,
) -> Result<Json<Node>, ApiError> {
    let n = name("node", &node)?;
    let by_name = by.name();
    let mut upd = node_update(body(b)?)?;
    // The explicit clear is `"host_version": ""` (`null` stays refused as an unknown field by the
    // strict reader): it is read here, once, and the spec checked and stored has no target.
    let mut clears = false;
    if let Some(spec) = upd.spec_mut() {
        if spec.host_version.as_deref() == Some("") {
            spec.host_version = None;
            clears = true;
        }
        // A role's entry `eligible` is no entry.
        spec.role_placement.retain(|_, p| !p.is_eligible());
    }
    let has_etag = upd.has_etag();
    // The target before and after, when a check let a change of it through; logged once the
    // write has succeeded.
    let changed = std::sync::Mutex::new(None::<(Option<String>, Option<String>)>);
    // The spec this update replaces, when it writes one: undone if its peer address is refused
    // after the write (`members::follow_roles`).
    let before = std::sync::Mutex::new(None::<NodeSpec>);
    // What a change of `compute` writes with the node record, decided by the check of each
    // attempt (#240 RR-6): the removal record, in the same write.
    let compute = std::sync::Mutex::new(None::<ComputeChange>);
    // The placement of the node and of `compute` (absent: the node does not hold it) after a
    // change of either, for the log. `check` resets it: `update_writing` calls `check` on every
    // attempt or on none (an attempt whose stored spec differs from the first's is aborted), so
    // what is left is the last attempt's.
    let placed = std::sync::Mutex::new(None::<(Placement, Option<Placement>)>);
    let check = async |old: Node, new: NodeSpec| {
        if let Ok(mut b) = before.lock() {
            *b = Some(old.spec.clone());
        }
        if let Ok(mut c) = compute.lock() {
            *c = None;
        }
        if let Ok(mut p) = placed.lock() {
            *p = None;
        }
        if old.status.phase == NodePhase::Decommissioned {
            return Err(ApiError::FailedPrecondition(format!(
                "node {} is being removed",
                old.metadata.name
            )));
        }
        if old.spec.profile != new.profile {
            return Err(ApiError::InvalidArgument(
                "only the roles, the host version and the placement of a node can change".into(),
            ));
        }
        // A node made a controller holds the cluster's keys: a permission of its own, which no
        // role has.
        let makes = |r| new.roles.contains(&r) && !old.spec.roles.contains(&r);
        if makes(Role::Controller) || makes(Role::StandbyController) {
            let may = Permission::PlatformNodesMakeController;
            authorized.also(&st, may, &Scope::Platform).await?;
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
        if placement_change(&old.spec, &new, has_etag, &old.metadata.name)?
            && let Ok(mut p) = placed.lock()
        {
            let compute = new.roles.contains(&Role::Compute).then(|| {
                let own = new.role_placement.get(&Role::Compute);
                own.copied().unwrap_or_default()
            });
            *p = Some((new.placement, compute));
        }
        // Taking `compute` away is accepted with instances on the node (owner's decision Q28 a):
        // its removal opens in the same write, and the leader's pass does the rest. Giving it
        // back cancels a removal without a force, in the same write; it is refused while a force
        // waits or once it started (Q248 a).
        // A node still `joining` (joined, never registered, #167) can have nothing placed on it
        // (the scheduler wants `active`, it gets no volume key): `compute` taken away from it
        // opens no removal, the role just goes. The write is conditioned on the node as read, so
        // a first `Register` in between makes it read again and decide again.
        let had = old.spec.roles.contains(&Role::Compute);
        let joining = old.status.phase == NodePhase::Joining;
        if had != new.roles.contains(&Role::Compute) && !(had && joining) {
            let mut change = compute_change(&st, &old.metadata.name, had).await?;
            change.by = Some(by_name.to_string());
            if let Ok(mut c) = compute.lock() {
                *c = Some(change);
            }
        }
        crate::members::check_roles(&st, &old, &new).await
    };
    let write = async |key: Key, value: Vec<u8>, rev: u64| {
        // A change of labels alone is not seen by `check`: the phase is read here, in the value
        // written on condition of `rev` (its status is the one read there).
        let mut written: Node = serde_json::from_slice(&value)?;
        if written.status.phase == NodePhase::Decommissioned {
            return Err(ApiError::FailedPrecondition(format!(
                "node {n} is being removed"
            )));
        }
        // The entry of a role this update takes away goes in this write, the one that opens the
        // role's removal (Q264): the check let it through only as stored. On a change of labels
        // alone it drops nothing while the stored record keeps the invariant (an entry only for a
        // role held).
        let value = if written.spec.drop_unheld_placements() {
            serde_json::to_vec(&written)?
        } else {
            value
        };
        let change = compute.lock().ok().and_then(|mut c| c.take());
        match change {
            None => Ok(st.seam.put(key, value, Precondition::Revision(rev)).await),
            Some(change) => role_write(&st, key, value, rev, change).await,
        }
    };
    let read = |v| decode(&st, v);
    let Json(mut node) = NODES
        .update_writing(&st, (&Scope::Platform, &n), upd, read, check, write)
        .await?;
    // As written (`write` dropped the same entries).
    node.spec.drop_unheld_placements();
    // Logged once written, before `follow_roles`: an update it keeps with an error is logged
    // too, and one it undoes is logged again by it ("node update undone").
    let change = changed.into_inner().unwrap_or_else(PoisonError::into_inner);
    if let Some((old, new)) = change {
        let text = |v: Option<String>| v.unwrap_or_else(|| "none".into());
        tracing::info!(node = %n, old = %text(old), new = %text(new),
            %by_name, "host target changed");
    }
    let before = before.into_inner().unwrap_or_else(PoisonError::into_inner);
    if let Some(before) = &before
        && before.roles != node.spec.roles
    {
        let names = |s: &NodeSpec| s.roles.iter().map(|r| r.name()).collect::<Vec<_>>();
        tracing::info!(node = %n, old = ?names(before), new = ?names(&node.spec), %by_name, "roles changed");
    }
    if let Some((node_placement, compute)) =
        placed.into_inner().unwrap_or_else(PoisonError::into_inner)
    {
        let by = by.admin_key().map(|(_, key)| tracing::field::display(key));
        tracing::info!(node = %n, placement = node_placement.name(),
            compute = compute.map(Placement::name), by,
            %by_name, "placement changed");
    }
    // The member record follows the roles written (and any written since).
    let undo = before.map(|before| crate::members::Undo {
        before,
        generation: node.metadata.generation,
        by: by_name.to_string(),
    });
    let members = crate::members::follow_roles(&st, &n, undo.as_ref()).await?;
    let records = NodeRecords::read(&st, &[&node.metadata.name]).await?;
    with_server_status(&st, &mut node, &members, &records, &mut None).await?;
    Ok(Json(node))
}

/// The body of a node update, read as every update's (strict reader) once the forms of
/// `eligible` the stored spec never holds are taken out (owner's decision Q277 c):
/// `"placement": "eligible"` and an empty `"role_placement"` read as the field left out.
fn node_update(mut v: serde_json::Value) -> Result<Update<NodeSpec>, ApiError> {
    if let Some(spec) = v.get_mut("spec").and_then(serde_json::Value::as_object_mut) {
        if spec.get("placement").and_then(serde_json::Value::as_str) == Some("eligible") {
            spec.remove("placement");
        }
        if spec
            .get("role_placement")
            .and_then(serde_json::Value::as_object)
            .is_some_and(serde_json::Map::is_empty)
        {
            spec.remove("role_placement");
        }
    }
    serde_json::from_value(v).map_err(|_| ApiError::InvalidArgument(UNREADABLE_BODY.into()))
}

/// The placement rules of a node update (#167 PR 5; owner's decisions Q257 a, Q264, the
/// owner's variant): an entry only for a role the stored record holds (so a role given in the
/// same update takes none); one for a role this update takes away only as it is stored (the
/// server drops it in the write that takes the role away); a change of the node's placement or
/// of an entry, the two specs compared on the roles of `new`, only with the etag, so that a blind
/// update never reopens a node. Whether the placement changes (the server's drop is not a change).
fn placement_change(
    old: &NodeSpec,
    new: &NodeSpec,
    has_etag: bool,
    n: &Name,
) -> Result<bool, ApiError> {
    for (role, p) in &new.role_placement {
        let role_name = role.name();
        if !old.roles.contains(role) {
            return Err(ApiError::FailedPrecondition(format!(
                "node {n} does not hold {role_name}: a placement is set only for a role the node \
                 holds (give the role first, then set its placement)"
            )));
        }
        if !new.roles.contains(role) && old.role_placement.get(role) != Some(p) {
            return Err(ApiError::InvalidArgument(format!(
                "this update takes {role_name} away from node {n}: its placement goes with the \
                 role and is not changed in the same update"
            )));
        }
    }
    let changed = old.placement != new.placement
        || old.placements_within(&new.roles) != new.placements_within(&new.roles);
    if changed && !has_etag {
        return Err(ApiError::FailedPrecondition(
            "this body leaves out or changes the node's placement (or its compute's), which \
             would reopen or close it: send the spec back as read, or send the etag"
                .into(),
        ));
    }
    Ok(changed)
}

/// What a change of `compute` in a node's roles writes with its node record (#240 RR-6, spec 4.6):
/// the removal record of `compute` as read (its revision, `None`: absent), and the value to put
/// there (`None`: the record stays as it is).
pub(crate) struct ComputeChange {
    node: Name,
    key: Key,
    read: Option<u64>,
    value: Option<Vec<u8>>,
    /// The removal opened (taken away) or cancelled (given back), for the log.
    number: Option<u64>,
    away: bool,
    /// Who asked for it, for the log. `None`: the server undoes an update
    /// it could not follow (`members::follow_roles`), and the line that says so names it.
    by: Option<String>,
}

/// Decides what the change of `compute` on node `n` writes with its record, from its removal
/// record as read now: taken away (`had`), a new removal opens, number plus 1 (an open one
/// stays); given back, an open one without a force ends `cancelled`, and one with a force refuses
/// the change: "withdraw the force first" while it waits, "cannot be cancelled" once it started
/// (owner's decisions Q248 a, Q41 a as narrowed). A record that cannot be read decides nothing,
/// either way.
pub(crate) async fn compute_change(
    st: &AppState,
    n: &Name,
    had: bool,
) -> Result<ComputeChange, ApiError> {
    use torngat_members::removal::{self, End, Removal};
    let key = removal_record_key(n)?;
    let unreadable = || {
        ApiError::FailedPrecondition(format!(
            "the removal record {} cannot be read: nothing is decided from it",
            key.as_str()
        ))
    };
    let (last, read) = match st.seam.get(&key).await? {
        Some(v) => (
            Some(removal::decode_removal(&v.value).map_err(|_| unreadable())?),
            Some(v.revision),
        ),
        None => (None, None),
    };
    let now = OffsetDateTime::now_utc();
    let open = last.as_ref().filter(|l| !l.is_over());
    let next = match (had, open) {
        // Taken away again while one is open (a repair the leader's pass has not made): it goes on.
        (true, Some(_)) => None,
        (true, None) => {
            let number = last.as_ref().map_or(Some(1), |l| l.number.checked_add(1));
            let number = number.ok_or_else(|| {
                ApiError::FailedPrecondition(format!(
                    "the removal numbers of compute on node {n} are exhausted: compute is not \
                     taken away"
                ))
            })?;
            Some(Removal::open(number, now))
        }
        (false, None) => None,
        (false, Some(l)) if l.force_started.is_some() => {
            return Err(ApiError::FailedPrecondition(format!(
                "the force of removal {} of compute from node {n} has started: the removal \
                 cannot be cancelled (give the role back once it is over)",
                l.number
            )));
        }
        (false, Some(l)) if l.forced.is_some() => {
            return Err(ApiError::FailedPrecondition(format!(
                "a force of removal {} of compute from node {n} waits: withdraw the force first \
                 (`torngat node withdraw-force {n}`)",
                l.number
            )));
        }
        (false, Some(l)) => Some(Removal {
            ended: Some((now, End::Cancelled)),
            ..l.clone()
        }),
    };
    let value = next
        .as_ref()
        .map(|r| removal::next_value(&key, last.as_ref(), r))
        .transpose()
        .map_err(crate::members::member_err)?;
    Ok(ComputeChange {
        node: n.clone(),
        key,
        read,
        value,
        number: next.map(|r| r.number),
        away: had,
        by: None,
    })
}

/// Position of the node record's condition in [`role_transaction`]; the removal record's follows.
const NODE_CONDITION: usize = 0;

/// The one write of a change of `compute` (#240 RR-6, owner's decision Q246 c): the node record
/// at `key`, read at `rev`, takes `value`, and the removal record takes what `change` decided,
/// both or neither. Its conditions: the node record at `rev`, the removal record as read (at its
/// revision, or absent). Each names a key read and the node's is one it writes, so sent again
/// after a first that committed it fails and writes nothing.
fn role_transaction(
    key: Key,
    value: Vec<u8>,
    rev: u64,
    change: &ComputeChange,
) -> torngat_store::Transaction {
    use torngat_store::{Condition, Operation};
    let record = match change.read {
        Some(revision) => Condition::Revision {
            key: change.key.clone(),
            revision,
        },
        None => Condition::Absent {
            key: change.key.clone(),
        },
    };
    let mut operations = vec![Operation::Put {
        key: key.clone(),
        value,
    }];
    if let Some(v) = &change.value {
        operations.push(Operation::Put {
            key: change.key.clone(),
            value: v.clone(),
        });
    }
    torngat_store::Transaction::new(
        vec![Condition::Revision { key, revision: rev }, record],
        operations,
    )
}

/// Writes a change of `compute` ([`role_transaction`]) and answers as the node's write does:
/// its revision, or `PreconditionFailed` for "read again" (the node changed; or only the removal
/// record did, and then the check of the next attempt decides again from it: a force that landed
/// first refuses the give-back). An answer of unknown outcome is checked against the node record
/// read again: the value there is this write's, or the error stands.
pub(crate) async fn role_write(
    st: &AppState,
    key: Key,
    value: Vec<u8>,
    rev: u64,
    change: ComputeChange,
) -> Result<Result<u64, StoreError>, ApiError> {
    let txn = role_transaction(key.clone(), value.clone(), rev, &change);
    match st.seam.transact(txn).await {
        Ok(r) => {
            log_compute_change(&change);
            Ok(Ok(r))
        }
        Err(StoreError::ConditionFailed { failed }) => {
            // Only the removal record changed (a force, a withdrawal, the leader's pass): what it
            // holds now may refuse the change, which is then the answer.
            if failed.iter().all(|f| f.position != NODE_CONDITION) {
                compute_change(st, &change.node, change.away).await?;
            }
            Ok(Err(StoreError::PreconditionFailed { current: None }))
        }
        // Unknown outcome: all or none was written. The node record is read again: if it holds
        // this write's value, the whole transaction was written (its removal record with it:
        // one revision); the value carries this update's generation and update time, so no
        // other write leaves the same bytes. Otherwise the error stands, and the caller's retry
        // reads again (its conditions make a second attempt after a first that committed fail).
        Err(
            e @ (StoreError::Unavailable
            | StoreError::Closed
            | StoreError::Raft(_)
            | StoreError::Io(_)),
        ) => match st.seam.get(&key).await {
            Ok(Some(v)) if v.value == value => {
                log_compute_change(&change);
                Ok(Ok(v.revision))
            }
            _ => Ok(Err(e)),
        },
        Err(e) => Ok(Err(e)),
    }
}

/// Logs a change of `compute` written with its removal record.
fn log_compute_change(change: &ComputeChange) {
    let node = &change.node;
    let by_name = change.by.as_ref().map(tracing::field::display);
    match (change.away, change.number) {
        (true, Some(number)) => tracing::info!(%node, number, by_name,
            "compute taken away: its removal opened in the same write"),
        (false, Some(number)) => tracing::info!(%node, number, by_name,
            "compute given back: its removal cancelled in the same write"),
        _ => {}
    }
}

pub async fn get_node(
    State(st): State<AppState>,
    Path(node): Path<String>,
) -> Result<Json<Node>, ApiError> {
    let n = name("node", &node)?;
    let v = st
        .seam
        .get(&node_key(&n)?)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("platform/nodes/{n}")))?;
    let mut node: Node = decode(&st, v)?;
    let members = crate::members::read(&st).await?;
    let records = NodeRecords::read(&st, &[&node.metadata.name]).await?;
    with_server_status(&st, &mut node, &members, &records, &mut None).await?;
    Ok(Json(node))
}

/// Shows what the server keeps of a node apart from its record: its certificate, from its
/// identity (the newest certificate issued to it), its member record of the store and the removals
/// of its member roles that are not over (from `members` and the node's own report), and the last
/// check of its boot, whatever the stored status says. `records` were read for this node, after
/// its record.
async fn with_server_status(
    st: &AppState,
    node: &mut Node,
    members: &torngat_members::Members,
    records: &NodeRecords,
    holders: &mut Option<HoldersByNode>,
) -> Result<(), ApiError> {
    (node.status.member, node.status.member_error) =
        crate::members::status(members, &node.metadata.name);
    node.status.role_removals = crate::members::removals(
        members,
        &node.metadata.name,
        node.status.membership.as_ref(),
        time::OffsetDateTime::now_utc(),
    );
    // And that of `compute` (#240 RR-6), from its removal record.
    let now = time::OffsetDateTime::now_utc();
    let compute = crate::removals::compute_entry(st, node, now, records, holders).await?;
    node.status.role_removals.extend(compute);
    // What this controller's scheduler says of itself while it leads (#157 PR B2): on its own
    // node only, from memory, never stored; before the roles, whose health shows a pause.
    node.status.scheduler = st
        .scheduler
        .get()
        .filter(|_| st.seam.node() == Some(&node.metadata.name));
    // Each role with its placement and its health (#167 PR 6), from all of the above.
    node.status.roles = torngat_api::node::roles_view(node);
    node.status.boot = records
        .get(&boot_record_key(&node.metadata.name)?)
        .and_then(|v| torngat_pki::BootRecord::decode(v).ok())
        .map(|r| r.check());
    with_certificate(records, node)
}

/// The instances assigned to each node, once read ([`crate::removals::holders`]).
type HoldersByNode = std::collections::BTreeMap<Name, Vec<torngat_api::node::RemovalHolder>>;

/// The last check of a node's boot (`torngat_pki::BootRecord`). Same layout as the controller's
/// `keys::boot_record`.
pub(crate) fn boot_record_key(n: &Name) -> Result<Key, ApiError> {
    let (keyspace, path) = torngat_pki::boot_record_path(n);
    store_key(keyspace, &path)
}

/// Shows the node's certificate from its identity (the newest certificate issued to it): server
/// state, whatever the stored status says.
fn with_certificate(records: &NodeRecords, node: &mut Node) -> Result<(), ApiError> {
    let ident = records.get(&identity_key(&node.metadata.name)?);
    let held = node.status.held_certificate_expire_time;
    let now = time::OffsetDateTime::now_utc();
    node.status.certificate = ident
        .and_then(|v| serde_json::from_slice::<torngat_pki::NodeIdentity>(v).ok())
        .map(|i| i.certificate_status(now, held));
    Ok(())
}

/// What is still on node `n`, by kind ([`torngat_seam::on_node`], the check `Node.Remove` makes
/// again): a node is removed only once it has nothing.
async fn on_node(st: &AppState, n: &Name) -> Result<Vec<&'static str>, ApiError> {
    Ok(torngat_seam::on_node(&st.seam, n).await?)
}

/// The record of an enrolled node's key (`torngat_pki::NodeIdentity`); deleting it revokes the
/// node. Same layout as the controller's `keys::node_identity`.
pub(crate) fn identity_key(n: &Name) -> Result<Key, ApiError> {
    store_key("platform", &["nodeidentities", n.as_str()])
}

/// Whether node `n` has an identity (it is enrolled): read only, its deletion is `Node.Remove`'s.
async fn enrolled(st: &AppState, n: &Name) -> Result<bool, ApiError> {
    Ok(st.seam.get(&identity_key(n)?).await?.is_some())
}

/// Puts back a node's phase and placement after a refused removal, if it is still as the removal
/// left it (its agent's reports keep the phase, so they are retried over; an update takes no
/// change of a node being removed).
///
/// Known (#167): a removal of a `joining` node puts back `joining`. If the node's first `Register`
/// landed while it was `decommissioned` (which `Register` keeps), the node is left `joining` though
/// it registered, and its heartbeats are refused "register first" until its next `Register` makes
/// it `active`.
async fn undecommission(seam: torngat_seam::Seam, key: Key, before: (NodePhase, Placement)) {
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let cur = match seam.get(&key).await {
            Ok(Some(cur)) => cur,
            // Deleted (a removal whose answer was lost, then written): nothing to put back.
            Ok(None) => return,
            Err(_) => break,
        };
        let Ok(mut node) = serde_json::from_slice::<Node>(&cur.value) else {
            break;
        };
        // The placement half of this guard is always met today: a removal makes the node
        // `ineligible` with its phase, and an update refuses a decommissioned node, so nothing
        // makes it eligible in between. It stays as the flag's guard did, so that only what this
        // removal left is put back if that ever changes.
        if node.status.phase != NodePhase::Decommissioned
            || node.spec.placement != Placement::Ineligible
        {
            return;
        }
        (node.status.phase, node.spec.placement) = before;
        let Ok(v) = serde_json::to_vec(&node) else {
            break;
        };
        match seam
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
/// The node record of `n`, if it can take a new object (not being removed), with the revision it
/// was read at: what is made on it copies its uid and is written on the condition that the record
/// is still at that revision (#181, Q182 a).
pub(crate) async fn require_node(st: &AppState, n: &Name) -> Result<(Node, u64), ApiError> {
    let v = st
        .seam
        .get(&node_key(n)?)
        .await?
        .ok_or_else(|| ApiError::InvalidArgument(format!("there is no node {n}")))?;
    let revision = v.revision;
    let node: Node = decode(st, v)?;
    if node.status.phase == NodePhase::Decommissioned {
        return Err(ApiError::FailedPrecondition(format!(
            "node {n} is being removed"
        )));
    }
    Ok((node, revision))
}

/// The unique id of the node record of `n` (`None`: there is none, or it does not decode).
pub(crate) async fn node_uid(st: &AppState, n: &Name) -> Result<Option<Uuid>, ApiError> {
    Ok(st
        .seam
        .get(&node_key(n)?)
        .await?
        .and_then(|v| serde_json::from_slice::<Node>(&v.value).ok())
        .map(|node| node.metadata.uid))
}

/// The unique id of every node record, by node name: its key's last segment, not the record's
/// own `metadata.name`, as everywhere a node is looked up by name. A record that does not decode
/// is an error, on purpose: the listing fails rather than show or miss anything from a partial
/// reading.
pub(crate) async fn node_uids(
    st: &AppState,
) -> Result<std::collections::BTreeMap<Name, Uuid>, ApiError> {
    let found = std::sync::Mutex::new(std::collections::BTreeMap::new());
    let prefix =
        Prefix::new("platform", ["nodes"]).map_err(|e| ApiError::Internal(e.to_string()))?;
    crate::crud::any_keyed(st, &prefix, |k, n: &Node| {
        let name = k
            .as_str()
            .rsplit('/')
            .next()
            .and_then(|s| Name::new(s).ok());
        if let (Some(name), Ok(mut f)) = (name, found.lock()) {
            f.insert(name, n.metadata.uid);
        }
        false
    })
    .await?;
    Ok(found.into_inner().unwrap_or_else(PoisonError::into_inner))
}

fn still_has(n: &Name, left: &[&str]) -> ApiError {
    ApiError::FailedPrecondition(format!(
        "{n} still has {}: move or delete them first",
        left.join(", ")
    ))
}

/// The key of node `n`'s removal record of `compute`.
fn removal_record_key(n: &Name) -> Result<Key, ApiError> {
    torngat_members::removal::removal_key(n, Role::Compute).map_err(crate::members::member_err)
}

/// The last step of a node's removal: `Node.Remove`, the controller program's operation (owner's
/// decisions Q323 a, Q332 a), which checks again that the node is decommissioned and that nothing
/// is on it, then deletes its identity (it is revoked), its boot record, its record and its removal
/// record of `compute` in one write. `decommissioned`: the phase and placement from before its
/// decommission here (`None`: not decommissioned here). If it fails in any way (a removal of
/// `compute` opened since the last check, a node that kept changing, an error), the node is put
/// back as it was. After an answer of unknown outcome the deletion may have been written: a node
/// record that is gone is left so.
async fn finish_removal(
    st: &AppState,
    n: &Name,
    key: Key,
    decommissioned: Option<(NodePhase, Placement)>,
) -> Result<(), ApiError> {
    let r = st.seam.remove_node(n).await.map_err(|e| match e {
        OpError::Holds(left) => still_has(n, &left),
        e => e.into(),
    });
    if r.is_err()
        && let Some(before) = decommissioned
    {
        undecommission(st.seam.clone(), key, before).await;
    }
    r
}

/// The end of [`delete_node`], once nothing was found on the node: decommissioned, checked again
/// (put back if something came), then revoked and removed in one write ([`finish_removal`]).
async fn remove_node(
    st: AppState,
    n: Name,
    key: Key,
    cur: Option<Versioned>,
    enrolled: bool,
) -> Result<(), ApiError> {
    // Nothing is placed on a decommissioned node; the check is done again after.
    let mut decommissioned = None;
    if let Some(c) = &cur {
        let mut node: Node = decode(&st, c.clone())?;
        let was = (node.status.phase, node.spec.placement);
        node.status.phase = NodePhase::Decommissioned;
        node.spec.placement = Placement::Ineligible;
        node.metadata.etag = None;
        st.seam
            .put(
                key.clone(),
                serde_json::to_vec(&node).map_err(|e| ApiError::Internal(e.to_string()))?,
                Precondition::Revision(c.revision),
            )
            .await
            .map(|_| decommissioned = Some(was))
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
                undecommission(st.seam.clone(), key.clone(), was).await;
                return Err(match other {
                    Ok(l) => still_has(&n, &l),
                    Err(e) => e,
                });
            }
        }
    }
    // The join tokens bound to its name go first (#181, owner's decision Q185 a): none is made
    // while its record or identity is there, so none comes after. A removal that fails from here
    // on leaves them deleted.
    match crate::join_tokens::delete_bound_to(&st, &n).await {
        Ok(0) => {}
        Ok(count) => tracing::info!(node = %n, count, "join tokens bound to the node deleted"),
        Err(e) => {
            if let Some(was) = decommissioned {
                undecommission(st.seam.clone(), key, was).await;
            }
            return Err(e);
        }
    }
    // A node that joins again under this name starts without a check of its boot, and its
    // removals of `compute` from 1.
    finish_removal(&st, &n, key, decommissioned).await?;
    if enrolled {
        tracing::info!(node = %n, "node identity revoked");
    }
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
    if st.seam.node() == Some(&n) {
        return Err(ApiError::FailedPrecondition(format!(
            "{n} runs the controller: it cannot be removed"
        )));
    }
    let key = node_key(&n)?;
    let cur = st.seam.get(&key).await?;
    let enrolled = enrolled(&st, &n).await?;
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
    in_own_task(remove_node(st, n, key, cur, enrolled)).await?;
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
    // The page's records are read together (#160), after the nodes' own.
    let names: Vec<&Name> = page.items.iter().map(|n| &n.metadata.name).collect();
    let records = NodeRecords::read(&st, &names).await?;
    // The instances by node are read once for the page, by the first node with a removal.
    let mut holders = None;
    for node in &mut page.items {
        with_server_status(&st, node, &members, &records, &mut holders).await?;
    }
    Ok(Json(page))
}
#[cfg(all(test, feature = "test-util"))]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use serde_json::json;
    use torngat_members::removal::{self, Removal};
    use torngat_store::Precondition;

    /// A test's store and its directory.
    struct Held {
        _dir: tempfile::TempDir,
        store: torngat_store::Store,
    }

    /// A panic in a request's own task is an internal error, and its text does not reach the
    /// client.
    #[tokio::test]
    async fn a_panic_in_a_requests_task_is_an_internal_error_and_its_text_stays_here() {
        let fail = std::hint::black_box(true);
        let work = async move {
            if fail {
                panic!("the panic's own text");
            }
            Ok(())
        };
        let e = in_own_task(work).await.unwrap_err();
        assert!(matches!(e, ApiError::Internal(_)), "{e:?}");
        let resp = axum::response::IntoResponse::into_response(e);
        assert_eq!(resp.status(), axum::http::StatusCode::INTERNAL_SERVER_ERROR);
        let body = axum::body::to_bytes(resp.into_body(), 1 << 16)
            .await
            .unwrap();
        let body = String::from_utf8_lossy(&body);
        assert!(!body.contains("panic"), "{body}");
    }

    /// Node `n1` with `roles`, in a store of its own; its key, value and revision.
    async fn node(roles: serde_json::Value) -> (Held, AppState, Key, Vec<u8>, u64) {
        let dir = tempfile::TempDir::new().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state(&store, dir.path());
        let key = Key::new("platform", ["nodes", "n1"]).unwrap();
        let v = json!({"metadata": {"name": "n1", "scope": {"kind": "platform"}},
            "spec": {"roles": roles}, "status": {}});
        let value = serde_json::to_vec(&v).unwrap();
        let rev = store
            .put(key.clone(), value.clone(), Precondition::Absent)
            .await
            .unwrap();
        (Held { _dir: dir, store }, st, key, value, rev)
    }

    fn n1() -> Name {
        Name::new("n1").unwrap()
    }

    /// `value` (a node record) with `roles`.
    fn with_roles(value: &[u8], roles: serde_json::Value) -> Vec<u8> {
        let mut v = serde_json::from_slice::<serde_json::Value>(value).unwrap();
        v["spec"]["roles"] = roles;
        serde_json::to_vec(&v).unwrap()
    }

    /// A node update refuses nobody for not being an administrator key: its author is only logged.
    /// Whether the caller may make it is their permission's to say; to make the node a controller
    /// is asked apart, and is an administrator key's alone.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_service_account_can_change_a_node_s_roles() {
        let (held, st, key, _, _) = node(json!(["compute"])).await;
        let app = crate::testing::service_account(1);
        let update = async |roles: serde_json::Value| {
            let authorized = Extension(Authorized::of(app.clone()));
            let (path, by) = (Path("n1".into()), Extension(app.clone()));
            let body = Ok(Json(json!({"spec": {"roles": roles}})));
            update_node(State(st.clone()), path, by, authorized, body).await
        };
        let made = update(json!(["compute", "controller"])).await;
        assert!(
            matches!(made, Err(ApiError::PermissionDenied { permission, .. })
                if permission == Permission::PlatformNodesMakeController),
            "{made:?}"
        );
        let Json(answer) = update(json!([])).await.unwrap();
        assert!(answer.spec.roles.is_empty(), "{:?}", answer.spec);
        let stored = st.seam.get(&key).await.unwrap().unwrap();
        let stored: Node = decode(&st, stored).unwrap();
        assert!(stored.spec.roles.is_empty(), "{:?}", stored.spec);
        held.store.shutdown().await.unwrap();
    }

    /// A force that lands between the give-back's read of the removal record and its write
    /// refuses the give-back ("withdraw the force first"): the transaction's condition on the
    /// record fails, and the check made again from the record as it is now is the answer.
    /// Nothing is written: the node keeps its roles, the record its force.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_force_that_lands_first_refuses_the_give_back() {
        let (held, st, key, value, rev) = node(json!([])).await;
        let now = OffsetDateTime::now_utc();
        removal::change(&st.seam, &n1(), Role::Compute, |_| {
            Some(Removal::open(1, now))
        })
        .await
        .unwrap();
        let change = compute_change(&st, &n1(), false).await.unwrap();
        assert!(change.value.is_some(), "it would cancel the removal");
        // The force lands first.
        removal::change(&st.seam, &n1(), Role::Compute, |l| {
            l?.with_force(now, None, time::Duration::hours(1))
        })
        .await
        .unwrap();
        let given = with_roles(&value, json!(["compute"]));
        match role_write(&st, key.clone(), given, rev, change).await {
            Err(ApiError::FailedPrecondition(m)) => {
                assert!(m.contains("withdraw the force first"), "{m}")
            }
            other => panic!("{:?}", other.map(|r| r.map_err(|e| e.to_string()))),
        }
        let stored = st.seam.get(&key).await.unwrap().unwrap();
        assert_eq!((stored.revision, stored.value), (rev, value));
        let k = removal::removal_key(&n1(), Role::Compute).unwrap();
        let r = removal::decode_removal(&st.seam.get(&k).await.unwrap().unwrap().value).unwrap();
        assert!(r.force_waits() && !r.is_over(), "{r:?}");
        held.store.shutdown().await.unwrap();
    }

    /// The transaction of a change of `compute`, sent again after a first that committed it (a
    /// retry after an answer that was lost), fails its conditions and writes nothing: one removal
    /// opened, not two.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_role_transaction_sent_twice_writes_once() {
        let (held, st, key, value, rev) = node(json!(["compute"])).await;
        let change = compute_change(&st, &n1(), true).await.unwrap();
        let taken = with_roles(&value, json!([]));
        let first = st
            .seam
            .transact(role_transaction(key.clone(), taken.clone(), rev, &change))
            .await
            .unwrap();
        let k = removal::removal_key(&n1(), Role::Compute).unwrap();
        let after = st.seam.get(&k).await.unwrap().unwrap();
        assert_eq!(after.revision, first);
        let again = st
            .seam
            .transact(role_transaction(key.clone(), taken.clone(), rev, &change))
            .await;
        assert!(
            matches!(again, Err(StoreError::ConditionFailed { ref failed }) if failed.len() == 2),
            "{again:?}"
        );
        assert_eq!(st.seam.get(&k).await.unwrap().unwrap(), after);
        let stored = st.seam.get(&key).await.unwrap().unwrap();
        assert_eq!((stored.revision, stored.value), (first, taken));
        assert_eq!(removal::decode_removal(&after.value).unwrap().number, 1);
        held.store.shutdown().await.unwrap();
    }

    /// A removal of `compute` opened after the deletion's last check of the node (between its
    /// second look at what is on it and its write) fails the deletion; the node is then put back
    /// as it was before its decommission, not left decommissioned with its removal open.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_deletion_that_fails_after_the_decommission_puts_the_node_back() {
        let (held, st, key, value, _) = node(json!([])).await;
        let mut was: Node = serde_json::from_slice(&value).unwrap();
        let before = (was.status.phase, was.spec.placement);
        was.status.phase = NodePhase::Decommissioned;
        was.spec.placement = Placement::Ineligible;
        st.seam
            .put(
                key.clone(),
                serde_json::to_vec(&was).unwrap(),
                Precondition::None,
            )
            .await
            .unwrap();
        let now = OffsetDateTime::now_utc();
        removal::change(&st.seam, &n1(), Role::Compute, |_| {
            Some(Removal::open(1, now))
        })
        .await
        .unwrap();
        let r = finish_removal(&st, &n1(), key.clone(), Some(before)).await;
        assert!(
            matches!(&r, Err(ApiError::FailedPrecondition(m)) if m.contains("compute")),
            "{r:?}"
        );
        let now: Node =
            serde_json::from_slice(&st.seam.get(&key).await.unwrap().unwrap().value).unwrap();
        assert_eq!((now.status.phase, now.spec.placement), before);
        let k = removal::removal_key(&n1(), Role::Compute).unwrap();
        assert!(st.seam.get(&k).await.unwrap().is_some());
        held.store.shutdown().await.unwrap();
    }

    /// #602: a delete with the etag of the instance as it is, whose boot volume is written (its
    /// node's report) between the delete's read of it and its write, is tried again and done: the
    /// etag does not cover the volume. An instance changed there, or deleted and made again under its
    /// name, stays.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_delete_with_an_etag_is_tried_again_when_only_its_boot_volume_changed() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state(&store, dir.path());
        let scope = project_scope("acme", "web").unwrap();
        let vm = Name::new("vm").unwrap();
        let ikey = instance_key(&scope, &vm).unwrap();
        let mut segs = scope.segments();
        segs.extend(["volumes", "vm-boot"]);
        let vkey = store_key("storage", &segs).unwrap();
        let uid = Uuid::now_v7();
        let object = |name: &str, uid: Uuid, spec: serde_json::Value, status: serde_json::Value| {
            let meta = json!({"name": name, "scope": scope, "uid": uid, "generation": 1});
            serde_json::to_vec(&json!({"metadata": meta, "spec": spec, "status": status})).unwrap()
        };
        let disk = json!({"volume_type": "fast", "size_gib": 1, "keep": true});
        let spec = json!({"vcpus": 1, "memory_mib": 64, "boot_disk": disk});
        let instance = |uid: Uuid| object("vm", uid, spec.clone(), json!({}));
        let volume = |bytes: u64| {
            let owner = json!({"instance": uid, "delete_with_it": true});
            let spec = json!({"volume_type": "fast", "size_gib": 1});
            object(
                "vm-boot",
                uid,
                spec,
                json!({"owner": owner, "size_bytes": bytes}),
            )
        };
        let put =
            async |k: &Key, v: Vec<u8>| store.put(k.clone(), v, Precondition::None).await.unwrap();
        put(&vkey, volume(0)).await;

        // Changed there: the instance, the instance made again under its name (no etag, which would
        // refuse it), the volume.
        for changed in ["instance", "made again", "volume"] {
            let rev = put(&ikey, instance(uid)).await;
            let sent = (changed != "made again").then(|| etag(st.cluster, rev));
            let mut tries = 0;
            let r = delete_then(&st, &scope, &vm, sent, async || {
                tries += 1;
                match changed {
                    _ if tries > 1 => {}
                    "instance" => _ = put(&ikey, instance(uid)).await,
                    "made again" => _ = put(&ikey, instance(Uuid::now_v7())).await,
                    _ => _ = put(&vkey, volume(7)).await,
                }
            })
            .await;
            if changed != "volume" {
                match changed {
                    "instance" => assert!(matches!(r, Err(ApiError::Aborted(_))), "{r:?}"),
                    _ => assert!(matches!(r, Err(ApiError::NotFound(_))), "{r:?}"),
                }
                assert_eq!(tries, 1, "{changed}");
                assert!(store.get(&ikey).await.unwrap().is_some(), "{changed}");
                continue;
            }
            assert!(r.unwrap().done);
            assert_eq!(tries, 2);
            assert!(store.get(&ikey).await.unwrap().is_none());
            let left = store.get(&vkey).await.unwrap().unwrap();
            let left: serde_json::Value = serde_json::from_slice(&left.value).unwrap();
            assert_eq!(left["status"].get("owner"), None, "{left}");
            assert_eq!(left["status"]["size_bytes"], 7);
        }
        store.shutdown().await.unwrap();
    }

    /// An update whose instance is deleted and made again under its name, with the same spec and
    /// labels, between its read and its write is refused: the new one stays as it was made. After a
    /// status write there it is tried again and made.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_update_does_not_land_in_an_instance_made_again_under_its_name() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state(&store, dir.path());
        let scope = project_scope("acme", "web").unwrap();
        let vm = Name::new("vm").unwrap();
        let key = instance_key(&scope, &vm).unwrap();
        let instance = |uid: Uuid| {
            let meta = json!({"name": "vm", "scope": scope, "uid": uid, "generation": 1});
            let spec = json!({"vcpus": 1, "memory_mib": 64});
            serde_json::to_vec(&json!({"metadata": meta, "spec": spec, "status": {}})).unwrap()
        };
        let put = async |v| store.put(key.clone(), v, Precondition::None).await.unwrap();
        for made_again in [true, false] {
            let old = Uuid::now_v7();
            let now = if made_again { Uuid::now_v7() } else { old };
            put(instance(old)).await;
            let labels = json!({"labels": {"env": "dev"}});
            let upd = serde_json::from_value(labels).unwrap();
            let mut tries = 0;
            let r = update_then(&st, &scope, &vm, upd, async || {
                tries += 1;
                if tries == 1 {
                    put(instance(now)).await;
                }
            })
            .await;
            let stored = store.get(&key).await.unwrap().unwrap().value;
            if made_again {
                assert!(matches!(r, Err(ApiError::Aborted(_))), "{r:?}");
                assert_eq!((tries, stored), (1, instance(now)));
            } else {
                assert_eq!((tries, r.unwrap().metadata.uid), (2, old));
                assert_ne!(stored, instance(now));
            }
        }
        store.shutdown().await.unwrap();
    }

    /// Removal numbers that cannot grow refuse taking `compute` away with that reason (not "cannot
    /// be read").
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn exhausted_removal_numbers_refuse_taking_compute_away_and_say_why() {
        let (held, st, _, _, _) = node(json!(["compute"])).await;
        let now = OffsetDateTime::now_utc();
        let last = Removal {
            ended: Some((now, removal::End::Done)),
            ..Removal::open(u64::MAX, now)
        };
        st.seam
            .put(
                removal::removal_key(&n1(), Role::Compute).unwrap(),
                removal::encode_removal(&last).unwrap(),
                Precondition::Absent,
            )
            .await
            .unwrap();
        let r = compute_change(&st, &n1(), true).await;
        assert!(
            matches!(&r, Err(ApiError::FailedPrecondition(m)) if m.contains("exhausted")),
            "{:?}",
            r.err()
        );
        held.store.shutdown().await.unwrap();
    }

    /// A node changed out of its decommission since (another write put it back in service): the
    /// last step of its removal is aborted, nothing is deleted, and the node is left as that
    /// write made it (the put back finds it no longer decommissioned and changes nothing).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_node_changed_since_its_decommission_is_not_deleted_nor_put_back() {
        let (held, st, key, value, _) = node(json!([])).await;
        let mut was: Node = serde_json::from_slice(&value).unwrap();
        let before = (was.status.phase, was.spec.placement);
        was.status.phase = NodePhase::Decommissioned;
        was.spec.placement = Placement::Ineligible;
        let rev = st
            .seam
            .put(
                key.clone(),
                serde_json::to_vec(&was).unwrap(),
                Precondition::None,
            )
            .await
            .unwrap();
        let mut other = was.clone();
        other.status.phase = NodePhase::Active;
        let changed = serde_json::to_vec(&other).unwrap();
        st.seam
            .put(key.clone(), changed.clone(), Precondition::Revision(rev))
            .await
            .unwrap();
        let r = finish_removal(&st, &n1(), key.clone(), Some(before)).await;
        assert!(
            matches!(&r, Err(ApiError::Aborted(m)) if m.contains("the node changed")),
            "{r:?}"
        );
        assert_eq!(st.seam.get(&key).await.unwrap().unwrap().value, changed);
        held.store.shutdown().await.unwrap();
    }

    /// #181 (docs/SECURITY-NOTES.md, node identity / join): a node's removal deletes the join
    /// tokens bound to its name after its second check of what is on it and before the write that
    /// removes its record and identity; a failure to delete them puts the node back and stops.
    #[test]
    fn a_removal_deletes_its_tokens_before_its_record_and_identity_go() {
        let src = include_str!("handlers.rs");
        let at = src.find("async fn remove_node(").expect("remove_node");
        let body = &src[at..];
        let body = &body[..body.find("\n}\n").expect("its end")];
        let mut at = 0;
        for step in [
            "match on_node(&st, &n).await {",
            "match crate::join_tokens::delete_bound_to(&st, &n).await {",
            "undecommission(st.seam.clone(), key, was).await;",
            "return Err(e);",
            "finish_removal(&st, &n, key, decommissioned).await?;",
        ] {
            at += body[at..]
                .find(step)
                .unwrap_or_else(|| panic!("remove_node lacks {step:?} in its place"));
        }
    }
}
