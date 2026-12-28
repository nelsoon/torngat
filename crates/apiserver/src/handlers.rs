//! Request handlers.

use std::collections::BTreeMap;
use std::convert::Infallible;

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Extension, FromRequest, Path, Query, Request, State};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use torngat_api::compute::{Instance, InstancePhase, InstanceSpec, InstanceStatus, PowerState};
use torngat_api::node::Node;
use torngat_api::operation::{Operation, OperationError, OperationVerb};
use torngat_api::view::InstanceView;
use torngat_api::{Etag, Name, Object, Scope};
use torngat_store::{
    Condition, Key, Operation as Write, Prefix, StoreError, Transaction, Versioned,
};
use uuid::Uuid;

use crate::answer::Show;
use crate::auth::Authorized;
use crate::constraints::Asks;
use crate::creates::{NotMade, RequestId, create_in, with_new_uid};
use crate::crud::{
    CAS_RETRIES, Change, Input, Kind, invalid, new_object, put_held, retry_wait, update_object,
};
use crate::merge::{Update, server_set_in};
use crate::pages::Found;
use crate::revision::{check_etag, etag};
use crate::tenancy::delete::is_stopped;
use crate::tenancy::{Resolved, scope_of, uid_now};
use crate::{ApiError, AppState};

pub(crate) fn name(kind: &str, s: &str) -> Result<Name, ApiError> {
    Name::new(s).map_err(|e| ApiError::InvalidArgument(format!("invalid {kind} name: {e}")))
}

/// Said of a request body that does not read. Fixed: the parser's text can repeat a value or a
/// field name of the body, which may be key text sent by mistake (owner's decision Q452 a, #257).
pub(crate) const UNREADABLE_BODY: &str =
    "invalid request body: it is not the JSON this request takes (what was sent is not repeated)";

/// The body of a request, or [`UNREADABLE_BODY`]. A refusal that is not about what the body holds
/// (no JSON content type, a body over the size limit) keeps axum's own text, which names none of it.
///
/// A create with what the server sets is told so. Its reader can say it only in the parser's error,
/// whose text is looked at here and never shown ([`server_set_in`]).
pub(crate) fn body<T>(b: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    b.map(|Json(t)| t).map_err(|e| match e {
        JsonRejection::MissingJsonContentType(_) | JsonRejection::BytesRejection(_) => {
            ApiError::InvalidArgument(format!("invalid request body: {}", e.body_text()))
        }
        e => {
            let said = server_set_in(&e.body_text());
            let said = said.unwrap_or_else(|| UNREADABLE_BODY.into());
            ApiError::InvalidArgument(said)
        }
    })
}

/// A body that may be left out: an empty one, whatever its content type, is `{}`.
pub(crate) struct OrEmpty<T>(pub(crate) Result<Json<T>, JsonRejection>);

impl<T: Default + DeserializeOwned, S: Send + Sync> FromRequest<S> for OrEmpty<T> {
    type Rejection = Infallible;

    async fn from_request(req: Request, st: &S) -> Result<Self, Infallible> {
        let (head, sent) = req.into_parts();
        // With the request's extensions: the bound on a body's size is one of them.
        let mut whole = Request::new(sent);
        *whole.extensions_mut() = head.extensions.clone();
        Ok(Self(match Bytes::from_request(whole, st).await {
            Ok(sent) if sent.is_empty() => Ok(Json(T::default())),
            Ok(sent) => Json::from_request(Request::from_parts(head, sent.into()), st).await,
            Err(e) => Err(e.into()),
        }))
    }
}

pub(crate) fn query<T>(q: Result<Query<T>, QueryRejection>) -> Result<T, ApiError> {
    q.map(|Query(t)| t)
        .map_err(|e| ApiError::InvalidArgument(format!("invalid query: {}", e.body_text())))
}

pub(crate) fn store_key(keyspace: &str, segs: &[&str]) -> Result<Key, ApiError> {
    Key::new(keyspace, segs.iter().copied()).map_err(|e| ApiError::Internal(e.to_string()))
}

/// The instances of every project.
pub(crate) const INSTANCES: Kind = Kind {
    keyspace: "compute",
    segment: "instances",
    path: "instances",
};

pub(crate) fn instance_key(scope: &Scope, n: &Name) -> Result<Key, ApiError> {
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

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct CreateQuery {
    instance_id: String,
    request_id: Option<Uuid>,
}

/// What the request id of an instance's create was used for: what was asked, and its operation.
/// Written with the instance, and never after: the instance may change since.
///
/// The user data is kept as its SHA-256 only: the record goes only with its project, and it must not
/// hold what a tenant wrote there once the instance is deleted.
#[derive(Debug, Clone, Deserialize, Serialize)]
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
    pub(crate) fn new(target: String, operation: Uuid, input: &Input<InstanceSpec>) -> Self {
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
}

impl Asked for RequestRecord {
    const SEGMENT: &'static str = "requests";

    fn target(&self) -> &str {
        &self.target
    }

    fn operation(&self) -> Uuid {
        self.operation
    }

    fn asks_as(&self, other: &Self) -> bool {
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
    b: Result<Json<Input<InstanceSpec>>, JsonRejection>,
) -> Result<Show<Operation>, ApiError> {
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
        .map(Show)
}

/// The rest of [`create_instance`], once its request is checked, in its project as resolved.
pub(crate) async fn create(
    st: AppState,
    within: Resolved,
    n: Name,
    input: Input<InstanceSpec>,
    request_id: Option<Uuid>,
) -> Result<Operation, ApiError> {
    let scope = &within.scope()?;
    let target = resource_path(scope, "instances", &n);
    let id = Uuid::now_v7();
    let mut op = Operation::in_project(
        scope,
        within.uid,
        id,
        OperationVerb::Create,
        target.clone(),
        now(),
    );
    op.request_id = request_id;
    let status = InstanceStatus {
        pending_operation: Some(id),
        ..InstanceStatus::default()
    };
    let asked = request_id.map(|_| RequestRecord::new(target, id, &input));
    create_followed(st, within, &INSTANCES, (n, input), (op, status), asked).await
}

/// What the request id of a create that answers an operation was used for: what was asked, and its
/// operation. Written with the object, and never after: the object may change since.
pub(crate) trait Asked: Clone + Serialize + DeserializeOwned + Send + Sync {
    /// Where the records of the kind are: `ops/<segment>`.
    const SEGMENT: &'static str;
    fn target(&self) -> &str;
    fn operation(&self) -> Uuid;
    /// Whether both ask for the same.
    fn asks_as(&self, other: &Self) -> bool;
}

/// Makes the object `n` of `kind` in a project with this `status`, and answers `op`, the operation of
/// its create, or that of the earlier create with the same request id (`op.request_id`), which `asked`
/// is what this one says of.
pub(crate) async fn create_followed<S, So, R>(
    st: AppState,
    within: Resolved,
    kind: &'static Kind,
    (n, input): (Name, Input<S>),
    (op, status): (Operation, So),
    asked: Option<R>,
) -> Result<Operation, ApiError>
where
    S: Serialize + Asks + Clone + Send + Sync,
    So: Serialize + Clone + Send + Sync,
    R: Asked,
{
    let scope = &within.scope()?;
    let key = kind.key(scope, &n)?;
    let request = op.request_id.zip(asked);
    let request = request.map(|(id, asked)| (RequestId::new(R::SEGMENT, &within, id), asked));
    // The object, its operation and the record of the request id in one write (#157, owner's
    // decision Q297 a+; #555): concurrent and repeated creates with one id (AIP-155) all answer
    // the operation of the one that made the object.
    let operation = Write::Put {
        key: op_key(scope, op.id)?,
        value: serde_json::to_vec(&op)?,
    };
    // What each attempt borrows.
    let (st, within, n, key, input, status) = (&st, &within, &n, &key, &input, &status);
    let (operation, op, request) = (&operation, &op, &request);
    with_new_uid(st, within.by.principal(), |uid| async move {
        let mut request = request.clone();
        let object = (scope.clone(), n.clone(), uid.uid());
        let obj = new_object(object, input.clone(), status.clone())?;
        let object = (key.clone(), serde_json::to_vec(&obj)?);
        for _ in 0..CAS_RETRIES {
            let claim = request.as_ref().map(|(r, asked)| r.claim(asked));
            let claim = claim.transpose()?;
            let (object, operation) = (object.clone(), Some(operation.clone()));
            match create_in(st, within, object, operation, claim, &obj).await? {
                Ok(_) => {
                    uid.used();
                    return Ok(op.clone());
                }
                Err(NotMade::NameTaken) => return Err(ApiError::AlreadyExists(op.target.clone())),
                Err(NotMade::IdUsed) => {}
            }
            if let Some((r, asked)) = &mut request
                && let Some((earlier, _)) = r.earlier(st).await?
            {
                return replay(st, scope, kind, earlier, asked).await;
            }
        }
        Err(ApiError::Aborted("the request id changed; retry".into()))
    })
    .await
}

/// The key of the operation `id` of `scope`.
pub(crate) fn op_key(scope: &Scope, id: Uuid) -> Result<Key, ApiError> {
    torngat_seam::operation_key(scope, id).map_err(|e| ApiError::Internal(e.to_string()))
}

/// Answers the create `asked`, whose request id was used by an earlier one in the same project,
/// `rec` its record.
///
/// Its reads must stay linearizable (`Store::get`): with a stale read, the operation's second read
/// could miss an operation written with an instance already seen, and answer a false
/// `AlreadyExists` to the request that made it.
async fn replay<R: Asked>(
    st: &AppState,
    scope: &Scope,
    kind: &Kind,
    rec: R,
    asked: &R,
) -> Result<Operation, ApiError> {
    if !rec.asks_as(asked) {
        return Err(ApiError::InvalidArgument(
            "request_id was already used for a different request".into(),
        ));
    }
    match get_op(st, scope, rec.operation()).await {
        Ok(op) => Ok(op),
        Err(ApiError::NotFound(_)) => {
            // Removed, 30 days after it ended, since the record was read: the next try finds neither.
            // Else not expected: the record, the operation and the instance are written together
            // (#157, #555), and the first two are removed together. The id is never taken for unused
            // then, which could make the instance twice.
            // No object: the client is asked to retry. One whose operation is still missing
            // after it was seen is not this request's: its name is taken.
            if !target_exists(st, kind, rec.target()).await? {
                return Err(ApiError::Unavailable);
            }
            match get_op(st, scope, rec.operation()).await {
                Err(ApiError::NotFound(_)) => Err(ApiError::AlreadyExists(rec.target().to_owned())),
                found => found,
            }
        }
        Err(e) => Err(e),
    }
}

async fn target_exists(st: &AppState, kind: &Kind, target: &str) -> Result<bool, ApiError> {
    // `target` was built by `resource_path` from validated names.
    let segs: Vec<&str> = target.split('/').collect();
    let k = store_key(kind.keyspace, &segs)?;
    Ok(st.seam.get(&k).await?.is_some())
}

pub async fn get_instance(
    State(st): State<AppState>,
    Path((org, project, instance)): Path<(String, String, String)>,
) -> Result<Show<InstanceView>, ApiError> {
    let i = load_instance(&st, &org, &project, &instance).await?;
    read_as(&st, &project_scope(&org, &project)?, i)
        .await
        .map(Show)
}

/// An instance of the project `of` as a `GET` answers it, which is what an update compares with.
async fn read_as(st: &AppState, of: &Scope, i: Instance) -> Result<InstanceView, ApiError> {
    let mut i = [shown(i)];
    say_frozen(st, of, &mut i).await?;
    let [i] = i;
    Ok(i.into())
}

/// What an instance that is on no node says while a freeze keeps it from starting. One on a node
/// says it by its node's report.
const NOT_STARTED: &str =
    "not started: the project or organization is frozen by the platform's operator";

/// Gives those of `instances`, of the project `of`, that a freeze keeps on no node, the message
/// that says why. The freezes are read only when there is such an instance.
async fn say_frozen(st: &AppState, of: &Scope, instances: &mut [Instance]) -> Result<(), ApiError> {
    let waits = |i: &&mut Instance| {
        i.status.node.is_none()
            && i.metadata.delete_time.is_none()
            && i.spec.power_state == PowerState::Running
    };
    let mut waiting = instances.iter_mut().filter(waits).peekable();
    if waiting.peek().is_some() && is_stopped(st, of).await? {
        for i in waiting {
            i.status.message = Some(NOT_STARTED.to_owned());
        }
    }
    Ok(())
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
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct ListQuery {
    pub(crate) page_size: Option<usize>,
    pub(crate) page_token: Option<String>,
}

pub(crate) use torngat_api::view::List as ListResponse;

pub async fn list_instances(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    q: Result<Query<ListQuery>, QueryRejection>,
) -> Result<Show<ListResponse<InstanceView>>, ApiError> {
    let scope = &authorized.scope_there()?;
    let q = query(q)?;
    let key = |n: &Name| instance_key(scope, n);
    let found = list(&st, q, &instances_prefix(scope)?, key).await?;
    let mut found = found.map(|i| Ok(shown(i)))?;
    say_frozen(&st, scope, found.items_mut()).await?;
    Ok(Json(found.page()).into())
}

/// The objects directly below `prefix` for one page of them. `key` is the key of a name under it.
pub(crate) async fn list<S, So>(
    st: &AppState,
    q: ListQuery,
    prefix: &Prefix,
    key: impl Fn(&Name) -> Result<Key, ApiError>,
) -> Result<Found<Object<S, So>>, ApiError>
where
    S: serde::de::DeserializeOwned,
    So: serde::de::DeserializeOwned + Default,
{
    let rows = page(st, q, prefix, key).await?;
    rows.map(|(_, v)| decode(st, v))
}

/// The name of the object at `key`.
pub(crate) fn last_segment(key: &Key) -> &str {
    key.as_str().rsplit('/').next().unwrap_or_default()
}

/// The same, as the token of a page that ends at it.
pub(crate) fn name_of(key: &Key) -> String {
    last_segment(key).to_owned()
}

/// What [`list`] reads, not decoded: the page's keys and values.
pub(crate) async fn page(
    st: &AppState,
    q: ListQuery,
    prefix: &Prefix,
    key: impl Fn(&Name) -> Result<Key, ApiError>,
) -> Result<Found<(Key, Versioned)>, ApiError> {
    // The page token is the last returned name; it is validated like any name.
    let after = q
        .page_token
        .as_deref()
        .map(|t| name("page_token", t).and_then(|n| key(&n)))
        .transpose()?;
    Found::read(st, prefix, after.as_ref(), q.page_size, name_of).await
}

/// The key that the page token `token` of a list across projects names: the last one before the page,
/// without its keyspace, as its name alone does not say its project ([`token_of`]).
pub(crate) fn key_of_token(prefix: &Prefix, token: &str) -> Result<Key, ApiError> {
    let keyspace = prefix.as_str().split('/').next().unwrap_or_default();
    let key = Key::new(keyspace, token.split('/')).ok();
    key.filter(|k| k.has_prefix(prefix))
        .ok_or_else(|| invalid("invalid page_token"))
}

/// The page token to go on after `last` ([`key_of_token`]).
pub(crate) fn token_of(last: &Key) -> String {
    let path = last.as_str().split_once('/');
    path.map_or_else(String::new, |(_, path)| path.to_owned())
}

pub async fn update_instance(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, project, instance)): Path<(String, String, String)>,
    b: Result<Json<Update<InstanceSpec>>, JsonRejection>,
) -> Result<Show<InstanceView>, ApiError> {
    let scope = project_scope(&org, &project)?;
    let n = name("instance", &instance)?;
    let Json(changed) = update_then(&st, &by, &scope, &n, body(b)?, async || {}).await?;
    let mut changed = [shown(changed)];
    // The change is made: a freeze that cannot be read now is no error of it. Then nothing is said of
    // why the instance waits, as what is stored may be older than the freeze.
    if let Err(e) = say_frozen(&st, &scope, &mut changed).await {
        tracing::warn!(error = %e, "whether a changed instance waits under a freeze is not known");
        changed[0].status.message = None;
    }
    let [changed] = changed;
    Ok(Show(changed.into()))
}

/// [`update_instance`] of the instance `n` in `scope`, with `between` run in each attempt after its
/// read and before the write (a test's seam for what changes there).
async fn update_then(
    st: &AppState,
    by: &Authorized,
    scope: &Scope,
    n: &Name,
    upd: Update<InstanceSpec>,
    between: impl AsyncFn(),
) -> Result<Json<Instance>, ApiError> {
    let by = by.changing()?;
    let check = async |old: Instance, new: InstanceSpec| {
        if old.spec.power_state != new.power_state {
            return Err(ApiError::InvalidArgument(POWER_BY_METHOD.into()));
        }
        old.may_resize(&new)?;
        Ok(old.spec.validate_update(&old.status, &new)?)
    };
    let write = async |mut change: Change<Instance>| {
        // A start that is asked was held to the limits as the instance that runs, and is not held to
        // them again as it is granted: until then the instance changes as one that runs (#145).
        if change.old.status.start_asked {
            change.old.spec.power_state = PowerState::Running;
            change.new.spec.power_state = PowerState::Running;
        }
        between().await;
        put_held(st, &by, scope, change).await
    };
    let read = |v| decode(st, v);
    let show = |vm| read_as(st, scope, vm);
    let at = INSTANCES.at(scope, n)?;
    update_object(st, at, upd, (&by, show), read, check, write).await
}

/// Said of a change of `spec.power_state`.
const POWER_BY_METHOD: &str = "spec.power_state does not change by a PATCH: send \
     POST .../instances/{instance}:start or POST .../instances/{instance}:stop";

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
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
    Extension(by): Extension<Authorized>,
    Path((org, project, instance)): Path<(String, String, String)>,
    q: Result<Query<DeleteQuery>, QueryRejection>,
) -> Result<Show<Operation>, ApiError> {
    let scope = project_scope(&org, &project)?;
    let n = name("instance", &instance)?;
    let sent = query(q)?.etag.map(Etag);
    delete_then(&st, &by, &scope, &n, sent, async || {})
        .await
        .map(Show)
}

/// [`delete_instance`] of the instance `n` in `scope`, with `between` run in each attempt after its
/// reads and before the write (a test's seam for what changes there).
async fn delete_then(
    st: &AppState,
    by: &Authorized,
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
            return delete_op(st, scope, id, target).await;
        }
        etag?;
        let now = now();
        // Read after the instance, which is written on its revision: a project is deleted only once
        // it is empty, so this is the uid of the project the instance is in. That project may be
        // being deleted, or there may be none (an instance from before projects were objects): then
        // no operation can say whose it is.
        let project = uid_now(st, scope).await?;
        // The id is new: nothing else writes its key.
        let mut op = new_operation(
            scope,
            project,
            Uuid::now_v7(),
            OperationVerb::Delete,
            &target,
            now,
        );
        if inst.status.node.is_some() {
            op.message = Some(WAITING.to_owned());
        } else {
            op = op.ended(None, now);
        }
        // What is written with the instance: the end of a create still in flight, cancelled, and
        // the delete's operation.
        let pending = inst.status.pending_operation;
        let with = async {
            let created = match pending {
                Some(id) => {
                    let end = (Some(cancelled("instance")), &*target);
                    let of = (id, OperationVerb::Create);
                    end_open(st, scope, project, of, end, now).await?
                }
                None => None,
            };
            let (conditions, mut writes): (Vec<_>, Vec<_>) = created.into_iter().unzip();
            writes.push(Write::Put {
                key: op_key(scope, op.id)?,
                value: serde_json::to_vec(&op)?,
            });
            between().await;
            Ok::<_, ApiError>((conditions, writes))
        };
        let written = match inst.status.node {
            // With what becomes of its boot disk (#602).
            None => torngat_seam::remove_instance(by, &inst, rev, with).await,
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
                let written = by.transact(Transaction::new(conditions, writes)).await;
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
            Err(ApiError::Aborted(_)) if attempts > 0 && !by.refused() => {
                retry_wait(CAS_RETRIES - attempts).await;
            }
            Err(e) => return Err(e),
        }
    }
}

/// What the operation of a delete or a stop says while it waits. It does not name the node: tenants are
/// not told where their instances run.
pub(crate) const WAITING: &str = "waiting for the instance's node to stop it";

/// A new operation, not done, of the project `scope` with this uid, or with none where no project is; or
/// of the platform.
pub(crate) fn new_operation(
    scope: &Scope,
    uid: Option<Uuid>,
    id: Uuid,
    verb: OperationVerb,
    target: &str,
    now: OffsetDateTime,
) -> Operation {
    let target = target.to_owned();
    match uid {
        Some(uid) => Operation::in_project(scope, uid, id, verb, target, now),
        None => {
            if *scope != Scope::Platform {
                tracing::warn!(operation = %id, "recorded without its project, which is not there");
            }
            Operation::of_unknown_project(scope, id, verb, target, now)
        }
    }
}

/// How the create ends of what is deleted before it was over.
pub(crate) fn cancelled(what: &str) -> OperationError {
    OperationError {
        code: "CANCELLED".into(),
        reason: None,
        message: format!("the {what} was deleted"),
    }
}

/// What a delete or a stop writes to end the operation `id` still open on its target with this `error`,
/// on the condition that it is as read; nothing if it already finished. One that is missing (recorded by
/// an earlier version, at another key) or does not decode is made again, as one of `verb` in the project
/// `uid`, which was read after the target: neither holds up what takes its place.
pub(crate) async fn end_open(
    st: &AppState,
    scope: &Scope,
    uid: Option<Uuid>,
    (id, verb): (Uuid, OperationVerb),
    (error, target): (Option<OperationError>, &str),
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
        tracing::warn!(operation = %id, "an open operation does not decode: made again, ended");
    }
    let as_read = torngat_seam::allocations::as_read(&key, read.as_ref());
    let op = stored
        .unwrap_or_else(|| new_operation(scope, uid, id, verb, target, now))
        .ended(error, now);
    let value = serde_json::to_vec(&op)?;
    Ok(Some((as_read, Write::Put { key, value })))
}

// ---------- operations ----------

fn no_operation(id: Uuid) -> ApiError {
    ApiError::NotFound(format!("operations/{id}"))
}

pub(crate) async fn get_op(st: &AppState, scope: &Scope, id: Uuid) -> Result<Operation, ApiError> {
    let v = st
        .seam
        .get(&op_key(scope, id)?)
        .await?
        .ok_or_else(|| no_operation(id))?;
    Ok(serde_json::from_slice(&v.value)?)
}

/// The operation `id` that `target`, which is being deleted, names.
pub(crate) async fn delete_op(
    st: &AppState,
    scope: &Scope,
    id: Uuid,
    target: String,
) -> Result<Operation, ApiError> {
    match get_op(st, scope, id).await {
        Err(ApiError::NotFound(_)) => {
            tracing::error!(operation = %id, %target, "a delete goes on, its operation's record is lost");
            Err(ApiError::OperationLost(target))
        }
        found => found,
    }
}

/// The id of an operation in a path, or in a page token (`what`).
pub(crate) fn operation_id(what: &str, id: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(id).map_err(|_| ApiError::InvalidArgument(format!("invalid {what}")))
}

/// Whether `op` is of the project with this uid; never when there is no project.
fn is_of(op: &Operation, uid: Option<Uuid>) -> bool {
    uid.is_some() && op.project_uid == uid
}

/// An operation of the project in the path, which can be one that is being deleted. Every other id
/// has one answer, that of an id nobody made (#555, owner's decision Q505 b): one of another project
/// or of the platform is not under this project's key, and one of an earlier project of the name, or
/// recorded without its project, says another uid.
pub async fn get_operation(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path((_, _, id)): Path<(String, String, String)>,
) -> Result<Show<Operation>, ApiError> {
    let id = operation_id("operation id", &id)?;
    let uid = authorized.uid()?;
    let op = get_op(&st, &scope_of(&authorized.node()?.of)?, id).await?;
    if !is_of(&op, uid) {
        return Err(no_operation(id));
    }
    Ok(Show(op))
}

/// The operations of the project in the path, in the order of their ids, which is that of the times
/// they were made. A page leaves out what [`get_operation`] does not find, so it can be shorter than
/// asked, or empty, and not be the last.
pub async fn list_operations(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    q: Result<Query<ListQuery>, QueryRejection>,
) -> Result<Show<ListResponse<Operation>>, ApiError> {
    let of = &authorized.scope_there()?;
    let uid = authorized.uid()?;
    let prefix = Prefix::new("ops", [&["operations"][..], &of.segments()].concat())
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let q = query(q)?;
    let after = |token: &str| op_key(of, operation_id("page_token", token)?);
    let after = q.page_token.as_deref().map(after).transpose()?;
    let found = Found::read(&st, &prefix, after.as_ref(), q.page_size, name_of).await?;
    let found = found.filter_map(|(_, v)| {
        let op: Operation = serde_json::from_slice(&v.value)?;
        Ok(is_of(&op, uid).then_some(op))
    })?;
    Ok(Show(found.page()))
}

// ---------- nodes, for both sides (their routes: `crate::platform::nodes`) ----------

pub(crate) fn node_key(n: &Name) -> Result<Key, ApiError> {
    store_key("platform", &["nodes", n.as_str()])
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

pub async fn get_version() -> Json<torngat_api::version::VersionInfo> {
    Json(torngat_api::version::VersionInfo::current())
}

#[cfg(all(test, feature = "test-util"))]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::auth::proof::let_in;
    use serde_json::json;
    use torngat_store::Precondition;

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

    /// #602: a delete with the etag of the instance as it is, whose boot volume is written (its
    /// node's report) between the delete's read of it and its write, is tried again and done: the
    /// etag does not cover the volume. An instance changed there, or deleted and made again under its
    /// name, stays.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_delete_with_an_etag_is_tried_again_when_only_its_boot_volume_changed() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state_of(crate::routes::Side::Tenant, &store, dir.path());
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
            let by = let_in(&st, &scope).await.unwrap();
            let r = delete_then(&st, &by, &scope, &vm, sent, async || {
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

    /// What only the platform sets is compared at each attempt with the object as it is read for that
    /// one: when a report came first, the status sent is not the object's any more.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_attempt_made_again_compares_again() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state(&store, dir.path());
        let scope = project_scope("acme", "web").unwrap();
        let vm = Name::new("vm").unwrap();
        let key = instance_key(&scope, &vm).unwrap();
        let uid = Uuid::now_v7();
        let instance = |phase: &str| {
            let meta = json!({"name": "vm", "scope": scope, "uid": uid, "generation": 1});
            let spec = json!({"vcpus": 1, "memory_mib": 64});
            let status = json!({"phase": phase});
            serde_json::to_vec(&json!({"metadata": meta, "spec": spec, "status": status})).unwrap()
        };
        let put = async |v| store.put(key.clone(), v, Precondition::None).await.unwrap();
        for reported in ["running", "pending"] {
            put(instance("pending")).await;
            let body = json!({"labels": {"env": "dev"}, "status": {"phase": "pending"}});
            let upd = serde_json::from_value(body).unwrap();
            let tries = std::sync::atomic::AtomicUsize::new(0);
            let by = let_in(&st, &scope).await.unwrap();
            let r = update_then(&st, &by, &scope, &vm, upd, async || {
                if tries.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                    put(instance(reported)).await;
                }
            })
            .await;
            let stored = store.get(&key).await.unwrap().unwrap().value;
            if reported == "running" {
                let Err(ApiError::InvalidArgument(said)) = r else {
                    panic!("{r:?}");
                };
                assert!(said.starts_with("status.phase is not what"), "{said}");
                assert_eq!((tries.into_inner(), stored), (1, instance(reported)));
            } else {
                assert_eq!((tries.into_inner(), r.unwrap().metadata.uid), (2, uid));
            }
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
        let st = crate::testing::state_of(crate::routes::Side::Tenant, &store, dir.path());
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
            let tries = std::sync::atomic::AtomicUsize::new(0);
            let by = let_in(&st, &scope).await.unwrap();
            let r = update_then(&st, &by, &scope, &vm, upd, async || {
                if tries.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                    put(instance(now)).await;
                }
            })
            .await;
            let stored = store.get(&key).await.unwrap().unwrap().value;
            if made_again {
                assert!(matches!(r, Err(ApiError::Aborted(_))), "{r:?}");
                assert_eq!((tries.into_inner(), stored), (1, instance(now)));
            } else {
                assert_eq!((tries.into_inner(), r.unwrap().metadata.uid), (2, old));
                assert_ne!(stored, instance(now));
            }
        }
        store.shutdown().await.unwrap();
    }

    /// Q845: that an instance is stopped is a condition of the write that changes its size. A start that
    /// is asked, or granted, between the read and the write refuses it, and stays as it was written; after
    /// another report of the stopped instance there the change is tried again and made.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_start_between_the_read_and_the_write_refuses_a_new_size() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state_of(crate::routes::Side::Tenant, &store, dir.path());
        let scope = project_scope("acme", "web").unwrap();
        let vm = Name::new("vm").unwrap();
        let key = instance_key(&scope, &vm).unwrap();
        let uid = Uuid::now_v7();
        let instance = |power: &str, generation: u64, more: serde_json::Value| {
            let meta = json!({"name": "vm", "scope": scope, "uid": uid, "generation": generation});
            let spec = json!({"vcpus": 1, "memory_mib": 64, "power_state": power});
            let mut status = json!({"node": "n1", "phase": "stopped", "observed_generation": 1});
            for (field, value) in more.as_object().unwrap() {
                status[field] = value.clone();
            }
            serde_json::to_vec(&json!({"metadata": meta, "spec": spec, "status": status})).unwrap()
        };
        let put = async |v| store.put(key.clone(), v, Precondition::None).await.unwrap();
        for (between, may) in [
            (instance("stopped", 1, json!({"start_asked": true})), false),
            (instance("running", 2, json!({"phase": "scheduled"})), false),
            (instance("stopped", 1, json!({"parked": true})), true),
        ] {
            put(instance("stopped", 1, json!({}))).await;
            let upd = serde_json::from_value(json!({"spec": {"memory_mib": 128}})).unwrap();
            let tries = std::sync::atomic::AtomicUsize::new(0);
            let by = let_in(&st, &scope).await.unwrap();
            let r = update_then(&st, &by, &scope, &vm, upd, async || {
                if tries.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                    put(between.clone()).await;
                }
            })
            .await;
            let stored = store.get(&key).await.unwrap().unwrap().value;
            if may {
                assert_eq!((tries.into_inner(), r.unwrap().spec.memory_mib), (2, 128));
            } else {
                assert!(matches!(r, Err(ApiError::FailedPrecondition(_))), "{r:?}");
                assert_eq!((tries.into_inner(), stored), (1, between));
            }
        }
        store.shutdown().await.unwrap();
    }
}
