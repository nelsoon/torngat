//! Organizations and projects (#555): their records, their state keys, and the check that a write
//! in one of them is made in the one the request saw.
//!
//! In the keyspace `tenancy`, each object has a record, `organizations/<org>` or
//! `orgs/<org>/projects/<project>`, and beside it a state key, under `state/`
//! ([`torngat_api::tenancy::StateKey`]): which object has the name now (its uid), and whether it is
//! being deleted. A create writes both in one transaction, on the condition that the state key is
//! absent; a change of the record leaves the state key as it is. So the revision of a state key
//! names one object in one state, and a write conditioned on it ([`transact_within`]) is made in that
//! object while it is not being deleted, or not at all. No revision is stored: revisions start
//! again after a restore.
//!
//! The deletes are in [`delete`], the platform's own organization in [`platform`]. There
//! are no folders yet (R3-2e): a `parent` is refused.

use std::collections::{BTreeMap, HashMap};

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, Path, State};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use torngat_api::tenancy::{
    Organization, OrganizationSpec, OrganizationStatus, Project, ProjectSpec, ProjectStatus,
    State as Life, StateKey, TenancyError, TenancyKind, TenancyPhase, Unreadable,
    validate_organization_name,
};
use torngat_api::{Name, Object, Scope};
use torngat_iam::Principal;
use torngat_store::{Condition, Key, Operation, Prefix, StoreError, Transaction, Versioned};
use uuid::Uuid;

use crate::auth::Authorized;
use crate::crud::{
    CAS_RETRIES, Input, Kind, Params, Update, invalid, new_object, retry_wait, strict,
};
use crate::handlers::{
    DEFAULT_PAGE, ListQuery, ListResponse, body, decode, in_own_task, last_segment, name, page,
    project_scope, query, store_key,
};
use crate::revision::etag;
use crate::{ApiError, AppState};

mod delete;
mod platform;

pub use delete::{delete_organization, delete_project};
pub(crate) use platform::refuse_for_the_platform_s;
pub use platform::{
    LOOK_EVERY, PlatformOrganization, ensure_platform_organization, ensure_while_leading,
};

pub(crate) type Body<T> = Result<Json<T>, JsonRejection>;

const ORGANIZATIONS: Kind = Kind {
    keyspace: "tenancy",
    segment: "organizations",
    path: "organizations",
};
const PROJECTS: Kind = Kind {
    keyspace: "tenancy",
    segment: "projects",
    path: "projects",
};

impl From<TenancyError> for ApiError {
    fn from(e: TenancyError) -> Self {
        invalid(e)
    }
}

// ---------- the state key ----------

/// The path of an organization or a project, for messages and the log.
pub(crate) fn path(of: &Scope) -> String {
    of.segments().join("/")
}

/// Where the record of an organization or a project is: its kind, the scope it is in, its name.
fn record_of(of: &Scope) -> Result<(&'static Kind, Scope, &Name), ApiError> {
    match of {
        Scope::Platform => Err(ApiError::Internal("the platform has no record".into())),
        Scope::Organization { org } => Ok((&ORGANIZATIONS, Scope::Platform, org)),
        Scope::Project { org, project } => {
            let org = Scope::Organization { org: org.clone() };
            Ok((&PROJECTS, org, project))
        }
    }
}

/// The segments of the state keys of the `kind`s in `scope`.
fn state_segments<'a>(kind: &Kind, scope: &'a Scope) -> Vec<&'a str> {
    let mut segs = vec!["state"];
    segs.extend(kind.segments(scope));
    segs
}

/// The key of the record of an organization or a project.
pub(crate) fn record_key(of: &Scope) -> Result<Key, ApiError> {
    let (kind, scope, n) = record_of(of)?;
    kind.key(&scope, n)
}

pub(crate) fn state_key(of: &Scope) -> Result<Key, ApiError> {
    record_of(of)?;
    torngat_seam::tenancy_state_key(of).map_err(|e| ApiError::Internal(e.to_string()))
}

/// A value of this keyspace that cannot be read, or that does not agree with the one beside it:
/// `503`, the reason in the log. Never taken for absent, which would make the name free.
pub(crate) fn unreadable(of: &str, why: impl std::fmt::Display) -> ApiError {
    tracing::error!(object = of, error = %why, "a stored tenancy record cannot be used");
    ApiError::Unavailable
}

/// The state key of the organization or project `of`.
pub(crate) fn read_state(of: &Scope, v: &Versioned) -> Result<StateKey, Unreadable> {
    let kind = match of {
        Scope::Project { .. } => TenancyKind::Project,
        _ => TenancyKind::Organization,
    };
    StateKey::decode(kind, &v.value)
}

fn decode_state(of: &Scope, v: &Versioned) -> Result<StateKey, ApiError> {
    read_state(of, v).map_err(|e| unreadable(&path(of), e))
}

/// The record of `of`. Why it does not decode is not said, as that may quote its texts.
fn decode_record<S, So>(st: &AppState, of: &Scope, v: Versioned) -> Result<Object<S, So>, ApiError>
where
    S: DeserializeOwned,
    So: DeserializeOwned + Default,
{
    decode(st, v).map_err(|_| unreadable(&path(of), "its record does not decode"))
}

/// An organization or a project that is not being deleted, as this request found it: the condition
/// of every write the request makes in it.
#[derive(Debug, Clone)]
pub(crate) struct Resolved {
    pub(crate) of: Scope,
    pub(crate) uid: Uuid,
    /// The state key's, for this request only.
    revision: u64,
    /// [`Resolved::put_again`].
    again: bool,
}

/// The state key of `of`, if there is one, and its revision. One that cannot be read is an error,
/// never "none".
async fn state_now(st: &AppState, of: &Scope) -> Result<Option<(StateKey, u64)>, ApiError> {
    let Some(v) = st.seam.get(&state_key(of)?).await? else {
        return Ok(None);
    };
    Ok(Some((decode_state(of, &v)?, v.revision)))
}

impl Resolved {
    /// The write made in it puts the state key again, as it is: it moves its revision. For a write
    /// that changes who may do what in the object, so that another one that was allowed before it
    /// can see that and be decided again: nothing decides again yet, [`transact_within`] only
    /// resolves again (#556).
    pub(crate) fn put_again(self) -> Self {
        Self {
            again: true,
            ..self
        }
    }
}

/// The organization or project `of`, to write in it or on it, from its state key as read and its
/// revision: refused when there is none (`NOT_FOUND`) and while it is being deleted
/// (`FAILED_PRECONDITION`).
pub(crate) fn resolved(of: &Scope, read: Option<(StateKey, u64)>) -> Result<Resolved, ApiError> {
    let missing = || ApiError::NotFound(path(of));
    let (state, revision) = read.ok_or_else(missing)?;
    match state.state {
        Life::Active => Ok(Resolved {
            of: of.clone(),
            uid: state.uid,
            revision,
            again: false,
        }),
        Life::Deleting(_) => Err(ApiError::FailedPrecondition(format!(
            "{} is being deleted",
            path(of)
        ))),
        Life::Gone(_) => Err(missing()),
    }
}

/// [`resolved`], from a read now: for a write tried again, whose request's own read
/// ([`crate::auth::Authorized::within`]) no longer holds.
pub(crate) async fn resolve(st: &AppState, of: &Scope) -> Result<Resolved, ApiError> {
    resolved(of, state_now(st, of).await?)
}

/// The uid of the organization or project that has the name `of` now, also while it is being
/// deleted; `None`: there is none. For a write that makes nothing in it, which [`resolve`]'s
/// refusals are not for. A state key that cannot be read is an error, never "none".
pub(crate) async fn uid_now(st: &AppState, of: &Scope) -> Result<Option<Uuid>, ApiError> {
    let now = state_now(st, of).await?;
    Ok(now.and_then(|(s, _)| (!matches!(s.state, Life::Gone(_))).then_some(s.uid)))
}

fn changed(of: &Scope) -> ApiError {
    ApiError::Aborted(format!("{} changed: read it again", path(of)))
}

/// Writes `operations` on `conditions` and on the condition that `within` is still as it was
/// resolved. When that one fails, `within` is resolved again: the same object, active again (its
/// delete was refused meanwhile), is tried again, at most [`CAS_RETRIES`] times; another object of
/// that name is `ABORTED`, none `NOT_FOUND`, one being deleted `FAILED_PRECONDITION`. Whether the
/// caller may still write is not decided again (#556). Otherwise
/// the store's own answer: a failed condition has its position in `conditions`.
pub(crate) async fn transact_within(
    st: &AppState,
    mut within: Resolved,
    conditions: Vec<Condition>,
    operations: Vec<Operation>,
) -> Result<Result<u64, StoreError>, ApiError> {
    let guard = conditions.len();
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
            let now = resolve(st, &within.of).await?;
            if now.uid != within.uid {
                return Err(changed(&within.of));
            }
            within = Resolved {
                again: within.again,
                ..now
            };
        }
        let key = state_key(&within.of)?;
        let (mut all, mut writes) = (conditions.clone(), operations.clone());
        all.push(Condition::Revision {
            key: key.clone(),
            revision: within.revision,
        });
        if within.again {
            let (uid, state) = (within.uid, Life::Active);
            let value = StateKey { uid, state }.encode()?;
            writes.push(Operation::Put { key, value });
        }
        let txn = Transaction::new(all, writes);
        match st.seam.transact(txn).await {
            Err(StoreError::ConditionFailed { failed })
                if failed.iter().any(|f| f.position == guard) => {}
            done => return Ok(done),
        }
    }
    Err(changed(&within.of))
}

/// Writes `operations` on the condition that the state key of `of` is at the revision `at`
/// (`None`: that there is none), and on `more`. The store's own answer. For a delete, which writes
/// the state key, or writes when there is none any more; every other write goes through
/// [`transact_within`].
async fn write_at(
    st: &AppState,
    of: &Scope,
    at: Option<u64>,
    more: Option<Condition>,
    operations: Vec<Operation>,
) -> Result<Result<u64, StoreError>, ApiError> {
    let key = state_key(of)?;
    let state = match at {
        Some(revision) => Condition::Revision { key, revision },
        None => Condition::Absent { key },
    };
    let conditions = [state].into_iter().chain(more).collect();
    let txn = Transaction::new(conditions, operations);
    Ok(st.seam.transact(txn).await)
}

/// Writes `value` over what `key` held at `revision`, as [`transact_within`] does; the answer is a
/// plain compare-and-swap's, `PreconditionFailed` when the key changed.
pub(crate) async fn put_within(
    st: &AppState,
    within: Resolved,
    key: Key,
    value: Vec<u8>,
    revision: u64,
) -> Result<Result<u64, StoreError>, ApiError> {
    let read = Condition::Revision {
        key: key.clone(),
        revision,
    };
    let put = Operation::Put { key, value };
    let done = transact_within(st, within, vec![read], vec![put]).await?;
    Ok(done.map_err(|e| match e {
        StoreError::ConditionFailed { failed } => StoreError::PreconditionFailed {
            current: failed.first().and_then(|f| f.current),
        },
        e => e,
    }))
}

// ---------- what both kinds share ----------

/// What the statuses of an organization and a project share.
trait Phased {
    fn set_phase(&mut self, phase: TenancyPhase);
}

impl Phased for OrganizationStatus {
    fn set_phase(&mut self, phase: TenancyPhase) {
        self.phase = Some(phase);
    }
}

impl Phased for ProjectStatus {
    fn set_phase(&mut self, phase: TenancyPhase) {
        self.phase = Some(phase);
    }
}

/// `obj` as the API answers it, from what its state key says. `None`: it is gone.
fn shown<S, So: Phased>(mut obj: Object<S, So>, state: Life) -> Option<Object<S, So>> {
    let phase = match state {
        Life::Active => TenancyPhase::Active,
        Life::Deleting(at) => {
            obj.metadata.delete_time = Some(at);
            TenancyPhase::Deleting
        }
        Life::Gone(_) => return None,
    };
    obj.status.set_phase(phase);
    Some(obj)
}

/// The object `of` names now, from its record and its state key read in one view.
async fn load<S, So>(st: &AppState, of: &Scope) -> Result<Option<Object<S, So>>, ApiError>
where
    S: DeserializeOwned,
    So: DeserializeOwned + Default + Phased,
{
    let (kind, scope, n) = record_of(of)?;
    let (key, skey) = (kind.key(&scope, n)?, state_key(of)?);
    let prefixes = [Prefix::from(&key), Prefix::from(&skey)];
    let (rows, _) = st.seam.read_prefixes(&prefixes).await?;
    let (mut record, mut state) = (None, None);
    for (k, v) in rows {
        if k == key {
            record = Some(v);
        } else if k == skey {
            state = Some(decode_state(of, &v)?);
        }
    }
    match (record, state) {
        (None, None) => Ok(None),
        (None, Some(s)) if matches!(s.state, Life::Gone(_)) => Ok(None),
        (Some(record), Some(s)) => {
            let obj: Object<S, So> = decode_record(st, of, record)?;
            if obj.metadata.uid != s.uid {
                return Err(unreadable(&path(of), "its state is another object's"));
            }
            Ok(shown(obj, s.state))
        }
        _ => Err(unreadable(
            &path(of),
            "it has a record or a state, not both",
        )),
    }
}

async fn find<S, So>(st: &AppState, of: &Scope) -> Result<Object<S, So>, ApiError>
where
    S: DeserializeOwned,
    So: DeserializeOwned + Default + Phased,
{
    let found = load(st, of).await?;
    found.ok_or_else(|| ApiError::NotFound(path(of)))
}

/// One page of the `kind`s in `scope`, `of` naming each. The state keys are read after the
/// records, so an object whose state key is absent or another's was deleted, or made again, in
/// between: it is read again, and left out if there is none.
async fn list_shown<S, So>(
    st: &AppState,
    kind: &Kind,
    scope: &Scope,
    q: ListQuery,
    of: impl Fn(&Name) -> Scope,
) -> Result<Json<ListResponse<Object<S, So>>>, ApiError>
where
    S: DeserializeOwned,
    So: DeserializeOwned + Default + Phased,
{
    let token = q.page_token.as_deref();
    let mut after = token
        .map(|t| name("page_token", t).and_then(|n| state_key(&of(&n))))
        .transpose()?;
    let (records, next_page_token) =
        page(st, q, &kind.prefix(scope)?, |n| kind.key(scope, n)).await?;
    let mut read = Vec::with_capacity(records.len());
    for (key, v) in records {
        let of = of(&name(kind.segment, last_segment(&key))?);
        let obj: Object<S, So> = decode_record(st, &of, v)?;
        read.push((state_key(&of)?, of, obj));
    }
    let mut items = Vec::with_capacity(read.len());
    let Some((last, ..)) = read.last() else {
        return Ok(Json(ListResponse {
            items,
            next_page_token,
        }));
    };
    // More state keys than records: a gone organization keeps its own.
    let prefix = Prefix::new("tenancy", state_segments(kind, scope))
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let size = read.len().max(DEFAULT_PAGE);
    let mut states: HashMap<Key, Versioned> = HashMap::new();
    loop {
        let rows = st.seam.list(&prefix, after.as_ref(), size).await?;
        after = rows.last().map(|(k, _)| k.clone());
        let more = rows.len() == size && after.as_ref().is_some_and(|k| k < last);
        states.extend(rows);
        if !more {
            break;
        }
    }
    for (key, of, obj) in read {
        let state = states.get(&key);
        let state = state.map(|v| decode_state(&of, v)).transpose()?;
        items.extend(match state {
            Some(s) if s.uid == obj.metadata.uid => shown(obj, s.state),
            _ => load(st, &of).await?,
        });
    }
    Ok(Json(ListResponse {
        items,
        next_page_token,
    }))
}

/// The write of the new object `of`: its record and its state key, where neither is.
fn write_of_new<S: Serialize, So: Serialize>(
    of: &Scope,
    obj: &Object<S, So>,
) -> Result<(Vec<Condition>, Vec<Operation>), ApiError> {
    let (kind, scope, n) = record_of(of)?;
    let (key, skey) = (kind.key(&scope, n)?, state_key(of)?);
    let state = StateKey {
        uid: obj.metadata.uid,
        state: Life::Active,
    };
    let absent = [&skey, &key].map(|key| Condition::Absent { key: key.clone() });
    let put = |key, value| Operation::Put { key, value };
    let puts = vec![
        put(key, serde_json::to_vec(obj)?),
        put(skey, state.encode()?),
    ];
    Ok((absent.into(), puts))
}

/// Logs a write of `of`, whose object has `uid`, once the store answered: made, or not known to be
/// (it may still be made). One that the store refused changed nothing and logs nothing. `change`:
/// "created", "changed", "deleted", or a step of a delete.
fn log_write(
    by: &Principal,
    of: &Scope,
    uid: Uuid,
    change: &'static str,
    done: &Result<u64, StoreError>,
) {
    log_change(by, "tenancy object", &path(of), uid, change, done);
}

/// [`log_write`] of any `kind` of object, `object` its path.
pub(crate) fn log_change(
    by: &Principal,
    kind: &str,
    object: &str,
    uid: Uuid,
    change: &str,
    done: &Result<u64, StoreError>,
) {
    let by_name = by.name();
    match done {
        Ok(_) => tracing::info!(%object, %uid, %by_name, "{kind} {change}"),
        Err(
            StoreError::ConditionFailed { .. }
            | StoreError::PreconditionFailed { .. }
            | StoreError::ValueTooLarge
            | StoreError::InvalidTransaction(_)
            | StoreError::TransactionTooLarge
            | StoreError::Refused(_),
        ) => {}
        // Any other, `NotLeader` too: a leader that lost its place may have proposed the write.
        Err(_) => tracing::warn!(%object, %uid, %by_name,
            "{kind} not known to be {change}"),
    }
}

/// The answer to the create that wrote `obj` at `revision`.
fn created<S, So: Phased>(
    st: &AppState,
    mut obj: Object<S, So>,
    revision: u64,
) -> Json<Object<S, So>> {
    obj.metadata.etag = Some(etag(st.cluster, revision));
    obj.status.set_phase(TenancyPhase::Active);
    Json(obj)
}

/// Why `of` was not created: its state key is there, or its record without one.
async fn taken<S, So>(st: &AppState, of: &Scope) -> Result<ApiError, ApiError>
where
    S: DeserializeOwned,
    So: DeserializeOwned + Default + Phased,
{
    let what = path(of);
    let Some((state, _)) = state_now(st, of).await? else {
        // Its delete ended since, unless a record is left alone.
        load::<S, So>(st, of).await?;
        return Ok(ApiError::Aborted(format!("{what} changed: try again")));
    };
    Ok(match (state.state, of) {
        (Life::Deleting(_), Scope::Project { .. }) => {
            ApiError::NameTaken(format!("{what} is being deleted: finish its delete first"))
        }
        (Life::Gone(_), _) => ApiError::NameTaken(format!(
            "{what} belonged to a deleted organization and cannot be used again"
        )),
        _ => ApiError::AlreadyExists(what),
    })
}

/// Changes the record of the object `within` was resolved as, while it is not being deleted.
async fn update<S, So, F>(
    st: &AppState,
    by: &Principal,
    within: Resolved,
    upd: Update<S>,
    check: impl Fn(Object<S, So>, S) -> F,
) -> Result<Json<Object<S, So>>, ApiError>
where
    S: Serialize + DeserializeOwned + PartialEq + Clone,
    So: Serialize + DeserializeOwned + Default + PartialEq + Clone + Phased,
    F: Future<Output = Result<(), ApiError>>,
{
    let of = &within.of;
    let (kind, scope, n) = record_of(of)?;
    let write = async |key: Key, value: Vec<u8>, revision: u64| {
        let done = put_within(st, within.clone(), key, value, revision).await?;
        log_write(by, of, within.uid, "changed", &done);
        Ok(done)
    };
    let read = |v| {
        let old: Object<S, So> = decode_record(st, of, v)?;
        if old.metadata.uid == within.uid {
            Ok(old)
        } else {
            Err(changed(of))
        }
    };
    let done = kind
        .update_writing(st, (&scope, n), upd, read, check, write)
        .await;
    let Json(mut obj) = match done {
        // The record is read after the state key: one that is not there, or another object's, was
        // deleted since, or made again, unless the two do not agree.
        Err(e @ (ApiError::NotFound(_) | ApiError::Aborted(_))) => {
            find::<S, So>(st, of).await?;
            return Err(match e {
                ApiError::NotFound(_) => changed(of),
                e => e,
            });
        }
        done => done?,
    };
    obj.status.set_phase(TenancyPhase::Active);
    Ok(Json(obj))
}

// ---------- organizations ----------

fn organization(org: &str) -> Result<Scope, ApiError> {
    Ok(Scope::Organization {
        org: name("organization", org)?,
    })
}

#[derive(Debug, Deserialize)]
pub struct CreateOrganizationQuery {
    organization_id: String,
    request_id: Option<Uuid>,
}

/// What the request id of an organization's create was used for: what was asked, and the uid it
/// got. Written with the organization, and never after: the organization may change since.
///
/// At-rest format, version 1, JSON with no other field: `{"v":1,"org":"<name>","uid":"<uuid>",
/// "spec":{"display_name":"..","description":".."},"labels":{..}}`. A value of another version or
/// shape is refused.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRequest {
    v: u32,
    org: Name,
    uid: Uuid,
    #[serde(deserialize_with = "strict")]
    spec: OrganizationSpec,
    labels: BTreeMap<String, String>,
}

impl CreateRequest {
    const VERSION: u32 = 1;

    /// Whether both ask for the same.
    fn asks_as(&self, other: &Self) -> bool {
        (&self.org, &self.spec, &self.labels) == (&other.org, &other.spec, &other.labels)
    }

    fn decode(value: &[u8]) -> Result<Self, &'static str> {
        // serde would read an array too, as the fields in their order.
        value
            .starts_with(b"{")
            .then(|| serde_json::from_slice::<Self>(value).ok())
            .flatten()
            .filter(|r| r.v == Self::VERSION && !r.uid.is_nil())
            .ok_or("a request record of another version, or that does not decode")
    }
}

/// The answer to `asked`, a create of the organization `of` whose request id is recorded at `key`:
/// the organization the first one made, as it is now. `None`: the id was not used.
async fn repeated(
    st: &AppState,
    key: &Key,
    of: &Scope,
    asked: &CreateRequest,
) -> Result<Option<Json<Organization>>, ApiError> {
    let Some(v) = st.seam.get(key).await? else {
        return Ok(None);
    };
    let made = CreateRequest::decode(&v.value).map_err(|e| unreadable(key.as_str(), e))?;
    if !made.asks_as(asked) {
        return Err(invalid(
            "request_id was already used for a different request",
        ));
    }
    let found: Organization = find(st, of).await?;
    if found.metadata.uid != made.uid {
        return Err(ApiError::NotFound(path(of)));
    }
    Ok(Some(Json(found)))
}

pub async fn create_organization(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    q: Params<CreateOrganizationQuery>,
    b: Body<Input<OrganizationSpec>>,
) -> Result<Json<Organization>, ApiError> {
    let q = query(q)?;
    let n = name("organization", &q.organization_id)?;
    let input = body(b)?;
    input.spec.validate()?;
    in_own_task(async move { create_organization_as(&st, &by, n, input, q.request_id).await }).await
}

/// The rest of [`create_organization`], in a task of its own: a write is logged also when its
/// client goes away meanwhile. As the three other writes here.
pub(crate) async fn create_organization_as(
    st: &AppState,
    by: &Principal,
    n: Name,
    input: Input<OrganizationSpec>,
    request_id: Option<Uuid>,
) -> Result<Json<Organization>, ApiError> {
    // Here and not in the route: whatever makes an organization comes through here (#553), but for
    // the platform's own, whose name is reserved (`ensure_platform_organization`).
    validate_organization_name(&n)?;
    let of = Scope::Organization { org: n.clone() };
    let uid = Uuid::now_v7();
    let status = OrganizationStatus::default();
    let obj: Organization = new_object((Scope::Platform, n.clone(), uid), input, status)?;

    let (mut conditions, mut writes) = write_of_new(&of, &obj)?;
    // The record of the request id in the same write: there is no organization without it, nor it
    // without its organization. Organizations are the platform's, and so are these ids.
    let request = request_id
        .map(|id| {
            let id = id.hyphenated().to_string();
            let asked = CreateRequest {
                v: CreateRequest::VERSION,
                org: n,
                uid,
                spec: obj.spec.clone(),
                labels: obj.metadata.labels.clone(),
            };
            store_key("tenancy", &["requests", "organizations", &id]).map(|key| (key, asked))
        })
        .transpose()?;
    if let Some((key, asked)) = &request {
        conditions.push(Condition::Absent { key: key.clone() });
        writes.push(Operation::Put {
            key: key.clone(),
            value: serde_json::to_vec(asked)?,
        });
    }
    let done = st.seam.transact(Transaction::new(conditions, writes)).await;
    log_write(by, &of, uid, "created", &done);
    match done {
        Ok(revision) => Ok(created(st, obj, revision)),
        Err(StoreError::ConditionFailed { .. }) => {
            if let Some((key, asked)) = &request
                && let Some(made) = repeated(st, key, &of, asked).await?
            {
                return Ok(made);
            }
            Err(taken::<OrganizationSpec, OrganizationStatus>(st, &of).await?)
        }
        Err(e) => Err(e.into()),
    }
}

pub async fn get_organization(
    State(st): State<AppState>,
    Path(org): Path<String>,
) -> Result<Json<Organization>, ApiError> {
    find(&st, &organization(&org)?).await.map(Json)
}

pub async fn list_organizations(
    State(st): State<AppState>,
    q: Params<ListQuery>,
) -> Result<Json<ListResponse<Organization>>, ApiError> {
    let of = |n: &Name| Scope::Organization { org: n.clone() };
    list_shown(&st, &ORGANIZATIONS, &Scope::Platform, query(q)?, of).await
}

pub async fn update_organization(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    b: Body<Update<OrganizationSpec>>,
) -> Result<Json<Organization>, ApiError> {
    let upd = body(b)?;
    let check = async |_: Organization, new: OrganizationSpec| Ok(new.validate()?);
    in_own_task(async move {
        let within = authorized.within()?;
        update(&st, &by, within, upd, check).await
    })
    .await
}

// ---------- projects ----------

#[derive(Debug, Deserialize)]
pub struct CreateProjectQuery {
    project_id: String,
}

pub async fn create_project(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path(org): Path<String>,
    q: Params<CreateProjectQuery>,
    b: Body<Input<ProjectSpec>>,
) -> Result<Json<Project>, ApiError> {
    let org = name("organization", &org)?;
    let n = name("project", &query(q)?.project_id)?;
    let input = body(b)?;
    input.spec.validate()?;
    if input.spec.parent.is_some() {
        return Err(invalid(
            "parent: there are no folders yet, a project is made directly under its organization",
        ));
    }
    in_own_task(async move {
        let within = authorized.within()?;
        create_project_in(&st, &by, within, (org, n), input).await
    })
    .await
}

/// The rest of [`create_project`], in its organization as resolved.
pub(crate) async fn create_project_in(
    st: &AppState,
    by: &Principal,
    within: Resolved,
    (org, project): (Name, Name),
    input: Input<ProjectSpec>,
) -> Result<Json<Project>, ApiError> {
    let object = (within.of.clone(), project.clone(), Uuid::now_v7());
    let of = Scope::Project { org, project };
    let obj: Project = new_object(object, input, ProjectStatus::default())?;
    delete::clear_before_create(st, &of).await?;
    let (conditions, writes) = write_of_new(&of, &obj)?;
    let done = transact_within(st, within, conditions, writes).await?;
    log_write(by, &of, obj.metadata.uid, "created", &done);
    match done {
        Ok(revision) => Ok(created(st, obj, revision)),
        Err(StoreError::ConditionFailed { .. }) => {
            Err(taken::<ProjectSpec, ProjectStatus>(st, &of).await?)
        }
        Err(e) => Err(e.into()),
    }
}

pub async fn get_project(
    State(st): State<AppState>,
    Path((org, p)): Path<(String, String)>,
) -> Result<Json<Project>, ApiError> {
    let mut found: Project = find(&st, &project_scope(&org, &p)?).await?;
    // Directly under the organization: no folder above it. Not said of a record that names one.
    if found.spec.parent.is_none() {
        found.status.ancestors = Some(Vec::new());
    }
    Ok(Json(found))
}

pub async fn list_projects(
    State(st): State<AppState>,
    Path(org): Path<String>,
    q: Params<ListQuery>,
) -> Result<Json<ListResponse<Project>>, ApiError> {
    let org = name("organization", &org)?;
    let scope = Scope::Organization { org: org.clone() };
    let q = query(q)?;
    // An organization that is not there has no list, not an empty one.
    find::<OrganizationSpec, OrganizationStatus>(&st, &scope).await?;
    let of = |n: &Name| Scope::Project {
        org: org.clone(),
        project: n.clone(),
    };
    list_shown(&st, &PROJECTS, &scope, q, of).await
}

pub async fn update_project(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    b: Body<Update<ProjectSpec>>,
) -> Result<Json<Project>, ApiError> {
    let upd = body(b)?;
    let check = async |old: Project, new: ProjectSpec| {
        new.validate()?;
        if old.spec.parent != new.parent {
            return Err(invalid(
                "parent is not changed by an update: a project is moved with :move, which this \
                 version does not have yet",
            ));
        }
        Ok(())
    };
    in_own_task(async move {
        let within = authorized.within()?;
        update(&st, &by, within, upd, check).await
    })
    .await
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const UID: &str = "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b";

    /// Version 1 of the request record, byte for byte. Added, never edited: a record stored by
    /// this release reads the same in every later one, or is refused.
    #[test]
    fn the_organization_request_record_known_answer() {
        let bytes = concat!(
            r#"{"v":1,"org":"acme","uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","#,
            r#""spec":{"display_name":"Acme Inc.","description":"since 1949"},"#,
            r#""labels":{"tier":"gold"}}"#
        );
        let record = CreateRequest {
            v: 1,
            org: Name::new("acme").unwrap(),
            uid: UID.parse().unwrap(),
            spec: OrganizationSpec {
                display_name: "Acme Inc.".into(),
                description: "since 1949".into(),
            },
            labels: BTreeMap::from([("tier".into(), "gold".into())]),
        };
        assert_eq!(serde_json::to_string(&record).unwrap(), bytes);
        assert_eq!(CreateRequest::decode(bytes.as_bytes()), Ok(record));
    }

    #[test]
    fn a_request_record_of_another_version_is_refused() {
        let good = format!(r#"{{"v":1,"org":"acme","uid":"{UID}","spec":{{}},"labels":{{}}}}"#);
        assert!(CreateRequest::decode(good.as_bytes()).is_ok());
        let nil = Uuid::nil().to_string();
        let mut accepted = Vec::new();
        for (part, bad) in [
            (r#""v":1"#, r#""v":2"#),
            (r#""v":1,"#, ""),
            (r#""org":"acme","#, ""),
            ("acme", "../x"),
            (UID, nil.as_str()),
            (r#""uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","#, ""),
            (r#","spec":{}"#, ""),
            (r#""spec":{}"#, r#""spec":null"#),
            (r#""spec":{}"#, r#""spec":{"more":1}"#),
            (r#","labels":{}"#, ""),
            (r#""labels":{}"#, r#""labels":null"#),
            (r#""labels":{}"#, r#""labels":{},"more":1"#),
            (good.as_str(), ""),
        ] {
            let bad = good.replace(part, bad);
            assert_ne!(bad, good, "{part}");
            if CreateRequest::decode(bad.as_bytes()).is_ok() {
                accepted.push(bad);
            }
        }
        let list = format!(r#"[1,"acme","{UID}",{{}},{{}}]"#);
        if CreateRequest::decode(list.as_bytes()).is_ok() {
            accepted.push(list);
        }
        assert_eq!(accepted, Vec::<String>::new());
    }
}

#[cfg(all(test, feature = "test-util"))]
pub(crate) mod race_tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use serde_json::json;
    use torngat_store::Precondition;

    use super::*;

    /// What is written to the state key between a request's reading of it and its write.
    #[derive(Debug, Clone, Copy)]
    pub(crate) enum Meanwhile {
        Nothing,
        /// A delete began and was refused: the same object, active, at another revision.
        PutBack,
        DeleteBegan,
        Deleted,
        /// Deleted, and another object made with the name.
        MadeAgain,
        Unreadable,
    }

    /// Writes `change` over the state key of `of`, whose object has `uid`.
    pub(crate) async fn change_state(st: &AppState, of: &Scope, uid: Uuid, change: Meanwhile) {
        let at = crate::handlers::now();
        let state = |uid, state| StateKey { uid, state }.encode().unwrap();
        let value = match change {
            Meanwhile::Nothing => return,
            Meanwhile::PutBack => state(uid, Life::Active),
            Meanwhile::DeleteBegan => state(uid, Life::Deleting(at)),
            Meanwhile::MadeAgain => {
                let (kind, scope, n) = record_of(of).unwrap();
                let key = kind.key(&scope, n).unwrap();
                let v = st.seam.get(&key).await.unwrap().unwrap();
                let mut again: serde_json::Value = serde_json::from_slice(&v.value).unwrap();
                let uid = Uuid::now_v7();
                again["metadata"]["uid"] = json!(uid);
                let again = again.to_string().into_bytes();
                st.seam.put(key, again, Precondition::None).await.unwrap();
                state(uid, Life::Active)
            }
            Meanwhile::Unreadable => br#"{"v":2}"#.to_vec(),
            Meanwhile::Deleted => {
                let (kind, scope, n) = record_of(of).unwrap();
                for key in [kind.key(&scope, n).unwrap(), state_key(of).unwrap()] {
                    st.seam.delete(key, Precondition::None).await.unwrap();
                }
                return;
            }
        };
        let key = state_key(of).unwrap();
        st.seam.put(key, value, Precondition::None).await.unwrap();
    }

    fn input(display_name: &str) -> Input<ProjectSpec> {
        serde_json::from_value(json!({"spec": {"display_name": display_name}})).unwrap()
    }

    /// The function that writes an organization refuses the reserved names itself, so no caller of
    /// it can make one, whatever it checked (#553).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn no_way_of_making_an_organization_skips_the_reserved_names() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state(&store, dir.path());
        let by = crate::testing::principal();
        let before = store.export().await.unwrap();
        for name in torngat_api::tenancy::RESERVED_ORGANIZATION_NAMES {
            let input = serde_json::from_value(json!({"spec": {}})).unwrap();
            let (org, id) = (Name::new(name).unwrap(), Some(Uuid::now_v7()));
            let made = create_organization_as(&st, &by, org, input, id).await;
            assert!(
                matches!(&made, Err(ApiError::InvalidArgument(m)) if m.contains("reserved")),
                "{name}: {made:?}"
            );
        }
        assert_eq!(store.export().await.unwrap(), before);
        store.shutdown().await.unwrap();
    }

    /// A project created in an organization, and a project changed, on a state key read before a
    /// write made since: done when the object is still the same one and active (also when its
    /// delete began and was refused meanwhile), refused with nothing written when it is being
    /// deleted, deleted, or another one of that name.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_write_lands_only_in_the_object_the_request_saw() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state(&store, dir.path());
        let by = crate::testing::principal();
        let n = |s: String| Name::new(s).unwrap();
        let new = async |org: &Name| {
            let q = axum::extract::Query(CreateOrganizationQuery {
                organization_id: org.to_string(),
                request_id: None,
            });
            let b: Input<OrganizationSpec> = serde_json::from_value(json!({"spec": {}})).unwrap();
            let by = Extension(by.clone());
            let made = create_organization(State(st.clone()), by, Ok(q), Ok(Json(b))).await;
            made.unwrap().0.metadata.uid
        };
        for (i, change) in [
            Meanwhile::Nothing,
            Meanwhile::PutBack,
            Meanwhile::DeleteBegan,
            Meanwhile::Deleted,
            Meanwhile::MadeAgain,
            Meanwhile::Unreadable,
        ]
        .into_iter()
        .enumerate()
        {
            let answer = |r: Result<Json<Project>, ApiError>| match r {
                Ok(p) => format!("made {}", p.0.spec.display_name),
                Err(ApiError::FailedPrecondition(m)) => m,
                Err(ApiError::NotFound(m)) => format!("no {m}"),
                Err(ApiError::Aborted(m)) => m,
                Err(ApiError::Unavailable) => "unavailable".into(),
                Err(e) => panic!("{change:?}: {e:?}"),
            };
            let want = |of: &str, name: &str| match change {
                Meanwhile::Nothing | Meanwhile::PutBack => format!("made {name}"),
                Meanwhile::DeleteBegan => format!("{of} is being deleted"),
                Meanwhile::Deleted => format!("no {of}"),
                Meanwhile::MadeAgain => format!("{of} changed: read it again"),
                Meanwhile::Unreadable => "unavailable".into(),
            };
            let written = matches!(change, Meanwhile::Nothing | Meanwhile::PutBack);

            // A create in an organization.
            let org = n(format!("o{i}"));
            let of = Scope::Organization { org: org.clone() };
            let uid = new(&org).await;
            let within = resolve(&st, &of).await.unwrap();
            change_state(&st, &of, uid, change).await;
            let name = (org.clone(), n("web".into()));
            let made = create_project_in(&st, &by, within, name, input("one")).await;
            assert_eq!(answer(made), want(&format!("orgs/{org}"), "one"));
            let web = Scope::Project {
                org: org.clone(),
                project: n("web".into()),
            };
            let found = st.seam.get(&state_key(&web).unwrap()).await.unwrap();
            assert_eq!(found.is_some(), written, "{change:?}");

            // A change of a project.
            let org = n(format!("p{i}"));
            new(&org).await;
            let of = Scope::Organization { org: org.clone() };
            let within = resolve(&st, &of).await.unwrap();
            let name = (org.clone(), n("web".into()));
            let made = create_project_in(&st, &by, within, name, input("one")).await;
            let uid = made.unwrap().0.metadata.uid;
            let web = Scope::Project {
                org: org.clone(),
                project: n("web".into()),
            };
            let within = resolve(&st, &web).await.unwrap();
            change_state(&st, &web, uid, change).await;
            let upd = serde_json::from_value(json!({"spec": {"display_name": "two"}})).unwrap();
            let check = async |_: Project, _: ProjectSpec| Ok(());
            let changed = update(&st, &by, within, upd, check).await;
            let what = format!("orgs/{org}/projects/web");
            assert_eq!(answer(changed), want(&what, "two"));
            let (kind, scope, name) = record_of(&web).unwrap();
            let v = st.seam.get(&kind.key(&scope, name).unwrap()).await.unwrap();
            let stored = v.map(|v| {
                let p: Project = serde_json::from_slice(&v.value).unwrap();
                p.spec.display_name
            });
            let kept = match change {
                Meanwhile::Deleted => None,
                _ if written => Some("two"),
                _ => Some("one"),
            };
            assert_eq!(stored.as_deref(), kept, "{change:?}");
        }
        store.shutdown().await.unwrap();
    }
}
