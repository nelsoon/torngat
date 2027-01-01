//! Organizations and projects (#555): their records, their state keys, and the check that a write
//! in one of them is made in the one the request saw.
//!
//! In the keyspace `tenancy`, each object has a record, `organizations/<org>` or
//! `orgs/<org>/projects/<project>`, and beside it a state key, under `state/`
//! ([`torngat_api::tenancy::StateKey`]): which object has the name now (its uid), and whether it is
//! being deleted. A create writes both in one transaction, on the condition that the state key is
//! absent; what changes who may do what in the object, or the record of a project, writes the state
//! key again as it is. So the revision of a state key names one object in one state as one decision
//! read it, and a write conditioned on it ([`transact_within`], [`crate::auth::proof`]) is made in
//! that object, by a caller who still may, or not at all. No revision is stored: revisions start
//! again after a restore.
//!
//! The deletes are in [`delete`], the folders in [`folders`], the platform's own organization in
//! [`platform`]. A project is made in the folder that the query names, and
//! [`moves`] puts it into another.

use std::collections::HashMap;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, Path, State};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use torngat_api::iam::Node;
use torngat_api::tenancy::{
    FolderStatus, Organization, OrganizationSpec, OrganizationStatus, Project, ProjectSpec,
    ProjectStatus, State as Life, StateKey, TenancyError, TenancyKind, TenancyPhase, Unreadable,
};
use torngat_api::view::{OrganizationView, ProjectView};
use torngat_api::{Name, Object, Scope};
use torngat_iam::Principal;
use torngat_store::{Condition, Key, Operation, Prefix, StoreError, Transaction, Versioned};
use uuid::Uuid;

use crate::answer::Show;
use crate::auth::proof::{answered, one_failed};
use crate::auth::{Authorized, account_of};
use crate::crud::{Change, Input, Kind, Params, invalid, new_object, update_object};
use crate::handlers::{
    ListQuery, ListResponse, body, decode, in_own_task, last_segment, name, page, project_scope,
    query,
};
use crate::merge::Update;
use crate::pages::{DEFAULT_PAGE, MAX_PAGE, Page};
use crate::revision::etag;
use crate::{ApiError, AppState};

pub(crate) mod delete;
pub(crate) mod empty;
pub(crate) mod folders;
mod in_folder;
pub(crate) mod moves;
mod platform;

pub(crate) use platform::refuse_for_the_platform_s;
pub use platform::{
    LOOK_EVERY, PlatformOrganization, ensure_platform_organization, ensure_while_leading,
};

pub(crate) type Body<T> = Result<Json<T>, JsonRejection>;

pub(crate) const ORGANIZATIONS: Kind = Kind {
    keyspace: "tenancy",
    segment: "organizations",
    path: "organizations",
};
const PROJECTS: Kind = Kind {
    keyspace: "tenancy",
    segment: "projects",
    path: "projects",
};
const FOLDERS: Kind = Kind {
    keyspace: "tenancy",
    segment: "folders",
    path: "folders",
};

impl From<TenancyError> for ApiError {
    fn from(e: TenancyError) -> Self {
        invalid(e)
    }
}

// ---------- the state key ----------

/// The path of a node, for messages and the log.
pub(crate) fn path(of: impl Into<Node>) -> String {
    of.into().to_string()
}

/// The scope of the resources in `of`. No route of a resource is on a folder, as none lives in one.
pub(crate) fn scope_of(of: &Node) -> Result<Scope, ApiError> {
    let none = || ApiError::Internal(format!("{of}: nothing lives in a folder"));
    of.scope().ok_or_else(none)
}

/// Where the record of an organization, a folder or a project is: its kind, the scope it is in, its
/// name.
fn record_of(of: &Node) -> Result<(&'static Kind, Scope, &Name), ApiError> {
    let within = |org: &Name| Scope::Organization { org: org.clone() };
    match of {
        Node::Platform {} => Err(ApiError::Internal("the platform has no record".into())),
        Node::Organization { org } => Ok((&ORGANIZATIONS, Scope::Platform, org)),
        Node::Folder { org, folder } => Ok((&FOLDERS, within(org), folder)),
        Node::Project { org, project } => Ok((&PROJECTS, within(org), project)),
    }
}

/// The segments of the state keys of the `kind`s in `scope`.
fn state_segments<'a>(kind: &Kind, scope: &'a Scope) -> Vec<&'a str> {
    let mut segs = vec!["state"];
    segs.extend(kind.segments(scope));
    segs
}

/// The key of the record of an organization, a folder or a project.
pub(crate) fn record_key(of: impl Into<Node>) -> Result<Key, ApiError> {
    let of = &of.into();
    let (kind, scope, n) = record_of(of)?;
    kind.key(&scope, n)
}

pub(crate) fn state_key(of: impl Into<Node>) -> Result<Key, ApiError> {
    let of = &of.into();
    record_of(of)?;
    torngat_seam::tenancy_state_key(of).map_err(|e| ApiError::Internal(e.to_string()))
}

/// A value of this keyspace that cannot be read, or that does not agree with the one beside it:
/// `503`, the reason in the log. Never taken for absent, which would make the name free.
pub(crate) fn unreadable(of: &str, why: impl std::fmt::Display) -> ApiError {
    tracing::error!(object = of, error = %why, "a stored tenancy record cannot be used");
    ApiError::Unavailable
}

/// The state key of the organization, folder or project `of`.
pub(crate) fn read_state(of: impl Into<Node>, v: &Versioned) -> Result<StateKey, Unreadable> {
    let kind = match of.into() {
        Node::Project { .. } => TenancyKind::Project,
        Node::Folder { .. } => TenancyKind::Folder,
        Node::Platform {} | Node::Organization { .. } => TenancyKind::Organization,
    };
    StateKey::decode(kind, &v.value)
}

fn decode_state(of: &Node, v: &Versioned) -> Result<StateKey, ApiError> {
    read_state(of, v).map_err(|e| unreadable(&path(of), e))
}

/// The record of `of`. Why it does not decode is not said, as that may quote its texts.
fn decode_record<S, So>(st: &AppState, of: &Node, v: Versioned) -> Result<Object<S, So>, ApiError>
where
    S: DeserializeOwned,
    So: DeserializeOwned + Default,
{
    decode(st, v).map_err(|_| unreadable(&path(of), "its record does not decode"))
}

/// An organization or a project that is there and is not being deleted, as this request found it: every
/// write that the request makes in it is on that condition too ([`crate::auth::proof`]).
#[derive(Debug, Clone)]
pub(crate) struct Resolved {
    pub(crate) of: Node,
    pub(crate) uid: Uuid,
    /// What its writes are made with.
    pub(crate) by: Authorized,
    /// [`Resolved::put_again`].
    again: bool,
}

/// The state key of `of`, if there is one, and its revision. One that cannot be read is an error,
/// never "none".
pub(crate) async fn state_now(
    st: &AppState,
    of: impl Into<Node>,
) -> Result<Option<(StateKey, u64)>, ApiError> {
    let of = &of.into();
    let Some(v) = st.seam.get(&state_key(of)?).await? else {
        return Ok(None);
    };
    Ok(Some((decode_state(of, &v)?, v.revision)))
}

impl Resolved {
    pub(crate) fn new(of: Node, uid: Uuid, by: Authorized) -> Self {
        let again = false;
        Self { of, uid, by, again }
    }

    /// The scope of the resources that are made in it.
    pub(crate) fn scope(&self) -> Result<Scope, ApiError> {
        scope_of(&self.of)
    }

    /// The write made in it puts the state key again, as it is: it moves its revision. For a write
    /// of what a decision about the object reads (its role bindings and providers, the record of a
    /// project), so that a write that was let in before it is decided again.
    pub(crate) fn put_again(self) -> Self {
        Self {
            again: true,
            ..self
        }
    }
}

/// The uid of the organization or project `of`, to write in it or on it, from its state as read:
/// refused when there is none (`NOT_FOUND`) and while it is being deleted (`FAILED_PRECONDITION`).
pub(crate) fn resolved(of: impl Into<Node>, state: Option<StateKey>) -> Result<Uuid, ApiError> {
    let of = &of.into();
    let missing = || ApiError::NotFound(path(of));
    let state = state.ok_or_else(missing)?;
    match state.state {
        Life::Active => Ok(state.uid),
        Life::Deleting(_) => Err(ApiError::FailedPrecondition(format!(
            "{} is being deleted",
            path(of)
        ))),
        Life::Gone(_) => Err(missing()),
    }
}

/// The organization or project `of` as a request of the test's administrator finds it now.
#[cfg(feature = "test-util")]
pub(crate) async fn resolve(st: &AppState, of: impl Into<Node>) -> Result<Resolved, ApiError> {
    crate::auth::proof::let_in(st, of).await?.within()
}

/// The uid of the organization or project that has the name `of` now, also while it is being
/// deleted; `None`: there is none. For a write that makes nothing in it, which [`resolved`]'s
/// refusals are not for. A state key that cannot be read is an error, never "none".
pub(crate) async fn uid_now(st: &AppState, of: impl Into<Node>) -> Result<Option<Uuid>, ApiError> {
    let now = state_now(st, of).await?;
    Ok(now.and_then(|(s, _)| (!matches!(s.state, Life::Gone(_))).then_some(s.uid)))
}

/// Another object has the name `of` now.
pub(crate) fn changed(of: impl Into<Node>) -> ApiError {
    ApiError::Aborted(changed_text(&of.into()))
}

fn changed_text(of: &Node) -> String {
    format!("{} changed: read it again", path(of))
}

/// Writes `operations` on `conditions` and on what let the request write in `within`
/// ([`Authorized::transact`]): in the same object, active, or not at all. Otherwise the store's own
/// answer: a failed condition has its position in `conditions`.
pub(crate) async fn transact_within(
    within: &Resolved,
    conditions: Vec<Condition>,
    mut operations: Vec<Operation>,
) -> Result<Result<u64, StoreError>, ApiError> {
    if within.again {
        let (uid, state) = (within.uid, Life::Active);
        operations.push(Operation::Put {
            key: state_key(&within.of)?,
            value: StateKey { uid, state }.encode()?,
        });
    }
    let txn = Transaction::new(conditions, operations);
    answered(within.by.transact(txn).await)
}

/// Writes `operations` on the condition that the state key of `of` is at the revision `at`
/// (`None`: that there is none), and on `more`. The store's own answer. For a delete, which writes
/// the state key, or writes when there is none any more; for a role binding, which is made and
/// removed on what was read of its node at that revision; and for a suspension and its resume, which the
/// operator makes of an organization or project that their request's path does not name. Every other
/// write goes through [`transact_within`]. `kv`: the request's [`Authorized`], or the store's handle
/// for what an object that is gone left, which is nobody's.
pub(crate) async fn write_at(
    kv: &impl torngat_store::Kv,
    of: impl Into<Node>,
    at: Option<u64>,
    more: impl IntoIterator<Item = Condition>,
    operations: Vec<Operation>,
) -> Result<Result<u64, StoreError>, ApiError> {
    let key = state_key(of)?;
    let state = match at {
        Some(revision) => Condition::Revision { key, revision },
        None => Condition::Absent { key },
    };
    let conditions = [state].into_iter().chain(more).collect();
    let txn = Transaction::new(conditions, operations);
    answered(kv.transact(txn).await)
}

/// Writes `value` over what `key` held at `revision`, and `more` with it, as [`transact_within`] does;
/// the answer is a plain compare-and-swap's, `PreconditionFailed` when the key changed.
pub(crate) async fn put_within(
    within: &Resolved,
    key: Key,
    value: Vec<u8>,
    revision: u64,
    more: Option<Operation>,
) -> Result<Result<u64, StoreError>, ApiError> {
    let read = Condition::Revision {
        key: key.clone(),
        revision,
    };
    let put = Operation::Put { key, value };
    let writes = [put].into_iter().chain(more).collect();
    let done = transact_within(within, vec![read], writes).await?;
    Ok(done.map_err(one_failed))
}

// ---------- what both kinds share ----------

/// What the statuses of an organization, a folder and a project share.
pub(crate) trait Phased {
    fn set_phase(&mut self, phase: TenancyPhase);
}

impl Phased for OrganizationStatus {
    fn set_phase(&mut self, phase: TenancyPhase) {
        self.phase = Some(phase);
    }
}

impl Phased for FolderStatus {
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
async fn load<S, So>(st: &AppState, of: &Node) -> Result<Option<Object<S, So>>, ApiError>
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
            state = Some(v);
        }
    }
    joined(st, of, record, state)
}

/// The object `of` of what was read of it in one view.
fn joined<S, So>(
    st: &AppState,
    of: &Node,
    record: Option<Versioned>,
    state: Option<Versioned>,
) -> Result<Option<Object<S, So>>, ApiError>
where
    S: DeserializeOwned,
    So: DeserializeOwned + Default + Phased,
{
    let state = state.map(|v| decode_state(of, &v)).transpose()?;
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

pub(crate) async fn find<S, So>(
    st: &AppState,
    of: impl Into<Node>,
) -> Result<Object<S, So>, ApiError>
where
    S: DeserializeOwned,
    So: DeserializeOwned + Default + Phased,
{
    let of = &of.into();
    let found = load(st, of).await?;
    found.ok_or_else(|| ApiError::NotFound(path(of)))
}

/// One page of the `kind`s in `scope`, `of` naming each. The state keys are read after the
/// records, so an object whose state key is absent or another's was deleted, or made again, in
/// between: it is read again, and left out if there is none.
pub(crate) async fn list_shown<S, So>(
    st: &AppState,
    kind: &Kind,
    scope: &Scope,
    q: ListQuery,
    of: impl Fn(&Name) -> Node,
) -> Result<Json<ListResponse<Object<S, So>>>, ApiError>
where
    S: DeserializeOwned + Serialize,
    So: DeserializeOwned + Default + Phased + Serialize,
{
    let token = q.page_token.as_deref();
    let mut after = token
        .map(|t| name("page_token", t).and_then(|n| state_key(of(&n))))
        .transpose()?;
    let records = page(st, q, &kind.prefix(scope)?, |n| kind.key(scope, n)).await?;
    let read = records.map(|(key, v)| {
        let of = of(&name(kind.segment, last_segment(&key))?);
        let obj: Object<S, So> = decode_record(st, &of, v)?;
        Ok((state_key(&of)?, of, obj))
    })?;
    // More state keys than records: a gone organization keeps its own.
    let prefix = Prefix::new("tenancy", state_segments(kind, scope))
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let size = read.items().len().max(DEFAULT_PAGE);
    let mut states: HashMap<Key, Versioned> = HashMap::new();
    while let Some((last, ..)) = read.items().last() {
        let rows = st.seam.list(&prefix, after.as_ref(), size).await?;
        after = rows.last().map(|(k, _)| k.clone());
        let more = rows.len() == size && after.as_ref().is_some_and(|k| k < last);
        states.extend(rows);
        if !more {
            break;
        }
    }
    let (read, next) = read.parts();
    let mut page = Page::new(Some(MAX_PAGE));
    for (token, (key, of, obj)) in read {
        let state = states.get(&key);
        let state = state.map(|v| decode_state(&of, v)).transpose()?;
        let item = match state {
            Some(s) if s.uid == obj.metadata.uid => shown(obj, s.state),
            _ => load(st, &of).await?,
        };
        if let Some(item) = item
            && !page.push(token, item)
        {
            break;
        }
    }
    Ok(Json(page.end(next)))
}

/// The write of the new object `of`: its record and its state key, where neither is.
pub(crate) fn write_of_new<S: Serialize, So: Serialize>(
    of: &Node,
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
pub(crate) fn log_write<T>(
    by: &Principal,
    of: &Node,
    uid: Uuid,
    change: &'static str,
    done: &Result<T, StoreError>,
) {
    log_change(by, "tenancy object", &path(of), uid, change, done);
}

/// [`log_write`] of any `kind` of object, `object` its path.
pub(crate) fn log_change<T>(
    by: &Principal,
    kind: &str,
    object: &str,
    uid: Uuid,
    change: &str,
    done: &Result<T, StoreError>,
) {
    let by_name = by.name();
    let (by_account, by_acting, by_key) = account_of(by);
    match done {
        Ok(_) => tracing::info!(%object, %uid, %by_name, by_account, by_acting, by_key,
            "{kind} {change}"),
        Err(e) if changed_nothing(e) => {}
        Err(_) => tracing::warn!(%object, %uid, %by_name, by_account, by_acting, by_key,
            "{kind} not known to be {change}"),
    }
}

/// Whether the store refused the write, so that nothing changed. Any other error, `NotLeader` too,
/// says nothing of it: a leader that lost its place may have proposed the write.
pub(crate) fn changed_nothing(e: &StoreError) -> bool {
    matches!(
        e,
        StoreError::ConditionFailed { .. }
            | StoreError::PreconditionFailed { .. }
            | StoreError::ValueTooLarge
            | StoreError::InvalidTransaction(_)
            | StoreError::TransactionTooLarge
            | StoreError::Refused(_)
            | StoreError::QuotaExceeded(_)
            | StoreError::QuotaUnreadable { .. }
            | StoreError::QuotaBusy
    )
}

/// The answer to the create that wrote `obj` at `revision`.
pub(crate) fn created<S, So: Phased>(
    st: &AppState,
    mut obj: Object<S, So>,
    revision: u64,
) -> Json<Object<S, So>> {
    obj.metadata.etag = Some(etag(st.cluster, revision));
    obj.status.set_phase(TenancyPhase::Active);
    Json(obj)
}

/// Why `of` was not created: its state key is there, or its record without one.
pub(crate) async fn taken<S, So>(st: &AppState, of: &Node) -> Result<ApiError, ApiError>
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
        (Life::Deleting(_), Node::Folder { .. } | Node::Project { .. }) => {
            ApiError::NameTaken(format!("{what} is being deleted: finish its delete first"))
        }
        (Life::Gone(_), _) => ApiError::NameTaken(format!(
            "{what} belonged to a deleted organization and cannot be used again"
        )),
        _ => ApiError::AlreadyExists(what),
    })
}

/// Changes the record of the object `within` was resolved as, while it is not being deleted. `view`
/// makes of the object, its phase set, what a `GET` answers; `beside`, what is written with it.
async fn update<V, R, S, So, F>(
    st: &AppState,
    by: &Principal,
    within: Resolved,
    upd: Update<S>,
    view: impl Fn(Object<S, So>) -> R,
    check: impl Fn(Object<S, So>, S) -> F,
    beside: impl Fn(&Object<S, So>) -> Result<Option<Operation>, ApiError>,
) -> Result<Json<Object<S, So>>, ApiError>
where
    V: Serialize,
    R: Future<Output = Result<V, ApiError>>,
    S: Serialize + DeserializeOwned + PartialEq + Clone,
    So: Serialize + DeserializeOwned + Default + PartialEq + Clone + Phased,
    F: Future<Output = Result<(), ApiError>>,
{
    let within = match within.of {
        // Its record is read for each decision about it.
        Node::Project { .. } => within.put_again(),
        // No decision reads theirs: where a folder is, the tree says, which a change leaves as it is.
        Node::Platform {} | Node::Organization { .. } | Node::Folder { .. } => within,
    };
    let of = &within.of;
    let (kind, scope, n) = record_of(of)?;
    let write = async |c: Change<Object<S, So>>| {
        let more = beside(&c.new)?;
        let done = put_within(&within, c.key, c.value, c.revision, more).await?;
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
    let show = |mut o: Object<S, So>| {
        o.status.set_phase(TenancyPhase::Active);
        view(o)
    };
    let (at, reads) = (kind.at(&scope, n)?, (&within.by, show));
    let done = update_object(st, at, upd, reads, read, check, write).await;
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

/// Refuses an update that moves the `kind` of object from the folder `old` to `new`.
fn stays_in(kind: &str, old: &Option<Name>, new: &Option<Name>) -> Result<(), ApiError> {
    if old == new {
        return Ok(());
    }
    Err(invalid(format!(
        "parent is not changed by an update: a {kind} is moved with :move"
    )))
}

// ---------- organizations ----------

pub(crate) fn organization(org: &str) -> Result<Scope, ApiError> {
    Ok(Scope::Organization {
        org: name("organization", org)?,
    })
}

pub async fn get_organization(
    State(st): State<AppState>,
    Path(org): Path<String>,
) -> Result<Show<OrganizationView>, ApiError> {
    let found: Organization = find(&st, &organization(&org)?).await?;
    Ok(Show(found.into()))
}

pub async fn update_organization(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    b: Body<Update<OrganizationSpec>>,
) -> Result<Show<OrganizationView>, ApiError> {
    let upd = body(b)?;
    let check = async |_: Organization, new: OrganizationSpec| Ok(new.validate()?);
    in_own_task(async move {
        let within = authorized.within()?;
        let view = async |o: Organization| Ok(OrganizationView::from(o));
        update(&st, &by, within, upd, view, check, |_| Ok(None)).await
    })
    .await
    .map(Into::into)
}

// ---------- projects ----------

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct CreateProjectQuery {
    project_id: String,
    parent: Option<String>,
}

pub async fn create_project(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    q: Params<CreateProjectQuery>,
    b: Body<Input<ProjectSpec>>,
) -> Result<Show<ProjectView>, ApiError> {
    let q = query(q)?;
    let n = name("project", &q.project_id)?;
    let (org, parent) = folders::place_of(&authorized, q.parent.as_deref())?;
    let mut input = body(b)?;
    input.spec.validate()?;
    folders::made_in("project", &mut input.spec.parent, parent)?;
    in_own_task(async move {
        let within = authorized.within()?;
        create_project_in(&st, &by, within, (org, n), input).await
    })
    .await
    .map(Into::into)
}

/// [`write_of_new`] of the project `of`, with its entry in the list of the folder that it is in.
pub(crate) fn writes_of_new_project(
    of: &Node,
    obj: &Project,
) -> Result<(Vec<Condition>, Vec<Operation>), ApiError> {
    let (conditions, mut writes) = write_of_new(of, obj)?;
    writes.extend(in_folder::write_of(obj)?);
    Ok((conditions, writes))
}

/// The rest of [`create_project`], in `within`, the organization or the folder that `input` names.
pub(crate) async fn create_project_in(
    st: &AppState,
    by: &Principal,
    within: Resolved,
    (org, project): (Name, Name),
    input: Input<ProjectSpec>,
) -> Result<Json<Project>, ApiError> {
    folders::is_placed(st, &org, &within).await?;
    let scope = Scope::Organization { org: org.clone() };
    let object = (scope, project.clone(), Uuid::now_v7());
    let of = Node::Project { org, project };
    let obj: Project = new_object(object, input, ProjectStatus::default())?;
    delete::clear_before_create(st, &of).await?;
    let (conditions, writes) = writes_of_new_project(&of, &obj)?;
    let done = transact_within(&within, conditions, writes).await?;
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
) -> Result<Show<ProjectView>, ApiError> {
    let found = find(&st, &project_scope(&org, &p)?).await?;
    in_folder::look_for_its_entry(&st, &found).await?;
    Ok(Show(project_view(&st, found).await?))
}

/// A project as a `GET` answers it, with the folders above it ([`folders::above`]).
async fn project_view(st: &AppState, mut p: Project) -> Result<ProjectView, ApiError> {
    p.status.ancestors =
        folders::above(st, &p.metadata.scope, p.spec.parent.as_ref(), None).await?;
    Ok(p.into())
}

/// The query of a list of what is in the organization, or directly in a folder of it.
#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct ListInQuery {
    page_size: Option<usize>,
    page_token: Option<String>,
    parent: Option<String>,
}

/// Every project of the organization, or those directly in the `parent` of the query.
pub async fn list_projects(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    q: Params<ListInQuery>,
) -> Result<Show<ListResponse<ProjectView>>, ApiError> {
    let q = query(q)?;
    let (org, parent) = folders::place_of(&authorized, q.parent.as_deref())?;
    // What is not there has no list, not an empty one.
    authorized.there()?;
    let (page_size, page_token) = (q.page_size, q.page_token);
    if let Some(folder) = parent {
        let of = (&org, &folder);
        let page = in_folder::list(&st, of, page_size, page_token.as_deref()).await?;
        return Ok(Json(page).into());
    }
    let scope = Scope::Organization { org: org.clone() };
    let q = ListQuery {
        page_size,
        page_token,
    };
    let of = |n: &Name| Node::Project {
        org: org.clone(),
        project: n.clone(),
    };
    let page: Json<ListResponse<Project>> = list_shown(&st, &PROJECTS, &scope, q, of).await?;
    Ok(page.into())
}

pub async fn update_project(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    b: Body<Update<ProjectSpec>>,
) -> Result<Show<ProjectView>, ApiError> {
    let upd = body(b)?;
    let check = async |old: Project, new: ProjectSpec| {
        new.validate()?;
        stays_in("project", &old.spec.parent, &new.parent)
    };
    in_own_task(async move {
        let within = authorized.within()?;
        let view = async |p: Project| project_view(&st, p).await;
        // Its entry in the folder's list again: one that was lost is there from then on.
        update(&st, &by, within, upd, view, check, in_folder::write_of).await
    })
    .await
    .map(Into::into)
}

#[cfg(all(test, feature = "test-util"))]
pub(crate) mod race_tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use serde_json::json;
    use torngat_store::Precondition;

    use super::*;
    use crate::auth::proof::let_in;
    use crate::platform::organizations::{
        CreateOrganizationQuery, create_organization, create_organization_as,
    };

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

    /// Writes `change` over the state key of `of`, whose object has `uid`: a write of someone else's,
    /// so not under the lists of `st`'s side of the API but of the one that writes `of` (#571).
    pub(crate) async fn change_state(st: &AppState, of: &Scope, uid: Uuid, change: Meanwhile) {
        let side = match of {
            Scope::Project { org, .. } => crate::routes::Side::of_organization(org.as_str()),
            _ => crate::routes::Side::Platform,
        };
        let seam = st.seam.clone().of_caller(crate::testing::caller_of(side));
        let at = crate::handlers::now();
        let state = |uid, state| StateKey { uid, state }.encode().unwrap();
        let value = match change {
            Meanwhile::Nothing => return,
            Meanwhile::PutBack => state(uid, Life::Active),
            Meanwhile::DeleteBegan => state(uid, Life::Deleting(at)),
            Meanwhile::MadeAgain => {
                let key = record_key(of).unwrap();
                let v = seam.get(&key).await.unwrap().unwrap();
                let mut again: serde_json::Value = serde_json::from_slice(&v.value).unwrap();
                let uid = Uuid::now_v7();
                again["metadata"]["uid"] = json!(uid);
                let again = again.to_string().into_bytes();
                seam.put(key, again, Precondition::None).await.unwrap();
                state(uid, Life::Active)
            }
            Meanwhile::Unreadable => br#"{"v":2}"#.to_vec(),
            Meanwhile::Deleted => {
                for key in [record_key(of).unwrap(), state_key(of).unwrap()] {
                    seam.delete(key, Precondition::None).await.unwrap();
                }
                return;
            }
        };
        let key = state_key(of).unwrap();
        seam.put(key, value, Precondition::None).await.unwrap();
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
        let by = let_in(&st, &Scope::Platform).await.unwrap();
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
        // An organization is made by the operators' program, all else here by the customers'.
        let of = |side| crate::testing::state_of(side, &store, dir.path());
        let st = of(crate::routes::Side::Tenant);
        let operators = of(crate::routes::Side::Platform);
        let by = crate::testing::principal();
        let n = |s: String| Name::new(s).unwrap();
        let new = async |org: &Name| {
            let q = axum::extract::Query(CreateOrganizationQuery {
                organization_id: org.to_string(),
                request_id: None,
            });
            let b: Input<OrganizationSpec> = serde_json::from_value(json!({"spec": {}})).unwrap();
            let by = Extension(let_in(&operators, &Scope::Platform).await.unwrap());
            let made = create_organization(State(operators.clone()), by, Ok(q), Ok(Json(b))).await;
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
                Err(ApiError::PermissionUnchecked) => "unavailable".into(),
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
            let view = async |p: Project| project_view(&st, p).await;
            let changed = update(&st, &by, within, upd, view, check, |_| Ok(None)).await;
            let what = format!("orgs/{org}/projects/web");
            assert_eq!(answer(changed), want(&what, "two"));
            let v = st.seam.get(&record_key(&web).unwrap()).await.unwrap();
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
