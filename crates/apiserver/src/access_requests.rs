//! Asking for a role for a time (#557): the routes of the requests that an eligibility lets somebody make,
//! and their writes.
//!
//! In the keyspace `iam`, `orgs/<org>/requests/<uid>` ([`AccessRequestRecord`]). Each write puts the
//! organization's state key again, as it is, on the condition that it is the one that was read before the
//! requests were, so their number is exact. A request that ran out is ended by its times alone: nobody
//! writes that.
//!
//! No permission is needed to ask, nor for whoever a request concerns to read it or cancel it
//! ([`crate::routes::Access::Named`]): a record names them, by the uid of their provider.

use std::collections::BTreeSet;

use axum::extract::{Extension, Path, State};
use time::{Duration, OffsetDateTime};
use torngat_api::access::{
    AccessRequest, AccessRequestKind, AccessRequestState, Actor, AskedAccess, CreateAccessRequest,
    EndCause, EndedAccess, MAX_ELIGIBILITIES_PER_ORGANIZATION, MAX_OPEN_ACCESS_REQUESTS,
    MAX_OPEN_ACCESS_REQUESTS_OF_ONE,
};
use torngat_api::iam::{Node, NotApplied, RoleBindingStatus};
use torngat_api::view::AccessRequestView;
use torngat_api::{Name, Scope};
use torngat_iam::{
    AccessRequestRecord, EligibilityRecord, Format, Permission, Principal, StoredBinding, Who,
    actor,
};
use torngat_store::{Condition, Key, Operation, Prefix, Versioned};
use uuid::Uuid;

mod approve;

pub(crate) use approve::approve_access_request;

use crate::answer::Show;
use crate::auth::Authorized;
use crate::crud::{CAS_RETRIES, Params, invalid, retry_wait};
use crate::custom_roles::as_read;
use crate::deny_rules::project_of;
use crate::eligibilities::{Judge, Sees, eligibilities_of, eligibility_key};
use crate::handlers::{ListQuery, ListResponse, body, in_own_task, last_segment, name, now, query};
use crate::load::{NodeRead, Stamp};
use crate::merge::Tagged;
use crate::pages;
use crate::revision::etag;
use crate::role_bindings::{Given, binding_key, of_request, role_as, still_there, write_on};
use crate::routes::Target;
use crate::tenancy::delete::state_as;
use crate::tenancy::empty::refuse_frozen;
use crate::tenancy::{Body, changed, log_change, resolved, state_key, state_now};
use crate::{ApiError, AppState};

/// The custom method that takes one back: `{request}:cancel`.
pub(crate) const CANCEL: &str = ":cancel";
/// Those of its approvers.
pub(crate) const APPROVE: &str = ":approve";
pub(crate) const DENY: &str = ":deny";
/// The one that ends what was approved.
pub(crate) const REVOKE: &str = ":revoke";

/// How long a request waits for an answer.
const WAITS: Duration = Duration::hours(24);
/// How many requests that are over an organization keeps: those that were approved before others, and of each
/// the last ones that were made.
const KEPT: usize = 512;
/// Most of the older ones that one new request removes: a write has room for no more. As each request adds
/// one, that is enough for them to go.
const REMOVED_AT_ONCE: usize = 8;

const KIND: &str = "access request";

const NOT_NAMED: &str = "you can ask only by an eligibility of this organization that names you as who may ask, yourself \
     or by a group that your sign-in states";

const NOT_AN_APPROVER: &str = "you can answer only a request whose eligibility names you as an approver, yourself or by \
     a group that your sign-in states";
const OWN_REQUEST: &str = "nobody approves or denies what they asked for themself: another approver can, and you can \
     cancel it";

// Both written out from the keyspace on, for the scan of what a program may touch
// (`crates/torngatd/tests/store_sides.rs`).

/// `id` is any that a key can have, not a uid alone: what another program stored is removed too.
fn request_key(org: &Name, id: &str) -> Result<Key, ApiError> {
    Key::new("iam", ["orgs", org.as_str(), "requests", id])
        .map_err(|_| invalid("invalid access request id"))
}

fn requests_of(org: &Name) -> Result<Prefix, ApiError> {
    Prefix::new("iam", ["orgs", org.as_str(), "requests"])
        .map_err(|e| ApiError::Internal(e.to_string()))
}

fn request_path(org: &Name, id: &str) -> String {
    format!("orgs/{org}/accessRequests/{id}")
}

fn decoded(org: &Name, id: &str, value: &[u8]) -> Option<AccessRequestRecord> {
    AccessRequestRecord::decode(org.as_str(), AccessRequestKind::Member, id, value).ok()
}

/// The request `id`, written at `revision`, as it is at `now`. Of one that cannot be read, that alone is
/// said, with the id, which removes it.
fn shown(
    st: &AppState,
    (id, revision): (&str, u64),
    record: Option<AccessRequestRecord>,
    now: OffsetDateTime,
) -> AccessRequestView {
    let empty = AccessRequest {
        uid: id.to_owned(),
        etag: etag(st.cluster, revision),
        state: AccessRequestState::Unreadable,
        kind: None,
        asker: None,
        eligibility: None,
        reason: None,
        reference: None,
        asked: None,
        request_time: None,
        answer_by: None,
        approved: None,
        ended: None,
    };
    let Some(record) = record else {
        return empty.into();
    };
    let ended = record.over(now);
    let state = match (&ended, &record.approved) {
        (Some(_), _) => AccessRequestState::Ended,
        (None, Some(_)) => AccessRequestState::Active,
        (None, None) => AccessRequestState::Pending,
    };
    AccessRequest {
        state,
        kind: Some(record.kind),
        asker: Some(record.asker),
        eligibility: record.eligibility,
        reason: Some(record.reason),
        reference: record.reference,
        asked: Some(record.asked),
        request_time: Some(record.request_time),
        answer_by: Some(record.answer_by),
        approved: record.approved,
        ended,
        ..empty
    }
    .into()
}

/// The eligibility `id` of `org`, if there is one that can be read.
async fn eligibility(
    st: &AppState,
    org: &Name,
    id: Uuid,
) -> Result<Option<EligibilityRecord>, ApiError> {
    let id = id.to_string();
    let found = st.seam.get(&eligibility_key(org, &id)?).await?;
    Ok(found.and_then(|v| EligibilityRecord::decode(org.as_str(), &id, &v.value).ok()))
}

/// Whether `record` is of `who`, or its eligibility names them as an approver now.
async fn concerns(
    st: &AppState,
    org: &Name,
    record: &AccessRequestRecord,
    who: &Who,
) -> Result<bool, ApiError> {
    if record.is_of(who) {
        return Ok(true);
    }
    let Some(id) = record.eligibility else {
        return Ok(false);
    };
    let by = eligibility(st, org, id).await?;
    Ok(by.is_some_and(|e| e.lets_approve(who)))
}

/// The eligibilities of `org` that `who` approves by.
async fn approved_by(st: &AppState, org: &Name, who: &Who) -> Result<BTreeSet<Uuid>, ApiError> {
    let most = MAX_ELIGIBILITIES_PER_ORGANIZATION;
    let rows = st.seam.list(&eligibilities_of(org)?, None, most).await?;
    let read = rows.iter().filter_map(|(key, v)| {
        EligibilityRecord::decode(org.as_str(), last_segment(key), &v.value).ok()
    });
    let theirs = read.filter(|e| e.lets_approve(who));
    Ok(theirs.map(|e| e.uid).collect())
}

// ---------- the routes ----------

/// All of them for who may list them. Anyone else who belongs to the organization gets those that concern
/// them: what they asked for, answered or ended, and what waits or was answered by an eligibility that
/// names them as an approver.
pub(crate) async fn list_access_requests(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path(org): Path<String>,
    q: Params<ListQuery>,
) -> Result<Show<ListResponse<AccessRequestView>>, ApiError> {
    let q = query(q)?;
    let org = name("organization", &org)?;
    authorized.there()?;
    let after = q.page_token.map(|t| request_key(&org, &t)).transpose()?;
    let sees = Sees::of(&authorized, Permission::IamAccessRequestsList, &org).await?;
    let who = authorized.who();
    // Read once for all: who is made an approver meanwhile sees it at the next list.
    let approves = match &sees {
        Sees::All => None,
        Sees::Theirs(_) => Some(approved_by(&st, &org, &who).await?),
    };
    let take = |id: &str, v: &Versioned| {
        let record = decoded(&org, id, &v.value);
        let is_theirs = |approves: &BTreeSet<Uuid>| {
            record.as_ref().is_some_and(|r| {
                r.is_of(&who) || r.eligibility.is_some_and(|e| approves.contains(&e))
            })
        };
        let is_shown = approves.as_ref().is_none_or(is_theirs);
        is_shown.then_some((v.revision, record))
    };
    let all = requests_of(&org)?;
    let all_of_them = approves.is_none();
    let found = pages::picked(&st, &all, after, (q.page_size, all_of_them), take);
    let (found, next) = found.await?;
    let now = now();
    let items = (found.into_iter())
        .map(|(id, (at, record))| (id.clone(), shown(&st, (&id, at), record, now)));
    Ok(Show(pages::of(q.page_size, items, next)))
}

pub(crate) async fn get_access_request(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path((org, id)): Path<(String, String)>,
) -> Result<Show<AccessRequestView>, ApiError> {
    let org = name("organization", &org)?;
    authorized.there()?;
    let sees = Sees::of(&authorized, Permission::IamAccessRequestsGet, &org).await?;
    let found = st.seam.get(&request_key(&org, &id)?).await?;
    let record = found.as_ref().and_then(|v| decoded(&org, &id, &v.value));
    if let Sees::Theirs(refused) = sees {
        let is_theirs = match &record {
            Some(record) => concerns(&st, &org, record, &authorized.who()).await?,
            None => false,
        };
        // Whether there is one that does not concern them is not said either.
        if !is_theirs {
            return Err(authorized.denied(refused));
        }
    }
    let found = found.ok_or_else(|| ApiError::NotFound(request_path(&org, &id)))?;
    Ok(Show(shown(&st, (&id, found.revision), record, now())))
}

/// Asks for the role of an eligibility that names the caller, in its place or in a project of it. It gives
/// nothing until one of the approvers approves it.
pub(crate) async fn create_access_request(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path(org): Path<String>,
    b: Body<Tagged<CreateAccessRequest>>,
) -> Result<Show<AccessRequestView>, ApiError> {
    let org = name("organization", &org)?;
    let Tagged(asked) = body(b)?;
    asked.validate()?;
    let on = authorized.node()?.clone();
    let within = authorized.within()?;
    in_own_task(async move { ask_in(&st, &by, &within.by, &on, &org, asked).await }).await
}

/// The rest of [`create_access_request`].
async fn ask_in(
    st: &AppState,
    by: &Principal,
    authorized: &Authorized,
    on: &NodeRead,
    org: &Name,
    asked: CreateAccessRequest,
) -> Result<Show<AccessRequestView>, ApiError> {
    let who = authorized.who();
    let uid = Uuid::now_v7();
    let id = uid.to_string();
    let (key, what) = (request_key(org, &id)?, request_path(org, &id));
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let at = still_there(st, on).await?;
        let org_uid = resolved(&on.of, Some(at.0))?;
        // The gate refused one that it saw. One made since moves the state key that the write is on.
        refuse_frozen(st, &Scope::Organization { org: org.clone() }).await?;
        // One answer whether there is none, or it does not name them, or it cannot be read.
        let by_which = eligibility(st, org, asked.eligibility).await?;
        let Some(by_which) = by_which.filter(|e| e.lets_ask(&who)) else {
            return Err(authorized.denied(ApiError::NotNamed(NOT_NAMED)));
        };
        let mut was = vec![Condition::Absent { key: key.clone() }];
        let within = (&by_which.node, by_which.node_uid);
        let (node, node_uid, project) = place(st, within, asked.node.as_ref()).await?;
        was.extend(project.as_ref().and_then(stays));
        still_counts(st, on, &by_which).await?;
        let spec = by_which.spec;
        let seconds = asked.seconds.unwrap_or(spec.max_seconds);
        if seconds > spec.max_seconds {
            let most = spec.max_seconds;
            return Err(invalid(format!(
                "seconds: this eligibility allows {most} at most"
            )));
        }
        // An eligibility names people of the organization alone.
        let asker = actor(by, org_uid).filter(|a| matches!(a, Actor::User(_)));
        let asker = asker.ok_or_else(|| {
            ApiError::Internal("an eligibility names somebody who is no person".into())
        })?;
        // One reading of the clock for all that is said of its times.
        let now = now();
        let record = AccessRequestRecord {
            v: Format,
            uid,
            org_uid,
            request_time: now,
            kind: AccessRequestKind::Member,
            asker,
            eligibility: Some(by_which.uid),
            reason: asked.reason.clone(),
            reference: asked.reference.clone(),
            asked: AskedAccess {
                role: spec.role,
                role_owner: spec.role_owner,
                role_uid: spec.role_uid,
                node,
                node_uid,
                seconds,
            },
            answer_by: now + WAITS,
            approved: None,
            ended: None,
        };
        let old = room_for_one(st, org, &who, now).await?;
        let value = record.encode().map_err(invalid)?;
        let mut changes = vec![Operation::Put {
            key: key.clone(),
            value,
        }];
        changes.extend(old.into_iter().map(|key| Operation::Delete { key }));
        let made = asked_for(&record);
        let log = |done: &_| log_change(by, KIND, &what, uid, &made, done);
        if let Some(revision) = write_on(authorized, &on.of, at, was, changes, log).await? {
            return Ok(Show(shown(st, (&id, revision), Some(record), now)));
        }
    }
    Err(changed(&on.of))
}

/// The place that is `asked` for in `of`, a node and the uid it had: that itself, which `None` is too, or a
/// project in it. With the uid of what is there now, and of a project its state, which is not frozen.
async fn place(
    st: &AppState,
    (of, of_uid): (&Node, Uuid),
    asked: Option<&Node>,
) -> Result<(Node, Uuid, Option<NodeRead>), ApiError> {
    let node = asked.unwrap_or(of);
    let is_in_it = project_of(of)?.is_none() && node.org() == of.org();
    if node != of && !is_in_it {
        return Err(invalid(
            "node: it is neither the place that the role is for nor a project in it",
        ));
    }
    let Some(project) = project_of(node)? else {
        return Ok((node.clone(), of_uid, None));
    };
    let (state, at) = state_now(st, &project).await?.unzip();
    let uid = resolved(&project, state)?;
    refuse_frozen(st, &project).await?;
    let stamp = Stamp {
        key: state_key(&project)?,
        revision: at,
    };
    let read = NodeRead {
        of: (&project).into(),
        stamp,
        state,
    };
    Ok((node.clone(), uid, Some(read)))
}

/// That a project is as it was read.
fn stays(project: &NodeRead) -> Option<Condition> {
    let Stamp { key, revision } = &project.stamp;
    Some(as_read(key.clone(), (*revision)?))
}

/// Refuses to ask or to approve by `eligibility`, one of the organization `on`, when who may ask by it does
/// not count: their provider, the role or the place is another than it was made for.
async fn still_counts(
    st: &AppState,
    on: &NodeRead,
    eligibility: &EligibilityRecord,
) -> Result<(), ApiError> {
    let given = Given::read(st, on, false).await?;
    let status = Judge::new(st, given).status(eligibility).await;
    counts(&status.principal, "this eligibility")
}

/// Refuses `what`, by which somebody would have a role, when the role binding that gave it, with this
/// status, would give nothing.
fn counts(status: &RoleBindingStatus, what: &str) -> Result<(), ApiError> {
    match (status.applies, status.reason) {
        (Some(true), _) => Ok(()),
        (Some(false), reason) => {
            let why = reason.map_or_else(String::new, |r| format!(" ({})", word_of(r)));
            Err(ApiError::FailedPrecondition(format!(
                "{what} does not count now{why}: ask who administers the organization"
            )))
        }
        // Not known, which is in the log.
        (None, _) => Err(ApiError::Unavailable),
    }
}

/// `reason` as an answer has it.
fn word_of(reason: NotApplied) -> String {
    match serde_json::to_value(reason) {
        Ok(serde_json::Value::String(word)) => word,
        _ => "unknown".to_owned(),
    }
}

/// Refuses one more request of `who` when the organization, or they, have as many open as there can be. The
/// keys of those that are over and are not kept any more.
///
/// Read after the state key that the write is on, so that all of its pages are of one moment.
async fn room_for_one(
    st: &AppState,
    org: &Name,
    who: &Who,
    now: OffsetDateTime,
) -> Result<Vec<Key>, ApiError> {
    let all = requests_of(org)?;
    let (mut open, mut theirs, mut over) = (0_usize, 0_usize, Vec::new());
    let mut after = None;
    loop {
        let read = pages::rows(st, &all, after.as_ref(), pages::MAX_PAGE).await?;
        for (key, v) in &read.rows {
            match decoded(org, last_segment(key), &v.value) {
                Some(r) if r.over(now).is_some() => over.push((r.approved.is_some(), key.clone())),
                // One that cannot be read may be open.
                None => open += 1,
                Some(r) => {
                    open += 1;
                    theirs += usize::from(r.is_asked_by(who));
                }
            }
        }
        match read.rows.into_iter().next_back() {
            Some((last, _)) if read.more => after = Some(last),
            _ => break,
        }
    }
    let full = |of: &str, most: usize, end: &str| {
        Err(ApiError::FailedPrecondition(format!(
            "{of} {most} access requests that are pending or active, the most there can be: {end}"
        )))
    };
    if theirs >= MAX_OPEN_ACCESS_REQUESTS_OF_ONE {
        return full(
            "you have",
            MAX_OPEN_ACCESS_REQUESTS_OF_ONE,
            "cancel or revoke one",
        );
    }
    if open >= MAX_OPEN_ACCESS_REQUESTS {
        let end = "cancel or revoke one, or ask who administers the organization";
        return full(&format!("orgs/{org} has"), MAX_OPEN_ACCESS_REQUESTS, end);
    }
    // Those that gave nothing go first, so nobody drives what somebody had out of the list by asking and
    // cancelling. Of each kind in the order in which they were made.
    let too_many = over.len().saturating_sub(KEPT).min(REMOVED_AT_ONCE);
    over.sort_by_key(|(was_approved, _)| *was_approved);
    Ok(over
        .into_iter()
        .take(too_many)
        .map(|(_, key)| key)
        .collect())
}

/// What the log says of a new one; its reason is for who approves.
fn asked_for(record: &AccessRequestRecord) -> String {
    let (asked, by) = (&record.asked, record.eligibility.unwrap_or_default());
    format!(
        "made: for {} on {}, {} seconds, by the eligibility {by}",
        role_as(&asked.role, asked.role_owner),
        asked.node_uid,
        asked.seconds,
    )
}

/// How somebody ends a request, each a custom method of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum How {
    /// An approver denies one that is pending.
    Deny,
    /// One that is pending is taken back.
    Cancel,
    /// What was approved ends before its time.
    Revoke,
}

impl How {
    fn cause(self) -> EndCause {
        match self {
            Self::Deny => EndCause::Denied,
            Self::Cancel => EndCause::Cancelled,
            Self::Revoke => EndCause::Ended,
        }
    }

    /// What the log says of it.
    fn said(self) -> &'static str {
        match self {
            Self::Deny => "denied",
            Self::Cancel => "cancelled",
            Self::Revoke => "revoked: its role binding is removed",
        }
    }

    /// The permission of whoever it does not concern; `None`: it is for an approver alone.
    fn permission(self) -> Option<Permission> {
        match self {
            Self::Deny => None,
            Self::Cancel => Some(Permission::IamAccessRequestsCancel),
            Self::Revoke => Some(Permission::IamAccessRequestsRevoke),
        }
    }
}

/// `POST /v1/orgs/{org}/accessRequests/{request}:cancel`. Of whom it concerns, or who has the permission; past
/// a freeze, as it only takes away.
pub(crate) async fn cancel_access_request(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path((org, _)): Path<(String, String)>,
    Extension(Target(id)): Extension<Target>,
) -> Result<Show<AccessRequestView>, ApiError> {
    end(st, by, authorized, (&org, id), How::Cancel).await
}

/// `:deny`, of an approver alone; past a freeze.
pub(crate) async fn deny_access_request(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path((org, _)): Path<(String, String)>,
    Extension(Target(id)): Extension<Target>,
) -> Result<Show<AccessRequestView>, ApiError> {
    end(st, by, authorized, (&org, id), How::Deny).await
}

/// `:revoke`, as `:cancel`, of what was approved.
pub(crate) async fn revoke_access_request(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path((org, _)): Path<(String, String)>,
    Extension(Target(id)): Extension<Target>,
) -> Result<Show<AccessRequestView>, ApiError> {
    end(st, by, authorized, (&org, id), How::Revoke).await
}

async fn end(
    st: AppState,
    by: Principal,
    authorized: Authorized,
    (org, id): (&str, String),
    how: How,
) -> Result<Show<AccessRequestView>, ApiError> {
    let org = name("organization", org)?;
    let on = authorized.node()?.clone();
    let within = authorized.within()?;
    in_own_task(async move { end_in(&st, &by, &within.by, &on, (&org, &id), how).await }).await
}

/// The rest of [`end`]. One that cannot be read is removed when it is cancelled, and the role that it gave.
async fn end_in(
    st: &AppState,
    by: &Principal,
    authorized: &Authorized,
    on: &NodeRead,
    (org, id): (&Name, &str),
    how: How,
) -> Result<Show<AccessRequestView>, ApiError> {
    let (key, what) = (request_key(org, id)?, request_path(org, id));
    let who = authorized.who();
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let at = still_there(st, on).await?;
        let org_uid = resolved(&on.of, Some(at.0))?;
        let old = st.seam.get(&key).await?;
        let record = old.as_ref().and_then(|v| decoded(org, id, &v.value));
        match (how.permission(), &record) {
            (None, record) => {
                is_to_answer(st, authorized, org, record.as_ref()).await?;
            }
            (Some(permission), record) => {
                let is_theirs = match record {
                    Some(record) => concerns(st, org, record, &who).await?,
                    None => false,
                };
                if !is_theirs
                    && let Some(refused) =
                        authorized.lacks_past_a_freeze(permission, &on.of).await?
                {
                    return Err(authorized.denied(refused));
                }
            }
        }
        let old = old.ok_or_else(|| ApiError::NotFound(what.clone()))?;
        let mut was = vec![as_read(key.clone(), old.revision)];
        let now = now();
        let Some(mut record) = record else {
            if how != How::Cancel {
                return Err(ApiError::FailedPrecondition(format!(
                    "{what} cannot be read: cancel it, which removes it and ends the role that it gave"
                )));
            }
            let mut gone = vec![Operation::Delete { key: key.clone() }];
            let mut said = "removed: it cannot be read".to_owned();
            // It cannot say whether it was approved: the role binding does, which would go on without it.
            let given = match id.parse() {
                Ok(id) => of_request(st, &Scope::Organization { org: org.clone() }, id).await?,
                Err(_) => None,
            };
            if let Some((id, given)) = given.and_then(|b| Some((b.id, b.binding?))) {
                let revoke = Permission::IamAccessRequestsRevoke;
                if let Some(refused) = authorized.lacks_past_a_freeze(revoke, &on.of).await? {
                    return Err(authorized.denied(refused));
                }
                let node_uid = given.node_uid.unwrap_or_default();
                let place = (&given.node, node_uid);
                let (on_it, changes) = without_binding(st, &on.of, place, &id).await?;
                was.extend(on_it);
                gone.extend(changes);
                said += &format!(", with its role binding {id} on {node_uid}");
            }
            let log = |done: &_| log_change(by, KIND, &what, Uuid::nil(), &said, done);
            if let Some(revision) = write_on(authorized, &on.of, at, was, gone, log).await? {
                return Ok(Show(shown(st, (id, revision), None, now)));
            }
            continue;
        };
        is_open(&what, &record, now, how != How::Revoke)?;
        let mut changes = Vec::new();
        if let Some(approved) = &record.approved {
            let place = (&approved.node, approved.node_uid);
            let binding = approved.binding.to_string();
            let (on_it, gone) = without_binding(st, &on.of, place, &binding).await?;
            was.extend(on_it);
            changes.extend(gone);
        }
        let ended_by = actor(by, org_uid);
        let ended_by = ended_by
            .ok_or_else(|| ApiError::Internal("somebody of the platform ends a request".into()))?;
        record.ended = Some(EndedAccess {
            cause: how.cause(),
            by: Some(by.author()),
            who: Some(ended_by),
            time: now,
        });
        changes.push(put(&key, &record)?);
        let log = |done: &_| log_change(by, KIND, &what, record.uid, how.said(), done);
        if let Some(revision) = write_on(authorized, &on.of, at, was, changes, log).await? {
            return Ok(Show(shown(st, (id, revision), Some(record), now)));
        }
    }
    Err(changed(&on.of))
}

fn put(key: &Key, record: &AccessRequestRecord) -> Result<Operation, ApiError> {
    let value = record.encode();
    Ok(Operation::Put {
        key: key.clone(),
        value: value.map_err(|e| ApiError::Internal(e.to_string()))?,
    })
}

/// Refuses what is done to a request that is over; and to one that is pending, or that was approved, unless
/// it is for that one.
fn is_open(
    what: &str,
    record: &AccessRequestRecord,
    now: OffsetDateTime,
    pending: bool,
) -> Result<(), ApiError> {
    let why = match (record.over(now), &record.approved) {
        (Some(_), _) => "is over already",
        (None, Some(_)) if pending => "is approved already: revoke it to end it",
        (None, None) if !pending => "is not approved: cancel it to take it back",
        _ => return Ok(()),
    };
    Err(ApiError::FailedPrecondition(format!("{what} {why}")))
}

/// Refuses whoever is no approver of `record` now, with one answer whether there is one or not; and who asked
/// for it, also when they are one of its approvers. The eligibility by which they answer.
async fn is_to_answer(
    st: &AppState,
    authorized: &Authorized,
    org: &Name,
    record: Option<&AccessRequestRecord>,
) -> Result<EligibilityRecord, ApiError> {
    let who = authorized.who();
    let approves = match record.and_then(|r| r.eligibility) {
        Some(id) => eligibility(st, org, id).await?,
        None => None,
    };
    let Some(approves) = approves.filter(|e| e.lets_approve(&who)) else {
        return Err(authorized.denied(ApiError::NotNamed(NOT_AN_APPROVER)));
    };
    if record.is_some_and(|r| r.is_asked_by(&who)) {
        return Err(authorized.denied(ApiError::NotNamed(OWN_REQUEST)));
    }
    Ok(approves)
}

/// The removal of `binding`, which an approval made on `node`, and what it is on. Neither when it is gone, or
/// its project is, which took it with it.
async fn without_binding(
    st: &AppState,
    org: &Node,
    (node, node_uid): (&Node, Uuid),
    binding: &str,
) -> Result<(Vec<Condition>, Vec<Operation>), ApiError> {
    let project = project_of(node)?;
    let (mut was, mut changes) = (Vec::new(), Vec::new());
    if let Some(of) = &project {
        let now = state_now(st, of).await?;
        let Some((state, at)) = now.filter(|(s, _)| s.uid == node_uid) else {
            return Ok((was, changes));
        };
        // Also of one that is being deleted: it is put again as it is.
        was.push(as_read(state_key(of)?, at));
        changes.push(state_as(of, state.uid, state.state)?);
    }
    let of = project.map_or_else(|| org.clone(), |p| Node::from(&p));
    let key = binding_key(&of, binding)?;
    if let Some(there) = st.seam.get(&key).await? {
        was.push(as_read(key.clone(), there.revision));
        changes.push(Operation::Delete { key });
    }
    Ok((was, changes))
}

/// The write that says of the request of `binding`, which is removed by `by`, that it is over, and what it is
/// on. `None`: the role binding is no approval's, or its request is over, gone or cannot be read; it is
/// removed all the same.
pub(crate) async fn without_its_binding(
    st: &AppState,
    by: &Principal,
    org: &Name,
    binding: &StoredBinding,
) -> Result<Option<(Condition, Operation)>, ApiError> {
    let Some(binding) = &binding.binding else {
        return Ok(None);
    };
    let (Some(id), now) = (binding.request, now()) else {
        return Ok(None);
    };
    let id = id.to_string();
    let key = request_key(org, &id)?;
    let Some(old) = st.seam.get(&key).await? else {
        return Ok(None);
    };
    let is_of_it = |r: &AccessRequestRecord| {
        r.over(now).is_none()
            && r.approved
                .as_ref()
                .is_some_and(|a| a.binding == binding.uid)
    };
    let Some(mut record) = decoded(org, &id, &old.value).filter(is_of_it) else {
        return Ok(None);
    };
    let Some(who) = actor(by, record.org_uid) else {
        return Ok(None);
    };
    record.ended = Some(EndedAccess {
        cause: EndCause::BindingRemoved,
        by: Some(by.author()),
        who: Some(who),
        time: now,
    });
    let put = put(&key, &record)?;
    Ok(Some((as_read(key, old.revision), put)))
}
