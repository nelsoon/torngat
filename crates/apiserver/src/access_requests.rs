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
    AccessRequestRecord, EligibilityRecord, Format, Permission, Principal, Who, actor,
};
use torngat_store::{Condition, Key, Operation, Prefix, Versioned};
use uuid::Uuid;

use crate::answer::Show;
use crate::auth::Authorized;
use crate::crud::{CAS_RETRIES, Params, invalid, retry_wait};
use crate::custom_roles::as_read;
use crate::deny_rules::project_of;
use crate::eligibilities::{Judge, Sees, eligibilities_of, eligibility_key};
use crate::handlers::{ListQuery, ListResponse, body, in_own_task, last_segment, name, now, query};
use crate::load::NodeRead;
use crate::merge::Tagged;
use crate::pages;
use crate::revision::etag;
use crate::role_bindings::{Given, role_as, still_there, write_on};
use crate::routes::Target;
use crate::tenancy::empty::refuse_frozen;
use crate::tenancy::{Body, changed, log_change, resolved, state_key, state_now};
use crate::{ApiError, AppState};

/// The custom method that takes one back: `{request}:cancel`.
pub(crate) const CANCEL: &str = ":cancel";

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
        let of = (&by_which.node, by_which.node_uid);
        let (node, node_uid, project) = place(st, of, asked.node.as_ref()).await?;
        was.extend(project);
        let given = Given::read(st, on, false).await?;
        counts(&Judge::new(st, given).status(&by_which).await.principal)?;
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
/// project in it. With the uid of what is there now, and of a project, which is not frozen, the condition
/// that it stays so.
async fn place(
    st: &AppState,
    (of, of_uid): (&Node, Uuid),
    asked: Option<&Node>,
) -> Result<(Node, Uuid, Option<Condition>), ApiError> {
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
    let now = state_now(st, &project).await?;
    let uid = resolved(&project, now.map(|(state, _)| state))?;
    refuse_frozen(st, &project).await?;
    let key = state_key(&project)?;
    let stays = now.map(|(_, at)| as_read(key, at));
    Ok((node.clone(), uid, stays))
}

/// Refuses to ask by an eligibility whose principal does not count: a role binding that gave them the role
/// would give nothing.
fn counts(status: &RoleBindingStatus) -> Result<(), ApiError> {
    match (status.applies, status.reason) {
        (Some(true), _) => Ok(()),
        (Some(false), reason) => {
            let why = reason.map_or_else(String::new, |r| format!(" ({})", word_of(r)));
            Err(ApiError::FailedPrecondition(format!(
                "this eligibility does not count now{why}: ask who administers the organization"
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
        return full("you have", MAX_OPEN_ACCESS_REQUESTS_OF_ONE, "cancel one");
    }
    if open >= MAX_OPEN_ACCESS_REQUESTS {
        let end = "cancel one, or ask who administers the organization";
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

/// `POST /v1/orgs/{org}/accessRequests/{request}:cancel`. Of whom it concerns, or who has the permission; past
/// a freeze, as it only takes away.
pub(crate) async fn cancel_access_request(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path((org, _)): Path<(String, String)>,
    Extension(Target(id)): Extension<Target>,
) -> Result<Show<AccessRequestView>, ApiError> {
    let org = name("organization", &org)?;
    let on = authorized.node()?.clone();
    let within = authorized.within()?;
    in_own_task(async move { cancel_in(&st, &by, &within.by, &on, (&org, &id)).await }).await
}

/// The rest of [`cancel_access_request`]. One that cannot be read is removed.
async fn cancel_in(
    st: &AppState,
    by: &Principal,
    authorized: &Authorized,
    on: &NodeRead,
    (org, id): (&Name, &str),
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
        let is_theirs = match &record {
            Some(record) => concerns(st, org, record, &who).await?,
            None => false,
        };
        if !is_theirs {
            let cancel = Permission::IamAccessRequestsCancel;
            if let Some(refused) = authorized.lacks_past_a_freeze(cancel, &on.of).await? {
                return Err(authorized.denied(refused));
            }
        }
        let old = old.ok_or_else(|| ApiError::NotFound(what.clone()))?;
        let was = vec![as_read(key.clone(), old.revision)];
        let now = now();
        let (uid, change, said, ended) = match record {
            None => {
                let gone = Operation::Delete { key: key.clone() };
                (Uuid::nil(), gone, "removed: it cannot be read", None)
            }
            Some(mut record) => {
                if record.over(now).is_some() {
                    return Err(ApiError::FailedPrecondition(format!(
                        "{what} is over already"
                    )));
                }
                if record.approved.is_some() {
                    return Err(ApiError::Internal(
                        "an approved request, which nothing makes yet".into(),
                    ));
                }
                let ended_by = actor(by, org_uid).ok_or_else(|| {
                    ApiError::Internal("somebody of the platform ends a request".into())
                })?;
                record.ended = Some(EndedAccess {
                    cause: EndCause::Cancelled,
                    by: Some(by.author()),
                    who: Some(ended_by),
                    time: now,
                });
                let value = record
                    .encode()
                    .map_err(|e| ApiError::Internal(e.to_string()))?;
                let key = key.clone();
                let put = Operation::Put { key, value };
                (record.uid, put, "cancelled", Some(record))
            }
        };
        let log = |done: &_| log_change(by, KIND, &what, uid, said, done);
        if let Some(revision) = write_on(authorized, &on.of, at, was, vec![change], log).await? {
            return Ok(Show(shown(st, (id, revision), ended, now)));
        }
    }
    Err(changed(&on.of))
}
