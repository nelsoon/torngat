//! Asking for a role for a time (#557): the routes of the requests that an eligibility lets somebody make,
//! and their writes.
//!
//! The platform's support asks on the operators' API ([`crate::platform::access_requests`], #552), and what
//! it asked for is answered and ended here too.
//!
//! In the keyspace `iam`, `orgs/<org>/requests/<uid>` ([`AccessRequestRecord`]), and of support
//! `orgs/<org>/supportrequests/<uid>`: the operators' program writes those alone. Each write puts the
//! organization's state key again, as it is, on the condition that it is the one that was read before the
//! requests were, so their number is exact. A request that ran out is ended by its times alone: nobody
//! writes that.
//!
//! No permission is needed to ask, nor for whoever a request concerns to read it or cancel it
//! ([`crate::routes::Access::Named`]): a record names them, by the uid of their provider.

use std::collections::{BTreeMap, BTreeSet};

use axum::extract::{Extension, Path, State};
use time::{Duration, OffsetDateTime};
use torngat_api::access::{
    AccessRequest, AccessRequestKind, AccessRequestState, Actor, AskedAccess, CreateAccessRequest,
    CreateSupportRequest, DEFAULT_SUPPORT_SECONDS, EndCause, EndedAccess,
    MAX_ELIGIBILITIES_PER_ORGANIZATION, MAX_OPEN_ACCESS_REQUESTS, MAX_OPEN_ACCESS_REQUESTS_OF_ONE,
    MAX_OPEN_SUPPORT_REQUESTS, SupportRequest,
};
use torngat_api::iam::{Node, NotApplied, Principal as Grantee, RoleBindingStatus, RoleName};
use torngat_api::tenancy::StateKey;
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
use crate::eligibilities::{Judge, Sees, below, eligibilities_of, eligibility_key};
use crate::handlers::{ListQuery, ListResponse, body, in_own_task, last_segment, name, now, query};
use crate::load::folders::{Placed, placed};
use crate::load::{NodeRead, Stamp};
use crate::merge::Tagged;
use crate::pages;
use crate::revision::etag;
use crate::role_bindings::{binding_key, is_own_local, of_request, role_as, still_there, write_on};
use crate::routes::{Side, Target};
use crate::tenancy::delete::state_as;
use crate::tenancy::empty::refuse_suspended;
use crate::tenancy::{Body, changed, log_change, path, resolved, state_key, state_now};
use crate::{ApiError, AppState, local_users, tag_bindings};

/// The custom method that takes one back: `{request}:cancel`.
pub(crate) const CANCEL: &str = ":cancel";
/// Those of its approvers.
pub(crate) const APPROVE: &str = ":approve";
pub(crate) const DENY: &str = ":deny";
/// The one that ends what was approved.
pub(crate) const REVOKE: &str = ":revoke";

/// How long a request waits for an answer.
const WAITS: Duration = Duration::hours(24);
/// How long one of support waits: over a weekend, as nobody of the organization knows that it comes.
const WAITS_FOR_SUPPORT: Duration = Duration::days(4);
/// How many requests that are over an organization keeps: those that were approved before others, and of each
/// the last ones that were made.
const KEPT: usize = 512;
/// Most of the older ones that one new request removes: a write has room for no more. As each request adds
/// one, that is enough for them to go.
const REMOVED_AT_ONCE: usize = 8;

const KIND: &str = "access request";

const NOT_NAMED: &str = "you can ask only by an eligibility of this organization that names you as who may ask, yourself \
     or by a group that your sign-in states";

/// Of support's too: whether a request is of support is not said to who may not answer it.
const NOT_AN_APPROVER: &str = "you can answer only a request whose eligibility names you as an approver, yourself or by \
     a group that your sign-in states, and one of the platform's support only as a person of the organization, or its \
     super admin, with the permission iam.accessRequests.approveSupport";
const OWN_REQUEST: &str = "nobody approves or denies what they asked for themself: another approver can, and you can \
     cancel it";

// Written out from the keyspace on, for the scan of what a program may touch
// (`crates/torngatd/tests/store_sides.rs`).

/// `id` is any that a key can have, not a uid alone: what another program stored is removed too.
fn request_key(org: &Name, kind: AccessRequestKind, id: &str) -> Result<Key, ApiError> {
    match kind {
        AccessRequestKind::Member => Key::new("iam", ["orgs", org.as_str(), "requests", id]),
        AccessRequestKind::Support => {
            Key::new("iam", ["orgs", org.as_str(), "supportrequests", id])
        }
        AccessRequestKind::Other => return Err(no_kind()),
    }
    .map_err(|_| invalid("invalid access request id"))
}

/// Of a kind that only a later version knows: it asks for none.
fn no_kind() -> ApiError {
    ApiError::Internal("requests of an unknown kind have no place".into())
}

fn requests_of(org: &Name, kind: AccessRequestKind) -> Result<Prefix, ApiError> {
    match kind {
        AccessRequestKind::Member => Prefix::new("iam", ["orgs", org.as_str(), "requests"]),
        AccessRequestKind::Support => Prefix::new("iam", ["orgs", org.as_str(), "supportrequests"]),
        AccessRequestKind::Other => return Err(no_kind()),
    }
    .map_err(|e| ApiError::Internal(e.to_string()))
}

pub(crate) fn request_path(org: &Name, id: &str) -> String {
    format!("orgs/{org}/accessRequests/{id}")
}

fn decoded(
    org: &Name,
    kind: AccessRequestKind,
    id: &str,
    value: &[u8],
) -> Option<AccessRequestRecord> {
    AccessRequestRecord::decode(org.as_str(), kind, id, value).ok()
}

/// A request as it is stored.
struct Found {
    /// Of a request that is not there, that of support.
    kind: AccessRequestKind,
    key: Key,
    /// `None`: there is none.
    stored: Option<Versioned>,
    /// `None`: it cannot be read, too.
    record: Option<AccessRequestRecord>,
}

/// The request `id` of `org`, as `side` reaches it: the customers' API both kinds, the operators' only what
/// support asked for.
async fn found(st: &AppState, org: &Name, id: &str, side: Side) -> Result<Found, ApiError> {
    let of = async |kind| {
        let key = request_key(org, kind, id)?;
        let stored = st.seam.get(&key).await?;
        let record = stored.as_ref();
        let record = record.and_then(|v| decoded(org, kind, id, &v.value));
        Ok::<_, ApiError>(Found {
            kind,
            key,
            stored,
            record,
        })
    };
    if side == Side::Tenant {
        let member = of(AccessRequestKind::Member).await?;
        if member.stored.is_some() {
            return Ok(member);
        }
    }
    of(AccessRequestKind::Support).await
}

/// The request `id`, as `side` reads it.
pub(crate) async fn read_in(
    st: &AppState,
    org: &Name,
    id: &str,
    side: Side,
) -> Result<AccessRequest, ApiError> {
    let Found { stored, record, .. } = found(st, org, id, side).await?;
    let stored = stored.ok_or_else(|| ApiError::NotFound(request_path(org, id)))?;
    Ok(shown(st, (id, stored.revision), record, now()))
}

/// The request `id`, written at `revision`, as it is at `now`. Of one that cannot be read, that alone is
/// said, with the id, which removes it.
fn shown(
    st: &AppState,
    (id, revision): (&str, u64),
    record: Option<AccessRequestRecord>,
    now: OffsetDateTime,
) -> AccessRequest {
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
        local_users: Vec::new(),
    };
    let Some(record) = record else {
        return empty;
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
}

/// The uids of the local users of the organization `org` who asked for `one`, approved it or ended it.
pub(crate) fn own_users(one: &AccessRequest, org: Uuid) -> BTreeSet<&str> {
    let approved = one.approved.as_ref().map(|a| &a.who);
    let ended = one.ended.as_ref().and_then(|e| e.who.as_ref());
    let all = [one.asker.as_ref(), approved, ended].into_iter().flatten();
    let own = all.filter_map(|who| match who {
        Actor::User(who) if is_own_local(who) && who.provider_uid == Some(org) => Some(&*who.id),
        _ => None,
    });
    own.collect()
}

/// Says in `these` what there is now of the local users of the organization `on` whom each names. They are
/// read after the requests, and nothing is decided on it.
async fn name_users(st: &AppState, on: &NodeRead, these: Vec<&mut AccessRequest>) {
    let (Some(org), Some(state)) = (on.of.org(), on.state) else {
        return;
    };
    let all: BTreeSet<_> = these
        .iter()
        .flat_map(|one| own_users(one, state.uid))
        .collect();
    if all.is_empty() {
        return;
    }
    let known = local_users::named(st, (org, state.uid), all).await;
    let known = known.unwrap_or_default().into_iter();
    let known: BTreeMap<_, _> = known.map(|user| (user.id.clone(), user)).collect();
    for one in these {
        let its = own_users(one, state.uid).into_iter();
        one.local_users = its.filter_map(|id| known.get(id).cloned()).collect();
    }
}

/// `one`, a request of the organization `on`, as the customers' API answers it.
async fn view(st: &AppState, on: &NodeRead, mut one: AccessRequest) -> Show<AccessRequestView> {
    name_users(st, on, vec![&mut one]).await;
    Show(one.into())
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
/// names them as an approver. Support's are among them.
pub(crate) async fn list_access_requests(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path(org): Path<String>,
    q: Params<ListQuery>,
) -> Result<Show<ListResponse<AccessRequestView>>, ApiError> {
    let q = query(q)?;
    let org = name("organization", &org)?;
    authorized.there()?;
    let sees = Sees::of(&authorized, Permission::IamAccessRequestsList, &org).await?;
    let who = authorized.who();
    // Read once for all: who is made an approver meanwhile sees it at the next list.
    let approves = match &sees {
        Sees::All => None,
        Sees::Theirs(_) => Some(approved_by(&st, &org, &who).await?),
    };
    let is_shown = |record: Option<&AccessRequestRecord>| {
        let is_theirs = |approves: &BTreeSet<Uuid>| {
            record.is_some_and(|r| {
                r.is_of(&who) || r.eligibility.is_some_and(|e| approves.contains(&e))
            })
        };
        approves.as_ref().is_none_or(is_theirs)
    };
    let page = (q.page_size, approves.is_none());
    let of = |kind| picked_of(&st, &org, kind, q.page_token.as_deref(), page, is_shown);
    let member = of(AccessRequestKind::Member).await?;
    let support = of(AccessRequestKind::Support).await?;
    let (mut found, next) = pages::merged(member, support);
    let these = found.iter_mut().map(|(_, one)| one).collect();
    name_users(&st, authorized.node()?, these).await;
    let items = found.into_iter().map(|(id, one)| (id, one.into()));
    Ok(Show(pages::of(q.page_size, items, next)))
}

/// [`pages::picked`] of the requests of `kind` that `is_shown`.
async fn picked_of(
    st: &AppState,
    org: &Name,
    kind: AccessRequestKind,
    after: Option<&str>,
    page: (Option<usize>, bool),
    is_shown: impl Fn(Option<&AccessRequestRecord>) -> bool,
) -> Result<(Vec<(String, AccessRequest)>, Option<String>), ApiError> {
    let after = after.map(|t| request_key(org, kind, t)).transpose()?;
    let now = now();
    let take = |id: &str, v: &Versioned| {
        let record = decoded(org, kind, id, &v.value);
        is_shown(record.as_ref()).then(|| shown(st, (id, v.revision), record, now))
    };
    pages::picked(st, &requests_of(org, kind)?, after, page, take).await
}

/// The page of support's requests, for the operators.
pub(crate) async fn list_of_support(
    st: &AppState,
    org: &Name,
    q: ListQuery,
) -> Result<ListResponse<SupportRequest>, ApiError> {
    let (kind, after) = (AccessRequestKind::Support, q.page_token.as_deref());
    let all = picked_of(st, org, kind, after, (q.page_size, true), |_| true);
    let (found, next) = all.await?;
    let items = found.into_iter().map(|(id, one)| (id, one.into()));
    Ok(pages::of(q.page_size, items, next))
}

pub(crate) async fn get_access_request(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path((org, id)): Path<(String, String)>,
) -> Result<Show<AccessRequestView>, ApiError> {
    let org = name("organization", &org)?;
    authorized.there()?;
    let sees = Sees::of(&authorized, Permission::IamAccessRequestsGet, &org).await?;
    let found = found(&st, &org, &id, Side::Tenant).await?;
    if let Sees::Theirs(refused) = sees {
        let is_theirs = match &found.record {
            Some(record) => concerns(&st, &org, record, &authorized.who()).await?,
            None => false,
        };
        // Whether there is one that does not concern them is not said either.
        if !is_theirs {
            return Err(authorized.denied(refused));
        }
    }
    let stored = (found.stored).ok_or_else(|| ApiError::NotFound(request_path(&org, &id)))?;
    let one = shown(&st, (&id, stored.revision), found.record, now());
    Ok(view(&st, authorized.node()?, one).await)
}

/// Asks for the role of an eligibility that names the caller, in its place or in a folder or a project in it. It gives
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
    in_own_task(async move {
        let one = ask_in(&st, &by, &within.by, &on, &org, asked).await?;
        Ok(view(&st, &on, one).await)
    })
    .await
}

/// The rest of [`create_access_request`].
async fn ask_in(
    st: &AppState,
    by: &Principal,
    authorized: &Authorized,
    on: &NodeRead,
    org: &Name,
    asked: CreateAccessRequest,
) -> Result<AccessRequest, ApiError> {
    let who = authorized.who();
    let uid = Uuid::now_v7();
    let id = uid.to_string();
    let kind = AccessRequestKind::Member;
    let (key, what) = (request_key(org, kind, &id)?, request_path(org, &id));
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let at = still_there(st, on).await?;
        let org_uid = resolved(&on.of, Some(at.0))?;
        // The gate refused one that it saw. One made since moves the state key that the write is on.
        refuse_suspended(st, &Scope::Organization { org: org.clone() }).await?;
        // One answer whether there is none, or it does not name them, or it cannot be read.
        let by_which = eligibility(st, org, asked.eligibility).await?;
        let Some(by_which) = by_which.filter(|e| e.lets_ask(&who)) else {
            return Err(authorized.denied(ApiError::NotNamed(NOT_NAMED)));
        };
        let mut was = vec![Condition::Absent { key: key.clone() }];
        let within = (&by_which.node, by_which.node_uid);
        let place = place(st, org_uid, within, asked.node.as_ref()).await?;
        was.extend(place.stays());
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
            kind,
            asker,
            eligibility: Some(by_which.uid),
            reason: asked.reason.clone(),
            reference: asked.reference.clone(),
            asked: AskedAccess {
                role: spec.role,
                role_owner: spec.role_owner,
                role_uid: spec.role_uid,
                node: place.on,
                node_uid: place.uid,
                seconds,
            },
            answer_by: now + WAITS,
            approved: None,
            ended: None,
        };
        let changes = one_more(st, org, &key, &record, Some(&who)).await?;
        let made = asked_for(&record);
        let log = |done: &_| log_change(by, KIND, &what, uid, &made, done);
        if let Some(revision) = write_on(authorized, &on.of, at, was, changes, log).await? {
            return Ok(shown(st, (&id, revision), Some(record), now));
        }
    }
    Err(changed(&on.of))
}

/// The rest of the platform's request for access to `org` ([`crate::platform::access_requests`]). It is by
/// no eligibility and gives nothing: the organization approves it, or does not.
pub(crate) async fn ask_for_support(
    st: &AppState,
    by: &Principal,
    authorized: &Authorized,
    org: &Name,
    asked: CreateSupportRequest,
) -> Result<AccessRequest, ApiError> {
    let of = Scope::Organization { org: org.clone() };
    let uid = Uuid::now_v7();
    let (id, kind) = (uid.to_string(), AccessRequestKind::Support);
    let (key, what) = (request_key(org, kind, &id)?, request_path(org, &id));
    let role = RoleName::new(asked.role.as_str()).map_err(|e| ApiError::Internal(e.to_string()))?;
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let at = there_now(st, &of).await?;
        let org_uid = at.0.uid;
        refuse_suspended(st, &of).await?;
        let within = (&Node::from(&of), org_uid);
        let place = place(st, org_uid, within, asked.node.as_ref()).await?;
        let mut was = vec![Condition::Absent { key: key.clone() }];
        was.extend(place.stays());
        let asker = actor(by, org_uid);
        let asker = asker
            .ok_or_else(|| ApiError::Internal("somebody who is no key asks for support".into()))?;
        let now = now();
        let record = AccessRequestRecord {
            v: Format,
            uid,
            org_uid,
            request_time: now,
            kind,
            asker,
            eligibility: None,
            reason: asked.reason.clone(),
            reference: asked.reference.clone(),
            asked: AskedAccess {
                role: role.clone(),
                role_owner: None,
                role_uid: None,
                node: place.on,
                node_uid: place.uid,
                seconds: asked.seconds.unwrap_or(DEFAULT_SUPPORT_SECONDS),
            },
            answer_by: now + WAITS_FOR_SUPPORT,
            approved: None,
            ended: None,
        };
        let changes = one_more(st, org, &key, &record, None).await?;
        let made = asked_for(&record);
        let log = |done: &_| log_change(by, KIND, &what, uid, &made, done);
        if let Some(revision) =
            write_on(authorized, &Node::from(&of), at, was, changes, log).await?
        {
            return Ok(shown(st, (&id, revision), Some(record), now));
        }
    }
    Err(changed(&of))
}

/// The state key of the organization `of` as it is now, which is not being deleted, and its revision.
async fn there_now(st: &AppState, of: &Scope) -> Result<(StateKey, u64), ApiError> {
    let now = state_now(st, of).await?;
    resolved(of, now.map(|(state, _)| state))?;
    now.ok_or_else(|| ApiError::NotFound(path(of)))
}

/// Where somebody asks for a role, or is given one.
struct Place {
    on: Node,
    /// Of what is there now.
    uid: Uuid,
    /// Of a folder or a project, as it was read.
    below: Option<Placed>,
}

impl Place {
    /// Whether it is `of`, or in it: of a folder, by the tree, and in the one of `uid`. Whether `of` is the
    /// one of `uid` when it is the place itself is not said here.
    fn is_in(&self, (of, uid): (&Node, Uuid)) -> bool {
        self.on == *of
            || match of {
                Node::Organization { .. } => self.on.org() == of.org(),
                _ => self.below.as_ref().is_some_and(|b| b.is_below(of, uid)),
            }
    }

    /// That it is there, and where it is, as it was read.
    fn stays(&self) -> impl Iterator<Item = Condition> {
        let stamps = self.below.iter().flat_map(Placed::stamps);
        stamps.map(|Stamp { key, revision }| tag_bindings::as_read(key.clone(), *revision))
    }
}

/// The place that is `asked` for in `of`, a node of the organization of `org_uid` and the uid it had: that
/// itself, which `None` is too, or a folder or a project in it. It is there, and not suspended. What is not in
/// a folder is refused alike whether it is there or not: whoever may ask in that folder alone is not told.
async fn place(
    st: &AppState,
    org_uid: Uuid,
    of: (&Node, Uuid),
    asked: Option<&Node>,
) -> Result<Place, ApiError> {
    let mut place = Place {
        on: asked.unwrap_or(of.0).clone(),
        uid: org_uid,
        below: None,
    };
    if let Some(node) = below(&place.on).filter(|node| node.org() == of.0.org()) {
        let read = placed(&st.loads, &st.seam, node).await;
        place.below = Some(read.map_err(|e| match e {
            // It is no permission that is not known here.
            ApiError::PermissionUnchecked => ApiError::Unavailable,
            e => e,
        })?);
    }
    if !place.is_in(of) {
        return Err(invalid(
            "node: it is neither the place that the role is for nor a project or a folder in it",
        ));
    }
    if let Some(below) = &place.below {
        place.uid = resolved(&place.on, below.node.state)?;
        // Nothing suspends a folder.
        if let Some(project) = place.on.scope() {
            refuse_suspended(st, &project).await?;
        }
    }
    Ok(place)
}

/// Refuses to ask or to approve by `eligibility`, one of the organization `on`, when who may ask by it does
/// not count: their provider, the role or the place is another than it was made for, or a local user is
/// disabled.
async fn still_counts(
    st: &AppState,
    on: &NodeRead,
    eligibility: &EligibilityRecord,
) -> Result<(), ApiError> {
    let mut judge = Judge::of(st, on, [eligibility]).await?;
    let status = judge.status(eligibility).await;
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

/// What the write of the new `record` changes: it is there, and those go that are over and are not kept any
/// more.
async fn one_more(
    st: &AppState,
    org: &Name,
    key: &Key,
    record: &AccessRequestRecord,
    who: Option<&Who>,
) -> Result<Vec<Operation>, ApiError> {
    let old = room_for_one(st, org, record.kind, who, record.request_time).await?;
    let mut changes = vec![Operation::Put {
        key: key.clone(),
        value: record.encode().map_err(invalid)?,
    }];
    changes.extend(old.into_iter().map(|key| Operation::Delete { key }));
    Ok(changes)
}

/// Refuses one more request of `kind` when the organization has as many open as there can be, or `who` has,
/// a member. The keys of those that are over and are not kept any more.
///
/// Read after the state key that the write is on, so that all of its pages are of one moment.
async fn room_for_one(
    st: &AppState,
    org: &Name,
    kind: AccessRequestKind,
    who: Option<&Who>,
    now: OffsetDateTime,
) -> Result<Vec<Key>, ApiError> {
    let all = requests_of(org, kind)?;
    let (mut open, mut theirs, mut over) = (0_usize, 0_usize, Vec::new());
    let mut after = None;
    loop {
        let read = pages::rows(st, &all, after.as_ref(), pages::MAX_PAGE).await?;
        for (key, v) in &read.rows {
            match decoded(org, kind, last_segment(key), &v.value) {
                Some(r) if r.over(now).is_some() => over.push((r.approved.is_some(), key.clone())),
                // One that cannot be read may be open.
                None => open += 1,
                Some(r) => {
                    open += 1;
                    theirs += usize::from(who.is_some_and(|who| r.is_asked_by(who)));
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
    let (most, end) = match kind {
        AccessRequestKind::Member => (
            MAX_OPEN_ACCESS_REQUESTS,
            "cancel or revoke one, or ask who administers the organization",
        ),
        AccessRequestKind::Support | AccessRequestKind::Other => {
            (MAX_OPEN_SUPPORT_REQUESTS, "cancel or revoke one")
        }
    };
    if open >= most {
        return full(&format!("orgs/{org} has"), most, end);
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
    let asked = &record.asked;
    let by = match record.eligibility {
        Some(by) => format!("by the eligibility {by}"),
        None => "for the platform's support".to_owned(),
    };
    format!(
        "made: for {} on {}, {} seconds, {by}",
        role_as(&asked.role, asked.role_owner),
        asked.node_uid,
        asked.seconds,
    )
}

/// How somebody ends a request, each a custom method of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum How {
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
            Self::Revoke => "revoked",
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
/// a suspension, as it only takes away.
pub(crate) async fn cancel_access_request(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path((org, _)): Path<(String, String)>,
    Extension(Target(id)): Extension<Target>,
) -> Result<Show<AccessRequestView>, ApiError> {
    end(st, by, authorized, (&org, id), How::Cancel).await
}

/// `:deny`, of an approver alone; past a suspension.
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
    in_own_task(async move {
        let one = end_in(&st, &by, &within.by, Some(&on), (&org, &id), how);
        let one = one.await?;
        Ok(view(&st, &on, one).await)
    })
    .await
}

/// The rest of [`end`], of the customers' request that was decided `on` the organization; `None`: of the
/// operators', which reach support's requests alone, by the permission of their route. One that cannot be
/// read is removed when it is cancelled, and the role that it gave.
///
/// The operators' program writes support's requests, so what one says of the role that it gave is not taken for
/// true: that role binding is looked for, and while it gives something its `:revoke` ends it, also when the
/// request says that it is over or waits, cannot be read, or is gone.
pub(crate) async fn end_in(
    st: &AppState,
    by: &Principal,
    authorized: &Authorized,
    on: Option<&NodeRead>,
    (org, id): (&Name, &str),
    how: How,
) -> Result<AccessRequest, ApiError> {
    let of = Scope::Organization { org: org.clone() };
    let node = Node::from(&of);
    let side = if on.is_some() {
        Side::Tenant
    } else {
        Side::Platform
    };
    let what = request_path(org, id);
    let who = authorized.who();
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let at = match on {
            Some(on) => still_there(st, on).await?,
            None => there_now(st, &of).await?,
        };
        let org_uid = resolved(&of, Some(at.0))?;
        let one = found(st, org, id, side).await?;
        let (kind, key, old, record) = (one.kind, one.key, one.stored, one.record);
        match (side, how.permission(), &record) {
            (Side::Platform, ..) => {}
            (Side::Tenant, None, record) => {
                is_to_answer(st, by, authorized, org, record.as_ref(), true).await?;
            }
            (Side::Tenant, Some(permission), record) => {
                let is_theirs = match record {
                    Some(record) => concerns(st, org, record, &who).await?,
                    None => false,
                };
                if !is_theirs
                    && let Some(refused) = authorized
                        .lacks_past_a_suspension(permission, &node)
                        .await?
                {
                    return Err(authorized.denied(refused));
                }
            }
        }
        let is_support = kind == AccessRequestKind::Support;
        let now = now();
        let (gave, goes_on) = match &record {
            Some(record) if !is_support => {
                let approved = record.approved.as_ref();
                let gave = approved.map(|a| (a.node.clone(), a.node_uid, a.binding));
                (gave, false)
            }
            _ => {
                let approved = record.as_ref().and_then(|r| r.approved.as_ref());
                let named = approved.map(|a| (&a.node, a.binding));
                let made = of_request(st, &of, (id, is_support), named).await?;
                let goes_on = made.as_ref().is_some_and(|b| !b.ran_out(now));
                let gave = made.map(|b| (b.node, b.node_uid.unwrap_or_default(), b.uid));
                (gave, goes_on)
            }
        };
        let is_ending = is_support && how == How::Revoke && goes_on;
        match (&old, &record) {
            _ if is_ending => {}
            (None, _) => return Err(ApiError::NotFound(what)),
            (Some(_), None) if how == How::Cancel => {}
            (Some(_), None) => {
                return Err(ApiError::FailedPrecondition(format!(
                    "{what} cannot be read: cancel it, which removes it and ends the role that it gave"
                )));
            }
            (Some(_), Some(record)) => is_open(&what, record, now, how != How::Revoke)?,
        }
        let mut was = vec![match &old {
            Some(old) => as_read(key.clone(), old.revision),
            None => Condition::Absent { key: key.clone() },
        }];
        let (mut changes, mut said) = (Vec::new(), String::new());
        if let Some((on_node, node_uid, binding)) = gave {
            let revoke = Permission::IamAccessRequestsRevoke;
            // On the operators' side the key alone comes here, which may do all of it.
            if side == Side::Tenant
                && how != How::Revoke
                && let Some(refused) = authorized.lacks_past_a_suspension(revoke, &node).await?
            {
                return Err(authorized.denied(refused));
            }
            let id = binding.to_string();
            let (on_it, gone) = without_binding(st, (&on_node, node_uid), &id).await?;
            was.extend(on_it);
            changes.extend(gone);
            said = format!(", with its role binding {id} on {node_uid}");
        }
        let Some(record) = record else {
            let said = match &old {
                Some(_) => format!("removed: it cannot be read{said}"),
                None => format!("{}: its request is gone{said}", how.said()),
            };
            changes.extend(old.is_some().then_some(Operation::Delete { key }));
            let log = |done: &_| log_change(by, KIND, &what, Uuid::nil(), &said, done);
            if let Some(revision) = write_on(authorized, &node, at, was, changes, log).await? {
                return Ok(shown(st, (id, revision), None, now));
            }
            continue;
        };
        let ended_by = actor(by, org_uid);
        let ended_by = ended_by
            .ok_or_else(|| ApiError::Internal("somebody of the platform ends a request".into()))?;
        let end = EndedAccess {
            // Of one that says it waits, though it gave a role.
            cause: match (how, &record.approved) {
                (How::Revoke, None) => EndCause::Cancelled,
                _ => how.cause(),
            },
            by: Some(by.author()),
            who: Some(ended_by),
            time: now,
        };
        let uid = record.uid;
        let (change, record) = over_by(key, record, end);
        changes.push(change);
        let removed = match &record {
            Some(_) => "",
            None => ", and removed: it cannot be written with its end",
        };
        let said = format!("{}{said}{removed}", how.said());
        let log = |done: &_| log_change(by, KIND, &what, uid, &said, done);
        if let Some(revision) = write_on(authorized, &node, at, was, changes, log).await? {
            return Ok(shown(st, (id, revision), record, now));
        }
    }
    Err(changed(&of))
}

/// The write that says at `key` that `record` is over by `end`, and the record as it is then. It is removed when
/// it cannot be written so: what is in it, which is the operators' program's when support asked, never decides
/// whether an access ends.
fn over_by(
    key: Key,
    mut record: AccessRequestRecord,
    end: EndedAccess,
) -> (Operation, Option<AccessRequestRecord>) {
    record.ended = Some(end);
    match record.encode() {
        Ok(value) => (Operation::Put { key, value }, Some(record)),
        Err(_) => (Operation::Delete { key }, None),
    }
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
/// for it, also when they are one of its approvers. The eligibility by which they answer; `None`: it is a
/// request of support, which the organization's people and its super admin answer by their permission.
async fn is_to_answer(
    st: &AppState,
    by: &Principal,
    authorized: &Authorized,
    org: &Name,
    record: Option<&AccessRequestRecord>,
    past_a_suspension: bool,
) -> Result<Option<EligibilityRecord>, ApiError> {
    let who = authorized.who();
    if let Some(record) = record.filter(|r| r.kind == AccessRequestKind::Support) {
        let can = actor(by, record.org_uid).is_some_and(|who| record.can_answer(&who));
        let permission = Permission::IamAccessRequestsApproveSupport;
        let on = Node::Organization { org: org.clone() };
        let may = can
            && match past_a_suspension {
                false => authorized.lacks(permission, on).await?,
                true => authorized.lacks_past_a_suspension(permission, on).await?,
            }
            .is_none();
        return match may {
            true => Ok(None),
            false => Err(authorized.denied(ApiError::NotNamed(NOT_AN_APPROVER))),
        };
    }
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
    Ok(Some(approves))
}

/// The removal of `binding`, which an approval made on `node`, and what it is on. Neither when it is gone, or
/// its folder or project is, which took it with it.
async fn without_binding(
    st: &AppState,
    (node, node_uid): (&Node, Uuid),
    binding: &str,
) -> Result<(Vec<Condition>, Vec<Operation>), ApiError> {
    let (mut was, mut changes) = (Vec::new(), Vec::new());
    // The write that this goes into has the organization's state key.
    if let Some(node) = below(node) {
        let now = state_now(st, node).await?;
        let Some((state, at)) = now.filter(|(s, _)| s.uid == node_uid) else {
            return Ok((was, changes));
        };
        // Also of one that is being deleted: it is put again as it is.
        was.push(as_read(state_key(node)?, at));
        changes.push(state_as(node, state.uid, state.state)?);
    }
    let key = binding_key(node, binding)?;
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
    let kind = match binding.principal {
        Grantee::PlatformSupport {} => AccessRequestKind::Support,
        _ => AccessRequestKind::Member,
    };
    let key = request_key(org, kind, &id)?;
    let Some(old) = st.seam.get(&key).await? else {
        return Ok(None);
    };
    let is_of_it = |r: &AccessRequestRecord| {
        r.over(now).is_none()
            && r.approved
                .as_ref()
                .is_some_and(|a| a.binding == binding.uid)
    };
    let Some(record) = decoded(org, kind, &id, &old.value).filter(is_of_it) else {
        return Ok(None);
    };
    // The uid that the organization has, whatever the request says.
    let now_there = state_now(st, &Node::Organization { org: org.clone() }).await?;
    let Some(who) = now_there.and_then(|(state, _)| actor(by, state.uid)) else {
        return Ok(None);
    };
    let end = EndedAccess {
        cause: EndCause::BindingRemoved,
        by: Some(by.author()),
        who: Some(who),
        time: now,
    };
    let was = as_read(key.clone(), old.revision);
    Ok(Some((was, over_by(key, record, end).0)))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use torngat_iam::MAX_ACCESS_REQUEST_RECORD_LEN;

    use super::*;

    /// A request that leaves no room for how it ended is removed, so that its access ends all the same.
    #[test]
    fn a_request_that_has_no_room_for_its_end_is_removed() {
        let (org, time) = (Name::new("acme").unwrap(), now());
        let record = |reason: String| AccessRequestRecord {
            v: Format,
            uid: Uuid::max(),
            org_uid: Uuid::max(),
            request_time: time,
            kind: AccessRequestKind::Support,
            asker: Actor::AdminKey {
                label: Name::new("laptop").unwrap(),
                fingerprint: format!("torngatk1-sha256:{}", "0f".repeat(32)),
            },
            eligibility: None,
            reason,
            reference: None,
            asked: AskedAccess {
                role: RoleName::new("viewer").unwrap(),
                role_owner: None,
                role_uid: None,
                node: Node::Organization { org: org.clone() },
                node_uid: Uuid::max(),
                seconds: 3600,
            },
            answer_by: time + time::Duration::HOUR,
            approved: None,
            ended: None,
        };
        let end = EndedAccess {
            cause: EndCause::Cancelled,
            by: Some("ada".into()),
            who: Some(Actor::SuperAdmin {}),
            time,
        };
        let key = request_key(&org, AccessRequestKind::Support, "a").unwrap();
        let over = |reason: String| over_by(key.clone(), record(reason), end.clone());
        let (change, left) = over("a look around".into());
        assert_eq!(left.unwrap().ended.as_ref(), Some(&end));
        assert!(matches!(change, Operation::Put { key: k, .. } if k == key));
        let (change, left) = over("x".repeat(MAX_ACCESS_REQUEST_RECORD_LEN));
        assert!(left.is_none());
        assert!(matches!(change, Operation::Delete { key: k } if k == key));
    }
}
