//! The answer yes to a request for a role: the one write that makes a role binding without a permission. It is
//! by an approver whom the eligibility names, who needs no role; never by who asked; of what was asked or less;
//! and the role binding ends at its time, as its own condition says ([`Formula::until`]).
//!
//! Of a request of the platform's support (#552) it is by who may approve those, and holds what it gives, as
//! whoever gives a role does. Its role binding is for the platform's support, whichever key asked.

use axum::extract::{Extension, Path, State};
use time::{Duration, OffsetDateTime};
use torngat_api::access::{
    AccessError, AccessRequest, AccessRequestKind, Actor, ApproveAccessRequest, ApprovedAccess,
    Member, SupportRole,
};
use torngat_api::iam::{Node, Origin, Principal as Grantee, RoleName};
use torngat_api::view::AccessRequestView;
use torngat_api::{Name, Scope};
use torngat_iam::{
    AccessRequestRecord, BindingRecord, Condition as Bound, Format, Formula, Gives, Permission,
    Principal, Reach, StoredBinding, actor,
};
use torngat_store::{Condition, Operation};
use uuid::Uuid;

use super::{
    Found, KIND, Place, counts, found, is_open, is_to_answer, place, request_path, shown,
    still_counts, view,
};
use crate::answer::Show;
use crate::auth::Authorized;
use crate::crud::{CAS_RETRIES, invalid, retry_wait};
use crate::custom_roles::as_read;
use crate::handlers::{body, in_own_task, name, now};
use crate::load::NodeRead;
use crate::local_users::is_in;
use crate::revision::check_etag;
use crate::role_bindings::{
    self, Given, of_request, role_as, shown_as, still_there, too_long, write_on,
};
use crate::routes::{Side, Target};
use crate::tenancy::delete::state_as;
use crate::tenancy::empty::refuse_suspended;
use crate::tenancy::{Body, changed, log_change, resolved};
use crate::{ApiError, AppState};

/// Most role bindings of approvals that ran out which one approval removes from its place: a write has room
/// for no more. As each approval adds one, they go.
const REMOVED_AT_ONCE: usize = 4;

/// `POST /v1/orgs/{org}/accessRequests/{request}:approve`. `{}` approves what was asked.
pub(crate) async fn approve_access_request(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path((org, _)): Path<(String, String)>,
    Extension(Target(id)): Extension<Target>,
    b: Body<ApproveAccessRequest>,
) -> Result<Show<AccessRequestView>, ApiError> {
    let org = name("organization", &org)?;
    let less = body(b)?;
    less.validate()?;
    let on = authorized.node()?.clone();
    let within = authorized.within()?;
    in_own_task(async move {
        // Both boxed: the compiler refuses a future as deep as these are within the route's.
        let one = Box::pin(approve_in(&st, &by, &within.by, &on, (&org, &id), less));
        let one = one.await?;
        Ok(Box::pin(view(&st, &on, one)).await)
    })
    .await
}

/// The rest of [`approve_access_request`]. All of it is on the organization's state key: a suspension, a change of
/// the eligibility and another answer each move it.
///
/// Of the 16 conditions that a write can have, this one has 8 at most: the state keys of the organization and of
/// the folder or project, the tree of the folders, the record of the caller, the request, the provider, a role
/// of the organization's own, and that the role binding is not there. An approver is never a guest. One of
/// support has no provider and no role of the organization's own. The state keys of the folders above are not
/// among them: who approves was decided about on the organization, which has none above it.
async fn approve_in(
    st: &AppState,
    by: &Principal,
    authorized: &Authorized,
    on: &NodeRead,
    (org, id): (&Name, &str),
    less: ApproveAccessRequest,
) -> Result<AccessRequest, ApiError> {
    let what = request_path(org, id);
    let binding = Uuid::now_v7();
    let mut gives = None;
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let at = still_there(st, on).await?;
        let org_uid = resolved(&on.of, Some(at.0))?;
        // The gate refused one that it saw. One made since moves the state key that the write is on.
        refuse_suspended(st, &Scope::Organization { org: org.clone() }).await?;
        let Found {
            key,
            stored,
            record,
            ..
        } = found(st, org, id, Side::Tenant).await?;
        let eligibility = is_to_answer(st, by, authorized, org, record.as_ref(), false).await?;
        // Whoever approves it found it, and it could be read.
        let (Some(old), Some(mut record)) = (stored, record) else {
            return Err(ApiError::NotFound(what));
        };
        check_etag(st.cluster, less.etag.as_ref(), &old)?;
        let principal = match (&eligibility, &record.asker) {
            (None, _) => Grantee::PlatformSupport {},
            // The person who asked, also when a group of theirs let them: the others of it get nothing.
            (Some(_), Actor::User(who)) => Grantee::User(who.clone()),
            (Some(_), _) => {
                return Err(ApiError::Internal("a member's request of no person".into()));
            }
        };
        // One reading of the clock for all that is said of its times.
        let now = now();
        is_open(&what, &record, now, true)?;
        // As when it was asked for: it is this eligibility that gives, and not what the request says of it.
        let is_let = |lets: bool| match lets {
            true => Ok(()),
            false => Err(ApiError::FailedPrecondition(format!(
                "{what} is not what its eligibility allows: deny it"
            ))),
        };
        is_let(eligibility.as_ref().is_none_or(|e| e.lets(&record)))?;
        let place = approved_place(st, &what, org_uid, &record, &less).await?;
        // What was asked for may have been moved out of the eligibility's folder since.
        let from = eligibility.as_ref().map(|e| (&e.node, e.node_uid));
        is_let(from.is_none_or(|from| place.is_in(from)))?;
        let role = role_of(&record, less.role)?;
        match &eligibility {
            Some(eligibility) => {
                still_counts(st, on, eligibility).await?;
                // Who asks is in the groups of their sign-in, which is over once they are taken out of one. What
                // they asked for before is not.
                if let (Member::Group(group), Actor::User(who)) =
                    (&eligibility.spec.principal, &record.asker)
                    && role_bindings::is_own_local(group)
                    && !is_in(st, (org, org_uid), who, group).await?
                {
                    return Err(ApiError::FailedPrecondition(format!(
                        "{what} was asked for by a local user who is no longer in the group that may ask for it: \
                         deny it"
                    )));
                }
            }
            None => {
                // What the request says of it is the operators' program's.
                let of = Scope::Organization { org: org.clone() };
                if of_request(st, &of, (id, true), None).await?.is_some() {
                    return Err(ApiError::FailedPrecondition(format!(
                        "{what} has a role binding already, and is approved once: cancel it, which \
                         removes both"
                    )));
                }
                // Asked once: every later decision of the request asks it again.
                if gives.as_ref() != Some(&role) {
                    let give = Permission::IamAccessRequestsApproveSupport;
                    let role_of_it = Gives::Role(role.clone(), None, Reach::Others);
                    authorized.giving_in(give, &on.of, role_of_it).await?;
                    gives = Some(role.clone());
                }
            }
        }
        let asked = &record.asked;
        let seconds = less.seconds.unwrap_or(asked.seconds);
        if seconds > asked.seconds {
            let most = asked.seconds;
            return Err(invalid(format!("seconds: {most} were asked for")));
        }
        let until = now + Duration::seconds(i64::from(seconds));
        let made = BindingRecord {
            v: Format,
            uid: binding,
            node: place.on.clone(),
            node_uid: Some(place.uid),
            role,
            role_owner: asked.role_owner,
            role_uid: asked.role_uid,
            principal,
            create_time: now,
            created_by: by.author(),
            origin: Origin::Approval,
            request: Some(record.uid),
            condition: Some(until_the_end(&record, until)?),
        };
        let stored = StoredBinding {
            id: binding.to_string(),
            binding: Some(made.clone()),
        };
        let below = place.below.as_ref().map(|b| &b.node);
        let mut given = Given::read(st, below.unwrap_or(on), false).await?;
        given
            .ask_users(st, [&made.principal], st.loads.by())
            .await?;
        counts(&given.status(&stored), "what was asked for")?;
        let ran_out = given.without_run_out(now, REMOVED_AT_ONCE);
        let keys = ran_out.iter().map(|b| given.key_of(&b.id));
        let gone = keys.map(|key| Ok(Operation::Delete { key: key? }));
        let mut changes = gone.collect::<Result<Vec<_>, ApiError>>()?;
        given.takes(&made).map_err(|e| match e {
            // Who approves need not see the role bindings.
            ApiError::AlreadyGiven { what, .. } => ApiError::AlreadyGiven { what, id: None },
            e => e,
        })?;
        // It counts, so the role, and the provider or the local user, are those that were asked for.
        let (_, role) = given.role(&made.role, asked.role_owner)?;
        let made_at = given.key_of(&stored.id)?;
        let absent = Condition::Absent {
            key: made_at.clone(),
        };
        let mut was = vec![as_read(key.clone(), old.revision), absent];
        if let Grantee::User(who) = &made.principal {
            was.extend(given.named(who, false)?.1);
        }
        was.extend(role);
        was.extend(place.stays());
        if below.is_some() {
            let state = given.state;
            changes.push(state_as(&place.on, state.uid, state.state)?);
        }
        // Gives back its turn: the write can be decided again, and wait for the formula program.
        drop(given);
        changes.push(Operation::Put {
            key: made_at,
            value: made.encode()?.ok_or_else(too_long)?,
        });
        let approved = ApprovedAccess {
            by: by.author(),
            who: actor(by, org_uid).ok_or_else(|| {
                ApiError::Internal("somebody whom no record names approves".into())
            })?,
            time: now,
            role: made.role,
            node: place.on.clone(),
            node_uid: place.uid,
            seconds,
            until,
            binding,
        };
        let said = format!(
            "approved: {} to {} on {} for {seconds} seconds, by the role binding {binding}",
            role_as(&approved.role, made.role_owner),
            shown_as(&made.principal),
            place.uid
        );
        record.approved = Some(approved);
        let value = record.encode();
        let value = value.map_err(|e| ApiError::Internal(e.to_string()))?;
        changes.push(Operation::Put { key, value });
        let log = |done: &_| {
            log_change(by, KIND, &what, record.uid, &said, done);
            for one in &ran_out {
                role_bindings::log(by, &place.on, one, "removed, as its time was over", done);
            }
        };
        if let Some(revision) = write_on(authorized, &on.of, at, was, changes, log).await? {
            return Ok(shown(st, (id, revision), Some(record), now));
        }
    }
    Err(changed(&on.of))
}

/// The role that is approved: what was asked for, or of the platform's support `viewer` too, which is less.
fn role_of(record: &AccessRequestRecord, less: Option<SupportRole>) -> Result<RoleName, ApiError> {
    let asked = &record.asked.role;
    let Some(less) = less.filter(|r| r.as_str() != asked.as_str()) else {
        return Ok(asked.clone());
    };
    if record.kind != AccessRequestKind::Support || less != SupportRole::Viewer {
        return Err(invalid(format!(
            "role: {} was asked for, and nothing else can be approved, but viewer for the platform's support",
            role_as(asked, record.asked.role_owner)
        )));
    }
    RoleName::new(less.as_str()).map_err(|e| ApiError::Internal(e.to_string()))
}

/// Where the role is given: the place that was asked for, which must be the object that was there then, or a
/// folder or a project in it. Support is given no folder, whatever its request, which the operators' program
/// wrote, says.
async fn approved_place(
    st: &AppState,
    what: &str,
    org_uid: Uuid,
    record: &AccessRequestRecord,
    less: &ApproveAccessRequest,
) -> Result<Place, ApiError> {
    let asked = &record.asked;
    let gone = || {
        ApiError::FailedPrecondition(format!(
            "the place that {what} asks for is gone, or another has its name: deny it"
        ))
    };
    if record.kind == AccessRequestKind::Support {
        let is_folder = |node: &Node| matches!(node, Node::Folder { .. });
        if is_folder(&asked.node) {
            let why = AccessError::Folder;
            return Err(ApiError::FailedPrecondition(format!(
                "{what}: {why}: deny it"
            )));
        }
        if less.node.as_ref().is_some_and(is_folder) {
            return Err(AccessError::Folder.into());
        }
    }
    let is_the_same = less.node.as_ref().is_none_or(|n| *n == asked.node);
    let of = (&asked.node, asked.node_uid);
    let place = match place(st, org_uid, of, less.node.as_ref()).await {
        Err(ApiError::NotFound(_)) if is_the_same => return Err(gone()),
        found => found?,
    };
    if is_the_same && place.uid != asked.node_uid {
        return Err(gone());
    }
    Ok(place)
}

/// The condition of the role binding that `record` gets: it is before `until`.
fn until_the_end(record: &AccessRequestRecord, until: OffsetDateTime) -> Result<Bound, ApiError> {
    let formula = Formula::until(until);
    Ok(Bound {
        title: format!("access request {}", record.uid),
        formula: formula.ok_or_else(|| ApiError::Internal("a time without a text".into()))?,
    })
}
