//! The answer yes to a request for a role: the one write that makes a role binding without a permission. It is
//! by an approver whom the eligibility names, who needs no role; never by who asked; of what was asked or less;
//! and the role binding ends at its time, as its own condition says ([`Formula::until`]).

use axum::extract::{Extension, Path, State};
use time::{Duration, OffsetDateTime};
use torngat_api::access::{Actor, ApproveAccessRequest, ApprovedAccess};
use torngat_api::iam::{Node, Origin, Principal as Grantee};
use torngat_api::view::AccessRequestView;
use torngat_api::{Name, Scope};
use torngat_iam::{
    AccessRequestRecord, BindingRecord, Condition as Bound, Format, Formula, Principal,
    StoredBinding, actor,
};
use torngat_store::{Condition, Operation};
use uuid::Uuid;

use super::{
    KIND, counts, decoded, is_open, is_to_answer, place, put, request_key, request_path, shown,
    stays, still_counts,
};
use crate::answer::Show;
use crate::auth::Authorized;
use crate::crud::{CAS_RETRIES, invalid, retry_wait};
use crate::custom_roles::as_read;
use crate::handlers::{body, in_own_task, name, now};
use crate::load::NodeRead;
use crate::merge::Tagged;
use crate::role_bindings::{self, Given, role_as, shown_as, still_there, too_long, write_on};
use crate::routes::Target;
use crate::tenancy::delete::state_as;
use crate::tenancy::empty::refuse_frozen;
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
    b: Body<Tagged<ApproveAccessRequest>>,
) -> Result<Show<AccessRequestView>, ApiError> {
    let org = name("organization", &org)?;
    let Tagged(less) = body(b)?;
    less.validate()?;
    let on = authorized.node()?.clone();
    let within = authorized.within()?;
    in_own_task(async move {
        // Boxed: the compiler refuses a future as deep as this one is within the route's.
        Box::pin(approve_in(&st, &by, &within.by, &on, (&org, &id), less)).await
    })
    .await
}

/// The rest of [`approve_access_request`]. All of it is on the organization's state key: a freeze, a change of
/// the eligibility and another answer each move it.
///
/// Of the 16 conditions that a write can have, this one has 7 at most: the state keys of the organization and
/// the project, the record of the caller, the request, the provider, a role of the organization's own, and
/// that the role binding is not there. An approver is never a guest.
async fn approve_in(
    st: &AppState,
    by: &Principal,
    authorized: &Authorized,
    on: &NodeRead,
    (org, id): (&Name, &str),
    less: ApproveAccessRequest,
) -> Result<Show<AccessRequestView>, ApiError> {
    let (key, what) = (request_key(org, id)?, request_path(org, id));
    let binding = Uuid::now_v7();
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let at = still_there(st, on).await?;
        let org_uid = resolved(&on.of, Some(at.0))?;
        // The gate refused one that it saw. One made since moves the state key that the write is on.
        refuse_frozen(st, &Scope::Organization { org: org.clone() }).await?;
        let old = st.seam.get(&key).await?;
        let record = old.as_ref().and_then(|v| decoded(org, id, &v.value));
        let eligibility = is_to_answer(st, authorized, org, record.as_ref()).await?;
        // Whoever approves it found it, and it could be read.
        let (Some(old), Some(mut record)) = (old, record) else {
            return Err(ApiError::NotFound(what));
        };
        // The person who asked, also when a group of theirs let them: the others of it get nothing.
        let Actor::User(who) = &record.asker else {
            return Err(ApiError::Internal("a member's request of no person".into()));
        };
        // One reading of the clock for all that is said of its times.
        let now = now();
        is_open(&what, &record, now, true)?;
        // As when it was asked for: it is this eligibility that gives, and not what the request says of it.
        if !eligibility.lets(&record) {
            return Err(ApiError::FailedPrecondition(format!(
                "{what} is not what its eligibility allows: deny it"
            )));
        }
        let (node, node_uid, project) = approved_place(st, &what, org_uid, &record, &less).await?;
        still_counts(st, on, &eligibility).await?;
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
            node: node.clone(),
            node_uid: Some(node_uid),
            role: asked.role.clone(),
            role_owner: asked.role_owner,
            role_uid: asked.role_uid,
            principal: Grantee::User(who.clone()),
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
        let mut given = Given::read(st, project.as_ref().unwrap_or(on), false).await?;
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
        // It counts, so the role and the provider are those that were asked for.
        let (_, role) = given.role(&asked.role, asked.role_owner)?;
        let (_, provider) = given.provider(&who.provider)?;
        let made_at = given.key_of(&stored.id)?;
        let absent = Condition::Absent {
            key: made_at.clone(),
        };
        let mut was = vec![as_read(key.clone(), old.revision), absent, provider];
        was.extend(role);
        if let Some(project) = &project {
            was.extend(stays(project));
            let state = given.state;
            changes.push(state_as(&project.of, state.uid, state.state)?);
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
                ApiError::Internal("an eligibility names somebody who is no person".into())
            })?,
            time: now,
            role: made.role,
            node,
            node_uid,
            seconds,
            until,
            binding,
        };
        let said = format!(
            "approved: {} to {} on {node_uid} for {seconds} seconds, by the role binding {binding}",
            role_as(&approved.role, made.role_owner),
            shown_as(&made.principal)
        );
        record.approved = Some(approved);
        changes.push(put(&key, &record)?);
        let place = project.as_ref().unwrap_or(on);
        let log = |done: &_| {
            log_change(by, KIND, &what, record.uid, &said, done);
            for one in &ran_out {
                role_bindings::log(by, &place.of, one, "removed, as its time was over", done);
            }
        };
        if let Some(revision) = write_on(authorized, &on.of, at, was, changes, log).await? {
            return Ok(Show(shown(st, (id, revision), Some(record), now)));
        }
    }
    Err(changed(&on.of))
}

/// Where the role is given: the place that was asked for, which must be the object that was there then, or a
/// project in it.
async fn approved_place(
    st: &AppState,
    what: &str,
    org_uid: Uuid,
    record: &AccessRequestRecord,
    less: &ApproveAccessRequest,
) -> Result<(Node, Uuid, Option<NodeRead>), ApiError> {
    let asked = &record.asked;
    let gone = || {
        ApiError::FailedPrecondition(format!(
            "the place that {what} asks for is gone, or another has its name: deny it"
        ))
    };
    let is_the_same = less.node.as_ref().is_none_or(|n| *n == asked.node);
    let found = place(st, (&asked.node, asked.node_uid), less.node.as_ref()).await;
    let (node, uid, project) = match found {
        Err(ApiError::NotFound(_)) if is_the_same => return Err(gone()),
        found => found?,
    };
    let there = if project.is_some() { uid } else { org_uid };
    if is_the_same && there != asked.node_uid {
        return Err(gone());
    }
    Ok((node, uid, project))
}

/// The condition of the role binding that `record` gets: it is before `until`.
fn until_the_end(record: &AccessRequestRecord, until: OffsetDateTime) -> Result<Bound, ApiError> {
    let formula = Formula::until(until);
    Ok(Bound {
        title: format!("access request {}", record.uid),
        formula: formula.ok_or_else(|| ApiError::Internal("a time without a text".into()))?,
    })
}
