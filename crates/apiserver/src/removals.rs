//! Role removal through the API (#240, RR-4): an administrator's ways to end a removal's wait,
//! force and forget, and the list of removals.
//!
//! - `POST /v1/platform/nodes/{node}:forceRemoveRole` ([`force_remove_role`]) and
//!   `POST /v1/platform/members/{node}:forget` ([`forget`]) end the wait for one removed member
//!   record of the node, named by its id (one per call, owner's decision Q81 a), by writing its
//!   cleared mark (`forced`, `forgotten`) with the key the API connection's client proved
//!   (`torngat_members::cleared::end_wait`). Nothing is sent to the node and nothing is erased
//!   there: the machine may still hold its copy of the store and its member keys, and a
//!   controller's the cluster CA's key and the platform key, until it reports that membership
//!   cleared (the answer says so, from the record's kind; the node's report is not read here,
//!   owner's decision Q83 a). The member gate's second half still refuses such a node a member
//!   role while it reports holding something.
//! - `GET /v1/platform/roleRemovals` ([`list`], owner's decision Q80 a): the removals that are not
//!   over, of every node, or with `?state=ended` those that ended, records whose node record is
//!   gone included. Display only: it decides nothing.
//!
//! Both custom methods share their path with another (`{node}:renewalToken`, `{node}:renew`):
//! [`post_node`] and [`post_member`] pick the method by its suffix first, then read the body of
//! that method, so that an earlier server answers the new methods `404`.

use std::collections::BTreeMap;

use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{FromRequest, Path, Query, Request, State};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::join::CreateRenewalTokenRequest;
use torngat_api::node::{
    ForceRemoveRole, ForgetMember, MemberKind, MemberState, MembershipReport, Role, RoleRemoval,
    RoleRemovalList,
};
use torngat_members::cleared::How;
use torngat_members::{MemberError, Members, removal};

use crate::auth::ClientKey;
use crate::handlers::{body, name, node_key, query};
use crate::members::{logged, member_err, nodes, with_nodes};
use crate::{ApiError, AppState};

/// The custom method on a node: `{node}:forceRemoveRole`.
const FORCE: &str = ":forceRemoveRole";
/// The custom method on a member: `{node}:forget`.
const FORGET: &str = ":forget";

/// `POST /v1/platform/nodes/{node}`: `{node}:forceRemoveRole` ([`force_remove_role`]), else the
/// renewal token's method (`crate::renewal_tokens::post_node`, unchanged).
pub(crate) async fn post_node(
    State(st): State<AppState>,
    Path(path): Path<String>,
    Extension(by): Extension<ClientKey>,
    req: Request,
) -> Response {
    match path.strip_suffix(FORCE) {
        Some(node) => {
            let b = Json::<ForceRemoveRole>::from_request(req, &st).await;
            force_remove_role(&st, node, by, b).await.into_response()
        }
        None => {
            let b = Json::<CreateRenewalTokenRequest>::from_request(req, &st).await;
            crate::renewal_tokens::post_node(State(st), Path(path), b)
                .await
                .into_response()
        }
    }
}

/// `POST /v1/platform/members/{node}`: `{node}:forget` ([`forget`]), else the renewal's method
/// (`crate::members::renew`, unchanged).
pub(crate) async fn post_member(
    State(st): State<AppState>,
    Path(path): Path<String>,
    Extension(by): Extension<ClientKey>,
    req: Request,
) -> Response {
    match path.strip_suffix(FORGET) {
        Some(node) => {
            let b = Json::<ForgetMember>::from_request(req, &st).await;
            forget(&st, node, by, b).await.into_response()
        }
        None => crate::members::renew(State(st), Path(path))
            .await
            .into_response(),
    }
}

/// `POST /v1/platform/nodes/{node}:forceRemoveRole` (body [`ForceRemoveRole`]): for a member role,
/// ends the wait for member `member` of the node, as forced ([`end`]). `404` for a node that does
/// not exist (`forget` is the command for a record whose node record is gone). For `compute`,
/// whose removal is not forced by this release: refused, naming whether one waits.
async fn force_remove_role(
    st: &AppState,
    node: &str,
    by: ClientKey,
    b: Result<Json<ForceRemoveRole>, JsonRejection>,
) -> Result<Json<RoleRemoval>, ApiError> {
    let n = name("node", node)?;
    let req = body(b)?;
    req.validate().map_err(ApiError::InvalidArgument)?;
    if st.store.get(&node_key(&n)?).await?.is_none() {
        return Err(ApiError::NotFound(format!("platform/nodes/{n}")));
    }
    match (req.role.member_kind(), req.member) {
        (Some(kind), Some(id)) => {
            end(
                st,
                &n,
                id,
                How::Forced,
                Some(kind),
                by,
                req.drop_report_time,
            )
            .await
        }
        _ => Err(compute_waits(st, &n, req.number.unwrap_or_default()).await?),
    }
}

/// The refusal of a force of `compute`'s removal number `number` on node `n`: no removal of compute
/// waits there (nothing opens one in this release), or, for one that does, that this release does
/// not force it.
async fn compute_waits(st: &AppState, n: &Name, number: u64) -> Result<ApiError, ApiError> {
    let key = removal::removal_key(n, Role::Compute).map_err(member_err)?;
    let open = match st.store.get(&key).await? {
        Some(v) => removal::decode_removal(&v.value)
            .map(|r| !r.is_over() && r.number == number)
            .map_err(|_| {
                ApiError::FailedPrecondition(format!(
                    "the removal record {} cannot be read: nothing is decided from it",
                    key.as_str()
                ))
            })?,
        None => false,
    };
    Ok(ApiError::FailedPrecondition(if open {
        format!("the removal of compute from node {n} is not forced by this release")
    } else {
        format!("no removal of compute number {number} waits on node {n}")
    }))
}

/// `POST /v1/platform/members/{node}:forget` (body [`ForgetMember`]): ends the wait for member
/// `member` of the node, as forgotten ([`end`]). Also for a record whose node record is gone (a
/// node deleted under an earlier release, before a removal had to be over first): nothing else
/// ends such a wait.
async fn forget(
    st: &AppState,
    node: &str,
    by: ClientKey,
    b: Result<Json<ForgetMember>, JsonRejection>,
) -> Result<Json<RoleRemoval>, ApiError> {
    let n = name("node", node)?;
    let req = body(b)?;
    req.validate().map_err(ApiError::InvalidArgument)?;
    end(
        st,
        &n,
        req.member,
        How::Forgotten,
        None,
        by,
        req.drop_report_time,
    )
    .await
}

/// Ends the wait for member `id` of node `n` by the administrator whose key the connection proved
/// (`by`): `how`, `kind` and `drop_report_time` as `torngat_members::cleared::end_wait_as` takes
/// them. The answer is the removal as it ended ([`removal::ended`]), with what the machine may
/// still hold; the node's report is not read (only its stored time, by `end_wait_as`).
async fn end(
    st: &AppState,
    n: &Name,
    id: torngat_store::NodeId,
    how: How,
    kind: Option<MemberKind>,
    by: ClientKey,
    drop_report_time: bool,
) -> Result<Json<RoleRemoval>, ApiError> {
    let ending = torngat_members::cleared::Ending {
        how,
        kind,
        by: by.0,
        now: OffsetDateTime::now_utc(),
        drop_report_time,
    };
    let (record, mark) = torngat_members::cleared::end_wait_as(&st.store, n, id, ending)
        .await
        .map_err(|e| match e {
            MemberError::NoRecord(id) => ApiError::NotFound(format!("member {id}")),
            MemberError::NotEnded {
                id,
                state: MemberState::Removing,
            } => ApiError::FailedPrecondition(format!(
                "member {id} of node {n} is removing: the controller takes it out of the store's \
                 group first, and its wait can be ended once it is removed (a voter whose removal \
                 waits for a majority in reach: see `torngatd recover-store`)"
            )),
            // A current record: no removal of it was asked for.
            MemberError::NotEnded { id, state } => ApiError::FailedPrecondition(format!(
                "member {id} is not being removed (it is {} on node {n}): only the wait of a \
                 removed membership is ended",
                state.name()
            )),
            // What the store holds of the node decides nothing: said, not a server error.
            e @ (MemberError::Duplicate(_) | MemberError::Format { .. }) => {
                ApiError::FailedPrecondition(e.to_string())
            }
            e => member_err(e),
        })?;
    let by = by.0.map_or_else(|| "none".to_owned(), |f| f.to_string());
    tracing::info!(node = %n, member = id, how = how.token(), %by, drop_report_time,
        "the wait for a removed member was ended by an administrator: nothing was erased on its node");
    removal::ended(id, &record, &mark, None)
        .map(Json)
        .ok_or_else(|| ApiError::Internal(format!("member {id}: an ended removal not shown")))
}

/// The query of [`list`]: `state`, `running` (the default) or `ended`.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RemovalsQuery {
    #[serde(default)]
    state: Option<String>,
}

/// `GET /v1/platform/roleRemovals` (operator API, behind the administrator's key like every
/// route): each removal of a member role that is not over (`requested`, `in_progress`, `failed`),
/// of every node, as `status.role_removals` shows it with its node named; with `?state=ended`,
/// each that ended (`done`, `forced`), with how, by whom and when, and for one an administrator
/// forced or forgot what its machine may still hold until its node reports that membership
/// cleared. Records whose node record is gone are listed too (without what the node reports); a
/// record whose mark cannot be read is in both lists, with why (`error`). The
/// records and the nodes are read in one view. Display only: the node's report decides nothing
/// here.
pub(crate) async fn list(
    State(st): State<AppState>,
    q: Result<Query<RemovalsQuery>, QueryRejection>,
) -> Result<Json<RoleRemovalList>, ApiError> {
    let ended = match query(q)?.state.as_deref() {
        None | Some("running") => false,
        Some("ended") => true,
        Some(other) => {
            return Err(ApiError::InvalidArgument(format!(
                "state {other:?}: `running` or `ended`"
            )));
        }
    };
    let rows = with_nodes(&st).await?;
    let reports: BTreeMap<Name, Option<MembershipReport>> = nodes(&rows)
        .map(|n| (n.metadata.name, n.status.membership))
        .collect();
    let members = logged(Members::from_rows(rows));
    let now = OffsetDateTime::now_utc();
    let removals = members
        .records()
        .filter_map(|(id, r)| {
            // `None`: the node record is gone (or cannot be read).
            let report = reports.get(&r.node).map(Option::as_ref);
            let running = || {
                let mut e = removal::shown(&members, id, r, report.flatten(), now)?;
                e.node = Some(r.node.clone());
                e.node_reports = report.map(|rep| MembershipReport::of_member(rep, id));
                Some(e)
            };
            match (ended, members.cleared(id)) {
                (true, Ok(mark)) => removal::ended(id, r, mark?, report),
                // A mark that cannot be read may be an end: shown in both lists, with why
                // (`error`), its state computed without it.
                (false, _) | (true, Err(_)) => running(),
            }
        })
        .collect();
    Ok(Json(RoleRemovalList { removals }))
}
