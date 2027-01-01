//! Role removal through the API (#240, RR-4, RR-6): an administrator's ways to end a removal's
//! wait, force and forget; the force of a removal of `compute` with its wait, and its withdrawal;
//! and the list of removals.
//!
//! - For `compute` (RR-6), `forceRemoveRole` asks the force of the removal named by its number,
//!   with a wait (`wait_seconds`, 0 to 24 hours, 60 minutes when absent; owner's decisions Q235,
//!   Q238): one compare-and-swap of the removal record writes `forced`, `by` and `force_at`. Asked
//!   again before it started, it replaces them, counted from the new request;
//!   `POST /v1/platform/nodes/{node}:cancelForceRemoveRole` ([`cancel_force_remove`]) clears them (Q239 c).
//!   Both are refused once the leader started the force. Each is logged at info with
//!   who asked (a withdrawn force leaves no trace in the record).
//!
//! - `POST /v1/platform/nodes/{node}:forceRemoveRole` ([`force_remove_role`]) and
//!   `POST /v1/platform/members/{node}:remove` ([`forget`]) end the wait for one removed member
//!   record of the node, named by its id (one per call, owner's decision Q81 a), by writing its
//!   cleared mark (`forced`, `forgotten`) with who asked it, the caller the gate knows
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
//! The custom methods share their path with another (`{node}:renewalToken`, `{node}:renew`): the
//! table picks the handler by its suffix before a body is read ([`crate::routes`]).

use std::collections::BTreeMap;

use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Query, State};
use axum::{Extension, Json};
use std::sync::atomic::{AtomicBool, Ordering};
use time::OffsetDateTime;
use torngat_api::{Name, Scope};

use time::Duration;
use torngat_api::compute::Instance;
use torngat_api::node::{
    CancelForceRemoveRole, FORCE_WAIT_DEFAULT_SECONDS, ForceRemoveRole, MemberState,
    MembershipReport, Node, RemovalHolder, RemoveMember, Role, RoleRemoval, RoleRemovalList,
};
use torngat_iam::Principal;
use torngat_members::cleared::How;
use torngat_members::removal::Removal;
use torngat_members::{Author, MemberError, Members, removal};
use torngat_seam::{EndWait, OpError, record};

use super::admin_keys;
use super::members::{logged, member_err, nodes};
use super::node_records::NodeRecords;
use crate::auth::Authorized;
use crate::handlers::{body, name, node_key, query};
use crate::routes::Target;
use crate::{ApiError, AppState};

/// The custom method on a node: `{node}:forceRemoveRole`.
pub(crate) const FORCE: &str = ":forceRemoveRole";
/// The custom method on a member: `{node}:remove`.
pub(crate) const FORGET: &str = ":remove";
/// The custom method on a node: `{node}:cancelForceRemoveRole`.
pub(crate) const WITHDRAW: &str = ":cancelForceRemoveRole";

/// Who asked, as the log calls them, and as the record of what they ask keeps them.
type Asked = (String, Author);

/// Who `by` is: an administrator key by its fingerprint, a person by what they are called and the
/// uid of their provider ([`Principal::author`]). `403` for a service account, the author of no
/// record.
fn asked(by: &Principal) -> Result<Asked, ApiError> {
    let author = match by {
        Principal::User(person) => Author::person(by.name().to_string(), person.provider_uid)
            .map_err(|_| ApiError::Internal("a caller that no record can name".into()))?,
        Principal::AdminKey { .. }
        | Principal::Support { .. }
        | Principal::ServiceAccount { .. } => admin_keys::author(by)?.1.into(),
    };
    Ok((by.name().to_string(), author))
}

/// `POST /v1/platform/nodes/{node}:forceRemoveRole` (body [`ForceRemoveRole`]): for a member role,
/// ends the wait for member `member` of the node, as forced ([`end`]). `404` for a node that does
/// not exist (`forget` is the command for a record whose node record is gone). For `compute`,
/// asks the force of removal `number` with its wait ([`force_compute`]).
pub(crate) async fn force_remove_role(
    State(st): State<AppState>,
    Extension(Target(node)): Extension<Target>,
    Extension(authorized): Extension<Authorized>,
    b: Result<Json<ForceRemoveRole>, JsonRejection>,
) -> Result<Json<RoleRemoval>, ApiError> {
    let by = asked(authorized.principal())?;
    let n = name("node", &node)?;
    let req = body(b)?;
    req.validate().map_err(ApiError::InvalidArgument)?;
    if st.seam.get(&node_key(&n)?).await?.is_none() {
        return Err(ApiError::NotFound(format!("platform/nodes/{n}")));
    }
    match (req.role.member_kind(), req.member) {
        (Some(kind), Some(id)) => {
            let ending = EndWait {
                how: How::Forced,
                kind: Some(kind),
                by: Some(by.1),
                drop_report_time: req.drop_report_time,
            };
            end(&st, &authorized, &n, id, ending).await
        }
        _ => {
            let wait = req.wait_seconds.unwrap_or(FORCE_WAIT_DEFAULT_SECONDS);
            let number = req.number.unwrap_or_default();
            force_compute(&st, &n, number, wait, &authorized, by).await
        }
    }
}

/// A change of the removal record of `compute` on node `n` by an administrator's request:
/// `step` is given the record there and gives the one to write, or `None` when the request does
/// not apply to it. The record the change left, and whether `step` gave one at the last read (the
/// request applied to the record as it was then). A record that cannot be read decides nothing.
async fn compute_step(
    by: &Authorized,
    n: &Name,
    step: impl Fn(&Removal) -> Option<Removal>,
) -> Result<(Option<Removal>, bool), ApiError> {
    let applied = AtomicBool::new(false);
    let r = removal::change(by, n, Role::Compute, |last| {
        let next = last.and_then(&step);
        applied.store(next.is_some(), Ordering::Relaxed);
        next
    })
    .await
    .map_err(|e| match e {
        e @ MemberError::BadForm { .. } => {
            ApiError::FailedPrecondition(format!("{e}: nothing is decided from it"))
        }
        e => member_err(e),
    })?;
    Ok((r, applied.load(Ordering::Relaxed)))
}

/// Why a request on removal `number` of `compute` on node `n` did not apply to the record there
/// (`r`), for a force (`what`: "changed") or a cancel ("cancelled"): none of that number waits,
/// or its force has started (owner's decision Q239 c: nothing changes it then).
fn not_applied(n: &Name, number: u64, r: Option<&Removal>, what: &str) -> ApiError {
    match r.filter(|r| r.number == number && !r.is_over()) {
        Some(r) if r.force_started.is_some() => ApiError::FailedPrecondition(format!(
            "the force of removal {number} of compute on node {n} has started: it cannot be {what}"
        )),
        Some(_) => ApiError::FailedPrecondition(format!(
            "no force of removal {number} of compute waits on node {n}"
        )),
        None => ApiError::FailedPrecondition(format!(
            "no removal of compute number {number} waits on node {n}"
        )),
    }
}

/// The force of removal `number` of `compute` on node `n`, asked now by the request's caller
/// (`by`), due `wait_seconds` from now (validated: 0 to 24 hours): one
/// compare-and-swap of the removal record writes `forced`, `by` and `force_at` (owner's decisions
/// Q235, Q238), replacing a force that waits (Q239 c). Refused for a removal that is not that
/// one, not open, or whose force has started. The leader's round starts it once due. The answer
/// is the removal as now written.
async fn force_compute(
    st: &AppState,
    n: &Name,
    number: u64,
    wait_seconds: u64,
    authorized: &Authorized,
    (by_name, by): Asked,
) -> Result<Json<RoleRemoval>, ApiError> {
    // A node that holds `compute` again has nothing to force: its removal is ended `cancelled`
    // by the leader's round (the API gives the role back and cancels in one write; this is a
    // role given back past it). A give-back that lands after this read fails its condition on
    // the removal record once the force is written, and is refused.
    // (Only for that removal open: anything else is refused below as for any node.)
    let holds = match st.seam.get(&node_key(n)?).await? {
        Some(v) => serde_json::from_slice::<Node>(&v.value)
            .is_ok_and(|node| node.spec.roles.contains(&Role::Compute)),
        None => false,
    };
    let key = removal::removal_key(n, Role::Compute).map_err(member_err)?;
    let open = |v: torngat_store::Versioned| {
        removal::decode_removal(&v.value).is_ok_and(|r| r.number == number && !r.is_over())
    };
    if holds && st.seam.get(&key).await?.is_some_and(open) {
        return Err(ApiError::FailedPrecondition(format!(
            "node {n} holds compute: removal {number} of compute is being cancelled, there is \
             nothing to force"
        )));
    }
    let now = OffsetDateTime::now_utc();
    let wait = i64::try_from(wait_seconds)
        .map(Duration::seconds)
        .map_err(|_| ApiError::InvalidArgument("`wait_seconds` is out of range".into()))?;
    let (r, applied) = compute_step(authorized, n, |l| {
        (l.number == number && !l.is_over() && l.force_started.is_none())
            .then(|| l.with_force(now, Some(by.clone()), wait))
            .flatten()
    })
    .await?;
    let r = match r {
        Some(r) if applied && r.number == number && r.forced == Some(now) => r,
        other => return Err(not_applied(n, number, other.as_ref(), "changed")),
    };
    let at = r.force_at.map(|t| t.to_string()).unwrap_or_default();
    tracing::info!(node = %n, number, %by, %by_name, wait_seconds,
        force_at = %at,
        "a force of the removal of compute was asked: it starts once due, unless cancelled");
    shown(st, n, &r, now).await
}

/// `POST /v1/platform/nodes/{node}:cancelForceRemoveRole` (body [`CancelForceRemoveRole`], owner's decision
/// Q239 c): clears the force of removal `number` of `compute` while it waits, in one
/// compare-and-swap of the removal record; the removal is a normal one again, and the role can be
/// given back. Refused for a node that does not exist (`404`), a removal that is not that one or
/// not open, one with no force, and one whose force has started. Logged at info with who
/// asked, by label, and the fingerprint of an administrator key: the record keeps no trace of it, so
/// a service account may withdraw a force, unlike the acts whose author a record names. The answer
/// is the removal as now written.
pub(crate) async fn cancel_force_remove(
    State(st): State<AppState>,
    Extension(Target(node)): Extension<Target>,
    Extension(authorized): Extension<Authorized>,
    b: Result<Json<CancelForceRemoveRole>, JsonRejection>,
) -> Result<Json<RoleRemoval>, ApiError> {
    let n = name("node", &node)?;
    let req = body(b)?;
    req.validate().map_err(ApiError::InvalidArgument)?;
    if st.seam.get(&node_key(&n)?).await?.is_none() {
        return Err(ApiError::NotFound(format!("platform/nodes/{n}")));
    }
    let (number, by) = (req.number, authorized.principal());
    let (r, applied) = compute_step(&authorized, &n, |l| {
        (l.number == number && l.force_waits()).then(|| l.without_force())
    })
    .await?;
    let r = match r {
        Some(r) if applied && r.number == number && r.forced.is_none() => r,
        other => return Err(not_applied(&n, number, other.as_ref(), "cancelled")),
    };
    let by_key = by.admin_key().map(|(_, key)| tracing::field::display(key));
    tracing::info!(node = %n, number, by = by_key, by_name = %by.author(),
        "the force of a removal of compute was cancelled: a normal removal again");
    shown(&st, &n, &r, OffsetDateTime::now_utc()).await
}

/// Compute removal `r` of node `n` as the API shows it, with the node named, the number its node
/// reports and the instances still on it.
async fn shown(
    st: &AppState,
    n: &Name,
    r: &Removal,
    now: OffsetDateTime,
) -> Result<Json<RoleRemoval>, ApiError> {
    let reported = match st.seam.get(&node_key(n)?).await? {
        Some(v) => serde_json::from_slice::<Node>(&v.value)
            .ok()
            .and_then(|node| node.status.compute.and_then(|c| c.removal)),
        None => None,
    };
    let held = holders(st, vec![n.clone()]).await?.remove(n);
    let holders = held.unwrap_or_default();
    let mut e = removal::compute_shown(r, reported, holders, now)
        .ok_or_else(|| ApiError::Internal(format!("node {n}: a removal of compute not shown")))?;
    e.node = Some(n.clone());
    Ok(Json(e))
}

/// The instances assigned to each node, as holders of a removal of `compute`.
pub(crate) type Holders = BTreeMap<Name, Vec<RemovalHolder>>;

/// The instances assigned to each of `nodes`, as holders of a removal of `compute`: by the node's id
/// (#181), so an instance that only names the node (on no node) holds none. From the index that this
/// controller keeps for its nodes, so that what it costs does not grow with the cluster; where there is
/// none that can tell, from the store ([`all_holders`]).
pub(crate) async fn holders(st: &AppState, nodes: Vec<Name>) -> Result<Holders, ApiError> {
    if nodes.is_empty() {
        return Ok(Holders::new());
    }
    let Some(on) = st.on_nodes.on(nodes).await else {
        return all_holders(st).await;
    };
    let of = |p: &torngat_seam::Placed| holder(&p.key, p.has_disks);
    let on = on.into_iter();
    Ok(on.map(|(n, p)| (n, p.iter().map(of).collect())).collect())
}

/// The instance stored at `key`, as its key says (#571): an operator stops what is named here.
fn holder(key: &torngat_store::Key, disks: bool) -> RemovalHolder {
    let instance = match record::place::<Instance>(key) {
        Some((Scope::Project { org, project }, name)) => format!("{org}/{project}/{name}"),
        _ => key.as_str().to_owned(),
    };
    RemovalHolder { instance, disks }
}

/// [`holders`] of every node, by a read of every instance of the cluster. The instances are
/// read first, then the nodes: an instance placed on a node removed and joined again after a node
/// read made first would hold nothing on its new record. A node record that does not decode
/// fails the whole listing on purpose ([`super::nodes::node_uids`]): no holder is shown, or
/// missed, from a partial reading.
async fn all_holders(st: &AppState) -> Result<Holders, ApiError> {
    let instances = torngat_store::Prefix::new("compute", ["orgs"])
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let found = std::sync::Mutex::new(Vec::new());
    crate::crud::any_keyed(st, &instances, |k, i: &Instance| {
        if let (Some(node), Some(uid), Ok(mut f)) =
            (i.status.node.as_ref(), i.status.node_uid, found.lock())
        {
            let disks = i.spec.boot_disk.is_some() || !i.spec.disks.is_empty();
            f.push((node.clone(), uid, holder(k, disks)));
        }
        false
    })
    .await?;
    let uids = super::nodes::node_uids(st).await?;
    let mut by_node = Holders::new();
    let found = found
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (node, uid, holder) in found {
        if uids.get(&node) == Some(&uid) {
            by_node.entry(node).or_default().push(holder);
        }
    }
    Ok(by_node)
}

/// The holders ([`holders`]) of those of `nodes` whose removal of `compute` is not over, by its record
/// among `records`: read once for a whole page, after its records.
pub(crate) async fn holders_among(
    st: &AppState,
    records: &NodeRecords,
    nodes: impl IntoIterator<Item = &Name>,
) -> Result<Holders, ApiError> {
    let mut held = Vec::new();
    for n in nodes {
        let key = removal::removal_key(n, Role::Compute).map_err(member_err)?;
        let removal = records.get(&key).map(removal::decode_removal);
        if removal.is_some_and(|r| r.is_ok_and(|r| !r.is_over())) {
            held.push(n.clone());
        }
    }
    holders(st, held).await
}

/// The removal of `compute` of `node` that is not over, as its `status.role_removals` shows it
/// (without the node named), from its removal record (of `records`), its report and the instances
/// on it, taken from `holders` ([`holders_among`]); one whose record cannot be read is shown with why
/// (`error`), and decides nothing.
pub(crate) fn compute_entry(
    node: &Node,
    now: OffsetDateTime,
    records: &NodeRecords,
    holders: &mut Holders,
) -> Result<Option<RoleRemoval>, ApiError> {
    let n = &node.metadata.name;
    let key = removal::removal_key(n, Role::Compute).map_err(member_err)?;
    let Some(v) = records.get(&key) else {
        return Ok(None);
    };
    let r = match removal::decode_removal(v) {
        Ok(r) if r.is_over() => return Ok(None),
        Ok(r) => r,
        Err(_) => return Ok(Some(unreadable(&key))),
    };
    let reported = node.status.compute.as_ref().and_then(|c| c.removal);
    let held = holders.remove(n).unwrap_or_default();
    Ok(removal::compute_shown(&r, reported, held, now))
}

/// The entry of a removal record of `compute` that cannot be read: shown, deciding nothing.
fn unreadable(key: &torngat_store::Key) -> RoleRemoval {
    RoleRemoval {
        node: removal::compute_node_of(key),
        role: Role::Compute,
        state: torngat_api::node::RemovalState::Requested,
        since: OffsetDateTime::UNIX_EPOCH,
        limit: None,
        member: None,
        node_reports: None,
        may_hold: Vec::new(),
        error: Some(format!(
            "the removal record {} cannot be read: nothing is decided from it",
            key.as_str()
        )),
        how: None,
        by: None,
        ended: None,
        compute: None,
    }
}

/// `POST /v1/platform/members/{node}:remove` (body [`RemoveMember`]): ends the wait for member
/// `member` of the node, as forgotten ([`end`]). Also for a record whose node record is gone (a
/// node deleted under an earlier release, before a removal had to be over first): nothing else
/// ends such a wait.
pub(crate) async fn forget(
    State(st): State<AppState>,
    Extension(Target(node)): Extension<Target>,
    Extension(by): Extension<Authorized>,
    b: Result<Json<RemoveMember>, JsonRejection>,
) -> Result<Json<RoleRemoval>, ApiError> {
    let (_, key) = admin_keys::author(by.principal())?;
    let n = name("node", &node)?;
    let req = body(b)?;
    req.validate().map_err(ApiError::InvalidArgument)?;
    let ending = EndWait {
        how: How::Forgotten,
        kind: None,
        by: Some(key.into()),
        drop_report_time: req.drop_report_time,
    };
    end(&st, &by, &n, req.member, ending).await
}

/// Ends the wait for member `id` of node `n` as `ending` says (its `by` who asked it), while what
/// let the request in holds. The answer is the removal as it ended ([`removal::ended`]), with what
/// the machine may still hold; the node's report is not read (only its stored time, by
/// `end_wait_as`).
async fn end(
    st: &AppState,
    by: &Authorized,
    n: &Name,
    id: torngat_store::NodeId,
    ending: EndWait,
) -> Result<Json<RoleRemoval>, ApiError> {
    let ask = |proof| st.seam.member_end_wait(n, id, ending.clone(), proof);
    let (record, mark) = by.operate(ask).await?.map_err(|e| match e {
        OpError::Member(e) => ended_err(n, e),
        e => e.into(),
    })?;
    let by_name = by.principal().name();
    let by = ending.by.as_ref().map(tracing::field::display);
    tracing::info!(node = %n, member = id, how = ending.how.token(), by,
        %by_name, drop_report_time = ending.drop_report_time,
        "the wait for a removed member was ended by an administrator: nothing was erased on its node");
    removal::ended(id, &record, &mark, None)
        .map(Json)
        .ok_or_else(|| ApiError::Internal(format!("member {id}: an ended removal not shown")))
}

/// A refusal of `Members.EndWait` for node `n`, by the member error it carries.
fn ended_err(n: &Name, e: MemberError) -> ApiError {
    match e {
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
        // A record of the node that cannot be read, or two current ones, decide nothing: refused
        // by the operation (`OpError::Refused`, `FAILED_PRECONDITION`), not a server error.
        e => member_err(e),
    }
}

/// The query of [`list`]: `state`, `running` (the default) or `ended`.
#[derive(Debug, serde::Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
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
    let removals_prefix =
        removal::removals_prefix().map_err(|e| ApiError::Internal(e.to_string()))?;
    let node_prefix = torngat_store::Prefix::new("platform", ["nodes"])
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let prefixes = super::members::view_and([node_prefix, removals_prefix.clone()])?;
    let (records, rows): (Vec<_>, Vec<_>) = st
        .seam
        .read_prefixes(&prefixes)
        .await?
        .0
        .into_iter()
        .partition(|(k, _)| k.has_prefix(&removals_prefix));
    let node_list: Vec<Node> = nodes(&rows).collect();
    let reports: BTreeMap<Name, Option<MembershipReport>> = node_list
        .iter()
        .map(|n| (n.metadata.name.clone(), n.status.membership.clone()))
        .collect();
    let compute_reports: BTreeMap<Name, Option<u64>> = node_list
        .iter()
        .map(|n| {
            let reported = n.status.compute.as_ref().and_then(|c| c.removal);
            (n.metadata.name.clone(), reported)
        })
        .collect();
    let members = logged(Members::from_rows(rows));
    let now = OffsetDateTime::now_utc();
    let mut removals: Vec<RoleRemoval> = members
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
    // The removals of `compute`, after those of the member roles; a record that cannot be read
    // in both lists, with why.
    let decoded: Vec<_> = records
        .iter()
        .map(|(k, v)| (k, removal::decode_removal(&v.value)))
        .collect();
    let open = decoded.iter().filter(|(_, r)| {
        let is_open = r.as_ref().is_ok_and(|r| !r.is_over());
        is_open && !ended
    });
    let open = open.filter_map(|(key, _)| removal::compute_node_of(key));
    let mut holders = holders(&st, open.collect()).await?;
    for (key, r) in decoded {
        let Some(node) = removal::compute_node_of(key) else {
            continue;
        };
        let entry = match r {
            Err(_) => Some(unreadable(key)),
            Ok(r) if r.is_over() != ended => None,
            Ok(r) => {
                let reported = compute_reports.get(&node).copied().flatten();
                let held = holders.remove(&node).unwrap_or_default();
                removal::compute_shown(&r, reported, held, now).map(|mut e| {
                    e.node = Some(node);
                    e
                })
            }
        };
        removals.extend(entry);
    }
    Ok(Json(RoleRemovalList { removals }))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use serde::de::DeserializeOwned;
    use serde_json::json;

    use torngat_api::node::MemberKind;

    use super::*;
    use crate::testing::{operator, person, principal};

    fn sent<T: DeserializeOwned>(body: serde_json::Value) -> Result<Json<T>, JsonRejection> {
        Ok(Json(serde_json::from_value(body).unwrap()))
    }

    fn n1() -> Extension<Target> {
        Extension(Target("n1".to_owned()))
    }

    /// A change whose record keeps an administrator key as its author is refused `403` to a service
    /// account, before anything is read; one whose author only the log names is not.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_service_account_is_the_author_of_no_removal() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state(&store, dir.path());
        let let_in = || Extension(Authorized::of(&st, crate::testing::service_account(1)));
        let state = || State(st.clone());
        let member = sent(json!({"role": "controller", "member": 2}));
        let compute = sent(json!({"role": "compute", "number": 1}));
        for refused in [
            force_remove_role(state(), n1(), let_in(), member).await,
            force_remove_role(state(), n1(), let_in(), compute).await,
            forget(state(), n1(), let_in(), sent(json!({"member": 2}))).await,
        ] {
            let e = refused.unwrap_err();
            assert!(matches!(e, ApiError::AdminKeyOnly), "{e:?}");
            assert_eq!(e.into_response().status(), StatusCode::FORBIDDEN);
        }
        let withdrawn = cancel_force_remove(
            state(),
            n1(),
            let_in(),
            sent(json!({"role": "compute", "number": 1})),
        )
        .await;
        let e = withdrawn.unwrap_err();
        assert!(matches!(e, ApiError::NotFound(_)), "{e:?}");
        store.shutdown().await.unwrap();
    }

    /// A record names its author as everything else made does ([`Principal::author`]), an
    /// administrator key by its fingerprint: two people of one label at two providers are two, and
    /// the longest identifier has room.
    #[test]
    fn a_record_names_whoever_asked() {
        let key = principal();
        let fingerprint = key.admin_key().unwrap().1;
        assert_eq!(asked(&key).unwrap().1, Author::Key(fingerprint));
        let longest = "\"".repeat(255);
        for by in [
            operator(7, "ann"),
            operator(8, "ann"),
            operator(7, &longest),
            person(7, "ann"),
        ] {
            assert_eq!(asked(&by).unwrap().1.to_string(), by.author());
        }
        let [one, two] = [7, 8].map(|p| asked(&operator(p, "ann")).unwrap().1);
        assert_ne!(one, two);
    }

    /// A store that holds node `n1`, without a role.
    async fn with_node() -> (tempfile::TempDir, torngat_store::Store, AppState, Name) {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state(&store, dir.path());
        let n = Name::new("n1").unwrap();
        let node = json!({
            "metadata": {"name": "n1", "scope": {"kind": "platform"}, "uid": uuid::Uuid::now_v7()},
            "spec": {"roles": []},
        });
        let node = serde_json::to_vec(&node).unwrap();
        let absent = torngat_store::Precondition::Absent;
        store
            .put(node_key(&n).unwrap(), node, absent)
            .await
            .unwrap();
        (dir, store, st, n)
    }

    /// An operator who signed in ends the wait for a member role: the cleared mark, version 2, and
    /// the answer name them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_force_of_a_member_role_names_the_person_who_asked() {
        use torngat_api::node::MemberState::{Adding, Removed, Removing};
        let (_dir, store, st, n) = with_node().await;
        let now = OffsetDateTime::now_utc();
        let member = |node, kind| torngat_members::NewMember {
            node,
            kind,
            address: Some("10.0.0.9:7445".parse().unwrap()),
            spki_sha256: "ab".repeat(32),
        };
        let first = member(Name::new("c1").unwrap(), MemberKind::Controller);
        torngat_members::init_first(&store, first, now)
            .await
            .unwrap();
        let new = member(n, MemberKind::NonVoting);
        let id = torngat_members::create(&store, &new, now).await.unwrap();
        for (from, to) in [(Adding, Removing), (Removing, Removed)] {
            torngat_members::set_state(&store, id, &[from], to, now)
                .await
                .unwrap();
        }

        let ann = operator(7, "ann");
        let by = Extension(Authorized::of(&st, ann.clone()));
        let force = sent(json!({"role": "standby-controller", "member": id}));
        let Json(shown) = force_remove_role(State(st), n1(), by, force).await.unwrap();
        assert_eq!(shown.by, Some(ann.author()));
        let key = torngat_members::cleared::mark_key(id).unwrap();
        let stored = store.get(&key).await.unwrap().unwrap().value;
        let value: serde_json::Value = serde_json::from_slice(&stored).unwrap();
        assert_eq!(
            (&value["version"], &value["how"]),
            (&json!(2), &json!("forced"))
        );
        let mark = torngat_members::cleared::decode_mark(&stored).unwrap();
        assert_eq!(mark.by, Some(asked(&ann).unwrap().1));
        store.shutdown().await.unwrap();
    }

    /// An operator who signed in forces a removal of `compute` and withdraws it: the record and
    /// the answer name them. To forget a member stays an administrator key's.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_force_names_the_person_who_asked() {
        let (_dir, store, st, n) = with_node().await;
        let requested = OffsetDateTime::now_utc();
        removal::change(&store, &n, Role::Compute, |_| {
            Some(Removal::open(1, requested))
        })
        .await
        .unwrap();

        let ann = || Extension(Authorized::of(&st, operator(7, "ann")));
        let state = || State(st.clone());
        let force = json!({"role": "compute", "number": 1, "wait_seconds": 60});
        let Json(shown) = force_remove_role(state(), n1(), ann(), sent(force))
            .await
            .unwrap();
        assert_eq!(shown.by, Some(operator(7, "ann").author()));
        let key = removal::removal_key(&n, Role::Compute).unwrap();
        let read = async || {
            let stored = store.get(&key).await.unwrap().unwrap();
            removal::decode_removal(&stored.value).unwrap()
        };
        let by = asked(&operator(7, "ann")).unwrap().1;
        assert_eq!(read().await.by, Some(by));

        let b = sent(json!({"role": "compute", "number": 1}));
        let Json(shown) = cancel_force_remove(state(), n1(), ann(), b).await.unwrap();
        assert_eq!(shown.by, None);
        assert_eq!(read().await, Removal::open(1, requested));

        let b = sent(json!({"member": 1}));
        let told = forget(state(), n1(), ann(), b).await;
        assert!(matches!(told, Err(ApiError::AdminKeyOnly)), "{told:?}");
        store.shutdown().await.unwrap();
    }
}
