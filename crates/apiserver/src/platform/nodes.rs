//! Nodes (operator API: agents register through the controller).

use std::sync::PoisonError;

use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Extension, Path, Query, State};
use time::OffsetDateTime;
use torngat_api::node::{Node, NodePhase, NodeSpec, NodeStatus, Placement, Role};
use torngat_api::view::Empty;
use torngat_api::{Etag, Name, Scope};
use torngat_iam::{Permission, Principal};
use torngat_seam::OpError;
use torngat_store::{Key, Precondition, Prefix, StoreError, Versioned};
use uuid::Uuid;

use super::node_records::NodeRecords;
use crate::auth::Authorized;
use crate::crud::{CAS_RETRIES, Change, Kind, retry_wait, update_object};
use crate::handlers::{
    DeleteQuery, ListQuery, ListResponse, body, decode, in_own_task, list, name, node_key, query,
    store_key,
};
use crate::merge::Update;
use crate::revision::check_etag;
use crate::{ApiError, AppState};

const NODES: Kind = Kind {
    keyspace: "platform",
    segment: "nodes",
    path: "nodes",
};

/// The body of a node update: an [`Update`] of a [`NodeSpec`], as it was sent, for [`node_update`]
/// to read. The one body that is free JSON (`one_body_alone_holds_free_json`).
#[derive(Debug, Deserialize)]
#[serde(transparent)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "describe", schemars(inline))]
pub struct NodeUpdateBody(
    #[cfg_attr(feature = "describe", schemars(with = "Update<NodeSpec>"))] serde_json::Value,
);

/// Changes a node's roles, target host version and placement (#167 PR 5), the only parts of its
/// spec that an administrator sets here, and its labels (#167, owner's decision Q254 b; checked
/// as every object's, read by nothing in this release). They come from this call alone, never
/// from what the node reports. A node being removed takes no change.
pub async fn update_node(
    State(st): State<AppState>,
    Path(node): Path<String>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    b: Result<Json<Update<NodeSpec>>, JsonRejection>,
) -> Result<Json<Node>, ApiError> {
    let n = name("node", &node)?;
    // For the log: a key's name, or a person's label with their provider's uid.
    let by_name = by.author();
    let upd = body(b)?.tidied(|spec: &mut NodeSpec| {
        // The target is cleared with the empty string too.
        spec.host_version.take_if(|v| v.is_empty());
        // A role's entry `eligible` is no entry.
        spec.role_placement.retain(|_, p| !p.is_eligible());
    });
    let has_etag = upd.etag().is_some();
    // What follows is of the last attempt: each starts at its read, which empties them (its check
    // is not run when the record read has the spec asked for).
    // The target before and after, when a check let a change of it through; logged once the
    // write has succeeded.
    let changed = std::sync::Mutex::new(None::<(Option<String>, Option<String>)>);
    // The spec this update replaces, when it writes one: undone if its peer address is refused
    // after the write (`members::follow_roles`).
    let before = std::sync::Mutex::new(None::<NodeSpec>);
    // What a change of `compute` writes with the node record, decided by the check of each
    // attempt (#240 RR-6): the removal record, in the same write.
    let compute = std::sync::Mutex::new(None::<ComputeChange>);
    // The placement of the node and of `compute` (absent: the node does not hold it) after a
    // change of either, for the log.
    let placed = std::sync::Mutex::new(None::<(Placement, Option<Placement>)>);
    // Whether the update was written: one that changes nothing makes no commit.
    let wrote = std::sync::atomic::AtomicBool::new(false);
    // The roles at the first read. A list of roles replaces the one there, so without an etag it is
    // not made on roles that another change wrote meanwhile: it would undo that change.
    let seen = std::sync::OnceLock::new();
    let check = async |old: Node, new: NodeSpec| {
        if let Ok(mut b) = before.lock() {
            *b = Some(old.spec.clone());
        }
        if old.status.phase == NodePhase::Decommissioned {
            return Err(ApiError::FailedPrecondition(format!(
                "node {} is being removed",
                old.metadata.name
            )));
        }
        if new.roles != old.spec.roles && seen.get() != Some(&old.spec.roles) {
            return Err(ApiError::Aborted(
                "the roles of the node changed meanwhile: read it again and retry".into(),
            ));
        }
        if old.spec.profile != new.profile {
            return Err(ApiError::InvalidArgument(
                "only the roles, the host version and the placement of a node can change".into(),
            ));
        }
        // A node made a controller holds the cluster's keys: a permission of its own, which no
        // role has.
        let makes = |r| new.roles.contains(&r) && !old.spec.roles.contains(&r);
        if makes(Role::Controller) || makes(Role::StandbyController) {
            let may = Permission::PlatformNodesMakeController;
            authorized.also(may, &Scope::Platform).await?;
        }
        // The syntax `api/` can check, then the release grammar its callers share.
        new.validate()
            .map_err(|e| ApiError::InvalidArgument(e.to_string()))?;
        if let Some(v) = &new.host_version
            && torngat_hostupdate::Version::parse(v).is_none()
        {
            return Err(ApiError::InvalidArgument(
                "host_version is not a release version (year.release.revision)".into(),
            ));
        }
        // A change of the target is made on what the administrator saw: an etag is required, so
        // that a stale view cannot replace or clear a newer setting.
        if old.spec.host_version != new.host_version {
            if !has_etag {
                return Err(ApiError::FailedPrecondition(
                    "changing the host version needs the etag of the node (read it first)".into(),
                ));
            }
            if let Ok(mut c) = changed.lock() {
                *c = Some((old.spec.host_version.clone(), new.host_version.clone()));
            }
        }
        if placement_change(&old.spec, &new, has_etag, &old.metadata.name)?
            && let Ok(mut p) = placed.lock()
        {
            let compute = new.roles.contains(&Role::Compute).then(|| {
                let own = new.role_placement.get(&Role::Compute);
                own.copied().unwrap_or_default()
            });
            *p = Some((new.placement, compute));
        }
        // Taking `compute` away is accepted with instances on the node (owner's decision Q28 a):
        // its removal opens in the same write, and the leader's pass does the rest. Giving it
        // back cancels a removal without a force, in the same write; it is refused while a force
        // waits or once it started (Q248 a).
        // A node still `joining` (joined, never registered, #167) can have nothing placed on it
        // (the scheduler wants `active`, it gets no volume key): `compute` taken away from it
        // opens no removal, the role just goes. The write is conditioned on the node as read, so
        // a first `Register` in between makes it read again and decide again.
        let had = old.spec.roles.contains(&Role::Compute);
        let joining = old.status.phase == NodePhase::Joining;
        if had != new.roles.contains(&Role::Compute) && !(had && joining) {
            let mut change = compute_change(&st, &old.metadata.name, had).await?;
            change.by = Some(by_name.clone());
            if let Ok(mut c) = compute.lock() {
                *c = Some(change);
            }
        }
        super::members::check_roles(&st, &old, &new).await
    };
    let write = async |c: Change<NodeSpec>| {
        let (key, value, rev) = (c.key, c.value, c.revision);
        // A change of labels alone is not seen by `check`: the phase is read here, in the value
        // written on condition of `rev` (its status is the one read there).
        let mut written: Node = serde_json::from_slice(&value)?;
        if written.status.phase == NodePhase::Decommissioned {
            return Err(ApiError::FailedPrecondition(format!(
                "node {n} is being removed"
            )));
        }
        // The entry of a role this update takes away goes in this write, the one that opens the
        // role's removal (Q264): the check let it through only as stored. On a change of labels
        // alone it drops nothing while the stored record keeps the invariant (an entry only for a
        // role held).
        let value = if written.spec.drop_unheld_placements() {
            serde_json::to_vec(&written)?
        } else {
            value
        };
        let change = compute.lock().ok().and_then(|mut c| c.take());
        let done = match change {
            None => {
                authorized
                    .put(key, value, Precondition::Revision(rev))
                    .await
            }
            Some(change) => role_write(&st, &authorized, key, value, rev, change).await?,
        };
        wrote.fetch_or(done.is_ok(), std::sync::atomic::Ordering::Relaxed);
        Ok(done)
    };
    let read = |v| {
        empty(&changed);
        empty(&before);
        empty(&compute);
        empty(&placed);
        let node: Node = decode(&st, v)?;
        seen.get_or_init(|| node.spec.roles.clone());
        Ok(node)
    };
    let show = async |node: Node| shown(&st, node).await;
    let at = NODES.at(&Scope::Platform, &n)?;
    let reads = (&authorized, show);
    let Json(mut node) = update_object(&st, at, upd, reads, read, check, write).await?;
    // As written (`write` dropped the same entries).
    node.spec.drop_unheld_placements();
    // Logged once written, before `follow_roles`: an update it keeps with an error is logged
    // too, and one it undoes is logged again by it ("node update undone").
    let change = changed.into_inner().unwrap_or_else(PoisonError::into_inner);
    if let Some((old, new)) = change {
        let text = |v: Option<String>| v.unwrap_or_else(|| "none".into());
        tracing::info!(node = %n, old = %text(old), new = %text(new),
            %by_name, "host target changed");
    }
    let before = before.into_inner().unwrap_or_else(PoisonError::into_inner);
    if let Some(before) = &before
        && before.roles != node.spec.roles
    {
        let names = |s: &NodeSpec| s.roles.iter().map(|r| r.name()).collect::<Vec<_>>();
        tracing::info!(node = %n, old = ?names(before), new = ?names(&node.spec), %by_name, "roles changed");
    }
    if let Some((node_placement, compute)) =
        placed.into_inner().unwrap_or_else(PoisonError::into_inner)
    {
        let by = by.admin_key().map(|(_, key)| tracing::field::display(key));
        tracing::info!(node = %n, placement = node_placement.name(),
            compute = compute.map(Placement::name), by,
            %by_name, "placement changed");
    }
    let has = |s: &NodeSpec| s.roles.contains(&Role::Controller);
    let gave_controller = before.as_ref().is_some_and(|b| !has(b) && has(&node.spec));
    // The member record follows the roles written (and any written since).
    let undo = before.map(|before| super::members::Undo {
        before,
        generation: node.metadata.generation,
        by: by_name,
    });
    // Without the proof once the update is committed with it; else the first write takes it.
    let wrote = wrote.into_inner();
    let by = match wrote {
        true => authorized.finishing(),
        false => authorized,
    };
    let members = super::members::follow_roles(&st, by, &n, undo.as_ref(), gave_controller)
        .await
        .map_err(|e| match wrote {
            // Once the update is committed, only a controller's record is asked for.
            true => e.having_saved(format!(
                "the update of node {n} was saved; its controller membership was not made"
            )),
            false => e,
        })?;
    let records = NodeRecords::read(&st, &[&node.metadata.name]).await?;
    with_server_status(&st, &mut node, &members, &records, &mut None).await?;
    Ok(Json(node))
}

/// The body of a node update, read as every update's (strict reader) once the forms of
/// `eligible` the stored spec never holds are taken out (owner's decision Q277 c):
/// `"placement": "eligible"` and an empty `"role_placement"` read as the field left out.
pub(crate) fn node_update(mut v: serde_json::Value) -> Result<Update<NodeSpec>, ApiError> {
    if let Some(spec) = v.get_mut("spec").and_then(serde_json::Value::as_object_mut) {
        if spec.get("placement").and_then(serde_json::Value::as_str) == Some("eligible") {
            spec.remove("placement");
        }
        if spec
            .get("role_placement")
            .and_then(serde_json::Value::as_object)
            .is_some_and(serde_json::Map::is_empty)
        {
            spec.remove("role_placement");
        }
    }
    serde_json::from_value(v).map_err(|_| ApiError::InvalidArgument(UNREADABLE_BODY.into()))
}

/// The placement rules of a node update (#167 PR 5; owner's decisions Q257 a, Q264, the
/// owner's variant): an entry only for a role the stored record holds (so a role given in the
/// same update takes none); one for a role this update takes away only as it is stored (the
/// server drops it in the write that takes the role away); a change of the node's placement or
/// of an entry, the two specs compared on the roles of `new`, only with the etag, so that a blind
/// update never reopens a node. Whether the placement changes (the server's drop is not a change).
fn placement_change(
    old: &NodeSpec,
    new: &NodeSpec,
    has_etag: bool,
    n: &Name,
) -> Result<bool, ApiError> {
    for (role, p) in &new.role_placement {
        let role_name = role.name();
        if !old.roles.contains(role) {
            return Err(ApiError::FailedPrecondition(format!(
                "node {n} does not hold {role_name}: a placement is set only for a role the node \
                 holds (give the role first, then set its placement)"
            )));
        }
        if !new.roles.contains(role) && old.role_placement.get(role) != Some(p) {
            return Err(ApiError::InvalidArgument(format!(
                "this update takes {role_name} away from node {n}: its placement goes with the \
                 role and is not changed in the same update"
            )));
        }
    }
    let changed = old.placement != new.placement
        || old.placements_within(&new.roles) != new.placements_within(&new.roles);
    if changed && !has_etag {
        return Err(ApiError::FailedPrecondition(
            "this body changes the node's placement (or its compute's), which would reopen or \
             close it: leave it out, or send the etag"
                .into(),
        ));
    }
    Ok(changed)
}

/// What a change of `compute` in a node's roles writes with its node record (#240 RR-6, spec 4.6):
/// the removal record of `compute` as read (its revision, `None`: absent), and the value to put
/// there (`None`: the record stays as it is).
pub(crate) struct ComputeChange {
    node: Name,
    key: Key,
    read: Option<u64>,
    value: Option<Vec<u8>>,
    /// The removal opened (taken away) or cancelled (given back), for the log.
    number: Option<u64>,
    away: bool,
    /// Who asked for it, for the log. `None`: the server undoes an update
    /// it could not follow (`members::follow_roles`), and the line that says so names it.
    by: Option<String>,
}

/// Decides what the change of `compute` on node `n` writes with its record, from its removal
/// record as read now: taken away (`had`), a new removal opens, number plus 1 (an open one
/// stays); given back, an open one without a force ends `cancelled`, and one with a force refuses
/// the change: "withdraw the force first" while it waits, "cannot be cancelled" once it started
/// (owner's decisions Q248 a, Q41 a as narrowed). A record that cannot be read decides nothing,
/// either way.
pub(crate) async fn compute_change(
    st: &AppState,
    n: &Name,
    had: bool,
) -> Result<ComputeChange, ApiError> {
    use torngat_members::removal::{self, End, Removal};
    let key = removal_record_key(n)?;
    let unreadable = || {
        ApiError::FailedPrecondition(format!(
            "the removal record {} cannot be read: nothing is decided from it",
            key.as_str()
        ))
    };
    let (last, read) = match st.seam.get(&key).await? {
        Some(v) => (
            Some(removal::decode_removal(&v.value).map_err(|_| unreadable())?),
            Some(v.revision),
        ),
        None => (None, None),
    };
    let now = OffsetDateTime::now_utc();
    let open = last.as_ref().filter(|l| !l.is_over());
    let next = match (had, open) {
        // Taken away again while one is open (a repair the leader's pass has not made): it goes on.
        (true, Some(_)) => None,
        (true, None) => {
            let number = last.as_ref().map_or(Some(1), |l| l.number.checked_add(1));
            let number = number.ok_or_else(|| {
                ApiError::FailedPrecondition(format!(
                    "the removal numbers of compute on node {n} are exhausted: compute is not \
                     taken away"
                ))
            })?;
            Some(Removal::open(number, now))
        }
        (false, None) => None,
        (false, Some(l)) if l.force_started.is_some() => {
            return Err(ApiError::FailedPrecondition(format!(
                "the force of removal {} of compute from node {n} has started: the removal \
                 cannot be cancelled (give the role back once it is over)",
                l.number
            )));
        }
        (false, Some(l)) if l.forced.is_some() => {
            return Err(ApiError::FailedPrecondition(format!(
                "a force of removal {} of compute from node {n} waits: withdraw the force first \
                 (`torngat node withdraw-force {n}`)",
                l.number
            )));
        }
        (false, Some(l)) => Some(Removal {
            ended: Some((now, End::Cancelled)),
            ..l.clone()
        }),
    };
    let value = next
        .as_ref()
        .map(|r| removal::next_value(&key, last.as_ref(), r))
        .transpose()
        .map_err(super::members::member_err)?;
    Ok(ComputeChange {
        node: n.clone(),
        key,
        read,
        value,
        number: next.map(|r| r.number),
        away: had,
        by: None,
    })
}

/// Position of the node record's condition in [`role_transaction`]; the removal record's follows.
const NODE_CONDITION: usize = 0;

/// The one write of a change of `compute` (#240 RR-6, owner's decision Q246 c): the node record
/// at `key`, read at `rev`, takes `value`, and the removal record takes what `change` decided,
/// both or neither. Its conditions: the node record at `rev`, the removal record as read (at its
/// revision, or absent). Each names a key read and the node's is one it writes, so sent again
/// after a first that committed it fails and writes nothing.
fn role_transaction(
    key: Key,
    value: Vec<u8>,
    rev: u64,
    change: &ComputeChange,
) -> torngat_store::Transaction {
    use torngat_store::{Condition, Operation};
    let record = match change.read {
        Some(revision) => Condition::Revision {
            key: change.key.clone(),
            revision,
        },
        None => Condition::Absent {
            key: change.key.clone(),
        },
    };
    let mut operations = vec![Operation::Put {
        key: key.clone(),
        value,
    }];
    if let Some(v) = &change.value {
        operations.push(Operation::Put {
            key: change.key.clone(),
            value: v.clone(),
        });
    }
    torngat_store::Transaction::new(
        vec![Condition::Revision { key, revision: rev }, record],
        operations,
    )
}

/// Writes a change of `compute` ([`role_transaction`]) and answers as the node's write does:
/// its revision, or `PreconditionFailed` for "read again" (the node changed; or only the removal
/// record did, and then the check of the next attempt decides again from it: a force that landed
/// first refuses the give-back). An answer of unknown outcome is checked against the node record
/// read again: the value there is this write's, or the error stands.
pub(crate) async fn role_write(
    st: &AppState,
    by: &impl torngat_store::Kv,
    key: Key,
    value: Vec<u8>,
    rev: u64,
    change: ComputeChange,
) -> Result<Result<u64, StoreError>, ApiError> {
    let txn = role_transaction(key.clone(), value.clone(), rev, &change);
    match by.transact(txn).await {
        Ok(r) => {
            log_compute_change(&change);
            Ok(Ok(r))
        }
        Err(StoreError::ConditionFailed { failed }) => {
            // Only the removal record changed (a force, a withdrawal, the leader's pass): what it
            // holds now may refuse the change, which is then the answer.
            if failed.iter().all(|f| f.position != NODE_CONDITION) {
                compute_change(st, &change.node, change.away).await?;
            }
            Ok(Err(StoreError::PreconditionFailed { current: None }))
        }
        // Unknown outcome: all or none was written. The node record is read again: if it holds
        // this write's value, the whole transaction was written (its removal record with it:
        // one revision); the value carries this update's generation and update time, so no
        // other write leaves the same bytes. Otherwise the error stands, and the caller's retry
        // reads again (its conditions make a second attempt after a first that committed fail).
        Err(
            e @ (StoreError::Unavailable
            | StoreError::Closed
            | StoreError::Raft(_)
            | StoreError::Io(_)),
        ) => match st.seam.get(&key).await {
            Ok(Some(v)) if v.value == value => {
                log_compute_change(&change);
                Ok(Ok(v.revision))
            }
            _ => Ok(Err(e)),
        },
        Err(e) => Ok(Err(e)),
    }
}

/// Logs a change of `compute` written with its removal record.
fn log_compute_change(change: &ComputeChange) {
    let node = &change.node;
    let by_name = change.by.as_ref().map(tracing::field::display);
    match (change.away, change.number) {
        (true, Some(number)) => tracing::info!(%node, number, by_name,
            "compute taken away: its removal opened in the same write"),
        (false, Some(number)) => tracing::info!(%node, number, by_name,
            "compute given back: its removal cancelled in the same write"),
        _ => {}
    }
}

pub async fn get_node(
    State(st): State<AppState>,
    Path(node): Path<String>,
) -> Result<Json<Node>, ApiError> {
    let n = name("node", &node)?;
    let v = st
        .seam
        .get(&node_key(&n)?)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("platform/nodes/{n}")))?;
    shown(&st, decode(&st, v)?).await.map(Json)
}

/// The node as a `GET` answers it.
async fn shown(st: &AppState, mut node: Node) -> Result<Node, ApiError> {
    let members = super::members::read(st).await?;
    let records = NodeRecords::read(st, &[&node.metadata.name]).await?;
    with_server_status(st, &mut node, &members, &records, &mut None).await?;
    Ok(node)
}

/// Shows what the server keeps of a node apart from its record: its certificate, from its
/// identity (the newest certificate issued to it), its member record of the store and the removals
/// of its member roles that are not over (from `members` and the node's own report), and the last
/// check of its boot, whatever the stored status says. `records` were read for this node, after
/// its record.
async fn with_server_status(
    st: &AppState,
    node: &mut Node,
    members: &torngat_members::Members,
    records: &NodeRecords,
    holders: &mut Option<HoldersByNode>,
) -> Result<(), ApiError> {
    (node.status.member, node.status.member_error) =
        super::members::status(members, &node.metadata.name);
    node.status.role_removals = super::members::removals(
        members,
        &node.metadata.name,
        node.status.membership.as_ref(),
        time::OffsetDateTime::now_utc(),
    );
    // And that of `compute` (#240 RR-6), from its removal record.
    let now = time::OffsetDateTime::now_utc();
    let compute = super::removals::compute_entry(st, node, now, records, holders).await?;
    node.status.role_removals.extend(compute);
    // What this controller's scheduler says of itself while it leads (#157 PR B2): on its own
    // node only, from memory, never stored; before the roles, whose health shows a pause.
    node.status.scheduler = st
        .scheduler
        .get()
        .filter(|_| st.seam.node() == Some(&node.metadata.name));
    // Each role with its placement and its health (#167 PR 6), from all of the above.
    node.status.roles = torngat_api::node::roles_view(node);
    node.status.boot = records
        .get(&boot_record_key(&node.metadata.name)?)
        .and_then(|v| torngat_pki::BootRecord::decode(v).ok())
        .map(|r| r.check());
    with_certificate(records, node)
}

/// The instances assigned to each node, once read ([`super::removals::holders`]).
type HoldersByNode = std::collections::BTreeMap<Name, Vec<torngat_api::node::RemovalHolder>>;

/// The last check of a node's boot (`torngat_pki::BootRecord`). Same layout as the controller's
/// `keys::boot_record`.
pub(crate) fn boot_record_key(n: &Name) -> Result<Key, ApiError> {
    let (keyspace, path) = torngat_pki::boot_record_path(n);
    store_key(keyspace, &path)
}

/// Shows the node's certificate from its identity (the newest certificate issued to it): server
/// state, whatever the stored status says.
fn with_certificate(records: &NodeRecords, node: &mut Node) -> Result<(), ApiError> {
    let ident = records.get(&identity_key(&node.metadata.name)?);
    let held = node.status.held_certificate_expire_time;
    let now = time::OffsetDateTime::now_utc();
    node.status.certificate = ident
        .and_then(|v| serde_json::from_slice::<torngat_pki::NodeIdentity>(v).ok())
        .map(|i| i.certificate_status(now, held));
    Ok(())
}

/// What is still on node `n`, by kind ([`torngat_seam::on_node`], the check `Node.Remove` makes
/// again): a node is removed only once it has nothing.
async fn on_node(st: &AppState, n: &Name) -> Result<Vec<&'static str>, ApiError> {
    Ok(torngat_seam::on_node(&st.seam, n).await?)
}

/// The record of an enrolled node's key (`torngat_pki::NodeIdentity`); deleting it revokes the
/// node. Same layout as the controller's `keys::node_identity`.
pub(crate) fn identity_key(n: &Name) -> Result<Key, ApiError> {
    store_key("platform", &["nodeidentities", n.as_str()])
}

/// Whether node `n` has an identity (it is enrolled): read only, its deletion is `Node.Remove`'s.
async fn enrolled(st: &AppState, n: &Name) -> Result<bool, ApiError> {
    Ok(st.seam.get(&identity_key(n)?).await?.is_some())
}

/// Puts back a node's phase and placement after a refused removal, if it is still as the removal
/// left it (its agent's reports keep the phase, so they are retried over; an update takes no
/// change of a node being removed).
///
/// Known (#167): a removal of a `joining` node puts back `joining`. If the node's first `Register`
/// landed while it was `decommissioned` (which `Register` keeps), the node is left `joining` though
/// it registered, and its heartbeats are refused "register first" until its next `Register` makes
/// it `active`.
async fn undecommission(seam: torngat_seam::Seam, key: Key, before: (NodePhase, Placement)) {
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let cur = match seam.get(&key).await {
            Ok(Some(cur)) => cur,
            // Deleted (a removal whose answer was lost, then written): nothing to put back.
            Ok(None) => return,
            Err(_) => break,
        };
        let Ok(mut node) = serde_json::from_slice::<Node>(&cur.value) else {
            break;
        };
        // The placement half of this guard is always met today: a removal makes the node
        // `ineligible` with its phase, and an update refuses a decommissioned node, so nothing
        // makes it eligible in between. It stays as the flag's guard did, so that only what this
        // removal left is put back if that ever changes.
        if node.status.phase != NodePhase::Decommissioned
            || node.spec.placement != Placement::Ineligible
        {
            return;
        }
        (node.status.phase, node.spec.placement) = before;
        let Ok(v) = serde_json::to_vec(&node) else {
            break;
        };
        match seam
            .put(key.clone(), v, Precondition::Revision(cur.revision))
            .await
        {
            Ok(_) => return,
            Err(StoreError::PreconditionFailed { .. }) => continue,
            Err(_) => break,
        }
    }
    tracing::error!(key = ?key, "a node is left decommissioned after a refused removal");
}

/// Refuses a reference to node `n` unless it exists and is not being removed.
/// The node record of `n`, if it can take a new object (not being removed), with the revision it
/// was read at: what is made on it copies its uid and is written on the condition that the record
/// is still at that revision (#181, Q182 a).
pub(crate) async fn require_node(st: &AppState, n: &Name) -> Result<(Node, u64), ApiError> {
    let v = st
        .seam
        .get(&node_key(n)?)
        .await?
        .ok_or_else(|| ApiError::InvalidArgument(format!("there is no node {n}")))?;
    let revision = v.revision;
    let node: Node = decode(st, v)?;
    if node.status.phase == NodePhase::Decommissioned {
        return Err(ApiError::FailedPrecondition(format!(
            "node {n} is being removed"
        )));
    }
    Ok((node, revision))
}

/// The unique id of every node record, by node name: its key's last segment, not the record's
/// own `metadata.name`, as everywhere a node is looked up by name. A record that does not decode
/// is an error, on purpose: the listing fails rather than show or miss anything from a partial
/// reading.
pub(crate) async fn node_uids(
    st: &AppState,
) -> Result<std::collections::BTreeMap<Name, Uuid>, ApiError> {
    let found = std::sync::Mutex::new(std::collections::BTreeMap::new());
    let prefix =
        Prefix::new("platform", ["nodes"]).map_err(|e| ApiError::Internal(e.to_string()))?;
    crate::crud::any_keyed(st, &prefix, |k, n: &Node| {
        let name = k
            .as_str()
            .rsplit('/')
            .next()
            .and_then(|s| Name::new(s).ok());
        if let (Some(name), Ok(mut f)) = (name, found.lock()) {
            f.insert(name, n.metadata.uid);
        }
        false
    })
    .await?;
    Ok(found.into_inner().unwrap_or_else(PoisonError::into_inner))
}

fn still_has(n: &Name, left: &[&str]) -> ApiError {
    ApiError::FailedPrecondition(format!(
        "{n} still has {}: move or delete them first",
        left.join(", ")
    ))
}

/// The key of node `n`'s removal record of `compute`.
fn removal_record_key(n: &Name) -> Result<Key, ApiError> {
    torngat_members::removal::removal_key(n, Role::Compute).map_err(super::members::member_err)
}

/// The last step of a node's removal: `Node.Remove`, the controller program's operation (owner's
/// decisions Q323 a, Q332 a), which checks again that the node is decommissioned and that nothing
/// is on it, then deletes its identity (it is revoked), its boot record, its record and its removal
/// record of `compute` in one write. `decommissioned`: the phase and placement from before its
/// decommission here (`None`: not decommissioned here). If it fails in any way (a removal of
/// `compute` opened since the last check, a node that kept changing, an error), the node is put
/// back as it was. After an answer of unknown outcome the deletion may have been written: a node
/// record that is gone is left so.
async fn finish_removal(
    st: &AppState,
    n: &Name,
    key: Key,
    decommissioned: Option<(NodePhase, Placement)>,
) -> Result<(), ApiError> {
    let r = st.seam.remove_node(n).await.map_err(|e| match e {
        OpError::Holds(left) => still_has(n, &left),
        e => e.into(),
    });
    if r.is_err()
        && let Some(before) = decommissioned
    {
        undecommission(st.seam.clone(), key, before).await;
    }
    r
}

/// The end of [`delete_node`], once nothing was found on the node: decommissioned, checked again
/// (put back if something came), then revoked and removed in one write ([`finish_removal`]).
async fn remove_node(
    st: AppState,
    by: Authorized,
    n: Name,
    key: Key,
    cur: Option<Versioned>,
    enrolled: bool,
) -> Result<(), ApiError> {
    let mut decommissioned = None;
    let first = if let Some(c) = &cur {
        let mut node: Node = decode(&st, c.clone())?;
        decommissioned = Some((node.status.phase, node.spec.placement));
        node.status.phase = NodePhase::Decommissioned;
        node.spec.placement = Placement::Ineligible;
        node.metadata.etag = None;
        by.put(
            key.clone(),
            serde_json::to_vec(&node).map_err(|e| ApiError::Internal(e.to_string()))?,
            Precondition::Revision(c.revision),
        )
        .await
    } else {
        // Only its identity is left. The delete of the absent record changes nothing: it is the
        // commit that takes the proof, before the tokens and the identity go without one.
        by.delete(key.clone(), Precondition::Absent).await
    };
    first.map_err(|e| match e {
        StoreError::PreconditionFailed { .. } => {
            ApiError::Aborted("the node changed; re-read it and retry".into())
        }
        e => e.into(),
    })?;
    let by = by.finishing();
    // Nothing is placed on a decommissioned node: what is on it is looked at again.
    if let Some(was) = decommissioned {
        match on_node(&st, &n).await {
            Ok(l) if l.is_empty() => {}
            other => {
                // Put back as it was.
                undecommission(st.seam.clone(), key.clone(), was).await;
                return Err(match other {
                    Ok(l) => still_has(&n, &l),
                    Err(e) => e,
                });
            }
        }
    }
    // The join tokens bound to its name go first (#181, owner's decision Q185 a): none is made
    // while its record or identity is there, so none comes after. A removal that fails from here
    // on leaves them deleted.
    match super::join_tokens::delete_bound_to(&st, &by, &n).await {
        Ok(0) => {}
        Ok(count) => tracing::info!(node = %n, count, "join tokens bound to the node deleted"),
        Err(e) => {
            if let Some(was) = decommissioned {
                undecommission(st.seam.clone(), key, was).await;
            }
            return Err(e);
        }
    }
    // A node that joins again under this name starts without a check of its boot, and its
    // removals of `compute` from 1.
    finish_removal(&st, &n, key, decommissioned).await?;
    if enrolled {
        tracing::info!(node = %n, "node identity revoked");
    }
    tracing::info!(node = %n, "node removed");
    Ok(())
}

/// Removes node `n`: once nothing is on it, it is decommissioned (nothing more is placed there),
/// checked again, revoked (it can no longer connect, and its name can join again), and its record
/// goes.
pub async fn delete_node(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path(node): Path<String>,
    q: Result<Query<DeleteQuery>, QueryRejection>,
) -> Result<Json<Empty>, ApiError> {
    let n = name("node", &node)?;
    let q = query(q)?;
    if st.seam.node() == Some(&n) {
        return Err(ApiError::FailedPrecondition(format!(
            "{n} runs the controller: it cannot be removed"
        )));
    }
    let key = node_key(&n)?;
    let cur = st.seam.get(&key).await?;
    let enrolled = enrolled(&st, &n).await?;
    let missing = || ApiError::NotFound(format!("platform/nodes/{n}"));
    if cur.is_none() && !enrolled {
        return Err(missing());
    }
    match &cur {
        Some(c) => check_etag(st.cluster, q.etag.clone().map(Etag).as_ref(), c)?,
        // Only its identity is left: there is nothing an etag could name.
        None if q.etag.is_some() => return Err(missing()),
        None => {}
    }
    let left = on_node(&st, &n).await?;
    if !left.is_empty() {
        return Err(still_has(&n, &left));
    }
    // From here on in a task of its own: the caller going away does not leave it half done.
    in_own_task(remove_node(st, by, n, key, cur, enrolled)).await?;
    Ok(Json(Empty {}))
}

pub async fn list_nodes(
    State(st): State<AppState>,
    q: Result<Query<ListQuery>, QueryRejection>,
) -> Result<Json<ListResponse<Node>>, ApiError> {
    let q = query(q)?;
    let prefix =
        Prefix::new("platform", ["nodes"]).map_err(|e| ApiError::Internal(e.to_string()))?;
    let Json(mut page) = list::<NodeSpec, NodeStatus>(&st, q, &prefix, node_key).await?;
    let members = super::members::read(&st).await?;
    // The page's records are read together (#160), after the nodes' own.
    let names: Vec<&Name> = page.items.iter().map(|n| &n.metadata.name).collect();
    let records = NodeRecords::read(&st, &names).await?;
    // The instances by node are read once for the page, by the first node with a removal.
    let mut holders = None;
    for node in &mut page.items {
        with_server_status(&st, node, &members, &records, &mut holders).await?;
    }
    Ok(Json(page))
}

#[cfg(all(test, feature = "test-util"))]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use serde_json::json;
    use torngat_members::removal::{self, Removal};
    use torngat_store::Precondition;

    /// A test's store and its directory.
    struct Held {
        _dir: tempfile::TempDir,
        store: torngat_store::Store,
    }

    /// Node `n1` with `roles`, in a store of its own; its key, value and revision.
    async fn node(roles: serde_json::Value) -> (Held, AppState, Key, Vec<u8>, u64) {
        let dir = tempfile::TempDir::new().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state_of(crate::routes::Side::Platform, &store, dir.path());
        let key = Key::new("platform", ["nodes", "n1"]).unwrap();
        let v = json!({"metadata": {"name": "n1", "scope": {"kind": "platform"}},
            "spec": {"roles": roles}, "status": {}});
        let value = serde_json::to_vec(&v).unwrap();
        let rev = store
            .put(key.clone(), value.clone(), Precondition::Absent)
            .await
            .unwrap();
        (Held { _dir: dir, store }, st, key, value, rev)
    }

    fn n1() -> Name {
        Name::new("n1").unwrap()
    }

    /// `value` (a node record) with `roles`.
    fn with_roles(value: &[u8], roles: serde_json::Value) -> Vec<u8> {
        let mut v = serde_json::from_slice::<serde_json::Value>(value).unwrap();
        v["spec"]["roles"] = roles;
        serde_json::to_vec(&v).unwrap()
    }

    /// A node update refuses nobody for not being an administrator key: its author is only logged.
    /// Whether the caller may make it is their permission's to say; to make the node a controller
    /// is asked apart, and is an administrator key's alone.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_service_account_can_change_a_node_s_roles() {
        let (held, st, key, _, _) = node(json!(["compute"])).await;
        let app = crate::testing::service_account(1);
        let update = async |roles: serde_json::Value| {
            let authorized = Extension(Authorized::of(&st, app.clone()));
            let (path, by) = (Path("n1".into()), Extension(app.clone()));
            let body = serde_json::from_value(json!({"spec": {"roles": roles}})).unwrap();
            update_node(State(st.clone()), path, by, authorized, Ok(Json(body))).await
        };
        let made = update(json!(["compute", "controller"])).await;
        assert!(
            matches!(made, Err(ApiError::PermissionDenied { permission, .. })
                if permission == Permission::PlatformNodesMakeController),
            "{made:?}"
        );
        let Json(answer) = update(json!([])).await.unwrap();
        assert!(answer.spec.roles.is_empty(), "{:?}", answer.spec);
        let stored = st.seam.get(&key).await.unwrap().unwrap();
        let stored: Node = decode(&st, stored).unwrap();
        assert!(stored.spec.roles.is_empty(), "{:?}", stored.spec);
        held.store.shutdown().await.unwrap();
    }

    /// A force that lands between the give-back's read of the removal record and its write
    /// refuses the give-back ("withdraw the force first"): the transaction's condition on the
    /// record fails, and the check made again from the record as it is now is the answer.
    /// Nothing is written: the node keeps its roles, the record its force.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_force_that_lands_first_refuses_the_give_back() {
        let (held, st, key, value, rev) = node(json!([])).await;
        let now = OffsetDateTime::now_utc();
        removal::change(&st.seam, &n1(), Role::Compute, |_| {
            Some(Removal::open(1, now))
        })
        .await
        .unwrap();
        let change = compute_change(&st, &n1(), false).await.unwrap();
        assert!(change.value.is_some(), "it would cancel the removal");
        // The force lands first.
        removal::change(&st.seam, &n1(), Role::Compute, |l| {
            l?.with_force(now, None, time::Duration::hours(1))
        })
        .await
        .unwrap();
        let given = with_roles(&value, json!(["compute"]));
        match role_write(&st, &st.seam, key.clone(), given, rev, change).await {
            Err(ApiError::FailedPrecondition(m)) => {
                assert!(m.contains("withdraw the force first"), "{m}")
            }
            other => panic!("{:?}", other.map(|r| r.map_err(|e| e.to_string()))),
        }
        let stored = st.seam.get(&key).await.unwrap().unwrap();
        assert_eq!((stored.revision, stored.value), (rev, value));
        let k = removal::removal_key(&n1(), Role::Compute).unwrap();
        let r = removal::decode_removal(&st.seam.get(&k).await.unwrap().unwrap().value).unwrap();
        assert!(r.force_waits() && !r.is_over(), "{r:?}");
        held.store.shutdown().await.unwrap();
    }

    /// The transaction of a change of `compute`, sent again after a first that committed it (a
    /// retry after an answer that was lost), fails its conditions and writes nothing: one removal
    /// opened, not two.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_role_transaction_sent_twice_writes_once() {
        let (held, st, key, value, rev) = node(json!(["compute"])).await;
        let change = compute_change(&st, &n1(), true).await.unwrap();
        let taken = with_roles(&value, json!([]));
        let first = st
            .seam
            .transact(role_transaction(key.clone(), taken.clone(), rev, &change))
            .await
            .unwrap();
        let k = removal::removal_key(&n1(), Role::Compute).unwrap();
        let after = st.seam.get(&k).await.unwrap().unwrap();
        assert_eq!(after.revision, first);
        let again = st
            .seam
            .transact(role_transaction(key.clone(), taken.clone(), rev, &change))
            .await;
        assert!(
            matches!(again, Err(StoreError::ConditionFailed { ref failed }) if failed.len() == 2),
            "{again:?}"
        );
        assert_eq!(st.seam.get(&k).await.unwrap().unwrap(), after);
        let stored = st.seam.get(&key).await.unwrap().unwrap();
        assert_eq!((stored.revision, stored.value), (first, taken));
        assert_eq!(removal::decode_removal(&after.value).unwrap().number, 1);
        held.store.shutdown().await.unwrap();
    }

    /// A removal of `compute` opened after the deletion's last check of the node (between its
    /// second look at what is on it and its write) fails the deletion; the node is then put back
    /// as it was before its decommission, not left decommissioned with its removal open.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_deletion_that_fails_after_the_decommission_puts_the_node_back() {
        let (held, st, key, value, _) = node(json!([])).await;
        let mut was: Node = serde_json::from_slice(&value).unwrap();
        let before = (was.status.phase, was.spec.placement);
        was.status.phase = NodePhase::Decommissioned;
        was.spec.placement = Placement::Ineligible;
        st.seam
            .put(
                key.clone(),
                serde_json::to_vec(&was).unwrap(),
                Precondition::None,
            )
            .await
            .unwrap();
        let now = OffsetDateTime::now_utc();
        removal::change(&st.seam, &n1(), Role::Compute, |_| {
            Some(Removal::open(1, now))
        })
        .await
        .unwrap();
        let r = finish_removal(&st, &n1(), key.clone(), Some(before)).await;
        assert!(
            matches!(&r, Err(ApiError::FailedPrecondition(m)) if m.contains("compute")),
            "{r:?}"
        );
        let now: Node =
            serde_json::from_slice(&st.seam.get(&key).await.unwrap().unwrap().value).unwrap();
        assert_eq!((now.status.phase, now.spec.placement), before);
        let k = removal::removal_key(&n1(), Role::Compute).unwrap();
        assert!(st.seam.get(&k).await.unwrap().is_some());
        held.store.shutdown().await.unwrap();
    }

    /// Removal numbers that cannot grow refuse taking `compute` away with that reason (not "cannot
    /// be read").
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn exhausted_removal_numbers_refuse_taking_compute_away_and_say_why() {
        let (held, st, _, _, _) = node(json!(["compute"])).await;
        let now = OffsetDateTime::now_utc();
        let last = Removal {
            ended: Some((now, removal::End::Done)),
            ..Removal::open(u64::MAX, now)
        };
        st.seam
            .put(
                removal::removal_key(&n1(), Role::Compute).unwrap(),
                removal::encode_removal(&last).unwrap(),
                Precondition::Absent,
            )
            .await
            .unwrap();
        let r = compute_change(&st, &n1(), true).await;
        assert!(
            matches!(&r, Err(ApiError::FailedPrecondition(m)) if m.contains("exhausted")),
            "{:?}",
            r.err()
        );
        held.store.shutdown().await.unwrap();
    }

    /// A node changed out of its decommission since (another write put it back in service): the
    /// last step of its removal is aborted, nothing is deleted, and the node is left as that
    /// write made it (the put back finds it no longer decommissioned and changes nothing).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_node_changed_since_its_decommission_is_not_deleted_nor_put_back() {
        let (held, st, key, value, _) = node(json!([])).await;
        let mut was: Node = serde_json::from_slice(&value).unwrap();
        let before = (was.status.phase, was.spec.placement);
        was.status.phase = NodePhase::Decommissioned;
        was.spec.placement = Placement::Ineligible;
        let rev = st
            .seam
            .put(
                key.clone(),
                serde_json::to_vec(&was).unwrap(),
                Precondition::None,
            )
            .await
            .unwrap();
        let mut other = was.clone();
        other.status.phase = NodePhase::Active;
        let changed = serde_json::to_vec(&other).unwrap();
        st.seam
            .put(key.clone(), changed.clone(), Precondition::Revision(rev))
            .await
            .unwrap();
        let r = finish_removal(&st, &n1(), key.clone(), Some(before)).await;
        assert!(
            matches!(&r, Err(ApiError::Aborted(m)) if m.contains("the node changed")),
            "{r:?}"
        );
        assert_eq!(st.seam.get(&key).await.unwrap().unwrap().value, changed);
        held.store.shutdown().await.unwrap();
    }

    /// #181 (docs/SECURITY-NOTES.md, node identity / join): a node's removal deletes the join
    /// tokens bound to its name after its second check of what is on it and before the write that
    /// removes its record and identity; a failure to delete them puts the node back and stops.
    #[test]
    fn a_removal_deletes_its_tokens_before_its_record_and_identity_go() {
        let src = include_str!("nodes.rs");
        let at = src.find("async fn remove_node(").expect("remove_node");
        let body = &src[at..];
        let body = &body[..body.find("\n}\n").expect("its end")];
        let mut at = 0;
        for step in [
            "match on_node(&st, &n).await {",
            "match super::join_tokens::delete_bound_to(&st, &by, &n).await {",
            "undecommission(st.seam.clone(), key, was).await;",
            "return Err(e);",
            "finish_removal(&st, &n, key, decommissioned).await?;",
        ] {
            at += body[at..]
                .find(step)
                .unwrap_or_else(|| panic!("remove_node lacks {step:?} in its place"));
        }
    }
}
