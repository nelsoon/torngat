//! The keys a leader needs, given to a controller member that does not vote yet
//! (`GetControllerSecrets`): the cluster CA's key and the platform key. And the step that makes its
//! record `ready` once it reports that it holds them ([`ready_once`]).
//!
//! The keys leave this controller only here, and only when all of this holds, checked in this
//! order ([`give`]); each refusal has its own message to the node ([`Refusal`]) and a log line
//! here, without anything secret:
//! 1. the caller authenticated (`identity::authenticate`, in the service's handler: its certificate
//!    is valid and carries the key recorded in its identity);
//! 2. it made no attempt in the last minute (counted before anything else, refused or not);
//! 3. this controller is the confirmed leader (`Store::confirm_leader`);
//! 4. the caller's member record is a controller's, `learner` (so not removed), and caught up: the
//!    leader's own Raft metrics (`Store::group`) say it matched the leader's log to within
//!    [`CAUGHT_UP`] entries (never the node's word);
//! 5. its node key is held in its TPM;
//! 6. the cluster's boot setting names certificates in its `boot` and `db` lists, whatever
//!    `required` says;
//! 7. the keys were never given to this record (its `keys_sent` mark);
//! 8. its boot is proved now, for this call (`boot::prove_boot_on`): only a passed result from
//!    that call counts; failed, cannot prove, no answer and a timeout are refusals, and the stored
//!    record of an earlier check is never read for this;
//! 9. after the proof: its identity is read again and holds the same key, the same attestation key
//!    and the same storage; the node's `Requests` stream is still the one that carried the proof;
//!    and this controller is confirmed as the leader again.
//!
//! Then the record is marked (`keys_sent`, compare-and-swap, through Raft: a replica that no longer
//! leads cannot write it), and only then the keys are sent, on the call's own connection. The mark
//! is written after the proof and the checks after it, so that a failed proof or a refused check
//! does not use the record up; a crash between the mark and the send leaves a record that cannot
//! take them again (the role is taken away and given again: a new record).

use std::time::Instant;

use time::OffsetDateTime;
use tonic::Status;
use torngat_api::Name;
use torngat_api::node::{BootResult, ControllerKeys, MemberKind, MemberState};
use torngat_members::MemberError;
use torngat_pki::{KeyStorage, NodeIdentity};
use torngat_proto::v1::ControllerSecrets;
use torngat_store::{NodeId, StoreError};

use crate::service::{RenewalLimit, internal, store_err};
use crate::{Controller, boot, keys};

/// A controller member is caught up when the leader's last log index is at most this many entries
/// past the index it matched: the bound a standby is `ready` at.
pub const CAUGHT_UP: u64 = crate::membership::READY_LAG;

/// Why the keys were not given. Its text is the node's message: plain, and never a secret.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("the keys were asked for less than a minute ago: ask again in a minute")]
    TooSoon,
    #[error("this controller is not the confirmed leader now: ask again")]
    NotLeader,
    #[error("this node has no member record of the store: only a controller member gets the keys")]
    NotMember,
    #[error(
        "this node's member record is a standby controller's: only a controller member gets the \
         keys (give the node the role controller)"
    )]
    NotController,
    #[error(
        "this node's member record is {0}: the keys go only to a controller member that is a \
         learner"
    )]
    NotLearner(&'static str),
    #[error(
        "this node is not caught up with the leader's log (at most {CAUGHT_UP} entries behind): \
         ask again once it is"
    )]
    Behind,
    #[error(
        "this node holds its key in a file: a controller member's node key must be held in its \
         TPM"
    )]
    FileKey,
    #[error(
        "the cluster's boot setting accepts no certificate in its boot or db list: no boot proof \
         can pass"
    )]
    NoBootLists,
    #[error(
        "the keys were given to this member record already: they are given once per record (take \
         the role controller away from the node and give it again, which makes a new record)"
    )]
    AlreadyGiven,
    #[error("this node's boot proof did not pass: {0}")]
    Proof(String),
    #[error("this node's identity changed while its boot was proved: ask again")]
    IdentityChanged,
    #[error("this node's control connection changed while its boot was proved: ask again")]
    ConnectionChanged,
    #[error("this node's member record changed while its boot was proved: ask again")]
    RecordChanged,
}

impl Refusal {
    /// The status the node is answered with.
    pub fn status(&self) -> Status {
        let m = self.to_string();
        match self {
            Refusal::TooSoon => Status::resource_exhausted(m),
            Refusal::NotLeader => Status::unavailable(m),
            Refusal::NotMember
            | Refusal::NotController
            | Refusal::FileKey
            | Refusal::AlreadyGiven
            | Refusal::Proof(_) => Status::permission_denied(m),
            Refusal::NotLearner(_)
            | Refusal::Behind
            | Refusal::NoBootLists
            | Refusal::IdentityChanged
            | Refusal::ConnectionChanged
            | Refusal::RecordChanged => Status::failed_precondition(m),
        }
    }
}

/// Why [`give`] gave nothing: a refusal of the node, or a controller-side failure (the store, an
/// unreadable record), as the status to answer.
#[derive(Debug)]
pub enum NotGiven {
    Refused(Refusal),
    Failed(Status),
}

impl From<Refusal> for NotGiven {
    fn from(r: Refusal) -> Self {
        NotGiven::Refused(r)
    }
}

impl From<NotGiven> for Status {
    fn from(n: NotGiven) -> Self {
        match n {
            NotGiven::Refused(r) => r.status(),
            NotGiven::Failed(s) => s,
        }
    }
}

/// A store error: a replica that does not lead is a refusal ("ask again"), anything else the
/// control service's answer for it.
fn store_failure(e: StoreError) -> NotGiven {
    match e {
        StoreError::NotLeader { .. } => Refusal::NotLeader.into(),
        e => NotGiven::Failed(store_err(e)),
    }
}

fn member_failure(e: MemberError) -> NotGiven {
    match e {
        MemberError::Store(e) => store_failure(e),
        e => NotGiven::Failed(internal(e)),
    }
}

async fn confirm(ctl: &Controller) -> Result<(), NotGiven> {
    ctl.store.confirm_leader().await.map_err(store_failure)
}

/// The node's identity, decoded.
async fn identity(ctl: &Controller, node: &Name) -> Result<NodeIdentity, NotGiven> {
    let key = keys::node_identity(node).map_err(|e| NotGiven::Failed(internal(e)))?;
    let v = ctl
        .store
        .get(&key)
        .await
        .map_err(store_failure)?
        .ok_or(NotGiven::Refused(Refusal::NotMember))?;
    serde_json::from_slice(&v.value).map_err(|e| NotGiven::Failed(internal(e)))
}

/// What a member state is called on the wire.
fn state_name(s: MemberState) -> &'static str {
    match s {
        MemberState::Adding => "adding",
        MemberState::Learner => "learner",
        MemberState::Ready => "ready",
        MemberState::Voter => "voter",
        MemberState::Removing => "removing",
        MemberState::Removed => "removed",
    }
}

/// The member that checks 3 to 9 cleared: what [`send`] marks and sends to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cleared {
    pub id: NodeId,
}

/// Checks 3 to 9 of the module's documentation for `node`, the boot proof included.
pub async fn clear(ctl: &Controller, node: &Name) -> Result<Cleared, NotGiven> {
    // 3. The confirmed leader.
    confirm(ctl).await?;
    // 4. Its record: a controller's, learner, caught up.
    let members = torngat_members::read(&ctl.store)
        .await
        .map_err(member_failure)?;
    let (id, record) = match members.current(node).map_err(member_failure)? {
        Some((id, _, r)) => (id, r.clone()),
        None => return Err(Refusal::NotMember.into()),
    };
    if record.kind != MemberKind::Controller {
        return Err(Refusal::NotController.into());
    }
    if record.state != MemberState::Learner {
        return Err(Refusal::NotLearner(state_name(record.state)).into());
    }
    let group = ctl.store.group();
    if group.leader != Some(ctl.store.id()) {
        return Err(Refusal::NotLeader.into());
    }
    let matched = group.followers.get(&id).and_then(|(m, _)| *m);
    if matched.is_none_or(|m| group.last_log.saturating_sub(m) > CAUGHT_UP) {
        return Err(Refusal::Behind.into());
    }
    // 5. A TPM-held node key.
    let before = identity(ctl, node).await?;
    if before.key_storage != KeyStorage::Tpm {
        return Err(Refusal::FileKey.into());
    }
    // 6. Boot and db lists that name certificates.
    let policy = boot::policy(&ctl.store)
        .await
        .map_err(|e| NotGiven::Failed(e.into()))?;
    if policy.boot.is_empty() || policy.db.is_empty() {
        return Err(Refusal::NoBootLists.into());
    }
    // 7. Never given to this record.
    if record.keys_sent.is_some() {
        return Err(Refusal::AlreadyGiven.into());
    }
    // 8. Its boot, proved now: only a passed result of this call counts.
    let (check, stream) = boot::prove_boot_on(ctl, node).await.map_err(|e| match e {
        boot::ProveError::Store(e) => store_failure(e),
        e => NotGiven::Failed(internal(e)),
    })?;
    let stream = match (check.result, stream) {
        (BootResult::Passed, Some(s)) => s,
        (result, _) => {
            let why = check
                .reason
                .map_or_else(|| format!("{result:?}"), |r| r.describe().to_owned());
            return Err(Refusal::Proof(why).into());
        }
    };
    // 9. After the proof: the same identity, the same connection, still the leader.
    let after = identity(ctl, node).await?;
    let same = after.key_storage == before.key_storage
        && torngat_pki::digest_eq(&after.spki_sha256, &before.spki_sha256)
        && match (&after.ak_sha256, &before.ak_sha256) {
            (Some(a), Some(b)) => torngat_pki::digest_eq(a, b),
            _ => false,
        };
    if !same {
        return Err(Refusal::IdentityChanged.into());
    }
    if ctl.links.stream_of(node) != Some(stream) {
        return Err(Refusal::ConnectionChanged.into());
    }
    confirm(ctl).await?;
    Ok(Cleared { id })
}

/// Marks `cleared`'s record (`keys_sent`, compare-and-swap) and then builds the answer that carries
/// the keys. A record that changed since it was cleared, or was given them meanwhile, is refused
/// here and nothing is sent.
pub async fn send(ctl: &Controller, cleared: Cleared) -> Result<ControllerSecrets, NotGiven> {
    let ca = ctl.ca.as_ref().ok_or_else(|| {
        NotGiven::Failed(Status::unimplemented(
            "this controller does not hold the cluster CA",
        ))
    })?;
    match torngat_members::mark_keys_sent(&ctl.store, cleared.id, OffsetDateTime::now_utc()).await {
        Ok(_) => {}
        Err(MemberError::KeysSent(_)) => return Err(Refusal::AlreadyGiven.into()),
        Err(
            MemberError::State { .. }
            | MemberError::Removed(_)
            | MemberError::NoRecord(_)
            | MemberError::Store(StoreError::PreconditionFailed { .. }),
        ) => return Err(Refusal::RecordChanged.into()),
        Err(e) => return Err(member_failure(e)),
    }
    let ca_key = ca.key_pem();
    let platform_key = ctl.platform_key.encode();
    Ok(ControllerSecrets {
        ca_key_pem: ca_key.as_bytes().to_vec(),
        platform_key: platform_key.as_bytes().to_vec(),
    })
}

/// `GetControllerSecrets` for `node`, which has authenticated (check 1): its attempt counted in
/// `attempts` (check 2), then [`clear`] and [`send`]. A refusal is logged here with its reason.
pub(crate) async fn give(
    ctl: &Controller,
    attempts: &RenewalLimit,
    node: &Name,
) -> Result<ControllerSecrets, Status> {
    let given = async {
        if !attempts.allow(node, Instant::now()) {
            return Err(Refusal::TooSoon.into());
        }
        let cleared = clear(ctl, node).await?;
        let secrets = send(ctl, cleared).await?;
        Ok::<_, NotGiven>((cleared, secrets))
    };
    match given.await {
        Ok((cleared, secrets)) => {
            tracing::warn!(%node, member = cleared.id,
                "the cluster CA's key and the platform key were given to a controller member");
            Ok(secrets)
        }
        Err(NotGiven::Refused(r)) => {
            tracing::warn!(%node, reason = %r, "controller keys refused");
            Err(r.status())
        }
        Err(NotGiven::Failed(s)) => {
            tracing::warn!(%node, error = %s.message(), "controller keys not given");
            Err(s)
        }
    }
}

/// The ids of the keys this controller holds, as a controller member reports them
/// (`status.controller_keys`): `None` for a controller without the CA.
pub fn own_ids(ctl: &Controller) -> Option<ControllerKeys> {
    let ca = ctl.ca.as_ref()?;
    Some(ControllerKeys {
        ca_sha256: torngat_pki::hex_sha256(ca.cert_der()),
        platform_key_id: ctl.platform_key.id().to_owned(),
    })
}

#[derive(Debug, thiserror::Error)]
pub enum ReadyError {
    #[error(transparent)]
    Member(#[from] MemberError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Key(#[from] torngat_store::KeyError),
}

/// On the leader: each controller record that is a `learner` and was given the keys, whose node
/// reports the ids of this controller's own keys (`status.controller_keys`, the node's word: it
/// can only keep its own record from being `ready`), is marked `ready` (compare-and-swap from
/// `learner`, after a confirmation of the leadership). The ids marked.
pub async fn ready_once(ctl: &Controller, now: OffsetDateTime) -> Result<Vec<NodeId>, ReadyError> {
    let Some(own) = own_ids(ctl) else {
        return Ok(Vec::new());
    };
    ctl.store.confirm_leader().await?;
    let members = torngat_members::read(&ctl.store).await?;
    let mut marked = Vec::new();
    for (id, r) in members.records() {
        if r.kind != MemberKind::Controller
            || r.state != MemberState::Learner
            || r.keys_sent.is_none()
        {
            continue;
        }
        let Some(v) = ctl.store.get(&keys::node(&r.node)?).await? else {
            continue;
        };
        let Ok(node) = serde_json::from_slice::<torngat_api::node::Node>(&v.value) else {
            continue;
        };
        if node.status.controller_keys.as_ref() != Some(&own) {
            continue;
        }
        ctl.store.confirm_leader().await?;
        match torngat_members::set_state(
            &ctl.store,
            id,
            &[MemberState::Learner],
            MemberState::Ready,
            now,
        )
        .await
        {
            Ok(_) => {
                tracing::info!(node = %r.node, member = id,
                    "controller member holds the keys: ready (it does not vote in this version)");
                marked.push(id);
            }
            Err(MemberError::State { .. } | MemberError::Removed(_)) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(marked)
}

#[cfg(test)]
mod tests;
