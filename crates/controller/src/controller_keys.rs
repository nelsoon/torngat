//! The keys a leader needs, given to a controller member that does not vote yet, on that member's
//! own peer connection (`Cluster.TakeControllerKeys`, `torngat_peer::keys`; #144, S1-4): the cluster
//! CA's key and the platform key. The node's agent and its control connection are not on the path.
//! And the step that makes its record `ready` once its node reports that it holds them
//! ([`ready_once`]).
//!
//! The keys leave this controller only here, and only when all of this holds, checked in this
//! order ([`give`]); each refusal has its own message to the member ([`Refusal`]) and a log line
//! here, without anything secret:
//! 1. the peer gate authenticated a current controller member presenting its pinned key
//!    (`torngat_peer::auth`: its peer certificate valid, for the key pinned for its member id, its
//!    record not removed and a controller's, a learner in this replica's membership): the caller
//!    is that member id and that key, never a name or a key from the request;
//! 2. this controller holds the cluster CA (else refused, the attempt not counted), and that member
//!    made no attempt in the last minute (counted before anything else, refused or not);
//! 3. this controller is the confirmed leader (`Store::confirm_leader`);
//! 4. the caller's member record is the current record of its node, a controller's, `learner` (so
//!    not removed), and caught up: the leader's own Raft metrics (`Store::group`) say it matched the
//!    leader's log to within [`CAUGHT_UP`] entries (never the node's word); its node is `active`
//!    and holds the role `controller`;
//! 5. its node's key is held in its TPM, and is the key its member record holds; and the key the
//!    caller presented is the one pinned for its record (read again here, on the leader);
//! 6. the cluster's boot setting names certificates in its `boot` and `db` lists, whatever
//!    `required` says;
//! 7. the keys were never given to this record (its `keys_sent` mark);
//! 8. its node's boot is proved now, for this call (`boot::prove_boot_on`, over the node's
//!    `Requests` stream): only a passed result from that call counts; failed, cannot prove, no
//!    answer and a timeout are refusals, and the stored record of an earlier check is never read
//!    for this;
//! 9. after the proof: its node's identity is read again and holds the same key, the same
//!    attestation key and the same storage; its member record is read again and is the same id,
//!    still its node's current record, a controller's `learner` never given the keys, for that
//!    key, with the caller's key pinned; its node is still `active` with the role `controller`; the
//!    boot setting's lists are still set; the node's `Requests` stream is still the one that
//!    carried the proof; and this controller is confirmed as the leader again.
//!
//! Then the record is marked (`keys_sent`, compare-and-swap, through Raft: a replica that no longer
//! leads cannot write it), and only then the keys are sent, on the call's own connection (the
//! member's peer connection). The mark is written after the proof and the checks after it, so that
//! a failed proof or a refused check does not use the record up; a crash between the mark and the
//! send leaves a record that cannot take them again (the role is taken away and given again: a new
//! record).

use std::sync::{Arc, PoisonError, RwLock};
use std::time::Instant;

use time::OffsetDateTime;
use tonic::Status;
use torngat_api::Name;
use torngat_api::node::{BootResult, ControllerKeys, MemberKind, MemberState, NodePhase, Role};
use torngat_members::{MemberError, Record};
use torngat_peer::auth::Caller;
use torngat_pki::{KeyStorage, NodeIdentity};
use torngat_proto::peer::v1::ControllerKeysReply;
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
    #[error(
        "this member is not its node's current member record of the store: only a controller \
         member gets the keys"
    )]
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
        "the cluster's boot setting accepts no certificate in its boot or db list: no boot attestation \
         can pass"
    )]
    NoBootLists,
    #[error(
        "the keys were given to this member record already: they are given once per record (take \
         the role controller away from the node and give it again, which makes a new record)"
    )]
    AlreadyGiven,
    #[error("this node's boot attestation did not pass: {0}")]
    Proof(String),
    #[error("this node's identity changed while its boot was proved: ask again")]
    IdentityChanged,
    #[error("this node's control connection changed while its boot was proved: ask again")]
    ConnectionChanged,
    #[error("this node's member record changed while its boot was proved: ask again")]
    RecordChanged,
    #[error(
        "this node's member record is for another key than the one its identity holds: take the \
         role controller away from the node and give it again"
    )]
    OtherKey,
    #[error("the key this member called with is not the one pinned for its member record")]
    OtherPeerKey,
    #[error("this node is not active, or does not hold the role controller")]
    NotEligible,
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
            | Refusal::OtherKey
            | Refusal::OtherPeerKey
            | Refusal::NotEligible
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

/// The caller's member record, which must be its node's current one, and whether the key the
/// caller presented is the one pinned for it (constant-time comparison of the hashes).
async fn caller_record(ctl: &Controller, caller: &Caller) -> Result<(Record, bool), NotGiven> {
    let members = torngat_members::read(&ctl.store)
        .await
        .map_err(member_failure)?;
    let record = members
        .records()
        .find(|(id, _)| *id == caller.id)
        .map(|(_, r)| r.clone())
        .ok_or(Refusal::NotMember)?;
    match members.current(&record.node).map_err(member_failure)? {
        Some((id, _, _)) if id == caller.id => {}
        _ => return Err(Refusal::NotMember.into()),
    }
    let pinned = members
        .pin(caller.id)
        .is_some_and(|p| torngat_pki::digest_eq(p, &caller.spki_sha256));
    Ok((record, pinned))
}

/// Its node is active and holds the role `controller`.
async fn eligible(ctl: &Controller, node: &Name) -> Result<(), NotGiven> {
    let key = keys::node(node).map_err(|e| NotGiven::Failed(internal(e)))?;
    let n: Option<torngat_api::node::Node> = match ctl.store.get(&key).await {
        Ok(Some(v)) => {
            Some(serde_json::from_slice(&v.value).map_err(|e| NotGiven::Failed(internal(e)))?)
        }
        Ok(None) => None,
        Err(e) => return Err(store_failure(e)),
    };
    let ok = n.is_some_and(|n| {
        n.status.phase == NodePhase::Active && n.spec.roles.contains(&Role::Controller)
    });
    if ok {
        Ok(())
    } else {
        Err(Refusal::NotEligible.into())
    }
}

/// The cluster's boot setting names certificates in its `boot` and `db` lists.
async fn boot_lists(ctl: &Controller) -> Result<(), NotGiven> {
    let policy = boot::policy(&ctl.store)
        .await
        .map_err(|e| NotGiven::Failed(e.into()))?;
    if policy.boot.is_empty() || policy.db.is_empty() {
        return Err(Refusal::NoBootLists.into());
    }
    Ok(())
}

/// The member that checks 3 to 9 cleared: what [`send`] marks and sends to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cleared {
    pub id: NodeId,
}

/// Checks 3 to 9 of the module's documentation for `caller` (as the peer gate admitted it), the
/// boot attestation of its node included.
pub async fn clear(ctl: &Controller, caller: &Caller) -> Result<Cleared, NotGiven> {
    let id = caller.id;
    // 3. The confirmed leader.
    confirm(ctl).await?;
    // 4. Its record: its node's current one, a controller's, learner, caught up; and its node
    // active with the role.
    let (record, pinned) = caller_record(ctl, caller).await?;
    let node = &record.node;
    if record.kind != MemberKind::Controller {
        return Err(Refusal::NotController.into());
    }
    if record.state != MemberState::Learner {
        return Err(Refusal::NotLearner(record.state.name()).into());
    }
    let group = ctl.store.group();
    if group.leader != Some(ctl.store.id()) {
        return Err(Refusal::NotLeader.into());
    }
    let matched = group.followers.get(&id).and_then(|(m, _)| *m);
    if !crate::membership::caught_up(matched, group.last_log) {
        return Err(Refusal::Behind.into());
    }
    eligible(ctl, node).await?;
    // 5. A TPM-held node key, the one its record holds; the caller's key, the one pinned for it.
    let before = identity(ctl, node).await?;
    if before.key_storage != KeyStorage::Tpm {
        return Err(Refusal::FileKey.into());
    }
    if !torngat_pki::digest_eq(&record.spki_sha256, &before.spki_sha256) {
        return Err(Refusal::OtherKey.into());
    }
    if !pinned {
        return Err(Refusal::OtherPeerKey.into());
    }
    // 6. Boot and db lists that name certificates.
    boot_lists(ctl).await?;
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
    // 9. After the proof: the same identity, the same record for its key, its node still active
    // with the role, the lists still set, the same connection, still the leader.
    let after = identity(ctl, node).await?;
    // Its node's id too (#181): another node of the name is another identity.
    let same = after.node_uid == before.node_uid
        && after.key_storage == before.key_storage
        && torngat_pki::digest_eq(&after.spki_sha256, &before.spki_sha256)
        && match (&after.ak_sha256, &before.ak_sha256) {
            (Some(a), Some(b)) => torngat_pki::digest_eq(a, b),
            _ => false,
        };
    if !same {
        return Err(Refusal::IdentityChanged.into());
    }
    let (now, still_pinned) = caller_record(ctl, caller).await?;
    let unchanged = now.node == *node
        && now.kind == MemberKind::Controller
        && now.state == MemberState::Learner
        && now.keys_sent.is_none();
    if !unchanged {
        return Err(Refusal::RecordChanged.into());
    }
    if !torngat_pki::digest_eq(&now.spki_sha256, &after.spki_sha256) {
        return Err(Refusal::OtherKey.into());
    }
    if !still_pinned {
        return Err(Refusal::OtherPeerKey.into());
    }
    eligible(ctl, node).await?;
    boot_lists(ctl).await?;
    // The stream of the node this identity admits, by its id (#181), as the relay names it now:
    // across the seam, only the relay call that carried the proof names one (#144 S2-6b).
    let now = match after.node_uid {
        Some(u) => ctl.boot_relay.stream_of(u).await,
        None => None,
    };
    if now != Some(stream) {
        return Err(Refusal::ConnectionChanged.into());
    }
    confirm(ctl).await?;
    Ok(Cleared { id })
}

/// Marks `cleared`'s record (`keys_sent`, compare-and-swap) and then builds the answer that carries
/// the keys (its envelope is the peer listener's). A record that changed since it was cleared, or
/// was given them meanwhile, is refused here and nothing is sent.
pub async fn send(ctl: &Controller, cleared: Cleared) -> Result<ControllerKeysReply, NotGiven> {
    let ca = ctl.ca.as_ref().ok_or_else(no_ca)?;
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
    Ok(ControllerKeysReply {
        envelope: None,
        ca_key_pem: ca_key.as_bytes().to_vec(),
        platform_key: platform_key.as_bytes().to_vec(),
    })
}

/// A controller without the cluster CA has no keys to give.
fn no_ca() -> NotGiven {
    NotGiven::Failed(Status::unimplemented(
        "this controller does not hold the cluster CA",
    ))
}

/// `Cluster.TakeControllerKeys` for `caller`, which the peer gate admitted (check 1): on a
/// controller that holds the CA (else refused before anything, the attempt not counted), its
/// attempt counted in `attempts` (check 2), then [`clear`] and [`send`]. A refusal is logged here
/// with its reason.
pub(crate) async fn give(
    ctl: &Controller,
    attempts: &RenewalLimit<NodeId>,
    caller: &Caller,
) -> Result<ControllerKeysReply, Status> {
    let member = caller.id;
    let given = async {
        if ctl.ca.is_none() {
            return Err(no_ca());
        }
        if !attempts.allow(&member, Instant::now()) {
            return Err(Refusal::TooSoon.into());
        }
        let cleared = clear(ctl, caller).await?;
        send(ctl, cleared).await
    };
    match given.await {
        Ok(keys) => {
            tracing::warn!(
                member,
                "the cluster CA's key and the platform key were given to a controller member"
            );
            Ok(keys)
        }
        Err(NotGiven::Refused(r)) => {
            tracing::warn!(member, reason = %r, "controller keys refused");
            Err(r.status())
        }
        Err(NotGiven::Failed(s)) => {
            tracing::warn!(member, error = %s.message(), "controller keys not given");
            Err(s)
        }
    }
}

/// The leader's side of `Cluster.TakeControllerKeys` on a controller that holds the keys: the
/// controller whose services run (from their start until they stop, [`DeskOpen`]), and each
/// member's attempts. Its
/// [`Desk::giver`] goes on the peer listener, which runs for the whole life of the process, before
/// the services start and after they stop too.
#[derive(Debug, Clone, Default)]
pub struct Desk {
    /// The controller it answers with, and the number of its opening (each [`Desk::open`] a new
    /// one).
    ctl: Arc<RwLock<(u64, Option<Controller>)>>,
    attempts: Arc<RenewalLimit<NodeId>>,
}

/// A [`Desk`] answering with a controller, until this is dropped: held with the services that
/// controller's are, so that a controller whose services stopped is never reached. Dropped after
/// a newer opening, it leaves that one open.
#[derive(Debug)]
#[must_use = "the desk closes when this is dropped"]
pub struct DeskOpen {
    desk: Desk,
    opening: u64,
}

impl Drop for DeskOpen {
    fn drop(&mut self) {
        let mut ctl = self
            .desk
            .ctl
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if ctl.0 == self.opening {
            ctl.1 = None;
        }
    }
}

impl Desk {
    /// Answers with `ctl` (its services run: its node index and the nodes' `Requests` streams),
    /// until the returned value is dropped.
    pub fn open(&self, ctl: Controller) -> DeskOpen {
        let mut held = self.ctl.write().unwrap_or_else(PoisonError::into_inner);
        let opening = held.0.wrapping_add(1);
        *held = (opening, Some(ctl));
        DeskOpen {
            desk: self.clone(),
            opening,
        }
    }

    /// What the peer listener calls: [`give`] with the open controller; refused (`UNAVAILABLE`,
    /// the member asks again) while none is open, without counting the attempt.
    pub fn giver(&self) -> torngat_peer::keys::Giver {
        let desk = self.clone();
        Arc::new(move |caller| {
            let desk = desk.clone();
            Box::pin(async move {
                let ctl = desk
                    .ctl
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .1
                    .clone();
                let Some(ctl) = ctl else {
                    return Err(Status::unavailable(
                        "this controller's services are not running: ask again",
                    ));
                };
                give(&ctl, &desk.attempts, &caller).await
            })
        })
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
/// `learner`, after a confirmation of the leadership; its reads are linearizable, refused on a
/// replica that does not lead). The ids marked.
pub async fn ready_once(ctl: &Controller, now: OffsetDateTime) -> Result<Vec<NodeId>, ReadyError> {
    let Some(own) = own_ids(ctl) else {
        return Ok(Vec::new());
    };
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
        match torngat_members::set_state_of(
            &ctl.store,
            id,
            MemberKind::Controller,
            &[MemberState::Learner],
            MemberState::Ready,
            now,
        )
        .await
        {
            Ok(_) => {
                tracing::info!(node = %r.node, member = id,
                    "controller member holds the keys: ready (it is made a voter once its node runs the controller's services)");
                marked.push(id);
            }
            Err(MemberError::State { .. } | MemberError::Removed(_)) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(marked)
}

// In this file: the tests use a store hook that only test code may name (a source check in
// `crates/store/tests/store.rs`).
#[cfg(test)]
mod tests {
    //! `Cluster.TakeControllerKeys` on the leader's side: a leader and a learner on the in-process
    //! Raft network, the node played on its `Requests` link with a software attestation key and a real
    //! boot's event log (`torngat_attest::testing`). With a real (software) TPM and the node's own
    //! side: `tests/join_tpm.rs`. Each refusal is set up from a state in which the keys are given, with
    //! one thing changed, and the keys are given again once it is changed back where it can be: so
    //! each test fails without its check.

    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::collections::BTreeMap;
    use std::future::Future;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use tempfile::TempDir;
    use torngat_api::node::BootReason;
    use torngat_attest::testing::{BOOT_LOG, SoftAk, policy_of};
    use torngat_pki::Ca;
    use torngat_proto::v1::{BootQuote, Failed, node_answer};
    use torngat_store::testnet::TestNet;
    use torngat_store::{Node, Precondition, Store, default_config};

    use super::*;

    fn n(s: &str) -> Name {
        Name::new(s).unwrap()
    }

    /// The controller member's node.
    fn c2() -> Name {
        n("c2")
    }

    /// The SHA-256 of `c2`'s member key, pinned for member 2 (not its node key, `02`...).
    fn peer_key() -> String {
        "22".repeat(32)
    }

    /// `c2`'s member as the peer gate admits it: member 2, presenting its pinned key.
    fn me() -> Caller {
        Caller {
            id: 2,
            spki_sha256: peer_key(),
        }
    }

    /// A leader (`c1`, member 1, holding the CA and the platform key) and a learner (`c2`, member 2,
    /// a controller record `learner`, caught up, enrolled with a TPM key and an attestation key), the
    /// cluster's boot setting accepting the boot of `BOOT_LOG`.
    struct Fixture {
        ctl: Controller,
        learner: Store,
        ca: Arc<Ca>,
        platform: Arc<torngat_keys::PlatformKey>,
        ak: Arc<SoftAk>,
        _dirs: [TempDir; 2],
    }

    async fn fixture() -> Fixture {
        let net = TestNet::default();
        let dirs = [TempDir::new().unwrap(), TempDir::new().unwrap()];
        let leader = Store::open(dirs[0].path(), 1, default_config(), net.factory(1))
            .await
            .unwrap();
        net.register(1, leader.raft().clone());
        leader
            .initialize(BTreeMap::from([(1, Node::default())]))
            .await
            .unwrap();
        leader
            .raft()
            .wait(Some(Duration::from_secs(10)))
            .current_leader(1, "leader")
            .await
            .unwrap();
        let learner = Store::open(dirs[1].path(), 2, default_config(), net.factory(2))
            .await
            .unwrap();
        net.register(2, learner.raft().clone());
        // A write committed first: the leader's own first entry is then committed, which a change
        // of the membership waits for.
        let policy = serde_json::to_vec(&policy_of(BOOT_LOG)).unwrap();
        leader
            .put(keys::boot_policy().unwrap(), policy, Precondition::None)
            .await
            .unwrap();
        leader
            .raft()
            .add_learner(2, Node::default(), true)
            .await
            .unwrap();
        let now = OffsetDateTime::now_utc();
        let member = |node: &str, k: u8| torngat_members::NewMember {
            node: n(node),
            kind: MemberKind::Controller,
            address: Some(std::net::SocketAddr::from(([192, 0, 2, k], 7445))),
            spki_sha256: format!("{k:02x}").repeat(32),
        };
        torngat_members::init_first(&leader, member("c1", 1), now)
            .await
            .unwrap();
        let id = torngat_members::create(&leader, &member("c2", 2), now)
            .await
            .unwrap();
        assert_eq!(id, 2);
        torngat_members::pin(&leader, 2, &peer_key()).await.unwrap();
        torngat_members::set_state(
            &leader,
            2,
            &[MemberState::Adding],
            MemberState::Learner,
            now,
        )
        .await
        .unwrap();
        let ak = Arc::new(SoftAk::new());
        enroll(&leader, KeyStorage::Tpm, &ak).await;
        // Its node: active, with the role `controller`.
        crate::service::create_first_node(
            &leader,
            &c2(),
            c2_uid(),
            std::collections::BTreeSet::from([Role::Controller]),
        )
        .await
        .unwrap();
        edit_node(&leader, |n| n.status.phase = NodePhase::Active).await;
        let ca = Arc::new(Ca::generate().unwrap());
        let platform = Arc::new(torngat_keys::PlatformKey::generate().unwrap());
        let ctl = Controller::new(leader, platform.clone()).with_ca(ca.clone());
        // Caught up: the learner applied the leader's last entry.
        let (last, _, _) = ctl.store.progress();
        caught_up(&ctl.store, last).await;
        Fixture {
            ctl,
            learner,
            ca,
            platform,
            ak,
            _dirs: dirs,
        }
    }

    /// `c2`'s unique id: its identity's and its record's (#181).
    fn c2_uid() -> uuid::Uuid {
        uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, b"c2")
    }

    /// `c2` as the control service sees it.
    fn c2_caller() -> crate::identity::Caller {
        crate::identity::Caller {
            name: c2(),
            uid: c2_uid(),
        }
    }

    /// Rewrites `c2`'s node record with `change`.
    async fn edit_node(store: &Store, change: impl FnOnce(&mut torngat_api::node::Node)) {
        let k = keys::node(&c2()).unwrap();
        let v = store.get(&k).await.unwrap().unwrap();
        let mut n: torngat_api::node::Node = serde_json::from_slice(&v.value).unwrap();
        change(&mut n);
        store
            .put(k, serde_json::to_vec(&n).unwrap(), Precondition::None)
            .await
            .unwrap();
    }

    /// Waits until the leader's metrics show member 2 matched `index`.
    async fn caught_up(leader: &Store, index: u64) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            let g = leader.group();
            if g.followers.get(&2).and_then(|(m, _)| *m) >= Some(index) {
                return;
            }
            assert!(tokio::time::Instant::now() < deadline, "never caught up");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Records `c2`'s identity: its key held as `storage`, with `ak` as its attestation key.
    async fn enroll(store: &Store, storage: KeyStorage, ak: &SoftAk) {
        let now = OffsetDateTime::now_utc();
        let ident = NodeIdentity {
            spki_sha256: "02".repeat(32),
            key_storage: storage,
            issue_time: now,
            not_after: now + time::Duration::days(365),
            ek_sha256: None,
            renewal_token: None,
            ak_sha256: Some(torngat_attest::boot::ak_sha256(ak.public())),
            node_uid: Some(c2_uid()),
        };
        store
            .put(
                keys::node_identity(&c2()).unwrap(),
                serde_json::to_vec(&ident).unwrap(),
                Precondition::None,
            )
            .await
            .unwrap();
    }

    /// `c2` with a quote of `ak` over the nonce it is sent.
    fn quoting(
        ak: Arc<SoftAk>,
    ) -> impl Fn(Vec<u8>) -> Option<node_answer::Answer> + Send + 'static {
        move |nonce| {
            let p = ak.prove(&nonce, BOOT_LOG);
            Some(node_answer::Answer::BootQuote(BootQuote {
                quote: p.quote,
                signature: p.signature,
                pcr7: p.pcr7.to_vec(),
                pcr11: p.pcr11.to_vec(),
                event_log: BOOT_LOG.to_vec(),
                ak_public: ak.public().to_vec(),
            }))
        }
    }

    /// Plays `c2` on its `Requests` link ([`Links::answer_proofs`](crate::links::Links::answer_proofs)).
    fn serve<F, Fut>(
        ctl: &Controller,
        before: F,
        answer: impl Fn(Vec<u8>) -> Option<node_answer::Answer> + Send + 'static,
    ) -> Arc<AtomicUsize>
    where
        F: Fn() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send,
    {
        ctl.links.answer_proofs(&c2_caller(), before, answer)
    }

    /// `c2` answering with a passing proof, nothing changed meanwhile.
    fn serve_well(f: &Fixture) -> Arc<AtomicUsize> {
        serve(&f.ctl, || async {}, quoting(f.ak.clone()))
    }

    /// A call as the peer listener makes it for `c2`'s member, with a limiter of its own (a fresh
    /// minute).
    async fn pull(ctl: &Controller) -> Result<ControllerKeysReply, Status> {
        give(ctl, &RenewalLimit::default(), &me()).await
    }

    /// `c2`'s record now.
    async fn record(store: &Store) -> torngat_members::Record {
        let m = torngat_members::read(store).await.unwrap();
        m.records()
            .find(|(id, _)| *id == 2)
            .map(|(_, r)| r.clone())
            .unwrap()
    }

    /// The call was refused with `refusal`.
    fn refused(got: Result<ControllerKeysReply, Status>, refusal: Refusal) {
        let s = got.expect_err("refused");
        let want = refusal.status();
        assert_eq!((s.code(), s.message()), (want.code(), want.message()));
    }

    /// The record was not marked: the keys were not given.
    async fn unmarked(f: &Fixture) {
        assert_eq!(record(&f.ctl.store).await.keys_sent, None);
    }

    /// The keys given are the leader's own: the CA's key for its certificate, the platform key.
    fn check_given(f: &Fixture, mut s: ControllerKeysReply) {
        let ca_key = std::mem::take(&mut s.ca_key_pem);
        let platform = std::mem::take(&mut s.platform_key);
        let ca = Ca::from_pem(f.ca.cert_pem(), std::str::from_utf8(&ca_key).unwrap()).unwrap();
        assert_eq!(ca.hash(), f.ca.hash());
        let key =
            torngat_keys::PlatformKey::decode(std::str::from_utf8(&platform).unwrap()).unwrap();
        assert_eq!(key.id(), f.platform.id());
    }

    /// Refused with `refusal` once `change` is made, nothing marked, and the node asked for no proof
    /// (`before_proof`) or for one; then, with `undo` made, given.
    async fn refused_then_given<C, CF, U, UF>(
        f: &Fixture,
        change: C,
        refusal: Refusal,
        before_proof: bool,
        undo: U,
    ) where
        C: FnOnce() -> CF,
        CF: Future<Output = ()>,
        U: FnOnce() -> UF,
        UF: Future<Output = ()>,
    {
        let asked = serve_well(f);
        change().await;
        refused(pull(&f.ctl).await, refusal);
        unmarked(f).await;
        assert_eq!(asked.load(Ordering::SeqCst), usize::from(!before_proof));
        undo().await;
        check_given(f, pull(&f.ctl).await.unwrap());
    }

    /// Rewrites `c2`'s record with `change`.
    async fn edit_record(store: &Store, change: impl FnOnce(&mut torngat_members::Record)) {
        let key = torngat_members::record_key(2).unwrap();
        let v = store.get(&key).await.unwrap().unwrap();
        let mut r = torngat_members::decode(&v.value).unwrap();
        change(&mut r);
        store
            .put(
                key,
                torngat_members::encode(&r).unwrap(),
                Precondition::Revision(v.revision),
            )
            .await
            .unwrap();
    }

    /// Given: the keys are the leader's, the record is marked before the answer, the node was asked
    /// for one proof. A second pull is refused before any proof. Nothing votes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_keys_are_given_once_to_a_controller_that_learns_and_proves_its_boot() {
        let f = fixture().await;
        let asked = serve_well(&f);
        check_given(&f, pull(&f.ctl).await.unwrap());
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        let r = record(&f.ctl.store).await;
        assert!(r.keys_sent.is_some());
        assert_eq!(r.state, MemberState::Learner);
        // Check 7: a second pull, refused before any proof.
        refused(pull(&f.ctl).await, Refusal::AlreadyGiven);
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        assert_eq!(
            f.ctl.store.group().voters,
            std::collections::BTreeSet::from([1])
        );
    }

    /// Check 2: one attempt a minute per member, counted before anything else (refused or not, and
    /// before any proof): the second attempt within the minute asks the node nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_keys_are_asked_for_at_most_once_a_minute() {
        let f = fixture().await;
        let asked = serve_well(&f);
        let limit = RenewalLimit::default();
        f.ctl.store.refuse_confirmations(true);
        refused(give(&f.ctl, &limit, &me()).await, Refusal::NotLeader);
        f.ctl.store.refuse_confirmations(false);
        refused(give(&f.ctl, &limit, &me()).await, Refusal::TooSoon);
        assert_eq!(asked.load(Ordering::SeqCst), 0);
        unmarked(&f).await;
        // Another member's attempts are its own; a minute later, this one may ask again.
        assert!(limit.allow(&3, std::time::Instant::now()));
        let later = std::time::Instant::now() + crate::service::RENEWAL_INTERVAL;
        assert!(limit.allow(&2, later));
        check_given(&f, pull(&f.ctl).await.unwrap());
    }

    /// A controller without the cluster CA has no keys to give: refused before anything, nothing
    /// asked of the node, nothing marked (a mark would use the record up for keys never sent), and
    /// the member's attempt not counted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_controller_without_the_ca_refuses_before_the_proof() {
        let f = fixture().await;
        let without = Controller::new(f.ctl.store.clone(), f.platform.clone());
        let asked = serve(&without, || async {}, quoting(f.ak.clone()));
        let limit = RenewalLimit::default();
        let s = give(&without, &limit, &me()).await.expect_err("refused");
        assert_eq!(s.code(), tonic::Code::Unimplemented, "{s:?}");
        assert_eq!(asked.load(Ordering::SeqCst), 0);
        unmarked(&f).await;
        assert!(limit.allow(&2, std::time::Instant::now()), "not counted");
    }

    /// The desk answers with the controller it was opened with only while the value `open` returns
    /// is held (as the services hold it while they run): before, and once it is dropped,
    /// `UNAVAILABLE`, with nothing checked or counted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_desk_answers_only_while_the_services_run() {
        let f = fixture().await;
        let asked = serve_well(&f);
        let desk = Desk::default();
        let give = desk.giver();
        let closed = |r: Result<ControllerKeysReply, Status>| {
            let s = r.expect_err("closed");
            assert_eq!(s.code(), tonic::Code::Unavailable, "{s:?}");
        };
        closed(give(me()).await);
        let open = desk.open(f.ctl.clone());
        check_given(&f, give(me()).await.unwrap());
        drop(open);
        closed(give(me()).await);
        assert_eq!(asked.load(Ordering::SeqCst), 1);
    }

    /// An opening dropped after a newer one leaves the newer one open; the newer one, dropped,
    /// closes the desk.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_older_opening_dropped_leaves_the_newer_one_open() {
        let f = fixture().await;
        let asked = serve_well(&f);
        let desk = Desk::default();
        let give = desk.giver();
        let older = desk.open(f.ctl.clone());
        let newer = desk.open(f.ctl.clone());
        drop(older);
        check_given(&f, give(me()).await.unwrap());
        drop(newer);
        let s = give(me()).await.expect_err("closed");
        assert_eq!(s.code(), tonic::Code::Unavailable, "{s:?}");
        assert_eq!(asked.load(Ordering::SeqCst), 1);
    }

    /// Check 3: on a replica that does not lead (the learner's), refused; on the leader whose first
    /// confirmation fails, refused before the proof; with it back, given.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_keys_are_given_only_by_the_confirmed_leader() {
        let f = fixture().await;
        let follower = Controller::new(f.learner.clone(), f.platform.clone()).with_ca(f.ca.clone());
        serve(&follower, || async {}, quoting(f.ak.clone()));
        refused(pull(&follower).await, Refusal::NotLeader);
        let store = f.ctl.store.clone();
        let again = store.clone();
        refused_then_given(
            &f,
            || async move { store.refuse_confirmations(true) },
            Refusal::NotLeader,
            true,
            || async move { again.refuse_confirmations(false) },
        )
        .await;
    }

    /// Check 9's confirmation: the leader deposed while the proof was in flight (its confirmation
    /// after the proof fails): refused, nothing marked. The next leader (here the same replica, its
    /// confirmation back) gives them: a leader change before the mark leaves nothing to undo.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_leader_deposed_during_the_proof_gives_nothing_and_the_next_one_gives_them() {
        let f = fixture().await;
        let store = f.ctl.store.clone();
        let asked = serve(
            &f.ctl,
            move || {
                store.refuse_confirmations(true);
                async {}
            },
            quoting(f.ak.clone()),
        );
        refused(pull(&f.ctl).await, Refusal::NotLeader);
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        unmarked(&f).await;
        f.ctl.store.refuse_confirmations(false);
        serve_well(&f);
        check_given(&f, pull(&f.ctl).await.unwrap());
    }

    /// A leader that marked the record and stopped before it sent (or whose answer was lost): the
    /// next leader refuses a second pull, and the record stays a learner (the role is taken away and
    /// given again: a new record). The ready pass leaves it as it is while its node reports nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_leader_that_stopped_after_the_mark_leaves_a_record_that_cannot_pull_again() {
        let f = fixture().await;
        let asked = serve_well(&f);
        let cleared = clear(&f.ctl, &me()).await.unwrap();
        assert_eq!(cleared, Cleared { id: 2 });
        torngat_members::mark_keys_sent(&f.ctl.store, 2, OffsetDateTime::now_utc())
            .await
            .unwrap();
        // The next leader.
        refused(pull(&f.ctl).await, Refusal::AlreadyGiven);
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        assert_eq!(
            ready_once(&f.ctl, OffsetDateTime::now_utc()).await.unwrap(),
            Vec::<NodeId>::new()
        );
        assert_eq!(record(&f.ctl.store).await.state, MemberState::Learner);
    }

    /// Check 4, the record: a standby's (`learner`), a controller's that is `adding` or `ready`,
    /// another member id (no record), member 1 itself (a voter), and a removed one: each refused
    /// before any proof.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_keys_go_only_to_a_controller_record_that_is_a_learner() {
        let f = fixture().await;
        let (s1, s2) = (f.ctl.store.clone(), f.ctl.store.clone());
        refused_then_given(
            &f,
            || async move { edit_record(&s1, |r| r.kind = MemberKind::NonVoting).await },
            Refusal::NotController,
            true,
            || async move { edit_record(&s2, |r| r.kind = MemberKind::Controller).await },
        )
        .await;
        for (state, name) in [
            (MemberState::Adding, "adding"),
            (MemberState::Ready, "ready"),
        ] {
            let f = fixture().await;
            let (s1, s2) = (f.ctl.store.clone(), f.ctl.store.clone());
            refused_then_given(
                &f,
                || async move { edit_record(&s1, |r| r.state = state).await },
                Refusal::NotLearner(name),
                true,
                || async move { edit_record(&s2, |r| r.state = MemberState::Learner).await },
            )
            .await;
        }
        let f = fixture().await;
        serve_well(&f);
        let caller = |id| Caller {
            id,
            spki_sha256: peer_key(),
        };
        refused(
            give(&f.ctl, &RenewalLimit::default(), &caller(9)).await,
            Refusal::NotMember,
        );
        refused(
            give(&f.ctl, &RenewalLimit::default(), &caller(1)).await,
            Refusal::NotLearner("voter"),
        );
        for (from, to) in [
            (MemberState::Learner, MemberState::Removing),
            (MemberState::Removing, MemberState::Removed),
        ] {
            torngat_members::set_state(&f.ctl.store, 2, &[from], to, OffsetDateTime::now_utc())
                .await
                .unwrap();
        }
        refused(pull(&f.ctl).await, Refusal::NotMember);
    }

    /// Check 4, caught up: a learner whose replica stopped while the leader went on (more than
    /// [`CAUGHT_UP`] entries behind, as the leader's own metrics say) is refused before the proof.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_keys_go_only_to_a_learner_that_caught_up() {
        let f = fixture().await;
        let asked = serve_well(&f);
        f.learner.shutdown().await.unwrap();
        for i in 0..(CAUGHT_UP + 8) {
            f.ctl
                .store
                .put(
                    torngat_store::Key::new("compute", ["k", &i.to_string()]).unwrap(),
                    b"v".to_vec(),
                    Precondition::None,
                )
                .await
                .unwrap();
        }
        refused(pull(&f.ctl).await, Refusal::Behind);
        unmarked(&f).await;
        assert_eq!(asked.load(Ordering::SeqCst), 0);
    }

    /// Check 5: a node key held in a file (whatever the cluster's TPM setting): refused before the
    /// proof; held in its TPM again, given.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_keys_go_only_to_a_node_whose_key_is_in_its_tpm() {
        let f = fixture().await;
        let (s1, s2) = (f.ctl.store.clone(), f.ctl.store.clone());
        let (a1, a2) = (f.ak.clone(), f.ak.clone());
        refused_then_given(
            &f,
            || async move { enroll(&s1, KeyStorage::File, &a1).await },
            Refusal::FileKey,
            true,
            || async move { enroll(&s2, KeyStorage::Tpm, &a2).await },
        )
        .await;
    }

    /// Writes the cluster's boot setting: the one `BOOT_LOG` passes, required, with `empty` cleared.
    async fn boot_setting(store: &Store, empty: &str) {
        let mut p = policy_of(BOOT_LOG);
        p.required = true;
        match empty {
            "boot" => p.boot.clear(),
            "db" => p.db.clear(),
            _ => {}
        }
        let v = serde_json::to_vec(&p).unwrap();
        store
            .put(keys::boot_policy().unwrap(), v, Precondition::None)
            .await
            .unwrap();
    }

    /// Check 6: a boot setting whose boot or db list is empty (or no setting), whatever `required`
    /// says: refused before the proof.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_keys_are_given_only_while_the_boot_lists_name_certificates() {
        for empty in ["boot", "db"] {
            let f = fixture().await;
            let (s1, s2) = (f.ctl.store.clone(), f.ctl.store.clone());
            refused_then_given(
                &f,
                || async move { boot_setting(&s1, empty).await },
                Refusal::NoBootLists,
                true,
                || async move { boot_setting(&s2, "").await },
            )
            .await;
        }
        let f = fixture().await;
        serve_well(&f);
        f.ctl
            .store
            .delete(keys::boot_policy().unwrap(), Precondition::None)
            .await
            .unwrap();
        refused(pull(&f.ctl).await, Refusal::NoBootLists);
    }

    /// Check 8: only a passed proof of this call counts. A quote by another attestation key, a node
    /// that answers it cannot (an earlier release, a TPM error) and one not connected are refused, each
    /// with its reason, whatever the stored record of an earlier check says (a passed one here).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_keys_are_given_only_after_a_proof_of_the_boot_passes_now() {
        let f = fixture().await;
        serve_well(&f);
        let earlier = boot::prove_boot(&f.ctl, &c2()).await.unwrap();
        assert_eq!(earlier.result, BootResult::Passed);
        serve(&f.ctl, || async {}, quoting(Arc::new(SoftAk::new())));
        refused(
            pull(&f.ctl).await,
            Refusal::Proof(BootReason::AttestationKey.describe().into()),
        );
        serve(
            &f.ctl,
            || async {},
            |_| Some(node_answer::Answer::Failed(Failed {})),
        );
        refused(
            pull(&f.ctl).await,
            Refusal::Proof(BootReason::NotAnswered.describe().into()),
        );
        // Not connected: its link closed.
        drop(f.ctl.links.open(&c2_caller()));
        refused(
            pull(&f.ctl).await,
            Refusal::Proof(BootReason::NotConnected.describe().into()),
        );
        unmarked(&f).await;
        serve_well(&f);
        check_given(&f, pull(&f.ctl).await.unwrap());
    }

    /// Check 8: a node that does not answer the proof within its time is refused (no answer is no
    /// proof).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_proof_without_an_answer_is_refused() {
        let f = fixture().await;
        let asked = serve(&f.ctl, || async {}, |_| None);
        refused(
            pull(&f.ctl).await,
            Refusal::Proof(BootReason::TimedOut.describe().into()),
        );
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        unmarked(&f).await;
    }

    /// Check 9, the identity: another key recorded while the proof was in flight (as a renewal for
    /// another key or a join again would record it): refused after the proof.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_keys_are_not_given_when_the_identity_changed_during_the_proof() {
        let f = fixture().await;
        let store = f.ctl.store.clone();
        let asked = serve(
            &f.ctl,
            move || {
                let store = store.clone();
                async move {
                    let key = keys::node_identity(&c2()).unwrap();
                    let v = store.get(&key).await.unwrap().unwrap();
                    let mut i: NodeIdentity = serde_json::from_slice(&v.value).unwrap();
                    i.spki_sha256 = "ee".repeat(32);
                    store
                        .put(key, serde_json::to_vec(&i).unwrap(), Precondition::None)
                        .await
                        .unwrap();
                }
            },
            quoting(f.ak.clone()),
        );
        refused(pull(&f.ctl).await, Refusal::IdentityChanged);
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        unmarked(&f).await;
    }

    /// Check 9, the identity (#181): an identity of the same key for another node of the name (as
    /// a removal and a join again under it would leave) is another identity, refused as such.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_keys_are_not_given_when_the_identity_s_node_changed_during_the_proof() {
        let f = fixture().await;
        let store = f.ctl.store.clone();
        let asked = serve(
            &f.ctl,
            move || {
                let store = store.clone();
                async move {
                    let key = keys::node_identity(&c2()).unwrap();
                    let v = store.get(&key).await.unwrap().unwrap();
                    let mut i: NodeIdentity = serde_json::from_slice(&v.value).unwrap();
                    i.node_uid = Some(uuid::Uuid::now_v7());
                    store
                        .put(key, serde_json::to_vec(&i).unwrap(), Precondition::None)
                        .await
                        .unwrap();
                }
            },
            quoting(f.ak.clone()),
        );
        refused(pull(&f.ctl).await, Refusal::IdentityChanged);
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        unmarked(&f).await;
    }

    /// Check 9, the connection: the node's `Requests` stream replaced while the proof was in flight
    /// (the proof answered on the old one): refused after the proof.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_keys_are_not_given_when_the_connection_changed_during_the_proof() {
        let f = fixture().await;
        let links = f.ctl.links.clone();
        let kept = Arc::new(Mutex::new(Vec::new()));
        let keep = kept.clone();
        let asked = serve(
            &f.ctl,
            move || {
                keep.lock().unwrap().push(links.open(&c2_caller()));
                async {}
            },
            quoting(f.ak.clone()),
        );
        refused(pull(&f.ctl).await, Refusal::ConnectionChanged);
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        unmarked(&f).await;
        drop(kept);
    }

    /// A relay that carries the proof on the node's stream, but names another stream than the one
    /// open when asked (`other`), as a relay whose word on the stream is wrong would.
    #[derive(Debug)]
    struct Naming {
        links: crate::links::Links,
        other: bool,
    }

    impl crate::boot::BootRelay for Naming {
        fn prove<'a>(&'a self, node: uuid::Uuid, nonce: &'a [u8]) -> crate::boot::RelayFuture<'a> {
            crate::boot::BootRelay::prove(&self.links, node, nonce)
        }

        fn stream_of(&self, node: uuid::Uuid) -> crate::boot::StreamFuture<'_> {
            let open = self.links.stream_of(node);
            let other = self.other;
            Box::pin(async move { open.map(|o| if other { o + 1 } else { o }) })
        }
    }

    /// #144 S2-4c (spec-144-s2-4 5.2), check 9 through the relay: a passed proof whose stream is
    /// not the one the relay names for the node now gives no keys (`ConnectionChanged`); the same
    /// relay naming the stream the proof came on gives them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_relay_that_names_another_stream_gives_no_keys() {
        let mut f = fixture().await;
        let asked = serve_well(&f);
        let links = f.ctl.links.clone();
        let relay = move |other| {
            Arc::new(Naming {
                links: links.clone(),
                other,
            })
        };
        f.ctl.boot_relay = relay(true);
        refused(pull(&f.ctl).await, Refusal::ConnectionChanged);
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        unmarked(&f).await;
        f.ctl.boot_relay = relay(false);
        check_given(&f, pull(&f.ctl).await.unwrap());
        assert_eq!(asked.load(Ordering::SeqCst), 2);
    }

    /// The controller program's relay across the seam (#144 S2-6b), whose serving side is the
    /// controller's own links: after the first proof it carries, once, the serving program is
    /// started again (a newer relay call, on a connection of its own) before the proof's answer
    /// is given back, that is between the proof and the check of its connection; with
    /// `prove_again`, the newer call then carries a proof of the same node, on the same stream of
    /// the links, before the check.
    #[derive(Debug)]
    struct Replaced {
        relay: torngat_seam::relay::RelayOverSeam,
        over: torngat_seam::testing::OverSocket,
        links: crate::links::Links,
        prove_again: bool,
        /// The first relay call's task, until it is replaced.
        first: Mutex<
            Option<
                tokio::task::JoinHandle<
                    Result<torngat_seam::client::Ended, torngat_store::StoreError>,
                >,
            >,
        >,
    }

    impl crate::boot::BootRelay for Replaced {
        fn prove<'a>(&'a self, node: uuid::Uuid, nonce: &'a [u8]) -> crate::boot::RelayFuture<'a> {
            Box::pin(async move {
                let answer = crate::boot::BootRelay::prove(&self.relay, node, nonce).await;
                let first = self.first.lock().unwrap().take();
                if let Some(first) = first {
                    let client = self.over.client().await;
                    let links: Arc<dyn crate::boot::BootRelay> = Arc::new(self.links.clone());
                    tokio::spawn(async move { client.serve_relay(links).await });
                    // The first call ends once the newer one replaced it.
                    assert_eq!(
                        first.await.unwrap().ok(),
                        Some(torngat_seam::client::Ended::Replaced)
                    );
                    while !self.relay.attached() {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    if self.prove_again {
                        let (_, stream) =
                            crate::boot::BootRelay::prove(&self.relay, node, b"again")
                                .await
                                .unwrap();
                        assert_eq!(
                            crate::boot::BootRelay::stream_of(&self.relay, node).await,
                            Some(stream)
                        );
                    }
                }
                answer
            })
        }

        fn stream_of(&self, node: uuid::Uuid) -> crate::boot::StreamFuture<'_> {
            crate::boot::BootRelay::stream_of(&self.relay, node)
        }
    }

    /// #144 S2-6b, N4 (spec section 5; fails first: the relay's word on the stream did not
    /// depend on which relay call carried the proof, and, with a proof of the same node carried
    /// by the newer call before the check, review round 1 S1: it did not depend on which call
    /// carried the node's last proof): the serving program started again between the boot attestation
    /// and check 9 gives no keys (`ConnectionChanged`), though the node's stream is the same in
    /// the links: a proof is bound to the relay call and the stream of the node's last proof it
    /// carried. The next attempt, whose proof the newer call carries, gives them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_relay_replaced_between_the_proof_and_the_check_gives_no_keys() {
        for prove_again in [false, true] {
            replaced_between_the_proof_and_the_check(prove_again).await;
        }
    }

    async fn replaced_between_the_proof_and_the_check(prove_again: bool) {
        let mut f = fixture().await;
        let asked = serve_well(&f);
        let over = torngat_seam::testing::over_socket(
            torngat_seam::Seam::serving(f.ctl.store.clone(), None),
            Arc::new(torngat_seam::testing::LeaderReads(f.ctl.store.clone())),
            Arc::new(|_| None),
            torngat_store::ClusterUid::from_bytes([1; 16]),
            f.ca.cert_pem().to_owned(),
        )
        .await;
        let client = over.seam.client().unwrap().clone();
        let links: Arc<dyn crate::boot::BootRelay> = Arc::new(f.ctl.links.clone());
        let first = tokio::spawn(async move { client.serve_relay(links).await });
        let relay = over.relay();
        while !relay.attached() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let stream = f.ctl.links.stream_of(c2_uid());
        f.ctl.boot_relay = Arc::new(Replaced {
            relay,
            over,
            links: f.ctl.links.clone(),
            prove_again,
            first: Mutex::new(Some(first)),
        });
        refused(pull(&f.ctl).await, Refusal::ConnectionChanged);
        let proofs = 1 + usize::from(prove_again);
        assert_eq!(asked.load(Ordering::SeqCst), proofs, "{prove_again}");
        assert_eq!(
            f.ctl.links.stream_of(c2_uid()),
            stream,
            "the node's stream unchanged"
        );
        unmarked(&f).await;
        check_given(&f, pull(&f.ctl).await.unwrap());
        assert_eq!(asked.load(Ordering::SeqCst), proofs + 1);
    }

    /// The record given the keys between the checks and the mark (by another call): the mark is
    /// refused and nothing is sent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_mark_is_refused_for_a_record_given_meanwhile() {
        let f = fixture().await;
        serve_well(&f);
        let cleared = clear(&f.ctl, &me()).await.unwrap();
        torngat_members::mark_keys_sent(&f.ctl.store, 2, OffsetDateTime::now_utc())
            .await
            .unwrap();
        match send(&f.ctl, cleared).await {
            Err(NotGiven::Refused(r)) => assert_eq!(r, Refusal::AlreadyGiven),
            other => panic!("{:?}", other.map(|_| "given")),
        }
    }

    /// Check 5, the key: a member record for another key than the one the node's identity holds
    /// (an identity made anew for the same name, its record not): refused before the proof.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_keys_go_only_to_a_record_for_the_identity_s_key() {
        let f = fixture().await;
        let (s1, s2) = (f.ctl.store.clone(), f.ctl.store.clone());
        refused_then_given(
            &f,
            || async move { edit_record(&s1, |r| r.spki_sha256 = "ee".repeat(32)).await },
            Refusal::OtherKey,
            true,
            || async move { edit_record(&s2, |r| r.spki_sha256 = "02".repeat(32)).await },
        )
        .await;
    }

    /// Check 5, the caller's key (#144, S1-4): a caller that presents another key than the one
    /// pinned for its record (the node key, say, or any other), and a record with no pin: refused
    /// before the proof, nothing marked; with its pinned key, given. The node key held in the TPM
    /// alone no longer takes the keys.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_keys_go_only_to_the_key_pinned_for_the_caller() {
        let f = fixture().await;
        let asked = serve_well(&f);
        for key in ["02".repeat(32), "ee".repeat(32)] {
            let other = Caller {
                id: 2,
                spki_sha256: key,
            };
            refused(
                give(&f.ctl, &RenewalLimit::default(), &other).await,
                Refusal::OtherPeerKey,
            );
        }
        assert_eq!(asked.load(Ordering::SeqCst), 0);
        unmarked(&f).await;
        check_given(&f, pull(&f.ctl).await.unwrap());
        // A record with no pin (a store of an earlier release): refused, whatever the key.
        let f = fixture().await;
        let asked = serve_well(&f);
        f.ctl
            .store
            .delete(torngat_members::pin_key(2).unwrap(), Precondition::None)
            .await
            .unwrap();
        refused(pull(&f.ctl).await, Refusal::OtherPeerKey);
        assert_eq!(asked.load(Ordering::SeqCst), 0);
        unmarked(&f).await;
    }

    /// Check 4, the record is its node's current one: a caller whose record was ended and whose
    /// node has a newer record (its role taken away and given again) is refused as no member, even
    /// with the old record's pinned key, before the proof.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_keys_go_only_to_the_node_s_current_record() {
        let f = fixture().await;
        let asked = serve_well(&f);
        let now = OffsetDateTime::now_utc();
        for (from, to) in [
            (MemberState::Learner, MemberState::Removing),
            (MemberState::Removing, MemberState::Removed),
        ] {
            torngat_members::set_state(&f.ctl.store, 2, &[from], to, now)
                .await
                .unwrap();
        }
        // The role given again once that removal is cleared (role removal's gate).
        let cleared =
            torngat_members::cleared::Mark::new(torngat_members::cleared::How::Reported, now);
        torngat_members::cleared::mark(&f.ctl.store, 2, &cleared)
            .await
            .unwrap();
        let id = torngat_members::create(
            &f.ctl.store,
            &torngat_members::NewMember {
                node: c2(),
                kind: MemberKind::Controller,
                address: Some(std::net::SocketAddr::from(([192, 0, 2, 2], 7445))),
                spki_sha256: "02".repeat(32),
            },
            now,
        )
        .await
        .unwrap();
        assert_eq!(id, 3);
        refused(pull(&f.ctl).await, Refusal::NotMember);
        assert_eq!(asked.load(Ordering::SeqCst), 0);
    }

    /// Check 4, the node: not active, or without the role `controller` (taken away, or a standby's
    /// role given in its place by updates that crossed): refused before the proof.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_keys_go_only_to_an_active_node_that_holds_the_role() {
        let changes: [fn(&mut torngat_api::node::Node); 2] = [
            |n| n.status.phase = NodePhase::Joining,
            |n| n.spec.roles = std::collections::BTreeSet::from([Role::StandbyController]),
        ];
        for change in changes {
            let f = fixture().await;
            let (s1, s2) = (f.ctl.store.clone(), f.ctl.store.clone());
            refused_then_given(
                &f,
                || async move { edit_node(&s1, change).await },
                Refusal::NotEligible,
                true,
                || async move {
                    edit_node(&s2, |n| {
                        n.status.phase = NodePhase::Active;
                        n.spec.roles = std::collections::BTreeSet::from([Role::Controller]);
                    })
                    .await
                },
            )
            .await;
        }
    }

    /// Check 9, after the proof: what changed while the proof was in flight, each read again
    /// before the mark: the record's key, the node's role, the boot setting's lists, the key pinned
    /// for the record (written once: only a store changed under it can do this). Refused after
    /// the proof, nothing marked.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn what_changed_during_the_proof_is_seen_before_the_mark() {
        for which in ["record", "role", "lists", "pin"] {
            let f = fixture().await;
            let store = f.ctl.store.clone();
            let asked = serve(
                &f.ctl,
                move || {
                    let store = store.clone();
                    async move {
                        match which {
                            "record" => {
                                edit_record(&store, |r| r.spki_sha256 = "ee".repeat(32)).await
                            }
                            "role" => {
                                edit_node(&store, |n| n.spec.roles.clear()).await;
                            }
                            "pin" => {
                                store
                                    .put(
                                        torngat_members::pin_key(2).unwrap(),
                                        torngat_members::peerkeys::encode_pin(&"ee".repeat(32))
                                            .unwrap(),
                                        Precondition::None,
                                    )
                                    .await
                                    .unwrap();
                            }
                            _ => boot_setting(&store, "db").await,
                        }
                    }
                },
                quoting(f.ak.clone()),
            );
            let want = match which {
                "record" => Refusal::OtherKey,
                "role" => Refusal::NotEligible,
                "pin" => Refusal::OtherPeerKey,
                _ => Refusal::NoBootLists,
            };
            refused(pull(&f.ctl).await, want);
            assert_eq!(asked.load(Ordering::SeqCst), 1, "{which}");
            unmarked(&f).await;
        }
    }

    /// The role taken away between the checks and the mark (the API marks the record
    /// `removing`): the mark is refused, nothing is sent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_role_taken_away_before_the_mark_sends_nothing() {
        let f = fixture().await;
        serve_well(&f);
        let cleared = clear(&f.ctl, &me()).await.unwrap();
        torngat_members::set_state(
            &f.ctl.store,
            2,
            &[MemberState::Learner],
            MemberState::Removing,
            OffsetDateTime::now_utc(),
        )
        .await
        .unwrap();
        match send(&f.ctl, cleared).await {
            Err(NotGiven::Refused(r)) => assert_eq!(r, Refusal::RecordChanged),
            other => panic!("{:?}", other.map(|_| "given")),
        }
        unmarked(&f).await;
    }

    /// The base64 of `b` (standard alphabet, padded), as a PEM body or an encoder would show it.
    fn base64(b: &[u8]) -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for c in b.chunks(3) {
            let n = (u32::from(c[0]) << 16)
                | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
                | u32::from(*c.get(2).unwrap_or(&0));
            for i in 0..4 {
                if i <= c.len() {
                    out.push(char::from(A[(n >> (18 - 6 * i)) as usize & 63]));
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    /// The keys never show: the message's `Debug`, every refusal's text and status, the step errors,
    /// and the `Debug` of the CA and the platform key hold none of their bytes, in hex, in base64 or
    /// as a list of numbers.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_keys_never_show_in_debug_or_errors() {
        let f = fixture().await;
        serve_well(&f);
        let given = pull(&f.ctl).await.unwrap();
        let ca_key = given.ca_key_pem.clone();
        let platform = given.platform_key.clone();
        let key =
            torngat_keys::PlatformKey::decode(std::str::from_utf8(&platform).unwrap()).unwrap();
        let body: String = std::str::from_utf8(&ca_key)
            .unwrap()
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        assert!(body.len() > 40, "a PEM body");
        let mut needles = vec![
            String::from_utf8(platform.clone()).unwrap(),
            torngat_pki::hex(key.key().expose()),
            base64(key.key().expose()),
            format!("{:?}", key.key().expose()),
            format!("{:?}", &platform[..8]),
            format!("{:?}", &ca_key[..8]),
            base64(&ca_key),
        ];
        // Pieces of the PEM body (base64 of the key's DER).
        needles.extend(
            body.as_bytes()
                .chunks(24)
                .map(|c| String::from_utf8(c.to_vec()).unwrap()),
        );
        let mut shown = vec![format!("{given:?}"), format!("{given:#?}")];
        for r in [
            Refusal::TooSoon,
            Refusal::NotLeader,
            Refusal::NotMember,
            Refusal::NotController,
            Refusal::NotLearner("ready"),
            Refusal::Behind,
            Refusal::FileKey,
            Refusal::NoBootLists,
            Refusal::AlreadyGiven,
            Refusal::Proof("x".into()),
            Refusal::IdentityChanged,
            Refusal::ConnectionChanged,
            Refusal::RecordChanged,
            Refusal::OtherKey,
            Refusal::OtherPeerKey,
            Refusal::NotEligible,
        ] {
            shown.push(format!("{r} {r:?} {:?}", r.status()));
            shown.push(format!("{:?}", NotGiven::Refused(r)));
        }
        shown.push(format!("{:?}", pull(&f.ctl).await.map(|_| ())));
        shown.push(ReadyError::Member(MemberError::KeysSent(2)).to_string());
        shown.push(format!("{:?} {:?}", f.ca, f.platform));
        assert_eq!(format!("{given:?}"), "ControllerKeysReply(<redacted>)");
        for s in &shown {
            for needle in &needles {
                assert!(!s.contains(needle.as_str()), "{needle:?} in {s:?}");
            }
        }
    }

    /// The ready pass: a controller learner that was given the keys and whose node reports the
    /// leader's own ids is `ready`; one that reports other ids, none, or was never given them stays
    /// `learner`; only the confirmed leader marks it. Nothing votes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_controller_that_reports_the_leaders_ids_is_ready() {
        let f = fixture().await;
        let s = f.ctl.store.clone();
        let report = |ids: Option<ControllerKeys>| {
            let s = s.clone();
            async move {
                let k = keys::node(&c2()).unwrap();
                let v = s.get(&k).await.unwrap().unwrap();
                let mut node: torngat_api::node::Node = serde_json::from_slice(&v.value).unwrap();
                node.status.controller_keys = ids;
                s.put(k, serde_json::to_vec(&node).unwrap(), Precondition::None)
                    .await
                    .unwrap();
            }
        };
        let own = own_ids(&f.ctl).unwrap();
        assert_eq!(own.platform_key_id, f.platform.id());
        let now = OffsetDateTime::now_utc();
        // Reports the leader's ids, never given them: stays.
        report(Some(own.clone())).await;
        assert_eq!(ready_once(&f.ctl, now).await.unwrap(), Vec::<NodeId>::new());
        serve_well(&f);
        pull(&f.ctl).await.unwrap();
        // Given, reporting none or other ids: stays.
        report(None).await;
        assert_eq!(ready_once(&f.ctl, now).await.unwrap(), Vec::<NodeId>::new());
        report(Some(ControllerKeys {
            platform_key_id: "00".repeat(16),
            ..own.clone()
        }))
        .await;
        assert_eq!(ready_once(&f.ctl, now).await.unwrap(), Vec::<NodeId>::new());
        // Its own: ready, once, by the confirmed leader only; still not a voter.
        report(Some(own)).await;
        s.refuse_confirmations(true);
        assert!(ready_once(&f.ctl, now).await.is_err(), "leader only");
        assert_eq!(record(&s).await.state, MemberState::Learner);
        s.refuse_confirmations(false);
        assert_eq!(ready_once(&f.ctl, now).await.unwrap(), vec![2]);
        assert_eq!(ready_once(&f.ctl, now).await.unwrap(), Vec::<NodeId>::new());
        assert_eq!(record(&s).await.state, MemberState::Ready);
        assert_eq!(s.group().voters, std::collections::BTreeSet::from([1]));
    }

    /// A taken-over serving program (#571, S2-N7) gives no node the role `controller`: so at an
    /// administrator's next update of the node there is no member made, none for which it could have a
    /// peer key of its own pinned, and no keys given.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_serving_program_has_no_controller_made_of_a_node() {
        let f = fixture().await;
        let s = &f.ctl.store;
        // `c2` is a node with no membership, which could be made a controller.
        for k in [torngat_members::record_key(2), torngat_members::pin_key(2)] {
            s.delete(k.unwrap(), Precondition::None).await.unwrap();
        }
        edit_node(s, |n| n.spec.roles = [Role::Compute].into()).await;
        let serving = f.ctl.seam.clone();
        let writes = async |change: &dyn Fn(&mut torngat_api::node::Node)| {
            let k = keys::node(&c2()).unwrap();
            let v = serving.get(&k).await.unwrap().unwrap();
            let mut n: torngat_api::node::Node = serde_json::from_slice(&v.value).unwrap();
            change(&mut n);
            let value = serde_json::to_vec(&n).unwrap();
            serving
                .put(k, value, Precondition::Revision(v.revision))
                .await
        };
        // What the node reports it may write: that it holds no membership.
        writes(&|n| n.status.membership = Some(Default::default()))
            .await
            .unwrap();
        let wrote = writes(&|n| {
            n.spec.roles.insert(Role::Controller);
            n.spec.peer_address = Some(std::net::SocketAddr::from(([192, 0, 2, 66], 9999)));
        })
        .await;
        // What the operators' API asks at an update of the node.
        let (operators, node) = (serving.for_operators(), c2());
        let makes = || operators.member_create(&node, MemberKind::Controller, Default::default());
        assert!(makes().await.is_err());
        let members = torngat_members::read(s).await.unwrap();
        assert!(members.current(&c2()).unwrap().is_none());
        assert!(matches!(wrote, Err(torngat_store::StoreError::Refused(_))));
        // It is the role that was missing.
        edit_node(s, |n| {
            n.spec.roles.insert(Role::Controller);
            n.spec.peer_address = Some(std::net::SocketAddr::from(([192, 0, 2, 2], 7445)));
        })
        .await;
        makes().await.unwrap();
    }
}
