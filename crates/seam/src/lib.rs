//! The seam between the controller program and the serving program (#144 step 2, S2-2;
//! docs/ARCHITECTURE.md, "The controller's three programs").
//!
//! The serving code (the API, the control endpoint's handlers, the node index, the sync streams)
//! reaches the store only through a [`Seam`], the serving program's handle, and never through
//! `torngat_store::Store` (`the_serving_side_calls_no_store_but_through_the_seam`,
//! `crates/torngatd/tests/store_sides.rs`). Each call is checked against the caller's lists of
//! key prefixes before anything is read or written ([`SERVING_READS`], [`SERVING_WRITES`]): a key
//! or a prefix outside them is refused ([`StoreError::Refused`]), never filtered, and the refusal
//! is logged. A transaction's conditions are checked against the read list, its operations
//! against the write list, all before it is sent: one key outside makes the whole of it refused.
//!
//! The writes the lists leave out are the controller program's named operations
//! ([`operations`]), which check their evidence themselves on the controller program's side:
//! `Volume.DestroyKey`, `Node.RenewalToken`, `Node.Remove` (owner's decisions Q320 a, Q322 a,
//! Q323 a, Q331 a, Q332 a on #144); and, through the implementation a handle is given
//! ([`Operations`], [`Seam::with_operations`]), the two that sign, `Node.RenewCertificate` and
//! `Member.FirstCertificates` (S2-3a-1, owner's decisions Q363 a, Q365 c, Q366 a), and the
//! join's five, `Join.FileKey`, `Join.Begin`, `Join.Finish`, `Join.Resume` and
//! `Join.RenewWithToken` (S2-3a-2, owner's decisions Q371 a, Q372 a), and `Server.Certificate`
//! (Q364 c: a voter's own server certificates, from a CSR; no leadership asked); and, through the
//! implementation every controller's handle is given ([`PlatformKeyOperations`],
//! [`Seam::with_platform_key_operations`]), the one that uses the platform key, `Volume.Key`
//! (S2-3b, owner's decisions Q363 a, Q365 c, Q367 a); and, through the implementation the API's
//! handle is given ([`BackupOperations`], [`Seam::with_backup_operations`]), `Backup.Make`
//! (S2-5c, Q383 c); and, as plain functions like the three of
//! S2-2, the six on member records, `Members.Create`, `Members.MarkRemoving`, `Members.Renew`,
//! `Members.SetAddress`, `Members.MakeController` and `Members.EndWait`, and `AdminKeys.Replace`
//! and `Level.Hold` (#144 S2-3c). Each method of
//! the handle for them takes and answers plain data: no store, no closure, no key. No method of
//! the handle gives the store or Raft itself.
//!
//! In one process until S2-6 runs the programs apart. The seam's store calls (S2-5b), its
//! operations (S2-5c) and the eight of S2-3c (S2-5d) can already be spoken over a Unix socket:
//! [`server`] answers each call that comes in by a call of this handle, so the checks here are the
//! server's, and [`client`] gives the serving code the same calls on the other side.

#![forbid(unsafe_code)]

pub mod allocations;
pub mod bounds;
pub mod client;
mod on_node;
pub mod operations;
pub mod server;
pub mod wire;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use openraft::async_runtime::WatchReceiver as _;
use time::OffsetDateTime;
use torngat_api::node::MemberKind;
use torngat_api::{Name, Scope};
use torngat_members::Record;
use torngat_members::cleared::Mark;
use torngat_members::leader::{Read, ReadIndexError, ReadIndexed};
use torngat_members::level::Stored as LevelStored;
use torngat_store::{
    GroupView, Key, Kv, Leadership, LocalRead, NodeId, Precondition, Prefix, Rows, Store,
    StoreError, Transaction, TypeConfig, Unconfirmed, Versioned, Watch,
};
use uuid::Uuid;

pub use on_node::{compute_removal, on_node};
pub use operations::{
    AdminKey, AdminKeys, BACKUP_BUSY, BackupFuture, BackupOperations, BootQuote, Certificate,
    Challenge, EndWait, FileKeyJoin, FirstCertificates, KeyFuture, OpError, OpFuture, Operations,
    PlatformKeyOperations, SealedBackup, Secret, TpmAnswer, TpmJoin, VolumeKeyAnswer,
    VolumeKeyRecord,
};

/// Who calls the controller program through a seam.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Caller {
    /// The serving program (`torngatd serve`, user `torngat-serving`). The scheduling program
    /// (`torngatd schedule`) is the second caller, with lists of its own, in S2-4.
    Serving,
}

impl Caller {
    /// What it may read: a get, a list, a read of prefixes, a watch, a transaction's conditions.
    pub fn reads(self) -> &'static List {
        match self {
            Caller::Serving => &SERVING_READS,
        }
    }

    /// What it may write: a put, a delete, a transaction's operations.
    pub fn writes(self) -> &'static List {
        match self {
            Caller::Serving => &SERVING_WRITES,
        }
    }

    /// What it may read from this replica's copy without asking the leader
    /// ([`Seam::local_get`]): exact keys.
    pub fn local_gets(self) -> &'static [&'static str] {
        match self {
            Caller::Serving => SERVING_LOCAL_GETS,
        }
    }
}

/// A list of key prefixes, by whole segments (`platform/nodes` holds `platform/nodes/n1`, not
/// `platform/nodesx`): a key is on it when it lies under one of `allowed` and under none of `but`.
#[derive(Debug)]
pub struct List {
    pub allowed: &'static [&'static str],
    pub but: &'static [&'static str],
}

/// Whether `path` is `rule` or lies under it, by whole segments.
fn under(path: &str, rule: &str) -> bool {
    path.strip_prefix(rule)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

impl List {
    /// Whether the key `key` is on the list.
    pub fn holds_key(&self, key: &str) -> bool {
        self.allowed.iter().any(|a| under(key, a)) && !self.but.iter().any(|b| under(key, b))
    }

    /// Whether every key under `prefix` is on the list. A prefix wider than the list (`platform`
    /// for `platform/nodes`) or with a key of `but` under it (`platform/settings`) is not: such a
    /// read is refused, never cut down to what the list holds.
    pub fn holds_prefix(&self, prefix: &str) -> bool {
        self.allowed.iter().any(|a| under(prefix, a))
            && !self
                .but
                .iter()
                .any(|b| under(prefix, b) || under(b, prefix))
    }
}

/// What the serving program may read (owner's decisions on #144: the planned list of S2-1, with
/// `platform/bootchecks` (Q323's node removal reads it, and the API's member grant) and, of
/// `platform/raft`, the member view's four parts (Q324 a)). Not `keys/`, not the recovery record
/// (`platform/raft/recovery`), not the TPM vendor roots (`platform/settings/tpmroots`) nor a former
/// version's admin token (`platform/settings/admintoken`).
///
/// `platform/raft/peerkeys` is read for two things only: `Register` chooses a member's removal
/// step from its own pin (`takes_a_removal_step`), and the node index puts the leader's pinned
/// peer key (the SHA-256 of its public key, not a secret) in the instruction a joining member
/// gets.
pub const SERVING_READS: List = List {
    allowed: &[
        "compute",
        "images",
        "network",
        "ops",
        "storage",
        "platform/bootchecks",
        "platform/hostnetworks",
        "platform/jointokens",
        "platform/nodeidentities",
        "platform/noderegistrations",
        "platform/nodes",
        "platform/providernetworks",
        "platform/raft/cleared",
        "platform/raft/first",
        "platform/raft/members",
        "platform/raft/nextid",
        "platform/raft/peerkeys",
        "platform/roleremovals",
        "platform/settings",
        "platform/storagepools",
        "platform/synchistory",
        "platform/volumetypes",
    ],
    but: &["platform/settings/admintoken", "platform/settings/tpmroots"],
};

/// What the serving program may write (the planned list of S2-1; owner's decision Q331 a: no
/// exception). Nothing under `keys/`, `platform/nodeidentities`, `platform/bootchecks`,
/// `platform/raft`, nor the administrator keys and the level: those go through the controller
/// program's operations.
pub const SERVING_WRITES: List = List {
    allowed: &[
        "compute",
        "images",
        "network",
        "ops",
        "storage",
        "platform/hostnetworks",
        "platform/jointokens",
        "platform/noderegistrations",
        "platform/nodes",
        "platform/providernetworks",
        "platform/roleremovals",
        "platform/settings",
        "platform/storagepools",
        "platform/synchistory",
        "platform/volumetypes",
    ],
    but: &[
        "platform/settings/adminkeys",
        "platform/settings/admintoken",
        "platform/settings/level",
        "platform/settings/tpmroots",
    ],
};

/// What the serving program may read from its replica's copy without the leader: the
/// administrator keys, for the API's check on a member that does not lead (SECURITY-NOTES, the
/// local reads).
pub const SERVING_LOCAL_GETS: &[&str] = &["platform/settings/adminkeys"];

/// The scheduler's state as the leader's scheduling side last told it, read by the serving side
/// for `status.scheduler` on its own node (#157 PR B2, owner's decision Q361 a). Memory only:
/// never stored, no store call. In one process until the programs are split, when the seam must
/// carry it from the scheduling program to the serving program (docs/ARCHITECTURE.md, "The
/// controller's three programs"). Empty on a controller whose scheduler does not lead.
#[derive(Debug, Clone, Default)]
pub struct SchedulerStatusHandle(
    std::sync::Arc<std::sync::Mutex<Option<torngat_api::node::SchedulerStatus>>>,
);

impl SchedulerStatusHandle {
    /// Tells the state now (`None`: this controller's scheduler does not lead).
    pub fn set(&self, status: Option<torngat_api::node::SchedulerStatus>) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = status;
    }

    /// The state last told.
    pub fn get(&self) -> Option<torngat_api::node::SchedulerStatus> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// The serving program's handle on the store: every call checked against its lists first.
#[derive(Clone)]
pub struct Seam {
    store: Store,
    caller: Caller,
    /// The node of the controller this handle serves, which [`Seam::remove_node`] and
    /// [`Seam::renewal_token`] refuse; the one source of it for the API ([`Seam::node`]).
    node: Option<Name>,
    /// The controller program's operations that sign, the join's among them ([`Operations`]),
    /// on a controller that holds the CA.
    operations: Option<Arc<dyn Operations>>,
    /// The controller program's operation that uses the platform key, `Volume.Key`
    /// ([`PlatformKeyOperations`]), on every controller's handle.
    platform: Option<Arc<dyn PlatformKeyOperations>>,
    /// The controller program's backup, `Backup.Make` ([`BackupOperations`]), on the handle the
    /// API asks.
    backup: Option<Arc<dyn BackupOperations>>,
}

impl std::fmt::Debug for Seam {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Seam")
            .field("caller", &self.caller)
            .finish_non_exhaustive()
    }
}

impl Seam {
    /// The serving program's handle on `store`, for the controller on node `node` (`None`: a
    /// handle that serves no node of its own, such as the controller's internal one or a test's).
    pub fn serving(store: Store, node: Option<Name>) -> Self {
        Self {
            store,
            caller: Caller::Serving,
            node,
            operations: None,
            platform: None,
            backup: None,
        }
    }

    /// This handle, with the controller program's operations that sign (`torngat_controller`'s,
    /// on a controller that holds the CA). Without them, each is refused
    /// ([`OpError::Unimplemented`]).
    pub fn with_operations(mut self, operations: Arc<dyn Operations>) -> Self {
        self.operations = Some(operations);
        self
    }

    /// This handle, with the controller program's operation that uses the platform key
    /// (`torngat_controller`'s, given by `Controller::new`). Without it, `Volume.Key` is refused
    /// ([`OpError::Unimplemented`]).
    pub fn with_platform_key_operations(
        mut self,
        platform: Arc<dyn PlatformKeyOperations>,
    ) -> Self {
        self.platform = Some(platform);
        self
    }

    /// This handle, with the controller program's backup (`torngatd`'s). Without it,
    /// `Backup.Make` is refused ([`OpError::Unimplemented`]).
    pub fn with_backup_operations(mut self, backup: Arc<dyn BackupOperations>) -> Self {
        self.backup = Some(backup);
        self
    }

    /// The operations that sign, or the refusal `missing`.
    fn signing(&self, missing: &str) -> Result<&dyn Operations, OpError> {
        self.operations
            .as_deref()
            .ok_or_else(|| OpError::Unimplemented(missing.into()))
    }

    /// Whether this handle has `Node.RenewCertificate`: `Ok`, or its refusal. For a caller that
    /// refuses before it counts an attempt.
    pub fn renews_certificates(&self) -> Result<(), OpError> {
        self.signing(operations::NO_RENEWAL).map(drop)
    }

    /// Whether this handle has `Member.FirstCertificates`: `Ok`, or its refusal.
    pub fn issues_member_certificates(&self) -> Result<(), OpError> {
        self.signing(operations::NO_MEMBER_CERTIFICATES).map(drop)
    }

    /// The node of the controller this handle serves: the API refuses to remove it or to make a
    /// renewal token for it, and so do the operations.
    pub fn node(&self) -> Option<&Name> {
        self.node.as_ref()
    }

    pub fn caller(&self) -> Caller {
        self.caller
    }

    /// `Ok` when `allowed`, else the refusal of `what` on `path`, logged.
    fn check(&self, allowed: bool, what: &str, path: &str) -> Result<(), StoreError> {
        if allowed {
            return Ok(());
        }
        tracing::error!(caller = ?self.caller, what, key = path,
            "a call outside the caller's list was refused");
        Err(StoreError::Refused(format!(
            "{:?} may not {what} {path}",
            self.caller
        )))
    }

    fn may_read_key(&self, key: &Key) -> Result<(), StoreError> {
        let k = key.as_str();
        self.check(self.caller.reads().holds_key(k), "read", k)
    }

    fn may_read_prefix(&self, prefix: &Prefix) -> Result<(), StoreError> {
        let p = prefix.as_str();
        self.check(self.caller.reads().holds_prefix(p), "read the prefix", p)
    }

    fn may_write(&self, key: &Key) -> Result<(), StoreError> {
        let k = key.as_str();
        self.check(self.caller.writes().holds_key(k), "write", k)
    }

    /// `Get`: as [`Store::get`].
    pub async fn get(&self, key: &Key) -> Result<Option<Versioned>, StoreError> {
        self.may_read_key(key)?;
        self.store.get(key).await
    }

    /// `List`: as [`Store::list`].
    pub async fn list(
        &self,
        prefix: &Prefix,
        start_after: Option<&Key>,
        limit: usize,
    ) -> Result<Rows, StoreError> {
        self.may_read_prefix(prefix)?;
        self.store.list(prefix, start_after, limit).await
    }

    /// `ReadPrefixes`: as [`Store::read_prefixes`], every prefix checked before any is read.
    pub async fn read_prefixes(
        &self,
        prefixes: &[Prefix],
    ) -> Result<(Rows, Option<u64>), StoreError> {
        for p in prefixes {
            self.may_read_prefix(p)?;
        }
        self.store.read_prefixes(prefixes).await
    }

    /// `Watch`: as [`Store::watch_any`], every prefix checked first.
    pub fn watch_any(&self, prefixes: Vec<Prefix>) -> Result<Watch, StoreError> {
        for p in &prefixes {
            self.may_read_prefix(p)?;
        }
        Ok(self.store.watch_any(prefixes))
    }

    /// `LocalGet`: as [`Store::local_get`] (not linearizable), for the keys of
    /// [`Caller::local_gets`] only.
    pub fn local_get(&self, key: &Key) -> Result<LocalRead, StoreError> {
        let k = key.as_str();
        self.check(
            self.caller.local_gets().contains(&k),
            "read from its copy",
            k,
        )?;
        self.store.local_get(key)
    }

    /// `ConfirmLeader`: as [`Store::confirm_leader`].
    pub async fn confirm_leader(&self) -> Result<(), StoreError> {
        self.store.confirm_leader().await
    }

    /// `ConfirmLeader`: as [`Store::confirm_leader_index`], the read index of the confirmation.
    pub async fn confirm_leader_index(&self) -> Result<u64, StoreError> {
        self.store.confirm_leader_index().await
    }

    /// `ReadBehindLeader`: `source`'s read behind a read index of the leader
    /// ([`ReadIndexed::read_prefixes`]), every prefix checked against the read list first, as
    /// [`Seam::read_prefixes`] does. A refusal is the store's ([`StoreError::Refused`]), boxed.
    /// Across the seam's socket it crosses as `unavailable`, as every failure of that call
    /// (`seam.proto`); the reason stays in the server's log.
    pub async fn read_behind_leader(
        &self,
        source: &dyn ReadIndexed,
        prefixes: Vec<Prefix>,
        deadline: tokio::time::Instant,
    ) -> Result<Read, ReadIndexError> {
        for p in &prefixes {
            self.may_read_prefix(p)?;
        }
        source.read_prefixes(prefixes, deadline).await
    }

    /// `ConfirmLeader`: as [`Store::confirm_leader_index_within`].
    pub async fn confirm_leader_index_within(
        &self,
        quorum: Duration,
        apply: Duration,
    ) -> Result<u64, Unconfirmed> {
        self.store.confirm_leader_index_within(quorum, apply).await
    }

    /// `View`: Raft's view of this replica ([`View`]).
    pub fn view(&self) -> View {
        View {
            store: self.store.clone(),
        }
    }

    /// `Put`: as [`Store::put`], for a key of the write list.
    pub async fn put(
        &self,
        key: Key,
        value: Vec<u8>,
        precondition: Precondition,
    ) -> Result<u64, StoreError> {
        self.may_write(&key)?;
        self.store.put(key, value, precondition).await
    }

    /// `Delete`: as [`Store::delete`], for a key of the write list.
    pub async fn delete(&self, key: Key, precondition: Precondition) -> Result<u64, StoreError> {
        self.may_write(&key)?;
        self.store.delete(key, precondition).await
    }

    /// `Transact`: as [`Store::transact`]. Each condition's key must be on the read list and each
    /// operation's on the write list; one that is not refuses the whole of it, before it is sent.
    pub async fn transact(&self, txn: Transaction) -> Result<u64, StoreError> {
        for c in &txn.conditions {
            self.may_read_key(c.key())?;
        }
        for o in &txn.operations {
            self.may_write(o.key())?;
        }
        self.store.transact(txn).await
    }

    /// `Members.Create` ([`operations::create_member`]): the new record's id.
    pub async fn member_create(&self, node: &Name, kind: MemberKind) -> Result<NodeId, OpError> {
        operations::create_member(&self.store, node, kind, OffsetDateTime::now_utc()).await
    }

    /// `Members.MarkRemoving` ([`operations::mark_member_removing`]): the record as written.
    pub async fn member_mark_removing(
        &self,
        id: NodeId,
        kind: MemberKind,
    ) -> Result<Record, OpError> {
        operations::mark_member_removing(&self.store, id, kind, OffsetDateTime::now_utc()).await
    }

    /// `Members.Renew` ([`operations::renew_member`]): the record's id and the record as written.
    pub async fn member_renew(&self, node: &Name) -> Result<(NodeId, Record), OpError> {
        operations::renew_member(&self.store, node, OffsetDateTime::now_utc()).await
    }

    /// `Members.SetAddress` ([`operations::set_member_address`]): the record as written.
    pub async fn member_set_address(
        &self,
        id: NodeId,
        address: SocketAddr,
    ) -> Result<Record, OpError> {
        operations::set_member_address(&self.store, id, address).await
    }

    /// `Members.MakeController` ([`operations::make_member_controller`]): the record as written.
    pub async fn member_make_controller(&self, id: NodeId) -> Result<Record, OpError> {
        operations::make_member_controller(&self.store, id, OffsetDateTime::now_utc()).await
    }

    /// `Members.EndWait` ([`operations::end_member_wait`]): the record and the mark as stored.
    pub async fn member_end_wait(
        &self,
        node: &Name,
        id: NodeId,
        ending: EndWait,
    ) -> Result<(Record, Mark), OpError> {
        operations::end_member_wait(&self.store, node, id, ending, OffsetDateTime::now_utc()).await
    }

    /// `AdminKeys.Replace` ([`operations::replace_admin_keys`]).
    pub async fn replace_admin_keys(&self, keys: &AdminKeys, revision: u64) -> Result<(), OpError> {
        operations::replace_admin_keys(&self.store, keys, revision).await
    }

    /// `Level.Hold` ([`operations::set_level_hold`]): what is stored after.
    pub async fn set_level_hold(&self, hold: bool) -> Result<LevelStored, OpError> {
        operations::set_level_hold(&self.store, hold).await
    }

    /// `Volume.DestroyKey` ([`operations::destroy_volume_key`]).
    pub async fn destroy_volume_key(
        &self,
        scope: &Scope,
        name: &Name,
        uid: Uuid,
    ) -> Result<(), OpError> {
        operations::destroy_volume_key(&self.store, scope, name, uid).await
    }

    /// `Node.RenewalToken` ([`operations::set_renewal_token`]): whether it replaced one.
    pub async fn renewal_token(
        &self,
        node: &Name,
        record: torngat_pki::RenewalTokenRecord,
    ) -> Result<bool, OpError> {
        operations::set_renewal_token(&self.store, self.node.as_ref(), node, record).await
    }

    /// `Node.Remove` ([`operations::remove_node`]).
    pub async fn remove_node(&self, node: &Name) -> Result<(), OpError> {
        operations::remove_node(&self.store, self.node.as_ref(), node).await
    }

    /// `Node.RenewCertificate` ([`Operations::renew_certificate`]).
    pub async fn renew_certificate(
        &self,
        node: Name,
        caller: Uuid,
        csr_der: Vec<u8>,
    ) -> Result<Certificate, OpError> {
        self.signing(operations::NO_RENEWAL)?
            .renew_certificate(node, caller, csr_der)
            .await
    }

    /// `Member.FirstCertificates` ([`Operations::first_certificates`]).
    pub async fn first_certificates(
        &self,
        node: Name,
        cert_der: Vec<u8>,
        peer_csr_der: Vec<u8>,
        controller_csr_der: Vec<u8>,
    ) -> Result<FirstCertificates, OpError> {
        self.signing(operations::NO_MEMBER_CERTIFICATES)?
            .first_certificates(node, cert_der, peer_csr_der, controller_csr_der)
            .await
    }

    /// `Volume.Key` ([`PlatformKeyOperations::volume_key`]): the key or the refusal, with the
    /// store writes proposed for the call (0 and [`OpError::Unimplemented`] without the
    /// operation).
    pub async fn volume_key(
        &self,
        node: Name,
        caller: Uuid,
        scope: Scope,
        name: Name,
        uid: Uuid,
    ) -> VolumeKeyAnswer {
        match &self.platform {
            Some(p) => p.volume_key(node, caller, scope, name, uid).await,
            None => VolumeKeyAnswer {
                writes: 0,
                key: Err(OpError::Unimplemented(operations::NO_VOLUME_KEYS.into())),
            },
        }
    }

    /// `Backup.Make` ([`BackupOperations::make_backup`]): the backup sealed for the recovery code,
    /// `None` without one.
    pub async fn make_backup(&self) -> Result<Option<SealedBackup>, OpError> {
        match &self.backup {
            Some(b) => b.make_backup().await,
            None => Err(OpError::Unimplemented(operations::NO_BACKUPS.into())),
        }
    }

    /// `Join.FileKey` ([`Operations::join_file_key`]).
    pub async fn join_file_key(&self, join: FileKeyJoin) -> Result<Certificate, OpError> {
        self.signing(operations::NO_JOIN)?.join_file_key(join).await
    }

    /// `Join.Begin` ([`Operations::join_begin`]).
    pub async fn join_begin(&self, join: TpmJoin) -> Result<Challenge, OpError> {
        self.signing(operations::NO_JOIN)?.join_begin(join).await
    }

    /// `Join.Finish` ([`Operations::join_finish`]).
    pub async fn join_finish(&self, answer: TpmAnswer) -> Result<Certificate, OpError> {
        self.signing(operations::NO_JOIN)?.join_finish(answer).await
    }

    /// `Join.Resume` ([`Operations::join_resume`]).
    pub async fn join_resume(
        &self,
        node: Name,
        csr_der: Vec<u8>,
        peer: Option<std::net::SocketAddr>,
    ) -> Result<Certificate, OpError> {
        self.signing(operations::NO_JOIN)?
            .join_resume(node, csr_der, peer)
            .await
    }

    /// `Join.RenewWithToken` ([`Operations::join_renew_with_token`]).
    pub async fn join_renew_with_token(
        &self,
        token: Secret,
        csr_der: Vec<u8>,
        peer: Option<std::net::SocketAddr>,
    ) -> Result<Certificate, OpError> {
        self.signing(operations::NO_JOIN)?
            .join_renew_with_token(token, csr_der, peer)
            .await
    }

    /// `Server.Certificate` ([`Operations::server_certificate`]).
    pub async fn server_certificate(
        &self,
        role: torngat_pki::ServerRole,
        csr_der: Vec<u8>,
    ) -> Result<Certificate, OpError> {
        self.signing(operations::NO_SERVER_CERTIFICATES)?
            .server_certificate(role, csr_der)
            .await
    }
}

impl Leadership for Seam {
    fn id(&self) -> NodeId {
        self.store.id()
    }
    fn known_leader(&self) -> Option<NodeId> {
        self.store.known_leader()
    }
}

impl Kv for Seam {
    fn get(&self, key: &Key) -> impl Future<Output = Result<Option<Versioned>, StoreError>> + Send {
        Seam::get(self, key)
    }
    fn list(
        &self,
        prefix: &Prefix,
        start_after: Option<&Key>,
        limit: usize,
    ) -> impl Future<Output = Result<Rows, StoreError>> + Send {
        Seam::list(self, prefix, start_after, limit)
    }
    fn read_prefixes(
        &self,
        prefixes: &[Prefix],
    ) -> impl Future<Output = Result<(Rows, Option<u64>), StoreError>> + Send {
        Seam::read_prefixes(self, prefixes)
    }
    fn put(
        &self,
        key: Key,
        value: Vec<u8>,
        precondition: Precondition,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send {
        Seam::put(self, key, value, precondition)
    }
    fn delete(
        &self,
        key: Key,
        precondition: Precondition,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send {
        Seam::delete(self, key, precondition)
    }
    fn transact(&self, txn: Transaction) -> impl Future<Output = Result<u64, StoreError>> + Send {
        Seam::transact(self, txn)
    }
    fn confirm_leader(&self) -> impl Future<Output = Result<(), StoreError>> + Send {
        Seam::confirm_leader(self)
    }
}

/// Raft's view of one replica, as the serving program may see it: who it is, who leads, whether
/// it votes, how far it applied. No key and no value; nothing it gives changes Raft.
#[derive(Clone)]
pub struct View {
    store: Store,
}

impl std::fmt::Debug for View {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("View")
            .field("id", &self.store.id())
            .finish_non_exhaustive()
    }
}

/// The changes of a replica's Raft view ([`View::changes`]).
pub struct Changes(openraft::alias::WatchReceiverOf<TypeConfig, openraft::RaftMetrics<TypeConfig>>);

impl std::fmt::Debug for Changes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Changes")
    }
}

impl Changes {
    /// Whether Raft stopped on this replica (the store closes, or a fault): no change comes.
    pub fn stopped(&self) -> bool {
        self.0.borrow_watched().running_state.is_err()
    }

    /// Waits for the next change: `false` once none can come.
    pub async fn changed(&mut self) -> bool {
        self.0.changed().await.is_ok()
    }
}

impl View {
    pub fn id(&self) -> NodeId {
        self.store.id()
    }

    /// As [`Store::known_leader`].
    pub fn known_leader(&self) -> Option<NodeId> {
        self.store.known_leader()
    }

    /// As [`Store::believes_leader`].
    pub fn believes_leader(&self) -> bool {
        self.store.believes_leader()
    }

    /// Whether this replica is a voter of the effective membership ([`Store::membership`]).
    pub fn votes(&self) -> bool {
        self.store.membership().voters.contains(&self.store.id())
    }

    /// As [`Store::group`].
    pub fn group(&self) -> GroupView {
        self.store.group()
    }

    /// As [`Store::progress`]: for diagnostics only.
    pub fn progress(&self) -> (u64, u64, u64) {
        self.store.progress()
    }

    /// The longest election timeout of Raft's settings.
    pub fn election_timeout_max(&self) -> Duration {
        Duration::from_millis(self.store.raft().config().election_timeout_max)
    }

    /// The changes of this view, from now.
    pub fn changes(&self) -> Changes {
        Changes(self.store.raft().metrics())
    }

    /// Waits until this replica has applied every entry up to `index`, at most until `deadline`
    /// (Raft's own wait, as the node index waited before S2-2: it reads nothing after it, so it is
    /// not the client's wait before a local read, whose callers the store's tests pin): `false` at
    /// the deadline or once Raft stops.
    pub async fn applied_up_to(&self, index: u64, deadline: tokio::time::Instant) -> bool {
        let wait = deadline.saturating_duration_since(tokio::time::Instant::now());
        self.store
            .raft()
            .wait(Some(wait))
            .applied_index_at_least(Some(index), "the identities' read is queued for the watch")
            .await
            .is_ok()
    }
}

#[cfg(test)]
mod tests;
