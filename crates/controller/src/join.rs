//! Node enrollment: a join token plus a CSR become a node certificate and an identity record.
//!
//! Two ways in:
//! - `Join`: the key is in a file. Only allowed when the cluster's [`TpmPolicy`] does not
//!   require TPMs.
//! - `BeginTpmJoin` / `FinishTpmJoin`: the key is in a TPM, proven by attestation
//!   (`torngat-attest`): the TPM's endorsement key is trusted (vendor anchor, or a pin on the
//!   token), an attestation key in that TPM answers a credential challenge, and certifies the node
//!   key as non-exportable. While the cluster requires TPMs, a node that says its root file
//!   system is not sealed to its TPM is refused first ([`check_root_disk`]). The same attestation
//!   key quotes the node's boot ([`crate::boot::at_join`]): while the cluster requires boot proof,
//!   a join without one, or whose proof fails, is refused; the key is recorded in the identity.
//!
//! Order matters. Everything that can be checked without side effects is checked before the token
//! is consumed: a malformed or unproven request never burns a token. Then one write
//! ([`enroll_in_one_write`]), all of it or none: the token is deleted at the revision that was
//! checked (single use, even under concurrent joins), the identity record is created and so is the
//! node record (phase `joining`, with the roles of the automatic setup, `platform/settings/newnodes`,
//! or none: #167), on condition that the name has neither an identity nor a node record (a name is
//! enrolled at most once) and that the setting is as it was read. A join cut at any point enrolled
//! its node with its record and its roles and spent its token, or did none of it; one that lost its
//! name to another in between leaves its token as it was.
//!
//! Retries: a node whose join committed but whose response was lost calls `ResumeJoin` with the
//! same key. Within [`RETRY_WINDOW`] of enrollment, a CSR for exactly the enrolled key gets a fresh
//! certificate without a token. That is safe: the certificate is useless without the private key,
//! and the CSR signature proves the caller holds it.
//!
//! `RenewWithToken`: an enrolled node, also one whose certificate has expired (it cannot use the
//! control endpoint), gets a certificate for its enrolled key with a renewal token an admin made
//! for it ([`identity::redeem`]). Attempts are limited to one a minute per source (IPv4 address or
//! IPv6 /64), refused or not ([`SourceLimit`]), and every refusal about the token or the node gets
//! one answer. There is no limit per node: guessing a 256-bit secret is hopeless anyway, and a
//! limit by node name would let anyone who knows the name hold back that node's renewal.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use time::OffsetDateTime;
use tonic::{Request, Response, Status};
use torngat_api::Name;
use torngat_api::node::{NodePhase, NodeStatus, Role};
use torngat_api::settings::NewNodes;
use torngat_pki::{Ca, Issued, JoinTokenRecord, KeyStorage, NodeIdentity, TpmPolicy};
use torngat_proto::API_VERSION;
use torngat_proto::v1::join_server::Join;
use torngat_proto::v1::{
    JoinRequest, JoinResponse, RenewWithTokenRequest, ResumeJoinRequest, TpmChallenge,
    TpmJoinAnswer, TpmJoinRequest,
};
use torngat_store::{
    Cached, Condition, Key, Operation, Precondition, Store, StoreError, Transaction,
};

use crate::identity::{self, ResignError};
use crate::keys;
use crate::service::{RENEWAL_INTERVAL, internal, new_node, store_err};

/// Largest join message accepted by the transport: the answer of `FinishTpmJoin` carries the
/// node's boot event log, up to [`torngat_attest::boot::MAX_LOG_BYTES`] (1 MiB), with room for the
/// rest. Every other join message is refused over
/// [`torngat_proto::codec::MAX_JOIN_MESSAGE_BYTES`] (16 KiB) before it is decoded: a CSR is well
/// under 1 KiB, an EK certificate a few KiB.
pub const MAX_JOIN_REQUEST: usize = torngat_attest::boot::MAX_LOG_BYTES + 64 * 1024;
/// How long after enrolling a node may fetch its certificate again without a token (lost answer).
pub const RETRY_WINDOW: time::Duration = time::Duration::hours(1);
/// Join requests handled at once across all callers; more are shed.
pub const MAX_CONCURRENT_JOINS: usize = 16;
/// Pending connections on the join endpoint ([`crate::tls::listen`]): 128, what `TcpListener::bind`
/// gave before, now set rather than left to the library. Nodes join one by one or a rack at a time,
/// not as a fleet, and anyone can connect here: a longer queue would only let a flood hold more
/// connections for the accept loop to take and shed ([`JOIN_HANDSHAKES`]).
pub const JOIN_BACKLOG: u32 = 128;
/// TLS handshakes in progress on the join endpoint: at most 256 at once (more connections are
/// closed), 10 seconds each.
pub const JOIN_HANDSHAKES: crate::tls::Handshakes = crate::tls::Handshakes {
    max: 256,
    timeout: Duration::from_secs(10),
};
/// How long a TPM challenge stays open, and how many may be open at once.
pub const CHALLENGE_TTL: Duration = Duration::from_secs(120);
pub const MAX_CHALLENGES: usize = 64;

/// A TPM join between its two steps.
struct PendingJoin {
    attest: torngat_attest::Pending,
    node: Name,
    csr_der: Vec<u8>,
    token_key: Key,
    /// The token's revision when it was checked: the join's write is conditional on it.
    token_revision: u64,
    token_rec: JoinTokenRecord,
    ek_sha256: String,
    expires: Instant,
}

#[derive(Clone)]
pub struct JoinService {
    store: Store,
    ca: Arc<Ca>,
    /// The CA certificates (DER) trusted to issue TPM endorsement key certificates, as the store
    /// keeps them ([`crate::tpm_roots`]), read again after at most
    /// [`torngat_store::cached::MAX_AGE`]; `None` when they are missing or unreadable.
    tpm_roots: Arc<Cached<Option<Vec<Vec<u8>>>>>,
    pending: Arc<Mutex<HashMap<String, PendingJoin>>>,
    /// `RenewWithToken` attempts, by source.
    renewal_sources: Arc<SourceLimit>,
}

/// Where a request comes from, for [`SourceLimit`]: an IPv4 address, or an IPv6 /64 (what one
/// host usually has to itself).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Source {
    V4(Ipv4Addr),
    V6([u8; 8]),
}

impl Source {
    pub(crate) fn of(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(a) => Self::V4(a),
            IpAddr::V6(a) => match a.to_ipv4_mapped() {
                // An IPv4 client of a dual-stack socket.
                Some(v4) => Self::V4(v4),
                None => {
                    let mut net = [0; 8];
                    net.copy_from_slice(&a.octets()[..8]);
                    Self::V6(net)
                }
            },
        }
    }
}

/// Sources remembered at most: past it the oldest is forgotten (see [`SourceLimit::allow`]).
pub const MAX_RENEWAL_SOURCES: usize = 4096;

/// At most one `RenewWithToken` attempt per [`Source`] per [`RENEWAL_INTERVAL`], refused or not.
/// It bounds the work strangers can make; it guards no secret (256 random bits). Entries are kept
/// in the order they came, so that expired ones are dropped from the front without a scan.
#[derive(Debug)]
pub(crate) struct SourceLimit {
    max: usize,
    seen: Mutex<Seen>,
}

/// The sources of a [`SourceLimit`]: when each last tried, and the same in the order they came.
#[derive(Debug, Default)]
struct Seen {
    last: HashMap<Source, Instant>,
    order: VecDeque<(Source, Instant)>,
}

impl Default for SourceLimit {
    fn default() -> Self {
        Self::with_max(MAX_RENEWAL_SOURCES)
    }
}

impl SourceLimit {
    pub(crate) fn with_max(max: usize) -> Self {
        Self {
            max: max.max(1),
            seen: Mutex::default(),
        }
    }

    /// Takes `source`'s attempt at `now`, unless it had one less than [`RENEWAL_INTERVAL`]
    /// before. Once it holds its maximum of sources, the oldest is forgotten rather than the
    /// newcomer refused: refusing would let whoever has that many addresses keep every node from
    /// renewing, while forgetting only lets such a caller try somewhat more often, which the
    /// endpoint's concurrency limit still bounds.
    pub(crate) fn allow(&self, source: Source, now: Instant) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        let Seen { last, order } = &mut *seen;
        // Expired ones, from the front; then, only to make room for a newcomer, the oldest.
        while let Some(&(s, t)) = order.front() {
            let expired = now.saturating_duration_since(t) >= RENEWAL_INTERVAL;
            if !expired && (last.contains_key(&source) || last.len() < self.max) {
                break;
            }
            order.pop_front();
            if last.get(&s) == Some(&t) {
                last.remove(&s);
            }
        }
        if last.contains_key(&source) {
            return false;
        }
        last.insert(source, now);
        order.push_back((source, now));
        true
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last
            .len()
    }
}

impl std::fmt::Debug for JoinService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinService").finish_non_exhaustive()
    }
}

impl JoinService {
    /// Joins to the cluster of `store`, whose CA is `ca`; TPM vendor roots as the store keeps
    /// them.
    pub fn new(store: Store, ca: Arc<Ca>) -> Result<Self, torngat_store::KeyError> {
        Ok(Self {
            store,
            ca,
            tpm_roots: Arc::new(Cached::new(crate::tpm_roots::key()?)),
            pending: Arc::default(),
            renewal_sources: Arc::default(),
        })
    }

    /// The TPM vendor roots: refused (fail closed) when the store does not answer, or holds
    /// none or none this version reads.
    async fn tpm_roots(&self) -> Result<Arc<Option<Vec<Vec<u8>>>>, Status> {
        let roots = self
            .tpm_roots
            .get(&self.store, |v| {
                v.and_then(|v| crate::tpm_roots::decode(v).ok())
            })
            .await
            .map_err(store_err)?;
        if roots.is_none() {
            return Err(internal(
                "the TPM vendor roots are missing from the store, or unreadable",
            ));
        }
        Ok(roots)
    }

    async fn policy(&self) -> Result<TpmPolicy, Status> {
        let k = keys::tpm_policy().map_err(internal)?;
        match self.store.get(&k).await.map_err(store_err)? {
            Some(v) => serde_json::from_slice(&v.value).map_err(internal),
            None => Ok(TpmPolicy::default()),
        }
    }

    /// The token (its key, the revision read, its record), if it admits `node` with `secret` now;
    /// and the name must be free.
    async fn check_token(
        &self,
        token_id: &str,
        secret: &[u8],
        node: &Name,
    ) -> Result<(Key, u64, JoinTokenRecord), Status> {
        if !torngat_pki::token::valid_id(token_id) {
            return Err(denied());
        }
        let tkey = keys::join_token(token_id).map_err(|_| denied())?;
        let Some(tv) = self.store.get(&tkey).await.map_err(store_err)? else {
            return Err(denied());
        };
        let rec: JoinTokenRecord = serde_json::from_slice(&tv.value).map_err(internal)?;
        if !rec.admits(secret, node, OffsetDateTime::now_utc()) {
            return Err(denied());
        }
        let ikey = keys::node_identity(node).map_err(internal)?;
        let nkey = keys::node(node).map_err(internal)?;
        if self.store.get(&ikey).await.map_err(store_err)?.is_some()
            || self.store.get(&nkey).await.map_err(store_err)?.is_some()
        {
            return Err(Status::already_exists("node name is already in use"));
        }
        Ok((tkey, tv.revision, rec))
    }

    /// Signs a node certificate, only while this controller is the confirmed leader (leader-only
    /// work: `Join` and `FinishTpmJoin` give it only once their writes are committed,
    /// `ResumeJoin` right after).
    async fn issue(&self, csr_der: &[u8], node: &Name) -> Result<Issued, Status> {
        self.store.confirm_leader().await.map_err(store_err)?;
        self.ca
            .sign_node_csr(csr_der, node)
            .map_err(|e| Status::invalid_argument(e.to_string()))
    }
}

/// Where the automatic setup is stored ([`NewNodes`], #167): the roles a new node receives at its
/// join. Read here, in the join's write, and nowhere else in the controller: nothing reads it for
/// a node that has a record, so an administrator's later change of a node's roles is never undone.
/// The API's settings file names the key too, for the administrator's `GET` and `PUT` (source
/// check `the_setting_is_read_only_in_the_join`).
fn new_nodes_key() -> Result<Key, torngat_store::KeyError> {
    Key::new("platform", ["settings", "newnodes"])
}

/// The automatic setup as one join read it: the roles it gives, and the condition that keeps the
/// join's write to that reading (the setting at the revision read, or still absent).
struct Setup {
    roles: BTreeSet<Role>,
    condition: Condition,
    /// Why the stored value could not be read, if it could not: it then gives no role.
    unreadable: Option<String>,
}

impl Setup {
    /// Reads the setting for a join. Absent: no role. A value that cannot be read (another version
    /// or shape, a role that makes a member of the store) gives no role, never a guess, and keeps
    /// why ([`Setup::log`]). Either way the write is conditional on the value as read.
    async fn read(store: &Store) -> Result<Self, Status> {
        let key = new_nodes_key().map_err(internal)?;
        Ok(match store.get(&key).await.map_err(store_err)? {
            None => Self {
                roles: BTreeSet::new(),
                condition: Condition::Absent { key },
                unreadable: None,
            },
            Some(v) => {
                let (roles, unreadable) = match NewNodes::decode(&v.value) {
                    Ok(s) => (s.roles().clone(), None),
                    Err(error) => (BTreeSet::new(), Some(error)),
                };
                Self {
                    roles,
                    condition: Condition::Revision {
                        key,
                        revision: v.revision,
                    },
                    unreadable,
                }
            }
        })
    }

    /// Logs, for `node`'s join, a value that could not be read. Called once per join, for the
    /// reading of the try that ends it.
    fn log(&self, node: &Name) {
        if let Some(error) = &self.unreadable {
            tracing::error!(%node, %error,
                "the setting for new nodes cannot be read: the node joins with no role");
        }
    }
}

/// Spends the join token at `tkey`, records `ident` as `node`'s identity and makes `node`'s record
/// (phase `joining`: #167, owner's decision Q263 a) with the roles of the automatic setup
/// ([`Setup`]; none when it is absent or cannot be read), in one write: all or none. Its
/// conditions: the token is still at `revision` (the one that was checked: not used,
/// deleted or changed since), the name has neither an identity nor a node record (a name is
/// enrolled at most once; [`JoinService::check_token`] read both, and this makes it hold at the
/// write), and the setting is as it was read. A join that lost its name in between leaves its
/// token as it was. A setting changed in between is read again and the write tried again, at
/// most [`SETUP_TRIES`] times in all. How each failure is answered: [`write_failed`]. Returns
/// the roles the node was given.
pub(crate) async fn enroll_in_one_write(
    store: &Store,
    tkey: Key,
    revision: u64,
    token_id: &str,
    node: &Name,
    ident: &NodeIdentity,
) -> Result<BTreeSet<Role>, Status> {
    enroll_with(store, tkey, revision, token_id, node, ident, async || {}).await
}

/// [`enroll_in_one_write`], with `between` run after each reading of the setup and before its
/// write: the place where a test changes the setting, as another administrator would.
async fn enroll_with(
    store: &Store,
    tkey: Key,
    revision: u64,
    token_id: &str,
    node: &Name,
    ident: &NodeIdentity,
    mut between: impl AsyncFnMut(),
) -> Result<BTreeSet<Role>, Status> {
    let mut tries = 0;
    loop {
        tries += 1;
        let setup = Setup::read(store).await?;
        between().await;
        let txn = enrollment(&tkey, revision, node, ident, &setup)?;
        match store.transact(txn).await {
            Err(e) if tries < SETUP_TRIES && only_setup_failed(&e) => {}
            done => {
                // Only a join that wrote this reading, or may have: a refused one gives nothing.
                if done.as_ref().map_or_else(may_be_committed, |_| true) {
                    setup.log(node);
                }
                return done
                    .map(|_| setup.roles)
                    .map_err(|e| write_failed(token_id, node, e));
            }
        }
    }
}

/// The write of [`enroll_in_one_write`] for one reading of the setup.
fn enrollment(
    tkey: &Key,
    revision: u64,
    node: &Name,
    ident: &NodeIdentity,
    setup: &Setup,
) -> Result<Transaction, Status> {
    let ikey = keys::node_identity(node).map_err(internal)?;
    let nkey = keys::node(node).map_err(internal)?;
    let value = serde_json::to_vec(ident).map_err(internal)?;
    // Roles only from an administrator: the automatic setup's. `joining` until the node's first
    // `Register`.
    let status = NodeStatus {
        phase: NodePhase::Joining,
        ..NodeStatus::default()
    };
    let record = new_node(node, setup.roles.clone(), status);
    let record = serde_json::to_vec(&record).map_err(internal)?;
    // The token's condition first, the name's two next, the setup's last: `write_failed` reads
    // the positions.
    Ok(Transaction::new(
        vec![
            Condition::Revision {
                key: tkey.clone(),
                revision,
            },
            Condition::Absent { key: ikey.clone() },
            Condition::Absent { key: nkey.clone() },
            setup.condition.clone(),
        ],
        vec![
            Operation::Delete { key: tkey.clone() },
            Operation::Put { key: ikey, value },
            Operation::Put {
                key: nkey,
                value: record,
            },
        ],
    ))
}

/// Position of the token's condition in [`enroll_in_one_write`]'s write; the name's two follow it.
const TOKEN_CONDITION: usize = 0;
/// Position of the setup's condition in that write: after the name's.
const SETUP_CONDITION: usize = 3;
/// How many times a join reads the setup and tries its write when only the setup changed.
const SETUP_TRIES: usize = 3;

/// The write's outcome is not known: the stop, the failure or the store's deadline can come after
/// the entry was appended or committed, or the answer be lost ([`not_confirmed`]).
fn may_be_committed(e: &StoreError) -> bool {
    matches!(
        e,
        StoreError::Closed | StoreError::Raft(_) | StoreError::Io(_) | StoreError::Unavailable
    )
}

/// The write failed only because the setup changed since it was read.
fn only_setup_failed(e: &StoreError) -> bool {
    matches!(e, StoreError::ConditionFailed { failed }
        if !failed.is_empty() && failed.iter().all(|f| f.position == SETUP_CONDITION))
}

/// The roles a join gave, as its log line says them: `none`, or the names and where they came
/// from (`compute, from the automatic setup`).
fn given(roles: &BTreeSet<Role>) -> String {
    if roles.is_empty() {
        return "none".into();
    }
    let names: Vec<&str> = roles.iter().map(|r| r.name()).collect();
    format!("{}, from the automatic setup", names.join(", "))
}

/// The answer when the join's one write ([`enroll_in_one_write`]) failed with `e`.
/// - A failed condition is definite, nothing was written. The token's (alone or with others):
///   the token was used, deleted or changed since it was checked, [`denied`]. Otherwise the
///   name's (with the setup's or not): another join took it, and the token is untouched. Only
///   the setup's (it kept changing): `ABORTED`, retry; the token is untouched.
/// - `Closed`, `Raft`, `Io`, `Unavailable`: the stop, the failure or the store's deadline can
///   come after the entry was appended or committed, or the answer be lost: [`not_confirmed`].
/// - Anything else as any store error ([`store_err`]): `NotLeader` is answered before anything
///   is proposed ("retry"); an invalid or oversized write is a fault of this code (internal).
fn write_failed(token_id: &str, node: &Name, e: StoreError) -> Status {
    if only_setup_failed(&e) {
        return Status::aborted("the setting for new nodes changed during the join: retry");
    }
    match e {
        StoreError::ConditionFailed { failed }
            if !failed.is_empty() && failed.iter().all(|f| f.position != TOKEN_CONDITION) =>
        {
            Status::already_exists("node name is already in use")
        }
        StoreError::ConditionFailed { .. } => denied(),
        e if may_be_committed(&e) => not_confirmed(token_id, node, &e),
        e => store_err(e),
    }
}

/// A join whose one write may or may not have been committed: the node is enrolled and its token
/// spent, or neither. Logged at warn with the token's id and the node (never the token), and
/// answered `UNAVAILABLE` with what to do: running `torngatd join` again resumes the join if the
/// node was enrolled, and joins with the same token if it was not.
fn not_confirmed(token_id: &str, node: &Name, e: &StoreError) -> Status {
    tracing::warn!(error = %e, token = %token_id, %node,
        "join not confirmed: the node was enrolled and its token spent, or neither");
    Status::unavailable(
        "the join was not confirmed: run `torngatd join` again; the same token works if the \
         node was not enrolled",
    )
}

/// One answer for every token problem (unknown, wrong secret, expired, other node, already used),
/// so the endpoint tells a caller nothing about which tokens exist.
fn denied() -> Status {
    Status::permission_denied("invalid join token")
}

/// One answer for every renewal token or node problem (malformed, unknown, wrong secret, expired,
/// used, replaced, another key, no such node, removed, decommissioned).
fn renewal_denied() -> Status {
    Status::permission_denied("invalid renewal token")
}

fn redeem_status(e: ResignError) -> Status {
    use torngat_pki::PkiError;
    match e {
        ResignError::Store(e) => store_err(e),
        // Only once the token was found good: nothing was spent.
        ResignError::Changed => Status::aborted("the node's identity changed, retry"),
        ResignError::Pki(e @ (PkiError::BadCsr | PkiError::UnsupportedKey)) => {
            Status::invalid_argument(e.to_string())
        }
        e @ (ResignError::Encoding(_) | ResignError::Pki(_)) => internal(e),
        ResignError::NotEnrolled
        | ResignError::OtherKey
        | ResignError::NoNode
        | ResignError::Decommissioned
        | ResignError::BadToken => renewal_denied(),
    }
}

fn check_version(v: &str) -> Result<(), Status> {
    if v == API_VERSION {
        Ok(())
    } else {
        Err(Status::failed_precondition(format!(
            "unsupported api_version {v:?}, controller speaks {API_VERSION}"
        )))
    }
}

/// While the cluster requires TPMs, refuses a node that says its root file system is not sealed to
/// its TPM (`root_disk` of [`TpmJoinRequest`]): its key blob, and what it will hold, would lie on
/// a disk anyone who has it can read, while the cluster records its key as held in a TPM. The
/// node's word only: a guard against a mistake, not against a node that lies. A node that does
/// not say (of the release before the field) is accepted; a value not defined is refused: a node
/// sends only values that the controller's protocol knows.
fn check_root_disk(tpm_required: bool, root_disk: i32) -> Result<(), Status> {
    use torngat_proto::v1::RootDisk;
    let disk = RootDisk::try_from(root_disk)
        .map_err(|_| Status::invalid_argument("unknown root_disk value"))?;
    if !tpm_required {
        return Ok(());
    }
    let why = match disk {
        RootDisk::Unstated | RootDisk::NoMarker => return Ok(()),
        RootDisk::Provisional => {
            "is not sealed to its TPM yet: run torngat-seal-root on the node, then join again"
        }
        RootDisk::Unprotected => {
            "has its key on the boot partition, as it was made without a TPM: reinstall the \
             node with its TPM turned on"
        }
    };
    Err(Status::failed_precondition(format!(
        "this cluster requires TPMs, and the node's root file system {why}"
    )))
}

fn node_name(s: String) -> Result<Name, Status> {
    Name::new(s).map_err(|_| Status::invalid_argument("invalid node name"))
}

/// Checks a CSR (signature, key type) without signing anything; its key's SHA-256 (hex).
fn csr_spki(csr_der: &[u8]) -> Result<String, Status> {
    torngat_pki::ca::csr_spki_sha256(csr_der).map_err(|e| Status::invalid_argument(e.to_string()))
}

fn response(issued: Issued) -> Response<JoinResponse> {
    Response::new(JoinResponse {
        cert_chain_pem: issued.chain_pem,
    })
}

#[tonic::async_trait]
impl Join for JoinService {
    async fn join(&self, req: Request<JoinRequest>) -> Result<Response<JoinResponse>, Status> {
        let peer = req.remote_addr();
        let r = req.into_inner();
        check_version(&r.api_version)?;
        let node = node_name(r.node_name)?;
        csr_spki(&r.csr_der)?;
        if self.policy().await?.required {
            return Err(Status::failed_precondition(
                "this cluster requires TPM-held node keys",
            ));
        }
        if crate::boot::policy(&self.store).await?.required {
            return Err(Status::failed_precondition(
                "this cluster requires boot proof, which needs a TPM-held node key",
            ));
        }
        let (tkey, revision, rec) = self
            .check_token(&r.token_id, &r.token_secret, &node)
            .await?;
        if rec.ek_sha256.is_some() {
            return Err(Status::failed_precondition(
                "this token is for one specific TPM: join with that TPM",
            ));
        }
        let issued = self.issue(&r.csr_der, &node).await?;
        let ident = issued.identity(KeyStorage::File).map_err(internal)?;
        let roles =
            enroll_in_one_write(&self.store, tkey, revision, &rec.id, &node, &ident).await?;
        tracing::info!(%node, token = %rec.id, ?peer, key = "file", roles = %given(&roles),
            "node enrolled");
        Ok(response(issued))
    }

    async fn resume_join(
        &self,
        req: Request<ResumeJoinRequest>,
    ) -> Result<Response<JoinResponse>, Status> {
        let peer = req.remote_addr();
        let r = req.into_inner();
        check_version(&r.api_version)?;
        let node = node_name(r.node_name)?;
        // The CSR signature proves the caller holds the key; the certificate is useless without
        // it. Bounded in time, so this is not a token-less renewal path.
        let spki = csr_spki(&r.csr_der)?;
        let not_found = || Status::not_found("no recent enrollment for this key");
        let ikey = keys::node_identity(&node).map_err(internal)?;
        let Some(v) = self.store.get(&ikey).await.map_err(store_err)? else {
            return Err(not_found());
        };
        let cur: NodeIdentity = serde_json::from_slice(&v.value).map_err(internal)?;
        let recent = OffsetDateTime::now_utc() - cur.issue_time < RETRY_WINDOW;
        if !recent || !torngat_pki::digest_eq(&cur.spki_sha256, &spki) {
            return Err(not_found());
        }
        tracing::info!(%node, ?peer, "node certificate re-issued for its enrolled key");
        Ok(response(self.issue(&r.csr_der, &node).await?))
    }

    async fn renew_with_token(
        &self,
        req: Request<RenewWithTokenRequest>,
    ) -> Result<Response<JoinResponse>, Status> {
        use zeroize::Zeroize;
        let peer = req.remote_addr();
        let mut r = req.into_inner();
        check_version(&r.api_version)?;
        let token = torngat_pki::RenewalToken::parse(&r.token);
        r.token.zeroize();
        // One attempt a minute per source, refused or not, before anything else is looked at.
        // Without a peer address (never over TCP), one shared source.
        let source = Source::of(peer.map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |a| a.ip()));
        if !self.renewal_sources.allow(source, Instant::now()) {
            return Err(Status::resource_exhausted(
                "too many renewal attempts from this address, retry in a minute",
            ));
        }
        let token = token.map_err(|_| renewal_denied())?;
        let node = token.node();
        csr_spki(&r.csr_der)?;
        match identity::redeem(
            &self.store,
            &self.ca,
            &token,
            &r.csr_der,
            OffsetDateTime::now_utc(),
        )
        .await
        {
            Ok(issued) => {
                tracing::info!(%node, ?peer, not_after = %issued.not_after,
                    "node certificate renewed with a renewal token");
                Ok(response(issued))
            }
            Err(e) => {
                tracing::warn!(%node, ?peer, error = %e, "renewal token refused");
                Err(redeem_status(e))
            }
        }
    }

    async fn begin_tpm_join(
        &self,
        req: Request<TpmJoinRequest>,
    ) -> Result<Response<TpmChallenge>, Status> {
        let r = req.into_inner();
        check_version(&r.api_version)?;
        let node = node_name(r.node_name)?;
        let spki = csr_spki(&r.csr_der)?;
        let (tkey, revision, rec) = self
            .check_token(&r.token_id, &r.token_secret, &node)
            .await?;
        check_root_disk(self.policy().await?.required, r.root_disk)?;
        let untrusted = |e: torngat_attest::AttestError| {
            Status::permission_denied(format!("TPM attestation refused: {e}"))
        };
        let roots = self.tpm_roots().await?;
        let ek = torngat_attest::verify_endorsement(
            &r.ek_cert_der,
            roots.as_deref().unwrap_or_default(),
            rec.ek_sha256.as_deref(),
        )
        .map_err(untrusted)?;
        let (attest, challenge) =
            torngat_attest::begin(&ek, &r.ak_public, &r.node_key_public, &spki)
                .map_err(untrusted)?;
        let id = torngat_pki::random_secret().map_err(internal)?;
        {
            let mut p = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            let now = Instant::now();
            // At most one open challenge per token: a token holder cannot fill the table.
            p.retain(|_, j| j.expires > now && j.token_rec.id != rec.id);
            if p.len() >= MAX_CHALLENGES {
                return Err(Status::resource_exhausted(
                    "too many joins in progress, retry",
                ));
            }
            p.insert(
                id.clone(),
                PendingJoin {
                    attest,
                    node,
                    csr_der: r.csr_der,
                    token_key: tkey,
                    token_revision: revision,
                    token_rec: rec,
                    ek_sha256: ek.spki_sha256,
                    expires: now + CHALLENGE_TTL,
                },
            );
        }
        Ok(Response::new(TpmChallenge {
            challenge_id: id,
            id_object: challenge.id_object,
            encrypted_secret: challenge.encrypted_secret,
            nonce: challenge.nonce.to_vec(),
        }))
    }

    async fn finish_tpm_join(
        &self,
        req: Request<TpmJoinAnswer>,
    ) -> Result<Response<JoinResponse>, Status> {
        let peer = req.remote_addr();
        let r = req.into_inner();
        // One attempt per challenge: it is removed whatever the outcome.
        let pending = self
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&r.challenge_id)
            .filter(|j| j.expires > Instant::now())
            .ok_or_else(|| Status::permission_denied("unknown or expired challenge"))?;
        pending
            .attest
            .finish(&r.activated_secret, &r.certify_attest, &r.certify_signature)
            .map_err(|e| Status::permission_denied(format!("TPM attestation refused: {e}")))?;
        let boot_policy = crate::boot::policy(&self.store).await?;
        let boot = crate::boot::at_join(&boot_policy, &pending.attest, r.boot.as_ref())?;
        // The token must still be valid now, not only when the challenge began.
        if pending.token_rec.expired(OffsetDateTime::now_utc()) {
            return Err(denied());
        }
        let issued = self.issue(&pending.csr_der, &pending.node).await?;
        let mut ident = issued.identity(KeyStorage::Tpm).map_err(internal)?;
        ident.ek_sha256 = Some(pending.ek_sha256.clone());
        ident.ak_sha256 = boot.as_ref().map(|(ak, _)| ak.clone());
        let roles = enroll_in_one_write(
            &self.store,
            pending.token_key,
            pending.token_revision,
            &pending.token_rec.id,
            &pending.node,
            &ident,
        )
        .await?;
        // Shown in status only, and written after the enrollment (not with it): its absence
        // proves nothing (`boot::record`).
        let check = boot.map(|(_, c)| c);
        crate::boot::record(&self.store, &pending.node, check.as_ref()).await;
        tracing::info!(node = %pending.node, token = %pending.token_rec.id, ?peer, key = "tpm",
            ek = %pending.ek_sha256, boot = ?check.map(|c| (c.result, c.reason)),
            roles = %given(&roles), "node enrolled");
        Ok(response(issued))
    }
}

/// Serves enrollment on `listener` with server-only TLS, presenting the controller's certificate,
/// until `stop` ([`crate::Stop`]). With `pass`, a connection is first offered to it, before any
/// TLS: while this controller does not lead, it is passed on to the leader's join endpoint
/// ([`crate::join_pass`]). Without, every connection is served here, as by a controller of the
/// version before (off the leader, a call is answered `UNAVAILABLE`).
pub async fn serve_join(
    svc: JoinService,
    listener: tokio::net::TcpListener,
    cert: Arc<crate::tls::CertSlot>,
    pass: Option<crate::join_pass::JoinPass>,
    stop: crate::Stop,
) -> Result<(), crate::ServeError> {
    let config = crate::tls::server_config(cert, None)?;
    let divert = pass.map(|p| Arc::new(p) as Arc<dyn crate::tls::Divert>);
    let incoming = crate::tls::incoming_diverted(listener, config, JOIN_HANDSHAKES, divert);
    // Unauthenticated endpoint: bound the work any caller can create.
    let server = tonic::transport::Server::builder()
        .timeout(std::time::Duration::from_secs(30))
        .concurrency_limit_per_connection(2)
        .max_concurrent_streams(2)
        // Outermost first: shed what the concurrency limit cannot take right now.
        .layer(tower::load_shed::LoadShedLayer::new())
        .layer(tower::limit::GlobalConcurrencyLimitLayer::new(
            MAX_CONCURRENT_JOINS,
        ))
        .add_service(
            torngat_proto::v1::join_server::JoinServer::new(svc)
                .max_decoding_message_size(MAX_JOIN_REQUEST),
        )
        .serve_with_incoming_shutdown(incoming, stop.clone().requested());
    stop.bound(server).await
}

/// Deletes expired join tokens. Returns how many were removed.
pub async fn expire_join_tokens_once(store: &Store) -> Result<usize, StoreError> {
    let now = OffsetDateTime::now_utc();
    let prefix =
        keys::join_tokens().map_err(|e| StoreError::Raft(format!("join token prefix: {e}")))?;
    let mut n = 0;
    for (k, v) in crate::scheduler::list_all(store, &prefix).await? {
        let expired = serde_json::from_slice::<JoinTokenRecord>(&v.value)
            .map(|r| r.expired(now))
            // Possibly written by a newer controller: leave it alone.
            .unwrap_or(false);
        if expired {
            match store.delete(k, Precondition::Revision(v.revision)).await {
                Ok(_) => n += 1,
                Err(StoreError::PreconditionFailed { .. }) => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use torngat_pki::Ca;

    /// A join whose one write may or may not have been committed (the controller stopped, the
    /// store failed or did not answer in time) is answered `UNAVAILABLE` with what to do: run
    /// `torngatd join` again, with the same token. It does not claim the node is or is not
    /// enrolled, and never holds the token or its id.
    #[test]
    fn a_join_whose_write_may_have_been_committed_is_answered_not_confirmed() {
        let node = Name::new("n1").unwrap();
        for e in [
            StoreError::Closed,
            StoreError::Raft("raft stopped".into()),
            StoreError::Io(std::io::Error::other("disk")),
            StoreError::Unavailable,
        ] {
            let what = e.to_string();
            let s = write_failed("tok-1", &node, e);
            assert_eq!(s.code(), tonic::Code::Unavailable, "{what}");
            assert_eq!(
                s.message(),
                "the join was not confirmed: run `torngatd join` again; the same token works if \
                 the node was not enrolled",
                "{what}"
            );
            assert!(!s.message().contains("tok-1"), "{}", s.message());
        }
    }

    /// While TPMs are required, a node that says its root is provisional or unprotected is refused
    /// with what to do; one that says nothing (the previous release) or has no marker is accepted;
    /// with TPMs not required every defined value is accepted; an undefined value never is.
    #[test]
    fn a_root_disk_not_sealed_is_refused_only_while_tpms_are_required() {
        use torngat_proto::v1::RootDisk;
        let refused = |required: bool, disk: RootDisk| {
            let s = check_root_disk(required, disk as i32).unwrap_err();
            assert_eq!(s.code(), tonic::Code::FailedPrecondition, "{disk:?}");
            s.message().to_owned()
        };
        assert_eq!(
            refused(true, RootDisk::Provisional),
            "this cluster requires TPMs, and the node's root file system is not sealed to its \
             TPM yet: run torngat-seal-root on the node, then join again"
        );
        assert_eq!(
            refused(true, RootDisk::Unprotected),
            "this cluster requires TPMs, and the node's root file system has its key on the boot \
             partition, as it was made without a TPM: reinstall the node with its TPM turned on"
        );
        for disk in [RootDisk::Unstated, RootDisk::NoMarker] {
            check_root_disk(true, disk as i32).unwrap();
        }
        for disk in [
            RootDisk::Unstated,
            RootDisk::NoMarker,
            RootDisk::Provisional,
            RootDisk::Unprotected,
        ] {
            check_root_disk(false, disk as i32).unwrap();
        }
        for required in [true, false] {
            for undefined in [4, -1, i32::MAX] {
                let s = check_root_disk(required, undefined).unwrap_err();
                assert_eq!(s.code(), tonic::Code::InvalidArgument, "{undefined}");
            }
        }
    }

    /// The answer to each failed condition of the join's write, by position: the token's (0),
    /// alone or with the name's, is "invalid join token"; only the name's (1: identity, 2: node
    /// record) is "node name is already in use". `NotLeader` is "retry" (nothing was proposed);
    /// an invalid or oversized write is internal.
    #[test]
    fn a_failed_join_write_is_answered_by_its_failed_conditions_or_its_unknown_outcome() {
        let node = Name::new("n1").unwrap();
        let failed = |positions: &[usize]| {
            let failed = positions
                .iter()
                .map(|&position| torngat_store::FailedCondition {
                    position,
                    current: None,
                })
                .collect();
            write_failed("tok-1", &node, StoreError::ConditionFailed { failed })
        };
        for p in [&[0][..], &[0, 1], &[0, 2], &[0, 1, 2]] {
            let s = failed(p);
            assert_eq!(s.code(), tonic::Code::PermissionDenied, "{p:?}");
            assert_eq!(s.message(), "invalid join token", "{p:?}");
        }
        for p in [&[1][..], &[2], &[1, 2]] {
            let s = failed(p);
            assert_eq!(s.code(), tonic::Code::AlreadyExists, "{p:?}");
            assert_eq!(s.message(), "node name is already in use", "{p:?}");
        }
        let s = write_failed("tok-1", &node, StoreError::NotLeader { leader: None });
        assert_eq!(s.code(), tonic::Code::Unavailable);
        assert_eq!(s.message(), "retry");
        for e in [
            StoreError::InvalidTransaction("a key twice".into()),
            StoreError::TransactionTooLarge,
        ] {
            let s = write_failed("tok-1", &node, e);
            assert_eq!(s.code(), tonic::Code::Internal);
            assert_eq!(s.message(), "internal error");
        }
    }

    /// A join token (any bytes: the write checks only its revision) and the identity a join for
    /// `node` would record, in `store`; the token's key and revision.
    async fn token_and_identity(store: &Store, node: &Name) -> (Key, u64, NodeIdentity) {
        let tkey = keys::join_token("0123456789abcdef").unwrap();
        let revision = store
            .put(tkey.clone(), b"token".to_vec(), Precondition::Absent)
            .await
            .unwrap();
        let key = torngat_pki::ca::node_key().unwrap();
        let csr = rcgen::CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .serialize_request(&key)
            .unwrap()
            .der()
            .to_vec();
        let ca = Ca::generate().unwrap();
        let ident = ca
            .sign_node_csr(&csr, node)
            .unwrap()
            .identity(KeyStorage::File)
            .unwrap();
        (tkey, revision, ident)
    }

    /// A node record of the name made between the join's check and its write:
    /// the join is refused, nothing is enrolled and the token is still at its revision.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_node_record_made_after_the_check_refuses_the_join_and_keeps_the_token() {
        let (_dir, store) = crate::node_index::tests::store().await;
        let node = Name::new("n1").unwrap();
        let (tkey, revision, ident) = token_and_identity(&store, &node).await;
        store
            .put(
                keys::node(&node).unwrap(),
                b"{}".to_vec(),
                Precondition::Absent,
            )
            .await
            .unwrap();
        let s = enroll_in_one_write(&store, tkey.clone(), revision, "tok-1", &node, &ident)
            .await
            .unwrap_err();
        assert_eq!(s.code(), tonic::Code::AlreadyExists);
        assert_eq!(s.message(), "node name is already in use");
        assert_eq!(store.get(&tkey).await.unwrap().unwrap().revision, revision);
        let ikey = keys::node_identity(&node).unwrap();
        assert!(store.get(&ikey).await.unwrap().is_none());
        store.shutdown().await.unwrap();
    }

    /// An identity of the name recorded between the join's check and its write (another join):
    /// the join is refused and the token is still at its revision; once the token changed too,
    /// the token's answer wins. A join whose conditions hold spends the token and records the
    /// identity.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_identity_made_after_the_check_refuses_the_join_and_keeps_the_token() {
        let (_dir, store) = crate::node_index::tests::store().await;
        let node = Name::new("n1").unwrap();
        let (tkey, revision, ident) = token_and_identity(&store, &node).await;
        let ikey = keys::node_identity(&node).unwrap();
        let other = store
            .put(ikey.clone(), b"{}".to_vec(), Precondition::Absent)
            .await
            .unwrap();
        let s = enroll_in_one_write(&store, tkey.clone(), revision, "tok-1", &node, &ident)
            .await
            .unwrap_err();
        assert_eq!(s.code(), tonic::Code::AlreadyExists);
        assert_eq!(s.message(), "node name is already in use");
        assert_eq!(store.get(&tkey).await.unwrap().unwrap().revision, revision);
        assert_eq!(store.get(&ikey).await.unwrap().unwrap().revision, other);
        // The token changed since it was checked, and the name is taken: the token's answer.
        let changed = store
            .put(
                tkey.clone(),
                b"token".to_vec(),
                Precondition::Revision(revision),
            )
            .await
            .unwrap();
        let s = enroll_in_one_write(&store, tkey.clone(), revision, "tok-1", &node, &ident)
            .await
            .unwrap_err();
        assert_eq!(s.code(), tonic::Code::PermissionDenied);
        // The name free again: the token at the revision checked is spent and the node enrolled.
        store
            .delete(ikey.clone(), Precondition::None)
            .await
            .unwrap();
        enroll_in_one_write(&store, tkey.clone(), changed, "tok-1", &node, &ident)
            .await
            .unwrap();
        assert!(store.get(&tkey).await.unwrap().is_none());
        let v = store.get(&ikey).await.unwrap().unwrap();
        assert_eq!(
            serde_json::from_slice::<NodeIdentity>(&v.value).unwrap(),
            ident
        );
        store.shutdown().await.unwrap();
    }

    fn ip(s: &str) -> Source {
        Source::of(s.parse().unwrap())
    }

    /// Writes the automatic setup as stored (any bytes).
    async fn put_setup(store: &Store, value: &[u8]) {
        store
            .put(new_nodes_key().unwrap(), value.to_vec(), Precondition::None)
            .await
            .unwrap();
    }

    /// The roles of `node`'s record.
    async fn record_roles(store: &Store, node: &Name) -> BTreeSet<Role> {
        let v = store
            .get(&keys::node(node).unwrap())
            .await
            .unwrap()
            .unwrap();
        serde_json::from_slice::<torngat_api::node::Node>(&v.value)
            .unwrap()
            .spec
            .roles
    }

    /// #167, case 4: the setting changed between the join's reading and its write. The write
    /// fails on the setup's condition alone (nothing written, the token kept), and the join reads
    /// it again: the new value decides. From absent to a value, and from one value to another.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_setting_changed_during_a_join_decides_by_its_new_value() {
        let (_dir, store) = crate::node_index::tests::store().await;
        let node = Name::new("n1").unwrap();
        let (tkey, revision, ident) = token_and_identity(&store, &node).await;
        let ikey = keys::node_identity(&node).unwrap();
        for (before, after) in [
            (None, &br#"{"version":1,"roles":["compute"]}"#[..]),
            (
                Some(&br#"{"version":1,"roles":["compute"]}"#[..]),
                &br#"{"version":1,"roles":["storage"]}"#[..],
            ),
        ] {
            if let Some(b) = before {
                put_setup(&store, b).await;
            }
            let stale = Setup::read(&store).await.unwrap();
            put_setup(&store, after).await;
            let txn = enrollment(&tkey, revision, &node, &ident, &stale).unwrap();
            let e = store.transact(txn).await.unwrap_err();
            assert!(only_setup_failed(&e), "{e}");
            let s = write_failed("tok-1", &node, e);
            assert_eq!(s.code(), tonic::Code::Aborted, "{s:?}");
            assert_eq!(store.get(&tkey).await.unwrap().unwrap().revision, revision);
            assert!(store.get(&ikey).await.unwrap().is_none());
        }
        let roles = enroll_in_one_write(&store, tkey.clone(), revision, "tok-1", &node, &ident)
            .await
            .unwrap();
        assert_eq!(roles, [Role::Storage].into());
        assert_eq!(record_roles(&store, &node).await, [Role::Storage].into());
        assert!(store.get(&tkey).await.unwrap().is_none());
        store.shutdown().await.unwrap();
    }

    /// #167, case 4, through the join itself: the setting changed between its first reading and
    /// its write. The join reads it again and writes once more: the node joins with the new value.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_setting_changed_on_the_first_try_is_read_again_and_decides() {
        let (_dir, store) = crate::node_index::tests::store().await;
        let node = Name::new("n1").unwrap();
        let (tkey, revision, ident) = token_and_identity(&store, &node).await;
        let mut tries = 0;
        let roles = enroll_with(
            &store,
            tkey.clone(),
            revision,
            "tok-1",
            &node,
            &ident,
            async || {
                tries += 1;
                if tries == 1 {
                    put_setup(&store, br#"{"version":1,"roles":["compute"]}"#).await;
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(tries, 2);
        assert_eq!(roles, [Role::Compute].into());
        assert_eq!(record_roles(&store, &node).await, [Role::Compute].into());
        assert!(store.get(&tkey).await.unwrap().is_none());
        store.shutdown().await.unwrap();
    }

    /// A setting that changes before every write: the join tries exactly [`SETUP_TRIES`] times,
    /// then answers `ABORTED` "retry", having written nothing: the token at its revision, no
    /// identity, no node record.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_setting_that_keeps_changing_ends_the_join_with_retry_and_writes_nothing() {
        let (_dir, store) = crate::node_index::tests::store().await;
        let node = Name::new("n1").unwrap();
        let (tkey, revision, ident) = token_and_identity(&store, &node).await;
        let mut tries = 0;
        let s = enroll_with(
            &store,
            tkey.clone(),
            revision,
            "tok-1",
            &node,
            &ident,
            async || {
                tries += 1;
                put_setup(&store, br#"{"version":1,"roles":["compute"]}"#).await;
            },
        )
        .await
        .unwrap_err();
        assert_eq!(tries, SETUP_TRIES);
        assert_eq!(s.code(), tonic::Code::Aborted, "{s:?}");
        assert!(s.message().ends_with("retry"), "{s:?}");
        assert_eq!(store.get(&tkey).await.unwrap().unwrap().revision, revision);
        let ikey = keys::node_identity(&node).unwrap();
        assert!(store.get(&ikey).await.unwrap().is_none());
        assert!(
            store
                .get(&keys::node(&node).unwrap())
                .await
                .unwrap()
                .is_none()
        );
        store.shutdown().await.unwrap();
    }

    /// The answer to a failed write that names the setup's condition (3): alone, the setting kept
    /// changing, `ABORTED` "retry" (the token is untouched); with the name's, the name is taken;
    /// with the token's, the token is refused.
    #[test]
    fn a_join_write_that_failed_on_the_setup_alone_is_answered_retry() {
        let node = Name::new("n1").unwrap();
        let failed = |positions: &[usize]| {
            let failed = positions
                .iter()
                .map(|&position| torngat_store::FailedCondition {
                    position,
                    current: None,
                })
                .collect();
            StoreError::ConditionFailed { failed }
        };
        assert!(only_setup_failed(&failed(&[3])));
        let s = write_failed("tok-1", &node, failed(&[3]));
        assert_eq!(s.code(), tonic::Code::Aborted);
        assert!(s.message().ends_with("retry"), "{s:?}");
        for p in [&[1, 3][..], &[2, 3], &[1, 2, 3]] {
            assert!(!only_setup_failed(&failed(p)), "{p:?}");
            let s = write_failed("tok-1", &node, failed(p));
            assert_eq!(s.code(), tonic::Code::AlreadyExists, "{p:?}");
        }
        for p in [&[0, 3][..], &[0, 1, 2, 3]] {
            assert!(!only_setup_failed(&failed(p)), "{p:?}");
            let s = write_failed("tok-1", &node, failed(p));
            assert_eq!(s.code(), tonic::Code::PermissionDenied, "{p:?}");
        }
        assert!(!only_setup_failed(&failed(&[])));
        assert!(!only_setup_failed(&StoreError::Unavailable));
    }

    /// #167, case 8 (owner's decision Q251 a): a stored setting that holds a role making a member
    /// of the store gives no role at all, not the others it lists; the node still joins. The same
    /// setting without it gives its roles.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stored_member_role_gives_no_role() {
        let (_dir, store) = crate::node_index::tests::store().await;
        for (name, value, want) in [
            (
                "n1",
                &br#"{"version":1,"roles":["compute","controller"]}"#[..],
                BTreeSet::new(),
            ),
            (
                "n2",
                br#"{"version":1,"roles":["standby-controller","storage"]}"#,
                BTreeSet::new(),
            ),
            (
                "n3",
                br#"{"version":1,"roles":["compute","storage"]}"#,
                [Role::Compute, Role::Storage].into(),
            ),
        ] {
            put_setup(&store, value).await;
            let node = Name::new(name).unwrap();
            let (tkey, revision, ident) = token_and_identity_for(&store, &node).await;
            let roles = enroll_in_one_write(&store, tkey, revision, "tok-1", &node, &ident)
                .await
                .unwrap();
            assert_eq!(roles, want, "{name}");
            assert_eq!(record_roles(&store, &node).await, want, "{name}");
        }
        store.shutdown().await.unwrap();
    }

    /// #167, case 7: a stored setting that cannot be read (another version, another shape, not
    /// JSON) gives no role, never a guess; the node joins. A readable one gives its roles.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_setting_that_cannot_be_read_gives_no_role() {
        let (_dir, store) = crate::node_index::tests::store().await;
        for (name, value, want) in [
            (
                "n1",
                &br#"{"version":2,"roles":["compute"]}"#[..],
                BTreeSet::new(),
            ),
            ("n2", br#"{"roles":["compute"]}"#, BTreeSet::new()),
            (
                "n3",
                br#"{"version":1,"roles":["worker"]}"#,
                BTreeSet::new(),
            ),
            ("n4", b"not json", BTreeSet::new()),
            (
                "n5",
                br#"{"version":1,"roles":["compute"]}"#,
                [Role::Compute].into(),
            ),
        ] {
            put_setup(&store, value).await;
            let node = Name::new(name).unwrap();
            let (tkey, revision, ident) = token_and_identity_for(&store, &node).await;
            let roles = enroll_in_one_write(&store, tkey, revision, "tok-1", &node, &ident)
                .await
                .unwrap();
            assert_eq!(roles, want, "{name}");
            assert_eq!(record_roles(&store, &node).await, want, "{name}");
        }
        store.shutdown().await.unwrap();
    }

    /// [`token_and_identity`] with a token of its own for each node (one store, several joins).
    async fn token_and_identity_for(store: &Store, node: &Name) -> (Key, u64, NodeIdentity) {
        let token = torngat_pki::JoinToken::generate().unwrap();
        let tkey = keys::join_token(token.id()).unwrap();
        let revision = store
            .put(tkey.clone(), b"token".to_vec(), Precondition::Absent)
            .await
            .unwrap();
        let ident = Ca::generate()
            .unwrap()
            .issue_node(node)
            .unwrap()
            .identity(KeyStorage::File)
            .unwrap();
        (tkey, revision, ident)
    }

    /// #167 (`docs/SECURITY-NOTES.md`, **automatic setup**): the word `newnodes` (the setting's
    /// key, and its route) appears in the workspace's Rust code only in these files, outside the
    /// integration tests (`crates/<crate>/tests/`): the join, which reads it; the API's settings
    /// handlers and routes, which read and write it for an administrator; the CLI, which calls the
    /// route; the type in `api/`, which names it in its documentation. Nothing else reads it, so
    /// nothing gives roles from it to a node that has a record: an administrator's later change
    /// of a node's roles is never undone. A source check: a signal, not a proof (a key built from
    /// parts would pass it; a prefix reader such as the backup sees every key).
    #[test]
    fn the_setting_is_read_only_in_the_join() {
        const ALLOWED: [&str; 5] = [
            "crates/controller/src/join.rs",
            "crates/apiserver/src/settings.rs",
            "crates/apiserver/src/routes.rs",
            "crates/cli/src/main.rs",
            "api/src/settings.rs",
        ];
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut found = Vec::new();
        let mut dirs = vec![root.join("crates"), root.join("api")];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                let kind = entry.file_type().unwrap();
                if kind.is_dir() {
                    if entry.file_name() != "target" {
                        dirs.push(path);
                    }
                } else if kind.is_file()
                    && path.extension().is_some_and(|e| e == "rs")
                    && std::fs::read_to_string(&path).unwrap().contains("newnodes")
                {
                    let rel = path.strip_prefix(&root).unwrap();
                    found.push(rel.to_string_lossy().into_owned());
                }
            }
        }
        // Integration tests name the key to write it; they are not the platform. A test module
        // under `src/` is not exempt.
        let integration = |f: &str| {
            let parts: Vec<&str> = f.split('/').collect();
            parts.len() > 3 && parts[0] == "crates" && parts[2] == "tests"
        };
        let outside: Vec<_> = found
            .iter()
            .filter(|f| !ALLOWED.contains(&f.as_str()) && !integration(f))
            .collect();
        assert!(outside.is_empty(), "the setting is named in {outside:?}");
        for f in ALLOWED {
            assert!(found.iter().any(|x| x == f), "{f} not found: {found:?}");
        }
    }

    #[test]
    fn sources_are_ipv4_addresses_or_ipv6_64s() {
        assert_ne!(ip("192.0.2.1"), ip("192.0.2.2"));
        assert_eq!(ip("2001:db8:1:2::1"), ip("2001:db8:1:2:ffff::9"), "one /64");
        assert_ne!(ip("2001:db8:1:2::1"), ip("2001:db8:1:3::1"));
        // An IPv4 client of a dual-stack socket is its IPv4 address.
        assert_eq!(ip("::ffff:192.0.2.1"), ip("192.0.2.1"));
    }

    #[test]
    fn one_attempt_a_minute_per_source() {
        let limit = SourceLimit::default();
        let t0 = Instant::now();
        assert!(limit.allow(ip("192.0.2.1"), t0));
        assert!(!limit.allow(
            ip("192.0.2.1"),
            t0 + RENEWAL_INTERVAL - Duration::from_secs(1)
        ));
        assert!(limit.allow(ip("2001:db8::1"), t0));
        assert!(
            !limit.allow(ip("2001:db8::2"), t0),
            "another address of the same /64 shares its minute"
        );
        assert!(limit.allow(ip("192.0.2.2"), t0), "per source");
        // Once the minute has passed, the next one goes through; the old entries are gone.
        let t1 = t0 + RENEWAL_INTERVAL;
        assert!(limit.allow(ip("192.0.2.1"), t1));
        assert_eq!(limit.len(), 1);
        assert!(!limit.allow(ip("192.0.2.1"), t1));
    }

    #[test]
    fn a_full_limit_forgets_its_oldest_source() {
        let limit = SourceLimit::with_max(3);
        let t0 = Instant::now();
        let at = |s| t0 + Duration::from_secs(s);
        for (i, a) in ["192.0.2.1", "192.0.2.2", "192.0.2.3"].iter().enumerate() {
            assert!(limit.allow(ip(a), at(i as u64)));
        }
        // A newcomer is let in; the oldest is forgotten, the others are not.
        assert!(limit.allow(ip("192.0.2.4"), at(4)));
        assert_eq!(limit.len(), 3);
        assert!(!limit.allow(ip("192.0.2.2"), at(5)));
        assert!(!limit.allow(ip("192.0.2.4"), at(5)));
        assert!(limit.allow(ip("192.0.2.1"), at(5)), "forgotten");
        assert_eq!(limit.len(), 3);
    }
}
