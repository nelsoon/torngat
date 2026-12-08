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
//! is consumed: a malformed or unproven request never burns a token. Then:
//! 1. the token is deleted with a compare-and-swap on the revision that was checked (single use,
//!    even under concurrent joins);
//! 2. the identity record is created only if absent (a name is enrolled at most once). If another
//!    join took the name in between, the token is put back.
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

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use time::OffsetDateTime;
use tonic::{Request, Response, Status};
use torngat_api::Name;
use torngat_pki::{Ca, Issued, JoinTokenRecord, KeyStorage, NodeIdentity, TpmPolicy};
use torngat_proto::API_VERSION;
use torngat_proto::v1::join_server::Join;
use torngat_proto::v1::{
    JoinRequest, JoinResponse, RenewWithTokenRequest, ResumeJoinRequest, TpmChallenge,
    TpmJoinAnswer, TpmJoinRequest,
};
use torngat_store::{Cached, Key, Precondition, Store, StoreError, Versioned};

use crate::identity::{self, EnrollError, ResignError};
use crate::keys;
use crate::service::{RENEWAL_INTERVAL, internal, store_err};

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
    token: Versioned,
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

    /// The token, if it admits `node` with `secret` now; and the name must be free.
    async fn check_token(
        &self,
        token_id: &str,
        secret: &[u8],
        node: &Name,
    ) -> Result<(Key, Versioned, JoinTokenRecord), Status> {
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
        Ok((tkey, tv, rec))
    }

    /// Consumes the token (single use) and records the identity; puts the token back if the name
    /// was taken in between.
    async fn consume_and_enroll(
        &self,
        tkey: Key,
        tv: Versioned,
        token_id: &str,
        node: &Name,
        ident: &NodeIdentity,
    ) -> Result<(), Status> {
        match self
            .store
            .delete(tkey.clone(), Precondition::Revision(tv.revision))
            .await
        {
            Ok(_) => {}
            // Someone else used it in the meantime.
            Err(StoreError::PreconditionFailed { .. }) => return Err(denied()),
            Err(e) => return Err(delete_failed(token_id, node, e)),
        }
        match identity::enroll(&self.store, node, ident).await {
            Ok(_) => Ok(()),
            Err(EnrollError::AlreadyEnrolled) => {
                // Lost a race for the name: the token enrolled nothing, give it back.
                if let Err(e) = self.store.put(tkey, tv.value, Precondition::Absent).await {
                    tracing::warn!(error = %e, token = %token_id, "could not restore join token");
                }
                Err(Status::already_exists("node name is already in use"))
            }
            Err(e) => Err(enroll_failed(token_id, node, e)),
        }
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

/// The answer when deleting the token failed with `e`: if the delete may have been committed the
/// token may be spent ([`interrupted`]), otherwise the usual answer for a store error.
fn delete_failed(token_id: &str, node: &Name, e: StoreError) -> Status {
    if may_have_committed(&e) {
        interrupted(token_id, node, &e)
    } else {
        store_err(e)
    }
}

/// The answer when recording the identity failed after the token was spent. An encoding error
/// wrote nothing: internal, as before. A store error may have left the node enrolled or not (the
/// controller stopped, or the store failed, in between; the write may still have been
/// committed): say what to do.
fn enroll_failed(token_id: &str, node: &Name, e: EnrollError) -> Status {
    match e {
        EnrollError::Encoding(e) => internal(e),
        EnrollError::Store(e) => interrupted(token_id, node, &e),
        EnrollError::AlreadyEnrolled => Status::already_exists("node name is already in use"),
    }
}

/// Whether a write that answered `e` may nevertheless have been committed. `Closed`, `Raft`,
/// `Io` and `Unavailable` are ambiguous: the stop, the failure or the store's deadline can come
/// after the entry was appended or committed, or the answer be lost. `NotLeader`,
/// `PreconditionFailed`, `ValueTooLarge` and `WatchLagged` are answered before anything is
/// proposed (or are not write errors): nothing was written.
fn may_have_committed(e: &StoreError) -> bool {
    matches!(
        e,
        StoreError::Closed | StoreError::Raft(_) | StoreError::Io(_) | StoreError::Unavailable
    )
}

/// A join interrupted after its token was spent: the node may or may not be enrolled (the write
/// may have been committed although the store answered an error). Logged with the token's id
/// (never the token), and answered with what the operator must do. Not a code that looks worth
/// retrying by itself: joining again resumes the join if the identity was recorded, and a token
/// that is refused then needs a new one.
fn interrupted(token_id: &str, node: &Name, e: &StoreError) -> Status {
    tracing::warn!(error = %e, token = %token_id, %node,
        "join interrupted after its token was used: the node may not be enrolled");
    Status::failed_precondition(
        "join interrupted after the join token was used; the node may not be enrolled: run \
         `torngatd join` again on it, and if the token is refused, make a new join token",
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
        let (tkey, tv, rec) = self
            .check_token(&r.token_id, &r.token_secret, &node)
            .await?;
        if rec.ek_sha256.is_some() {
            return Err(Status::failed_precondition(
                "this token is for one specific TPM: join with that TPM",
            ));
        }
        let issued = self.issue(&r.csr_der, &node).await?;
        let ident = issued.identity(KeyStorage::File).map_err(internal)?;
        self.consume_and_enroll(tkey, tv, &rec.id, &node, &ident)
            .await?;
        tracing::info!(%node, token = %rec.id, ?peer, key = "file", "node enrolled");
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
        let (tkey, tv, rec) = self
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
                    token: tv,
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
        self.consume_and_enroll(
            pending.token_key,
            pending.token,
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
            ek = %pending.ek_sha256, boot = ?check.map(|c| (c.result, c.reason)), "node enrolled");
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

    /// A join interrupted after its token was spent (the controller stopped between the two
    /// writes) is answered with what to do: run `torngatd join` again, and make a new token if it
    /// is refused. It does not claim the node is not enrolled, and never holds the token.
    #[test]
    fn an_interrupted_join_says_to_join_again_and_maybe_make_a_new_token() {
        let node = Name::new("n1").unwrap();
        for e in [StoreError::Closed, StoreError::Raft("raft stopped".into())] {
            let s = interrupted("tok-1", &node, &e);
            assert_eq!(s.code(), tonic::Code::FailedPrecondition, "{e}");
            assert!(
                s.message().contains("run `torngatd join` again")
                    && s.message().contains("make a new join token"),
                "{}",
                s.message()
            );
            assert!(!s.message().contains("is not enrolled"), "{}", s.message());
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

    /// An error that proves nothing was written keeps its usual answer; one that may have come
    /// after the commit says what to do, without the token. An encoding failure is internal.
    #[test]
    fn a_failed_token_delete_or_enrolment_is_answered_by_whether_it_may_have_been_committed() {
        let node = Name::new("n1").unwrap();
        for e in [
            StoreError::Closed,
            StoreError::Raft("raft stopped".into()),
            StoreError::Io(std::io::Error::other("disk")),
            StoreError::Unavailable,
        ] {
            let s = delete_failed("tok-1", &node, e);
            assert_eq!(s.code(), tonic::Code::FailedPrecondition);
            assert!(s.message().contains("run `torngatd join` again"));
            assert!(!s.message().contains("tok-1"), "{}", s.message());
        }
        let s = delete_failed("tok-1", &node, StoreError::NotLeader { leader: None });
        assert_eq!(s.code(), tonic::Code::Unavailable);
        let s = enroll_failed("tok-1", &node, EnrollError::Encoding("bad".into()));
        assert_eq!(s.code(), tonic::Code::Internal);
        assert_eq!(s.message(), "internal error");
        let s = enroll_failed("tok-1", &node, EnrollError::Store(StoreError::Closed));
        assert_eq!(s.code(), tonic::Code::FailedPrecondition);
    }

    fn ip(s: &str) -> Source {
        Source::of(s.parse().unwrap())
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
