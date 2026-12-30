//! Node enrollment, the controller program's half (#144 S2-3a-2, owner's decisions Q371 a,
//! Q372 a): a join token plus a CSR become a node certificate and an identity record. The join's
//! five operations, `Join.FileKey`, `Join.Begin`, `Join.Finish`, `Join.Resume` and
//! `Join.RenewWithToken` ([`Joins`], given to the serving program's handle by
//! [`crate::signing::Signing`]), one for each RPC of the join endpoint. The endpoint itself (TLS,
//! its bounds, the version check, the name's parse, the attempt limit of `RenewWithToken`) is the
//! serving program's: [`crate::join_service`]. Every refusal here is the one the endpoint gave
//! before the split, in the same order (`a_request_wrong_in_two_ways_gets_the_first_refusal_of_
//! today`, `crates/controller/tests/join.rs`).
//!
//! Two ways in:
//! - `Join.FileKey`: the key is in a file. Only allowed when the cluster's [`TpmPolicy`] does not
//!   require TPMs.
//! - `Join.Begin` / `Join.Finish`: the key is in a TPM, proven by attestation
//!   (`torngat-attest`): the TPM's endorsement key is trusted (vendor anchor, or a pin on the
//!   token), an attestation key in that TPM answers a credential challenge, and certifies the node
//!   key as non-exportable. While the cluster requires TPMs, a node that says its root file
//!   system is not sealed to its TPM is refused first ([`check_root_disk`]). The same attestation
//!   key quotes the node's boot ([`crate::boot::at_join`]): while the cluster requires boot attestation,
//!   a join without one, or whose proof fails, is refused; the key is recorded in the identity.
//!   The open challenges are kept here, on the controller program's side, not by the endpoint.
//!
//! Order matters. Everything that can be checked without side effects is checked before the token
//! is consumed: a malformed or unproven request never burns a token. Then one write
//! ([`enroll_in_one_write`]), all of it or none: the token is deleted at the revision that was
//! checked (single use, even under concurrent joins), the identity record is created and so is the
//! node record (phase `joining`: #167), with the roles and labels of the name's registration in
//! advance (`platform/noderegistrations/<name>`, deleted in the same write), or else the roles of
//! the automatic setup (`platform/settings/newnodes`) or none, on condition that the name has
//! neither an identity nor a node record (a name is enrolled at most once) and that the setting
//! and the registration are as they were read. A join cut at any point enrolled its node with its
//! record and its roles, spent its token and used its registration up, or did none of it; one that
//! lost its name to another in between leaves its token as it was. A registered name joins only
//! with a token bound to it (owner's decision Q253 b).
//!
//! Retries: a node whose join committed but whose response was lost calls `ResumeJoin` with the
//! same key. Within [`RETRY_WINDOW`] of enrollment, a CSR for exactly the enrolled key gets a fresh
//! certificate without a token. That is safe: the certificate is useless without the private key,
//! and the CSR signature proves the caller holds it.
//!
//! `Join.RenewWithToken`: an enrolled node, also one whose certificate has expired (it cannot use
//! the control endpoint), gets a certificate for its enrolled key with a renewal token an admin
//! made for it ([`identity::redeem`]). Every refusal about the token or the node gets one answer.
//! Its attempts are limited by the join endpoint, before it asks (one a minute per source,
//! [`crate::join_service`]); the operation has no limit of its own (S2-N7).
//!
//! The join's log lines are written here, with the caller's address as the serving program says
//! it: that address decides nothing (owner's decision Q372 a).

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use time::OffsetDateTime;
use tonic::Status;
use torngat_api::Name;
use torngat_api::node::{NodePhase, NodeStatus, Role};
use torngat_api::registration::NodeRegistration;
use torngat_api::settings::NewNodes;
use torngat_pki::{Ca, Issued, JoinTokenRecord, KeyStorage, NodeIdentity, TpmPolicy};
use torngat_seam::{Challenge, FileKeyJoin, Secret, TpmAnswer, TpmJoin};
use torngat_store::{
    Cached, Condition, Key, Operation, Precondition, Store, StoreError, Transaction,
};

use uuid::Uuid;

use crate::boot::PolicyError;
use crate::identity::{self, ResignError};
use crate::keys;
use crate::service::{internal, new_node};

/// What a join is told when a store answer is `NotLeader` (#262, spec 4.11): the caller is not
/// authenticated, so no controller is named, by name or by address.
const NO_LEADER: &str =
    "no controller leads now, or this one cannot reach it: run the command again";

/// [`crate::service::store_err`] for the join endpoint: `NotLeader` is [`NO_LEADER`], any other
/// store error as for the control service.
fn store_err(e: StoreError) -> Status {
    match e {
        StoreError::NotLeader { .. } => Status::unavailable(NO_LEADER),
        e => crate::service::store_err(e),
    }
}

/// The boot policy's read, as the join answers it: a store error as [`store_err`].
fn policy_err(e: PolicyError) -> Status {
    match e {
        PolicyError::Store(e) => store_err(e),
        e => e.into(),
    }
}

/// How long after enrolling a node may fetch its certificate again without a token (lost answer).
pub const RETRY_WINDOW: time::Duration = time::Duration::hours(1);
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

/// The join's operations, with the store and the CA: one per controller program
/// ([`crate::signing::Signing`]), so that one table of open TPM challenges serves every join
/// endpoint of that controller.
pub(crate) struct Joins {
    store: Store,
    ca: Arc<Ca>,
    /// The CA certificates (DER) trusted to issue TPM endorsement key certificates, as the store
    /// keeps them ([`crate::tpm_roots`]), read again after at most
    /// [`torngat_store::cached::MAX_AGE`]; `None` when they are missing or unreadable. Why its
    /// key could not be made, if it could not: every TPM join is then refused as internal.
    tpm_roots: Result<Cached<Option<Vec<Vec<u8>>>>, String>,
    pending: Mutex<HashMap<String, PendingJoin>>,
}

impl Joins {
    /// Joins to the cluster of `store`, whose CA is `ca`; TPM vendor roots as the store keeps
    /// them.
    pub(crate) fn new(store: Store, ca: Arc<Ca>) -> Self {
        Self {
            store,
            ca,
            tpm_roots: crate::tpm_roots::key()
                .map(Cached::new)
                .map_err(|e| e.to_string()),
            pending: Mutex::default(),
        }
    }

    /// The TPM vendor roots: refused (fail closed) when the store does not answer, or holds
    /// none or none this version reads.
    async fn tpm_roots(&self) -> Result<Arc<Option<Vec<Vec<u8>>>>, Status> {
        let cache = self
            .tpm_roots
            .as_ref()
            .map_err(|e| internal(format!("the TPM vendor roots' key: {e}")))?;
        let roots = cache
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
    /// and the name must be free. A name registered in advance is admitted only by a token whose
    /// record names it (owner's decision Q253 b, [`Registration::admits`]); the join's write
    /// checks it again ([`enroll_in_one_write`]).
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
        Registration::read(&self.store, node)
            .await?
            .admits(node, &rec.id, bound(&rec, node))?;
        Ok((tkey, tv.revision, rec))
    }

    /// Signs a node certificate, only while this controller is the confirmed leader (leader-only
    /// work: `Join.FileKey` and `Join.Finish` give it only once their writes are committed,
    /// `Join.Resume` right after).
    async fn issue(&self, csr_der: &[u8], node: &Name) -> Result<Issued, Status> {
        self.store.confirm_leader().await.map_err(store_err)?;
        self.ca
            .sign_node_csr(csr_der, node)
            .map_err(|e| Status::invalid_argument(e.to_string()))
    }

    /// `Join.FileKey`: the CSR, both policies, the token, then the signature and the one write.
    pub(crate) async fn file_key(&self, join: FileKeyJoin) -> Result<Issued, Status> {
        let FileKeyJoin {
            node,
            token_id,
            token_secret,
            csr_der,
            peer,
        } = join;
        csr_spki(&csr_der)?;
        if self.policy().await?.required {
            return Err(Status::failed_precondition(
                "this cluster requires TPM-held node keys",
            ));
        }
        if crate::boot::policy(&self.store)
            .await
            .map_err(policy_err)?
            .required
        {
            return Err(Status::failed_precondition(
                "this cluster requires boot attestation, which needs a TPM-held node key",
            ));
        }
        let (tkey, revision, rec) = self
            .check_token(&token_id, token_secret.expose(), &node)
            .await?;
        if rec.ek_sha256.is_some() {
            return Err(Status::failed_precondition(
                "this token is for one specific TPM: join with that TPM",
            ));
        }
        let issued = self.issue(&csr_der, &node).await?;
        // The node's unique id, made once here, for its identity and its record (#181).
        let ident = issued
            .identity(KeyStorage::File, Uuid::now_v7())
            .map_err(internal)?;
        let token = (rec.id.as_str(), bound(&rec, &node));
        let given = enroll_in_one_write(&self.store, tkey, revision, token, &node, &ident).await?;
        tracing::info!(%node, token = %rec.id, ?peer, key = "file", roles = %given,
            "node enrolled");
        Ok(issued)
    }

    /// `Join.Resume`: the CSR, then the identity of the name: none, older than [`RETRY_WINDOW`],
    /// or of another key, refused alike.
    pub(crate) async fn resume(
        &self,
        node: &Name,
        csr_der: &[u8],
        peer: Option<SocketAddr>,
    ) -> Result<Issued, Status> {
        // The CSR signature proves the caller holds the key; the certificate is useless without
        // it. Bounded in time, so this is not a token-less renewal path.
        let spki = csr_spki(csr_der)?;
        let not_found = || Status::not_found("no recent enrollment for this key");
        let ikey = keys::node_identity(node).map_err(internal)?;
        let Some(v) = self.store.get(&ikey).await.map_err(store_err)? else {
            return Err(not_found());
        };
        let cur: NodeIdentity = serde_json::from_slice(&v.value).map_err(internal)?;
        let recent = OffsetDateTime::now_utc() - cur.issue_time < RETRY_WINDOW;
        if !recent || !torngat_pki::digest_eq(&cur.spki_sha256, &spki) {
            return Err(not_found());
        }
        tracing::info!(%node, ?peer, "node certificate re-issued for its enrolled key");
        self.issue(csr_der, node).await
    }

    /// `Join.RenewWithToken`: the token's parse (its failure answered as every token problem),
    /// the CSR, then [`identity::redeem`].
    pub(crate) async fn renew_with_token(
        &self,
        token: &Secret,
        csr_der: &[u8],
        peer: Option<SocketAddr>,
    ) -> Result<Issued, Status> {
        let token = std::str::from_utf8(token.expose())
            .ok()
            .and_then(|t| torngat_pki::RenewalToken::parse(t).ok())
            .ok_or_else(renewal_denied)?;
        let node = token.node();
        csr_spki(csr_der)?;
        match identity::redeem(
            &self.store,
            &self.ca,
            &token,
            csr_der,
            OffsetDateTime::now_utc(),
        )
        .await
        {
            Ok(issued) => {
                tracing::info!(%node, ?peer, not_after = %issued.not_after,
                    "node certificate renewed with a renewal token");
                Ok(issued)
            }
            Err(e) => {
                tracing::warn!(%node, ?peer, error = %e, "renewal token refused");
                Err(redeem_status(e))
            }
        }
    }

    /// `Join.Begin`: the CSR, the token, the root disk's value, the TPM's endorsement and keys,
    /// then a challenge, kept in the table of open ones (one per token, [`MAX_CHALLENGES`] at
    /// most, each for [`CHALLENGE_TTL`]).
    pub(crate) async fn begin(&self, join: TpmJoin) -> Result<Challenge, Status> {
        let TpmJoin {
            node,
            token_id,
            token_secret,
            csr_der,
            ek_cert_der,
            ak_public,
            node_key_public,
            root_disk,
        } = join;
        let spki = csr_spki(&csr_der)?;
        let (tkey, revision, rec) = self
            .check_token(&token_id, token_secret.expose(), &node)
            .await?;
        check_root_disk(self.policy().await?.required, root_disk)?;
        let untrusted = |e: torngat_attest::AttestError| {
            Status::permission_denied(format!("TPM attestation refused: {e}"))
        };
        let roots = self.tpm_roots().await?;
        let ek = torngat_attest::verify_endorsement(
            &ek_cert_der,
            roots.as_deref().unwrap_or_default(),
            rec.ek_sha256.as_deref(),
        )
        .map_err(untrusted)?;
        let (attest, challenge) =
            torngat_attest::begin(&ek, &ak_public, &node_key_public, &spki).map_err(untrusted)?;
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
                    csr_der,
                    token_key: tkey,
                    token_revision: revision,
                    token_rec: rec,
                    ek_sha256: ek.spki_sha256,
                    expires: now + CHALLENGE_TTL,
                },
            );
        }
        Ok(Challenge {
            challenge_id: id,
            id_object: challenge.id_object,
            encrypted_secret: challenge.encrypted_secret,
            nonce: challenge.nonce.to_vec(),
        })
    }

    /// `Join.Finish`: the open challenge (taken out of the table whatever the outcome), the
    /// TPM's answer, the boot policy and proof, the token's expiry, then the signature, the one
    /// write and the boot check's record.
    pub(crate) async fn finish(&self, answer: TpmAnswer) -> Result<Issued, Status> {
        let TpmAnswer {
            challenge_id,
            activated_secret,
            certify_attest,
            certify_signature,
            boot,
            peer,
        } = answer;
        // One attempt per challenge: it is removed whatever the outcome.
        let pending = self
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&challenge_id)
            .filter(|j| j.expires > Instant::now())
            .ok_or_else(|| Status::permission_denied("unknown or expired challenge"))?;
        pending
            .attest
            .finish(
                activated_secret.expose(),
                &certify_attest,
                &certify_signature,
            )
            .map_err(|e| Status::permission_denied(format!("TPM attestation refused: {e}")))?;
        let boot_policy = crate::boot::policy(&self.store).await.map_err(policy_err)?;
        // As the node sent it (moved, not copied): `at_join` reads the quote, its signature,
        // the two PCR values and the log.
        let boot = boot.map(|q| torngat_proto::v1::BootQuote {
            quote: q.quote,
            signature: q.signature,
            pcr7: q.pcr7,
            pcr11: q.pcr11,
            event_log: q.event_log,
            ak_public: Vec::new(),
        });
        let boot = crate::boot::at_join(&boot_policy, &pending.attest, boot.as_ref())?;
        // The token must still be valid now, not only when the challenge began.
        if pending.token_rec.expired(OffsetDateTime::now_utc()) {
            return Err(denied());
        }
        let issued = self.issue(&pending.csr_der, &pending.node).await?;
        // The node's unique id, made once here, for its identity and its record (#181).
        let mut ident = issued
            .identity(KeyStorage::Tpm, Uuid::now_v7())
            .map_err(internal)?;
        ident.ek_sha256 = Some(pending.ek_sha256.clone());
        ident.ak_sha256 = boot.as_ref().map(|(ak, _)| ak.clone());
        let given = enroll_in_one_write(
            &self.store,
            pending.token_key,
            pending.token_revision,
            (
                &pending.token_rec.id,
                bound(&pending.token_rec, &pending.node),
            ),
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
            roles = %given, "node enrolled");
        Ok(issued)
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

/// The registration in advance of a name (#74, #167, owner's decisions Q250 a, Q253 b) as one join
/// read it: absent, or its revision and its value (or why that cannot be read).
struct Registration {
    key: Key,
    read: Option<(u64, Result<NodeRegistration, String>)>,
}

impl Registration {
    /// Reads the registration of `node`.
    async fn read(store: &Store, node: &Name) -> Result<Self, Status> {
        let key = keys::node_registration(node).map_err(internal)?;
        let read = store
            .get(&key)
            .await
            .map_err(store_err)?
            .map(|v| (v.revision, NodeRegistration::decode(&v.value)));
        Ok(Self { key, read })
    }

    /// The registration a join of `node` with the token `token_id` (`bound` to that name or not)
    /// takes: none when there is none. A registered name joins only with a token whose record
    /// names it (Q253 b): any other is refused with the one answer of every token problem
    /// ([`denied`]), its reason only in this controller's log, never the token. A registration
    /// that cannot be read (another version or shape) refuses the join: the administrator's
    /// intent is never guessed, and the registration is not used up unread.
    fn admits(
        &self,
        node: &Name,
        token_id: &str,
        bound: bool,
    ) -> Result<Option<&NodeRegistration>, Status> {
        let Some((_, value)) = &self.read else {
            return Ok(None);
        };
        if !bound {
            tracing::warn!(%node, token = %token_id,
                "join refused: the node is registered in advance, and the token is not bound to \
                 its name");
            return Err(denied());
        }
        match value {
            Ok(r) => Ok(Some(r)),
            Err(error) => {
                tracing::error!(%node, %error,
                    "join refused: the registration of the node cannot be read");
                Err(Status::failed_precondition(
                    "the registration of this node cannot be read: an administrator deletes it \
                     and registers the node again",
                ))
            }
        }
    }

    /// The condition that keeps the join's write to this reading: the registration at the
    /// revision read, or still absent.
    fn condition(&self) -> Condition {
        let key = self.key.clone();
        match &self.read {
            Some((revision, _)) => Condition::Revision {
                key,
                revision: *revision,
            },
            None => Condition::Absent { key },
        }
    }
}

/// Whether the token `rec` is bound to the name `node` (Q253 b). Its own check already refuses
/// another name ([`JoinTokenRecord::admits`]); this asks for the name itself, not only for one.
fn bound(rec: &JoinTokenRecord, node: &Name) -> bool {
    rec.node.as_ref() == Some(node)
}

/// What a join gave its node: the roles, and whether they came from its registration in advance
/// (otherwise from the automatic setup, or none).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Given {
    pub(crate) roles: BTreeSet<Role>,
    pub(crate) registered: bool,
}

/// As the join's log line says it: `none`, or the roles and where they came from
/// (`compute, from the automatic setup`; `none, from its registration`).
impl std::fmt::Display for Given {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.roles.iter().map(|r| r.name()).collect();
        let names = if names.is_empty() {
            "none".to_owned()
        } else {
            names.join(", ")
        };
        match (self.registered, self.roles.is_empty()) {
            (true, _) => write!(f, "{names}, from its registration"),
            (false, true) => f.write_str(&names),
            (false, false) => write!(f, "{names}, from the automatic setup"),
        }
    }
}

/// Spends the join token at `tkey`, records `ident` as `node`'s identity and makes `node`'s record
/// (phase `joining`: #167, owner's decision Q263 a), in one write: all or none. The record's roles
/// and labels are those of the name's registration in advance ([`Registration`]), which the same
/// write deletes; without one, the roles of the automatic setup ([`Setup`]; none when it is absent
/// or cannot be read) and no label. Its conditions: the token is still at `revision` (the one that
/// was checked: not used, deleted or changed since), the name has neither an identity nor a node
/// record (a name is enrolled at most once; [`Joins::check_token`] read both, and this makes
/// it hold at the write), and the setting and the registration are as they were read. A join that
/// lost its name in between leaves its token as it was. A setting or a registration changed in
/// between is read again and the write tried again, at most [`READING_TRIES`] times in all, and
/// for a token not bound to the name the registration alone is read once more after the last: a
/// registration made in between refuses a token that is not `bound` to the name (Q253 b) however
/// often it changed. How each failure is answered: [`write_failed`]. Returns what the node was
/// given.
pub(crate) async fn enroll_in_one_write(
    store: &Store,
    tkey: Key,
    revision: u64,
    (token_id, bound): (&str, bool),
    node: &Name,
    ident: &NodeIdentity,
) -> Result<Given, Status> {
    let token = (token_id, bound);
    enroll_with(store, tkey, revision, token, node, ident, async || {}).await
}

/// [`enroll_in_one_write`], with `between` run after each reading of the setup and the
/// registration and before its write: the place where a test changes them, as another
/// administrator would.
async fn enroll_with(
    store: &Store,
    tkey: Key,
    revision: u64,
    (token_id, bound): (&str, bool),
    node: &Name,
    ident: &NodeIdentity,
    mut between: impl AsyncFnMut(),
) -> Result<Given, Status> {
    let mut tries = 0;
    loop {
        tries += 1;
        let setup = Setup::read(store).await?;
        let registration = Registration::read(store, node).await?;
        let registered = registration.admits(node, token_id, bound)?;
        between().await;
        let txn = enrollment(
            &tkey,
            revision,
            node,
            ident,
            &setup,
            &registration,
            registered,
        )?;
        match store.transact(txn).await {
            Err(e) if only_readings_failed(&e) && tries < READING_TRIES => {}
            Err(e) if only_readings_failed(&e) => {
                // Once more, the registration alone, for a token not bound to the name: one
                // made in between refuses it rather than tell it to retry.
                if !bound {
                    Registration::read(store, node)
                        .await?
                        .admits(node, token_id, bound)?;
                }
                return Err(write_failed(token_id, node, e));
            }
            done => {
                // Only a join that wrote this reading, or may have, and took its roles from the
                // setup: a refused one gives nothing.
                if registered.is_none() && done.as_ref().map_or_else(may_be_committed, |_| true) {
                    setup.log(node);
                }
                let given = Given {
                    roles: registered.map_or(setup.roles, |r| r.roles().clone()),
                    registered: registered.is_some(),
                };
                return done
                    .map(|_| given)
                    .map_err(|e| write_failed(token_id, node, e));
            }
        }
    }
}

/// The write of [`enroll_in_one_write`] for one reading of the setup and of the registration
/// (`registered`: its value, when there is one).
fn enrollment(
    tkey: &Key,
    revision: u64,
    node: &Name,
    ident: &NodeIdentity,
    setup: &Setup,
    registration: &Registration,
    registered: Option<&NodeRegistration>,
) -> Result<Transaction, Status> {
    let ikey = keys::node_identity(node).map_err(internal)?;
    let nkey = keys::node(node).map_err(internal)?;
    let value = serde_json::to_vec(ident).map_err(internal)?;
    // Roles and labels only from an administrator: the registration's, or the automatic setup's
    // roles. `joining` until the node's first `Register`.
    let status = NodeStatus {
        phase: NodePhase::Joining,
        ..NodeStatus::default()
    };
    let roles = registered.map_or_else(|| setup.roles.clone(), |r| r.roles().clone());
    // One uid, two values, one write (#181): the record's is the identity's.
    let uid = ident
        .node_uid
        .ok_or_else(|| internal("an identity to enroll has no node id"))?;
    let mut record = new_node(node, uid, roles, status);
    if let Some(r) = registered {
        record.metadata.labels.clone_from(r.labels());
    }
    let record = serde_json::to_vec(&record).map_err(internal)?;
    let mut operations = vec![
        Operation::Delete { key: tkey.clone() },
        Operation::Put {
            key: ikey.clone(),
            value,
        },
        Operation::Put {
            key: nkey.clone(),
            value: record,
        },
    ];
    // Used up in the same write: a registration is never left beside the node it made.
    if registered.is_some() {
        operations.push(Operation::Delete {
            key: registration.key.clone(),
        });
    }
    // The token's condition first, the name's two next, the setup's, then the registration's:
    // `write_failed` reads the positions.
    Ok(Transaction::new(
        vec![
            Condition::Revision {
                key: tkey.clone(),
                revision,
            },
            Condition::Absent { key: ikey },
            Condition::Absent { key: nkey },
            setup.condition.clone(),
            registration.condition(),
        ],
        operations,
    ))
}

/// Position of the token's condition in [`enroll_in_one_write`]'s write; the name's two follow it.
const TOKEN_CONDITION: usize = 0;
/// Position of the setup's condition in that write: after the name's.
const SETUP_CONDITION: usize = 3;
/// Position of the registration's condition in that write: after the setup's.
const REGISTRATION_CONDITION: usize = 4;
/// How many times a join reads the setup and the registration and tries its write when only they
/// changed.
const READING_TRIES: usize = 3;

/// The write's outcome is not known: the stop, the failure or the store's deadline can come after
/// the entry was appended or committed, or the answer be lost ([`not_confirmed`]).
fn may_be_committed(e: &StoreError) -> bool {
    matches!(
        e,
        StoreError::Closed | StoreError::Raft(_) | StoreError::Io(_) | StoreError::Unavailable
    )
}

/// The write failed only because the setup or the registration changed since they were read.
fn only_readings_failed(e: &StoreError) -> bool {
    matches!(e, StoreError::ConditionFailed { failed }
        if !failed.is_empty() && failed.iter().all(|f|
            matches!(f.position, SETUP_CONDITION | REGISTRATION_CONDITION)))
}

/// The answer when the join's one write ([`enroll_in_one_write`]) failed with `e`.
/// - A failed condition is definite, nothing was written. The token's (alone or with others):
///   the token was used, deleted or changed since it was checked, [`denied`]. Otherwise the
///   name's (with the setup's or the registration's or not): another join took it, and the token
///   is untouched. Only the setup's or the registration's (they kept changing): `ABORTED`, retry;
///   the token is untouched. A token bound to the name can get `ABORTED` when its registration
///   became unreadable after the last try (the read after it is only for an unbound token); its
///   retry then answers `FAILED_PRECONDITION` ([`Registration::admits`]).
/// - `Closed`, `Raft`, `Io`, `Unavailable`: the stop, the failure or the store's deadline can
///   come after the entry was appended or committed, or the answer be lost: [`not_confirmed`].
/// - Anything else as any store error ([`store_err`]): `NotLeader` is answered before anything
///   is proposed (`UNAVAILABLE`, [`NO_LEADER`]); an invalid or oversized write is a fault of this
///   code (internal).
fn write_failed(token_id: &str, node: &Name, e: StoreError) -> Status {
    if only_readings_failed(&e) {
        return Status::aborted(
            "the setting for new nodes or the registration of this node changed during the \
             join: retry",
        );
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
        | ResignError::AnotherEnrollment
        | ResignError::OtherKey
        | ResignError::NoNode
        | ResignError::Decommissioned
        | ResignError::BadToken => renewal_denied(),
    }
}

/// While the cluster requires TPMs, refuses a node that says its root file system is not sealed to
/// its TPM (`root_disk` of `TpmJoinRequest`, as [`TpmJoin`] carries it): its key blob, and what it
/// will hold, would lie on a disk anyone who has it can read, while the cluster records its key as
/// held in a TPM. The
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

/// Checks a CSR (signature, key type) without signing anything; its key's SHA-256 (hex).
fn csr_spki(csr_der: &[u8]) -> Result<String, Status> {
    torngat_pki::ca::csr_spki_sha256(csr_der).map_err(|e| Status::invalid_argument(e.to_string()))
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

    /// #262 (spec 4.11): a store answer `NotLeader` on the join endpoint is `UNAVAILABLE` with
    /// what to do, whatever it came from (a write, a read, the boot policy's read), and names no
    /// controller: not the leader the store knew, by id, name or address.
    #[test]
    fn not_leader_on_the_join_endpoint_says_what_to_do_and_names_no_controller() {
        let node = Name::new("n1").unwrap();
        let want = "no controller leads now, or this one cannot reach it: run the command again";
        let leader = StoreError::NotLeader { leader: Some(7) };
        for s in [
            store_err(leader),
            write_failed("tok-1", &node, StoreError::NotLeader { leader: Some(7) }),
            policy_err(PolicyError::Store(StoreError::NotLeader {
                leader: Some(7),
            })),
            redeem_status(ResignError::Store(StoreError::NotLeader {
                leader: Some(7),
            })),
        ] {
            assert_eq!(s.code(), tonic::Code::Unavailable);
            assert_eq!(s.message(), want);
        }
        // Other store errors are answered as for the control service.
        assert_eq!(
            store_err(StoreError::Closed).message(),
            "controller stopping, retry"
        );
        assert_eq!(
            store_err(StoreError::Unavailable).message(),
            "store unavailable, retry"
        );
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
    /// record) is "node name is already in use". `NotLeader` is `UNAVAILABLE`, [`NO_LEADER`]
    /// (nothing was proposed); an invalid or oversized write is internal.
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
        assert_eq!(
            s.message(),
            "no controller leads now, or this one cannot reach it: run the command again"
        );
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
            .identity(KeyStorage::File, uuid::Uuid::now_v7())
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
        let s = enroll_in_one_write(
            &store,
            tkey.clone(),
            revision,
            ("tok-1", false),
            &node,
            &ident,
        )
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
        let s = enroll_in_one_write(
            &store,
            tkey.clone(),
            revision,
            ("tok-1", false),
            &node,
            &ident,
        )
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
        let s = enroll_in_one_write(
            &store,
            tkey.clone(),
            revision,
            ("tok-1", false),
            &node,
            &ident,
        )
        .await
        .unwrap_err();
        assert_eq!(s.code(), tonic::Code::PermissionDenied);
        // The name free again: the token at the revision checked is spent and the node enrolled.
        store
            .delete(ikey.clone(), Precondition::None)
            .await
            .unwrap();
        enroll_in_one_write(
            &store,
            tkey.clone(),
            changed,
            ("tok-1", false),
            &node,
            &ident,
        )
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
            let none = Registration::read(&store, &node).await.unwrap();
            let txn = enrollment(&tkey, revision, &node, &ident, &stale, &none, None).unwrap();
            let e = store.transact(txn).await.unwrap_err();
            assert!(only_readings_failed(&e), "{e}");
            let s = write_failed("tok-1", &node, e);
            assert_eq!(s.code(), tonic::Code::Aborted, "{s:?}");
            assert_eq!(store.get(&tkey).await.unwrap().unwrap().revision, revision);
            assert!(store.get(&ikey).await.unwrap().is_none());
        }
        let roles = enroll_in_one_write(
            &store,
            tkey.clone(),
            revision,
            ("tok-1", false),
            &node,
            &ident,
        )
        .await
        .unwrap()
        .roles;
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
            ("tok-1", false),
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
        .unwrap()
        .roles;
        assert_eq!(tries, 2);
        assert_eq!(roles, [Role::Compute].into());
        assert_eq!(record_roles(&store, &node).await, [Role::Compute].into());
        assert!(store.get(&tkey).await.unwrap().is_none());
        store.shutdown().await.unwrap();
    }

    /// A setting that changes before every write: the join tries exactly [`READING_TRIES`] times,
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
            ("tok-1", false),
            &node,
            &ident,
            async || {
                tries += 1;
                put_setup(&store, br#"{"version":1,"roles":["compute"]}"#).await;
            },
        )
        .await
        .unwrap_err();
        assert_eq!(tries, READING_TRIES);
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
        assert!(only_readings_failed(&failed(&[3])));
        let s = write_failed("tok-1", &node, failed(&[3]));
        assert_eq!(s.code(), tonic::Code::Aborted);
        assert!(s.message().ends_with("retry"), "{s:?}");
        for p in [&[1, 3][..], &[2, 3], &[1, 2, 3]] {
            assert!(!only_readings_failed(&failed(p)), "{p:?}");
            let s = write_failed("tok-1", &node, failed(p));
            assert_eq!(s.code(), tonic::Code::AlreadyExists, "{p:?}");
        }
        for p in [&[0, 3][..], &[0, 1, 2, 3]] {
            assert!(!only_readings_failed(&failed(p)), "{p:?}");
            let s = write_failed("tok-1", &node, failed(p));
            assert_eq!(s.code(), tonic::Code::PermissionDenied, "{p:?}");
        }
        assert!(!only_readings_failed(&failed(&[])));
        assert!(!only_readings_failed(&StoreError::Unavailable));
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
            let roles =
                enroll_in_one_write(&store, tkey, revision, ("tok-1", false), &node, &ident)
                    .await
                    .unwrap()
                    .roles;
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
            let roles =
                enroll_in_one_write(&store, tkey, revision, ("tok-1", false), &node, &ident)
                    .await
                    .unwrap()
                    .roles;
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
            .identity(KeyStorage::File, uuid::Uuid::now_v7())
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
            "crates/apiserver/src/platform/settings.rs",
            "crates/apiserver/src/routes.rs",
            "crates/cli/src/settings.rs",
            "api/src/settings.rs",
        ];
        let found = platform_files_naming("newnodes");
        let outside: Vec<_> = found
            .iter()
            .filter(|f| !ALLOWED.contains(&f.as_str()))
            .collect();
        assert!(outside.is_empty(), "the setting is named in {outside:?}");
        for f in ALLOWED {
            assert!(found.iter().any(|x| x == f), "{f} not found: {found:?}");
        }
    }

    /// The workspace's Rust files (`crates/`, `api/`) that hold `word`, by path from the workspace
    /// root, apart from integration tests (`crates/<crate>/tests/`): those name a key to write it,
    /// and are not the platform. A test module under `src/` is not exempt.
    fn platform_files_naming(word: &str) -> Vec<String> {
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
                    && std::fs::read_to_string(&path).unwrap().contains(word)
                {
                    let rel = path.strip_prefix(&root).unwrap();
                    found.push(rel.to_string_lossy().into_owned());
                }
            }
        }
        let integration = |f: &str| {
            let parts: Vec<&str> = f.split('/').collect();
            parts.len() > 3 && parts[0] == "crates" && parts[2] == "tests"
        };
        found.retain(|f| !integration(f));
        found
    }

    /// Writes `node`'s registration in advance as stored (any bytes).
    async fn put_registration(store: &Store, node: &Name, value: &[u8]) {
        store
            .put(
                keys::node_registration(node).unwrap(),
                value.to_vec(),
                Precondition::None,
            )
            .await
            .unwrap();
    }

    /// A registration as the API writes it.
    fn registration(roles: &[Role], labels: &[(&str, &str)]) -> Vec<u8> {
        let labels = labels
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        let r = NodeRegistration::new(
            roles.iter().copied().collect(),
            labels,
            OffsetDateTime::now_utc(),
        )
        .unwrap();
        serde_json::to_vec(&r).unwrap()
    }

    /// `node`'s record as stored.
    async fn record(store: &Store, node: &Name) -> torngat_api::node::Node {
        let v = store
            .get(&keys::node(node).unwrap())
            .await
            .unwrap()
            .unwrap();
        serde_json::from_slice(&v.value).unwrap()
    }

    /// #74, #167 (owner's decision Q250 a): the join of a registered name takes the registration's
    /// roles and labels into the node record, and deletes the registration in the same write: the
    /// token's delete, the identity's put, the record's put and the registration's delete come as
    /// one group, at one revision. The registration is never left beside the node it made.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_registration_is_used_up_in_the_joins_one_write() {
        let (_dir, store) = crate::node_index::tests::store().await;
        let node = Name::new("n1").unwrap();
        let (tkey, revision, ident) = token_and_identity(&store, &node).await;
        let rkey = keys::node_registration(&node).unwrap();
        put_registration(
            &store,
            &node,
            &registration(&[Role::Compute], &[("rack", "r12")]),
        )
        .await;
        let mut watch = store.watch_any(vec![
            keys::join_tokens().unwrap(),
            keys::node_identities().unwrap(),
            keys::nodes().unwrap(),
            torngat_store::Prefix::new("platform", ["noderegistrations"]).unwrap(),
        ]);
        let given = enroll_in_one_write(
            &store,
            tkey.clone(),
            revision,
            ("tok-1", true),
            &node,
            &ident,
        )
        .await
        .unwrap();
        assert_eq!(
            given,
            Given {
                roles: [Role::Compute].into(),
                registered: true
            }
        );
        let group = tokio::time::timeout(Duration::from_secs(10), watch.next_group())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(group.len(), 4, "{group:?}");
        let at = |k: &Key| group.iter().find(|ev| &ev.key == k).unwrap();
        let ikey = keys::node_identity(&node).unwrap();
        let nkey = keys::node(&node).unwrap();
        assert!(
            at(&tkey).value.is_none() && at(&rkey).value.is_none(),
            "{group:?}"
        );
        assert!(
            at(&ikey).value.is_some() && at(&nkey).value.is_some(),
            "{group:?}"
        );
        let revisions: BTreeSet<u64> = group.iter().map(|ev| ev.revision).collect();
        assert_eq!(revisions.len(), 1, "one revision: {group:?}");
        let r = record(&store, &node).await;
        assert_eq!(r.spec.roles, [Role::Compute].into());
        assert_eq!(r.metadata.labels, [("rack".into(), "r12".into())].into());
        assert_eq!(r.status.phase, NodePhase::Joining);
        assert!(store.get(&rkey).await.unwrap().is_none());
        store.shutdown().await.unwrap();
    }

    /// #167, case 9: a registration and the automatic setup both exist; the registration decides,
    /// its empty roles included (no role, whatever the setup says), and the setup's value is not
    /// logged as given. Without a registration the setup decides again, and gives no label.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_registration_decides_over_the_setup_also_with_no_role() {
        let (_dir, store) = crate::node_index::tests::store().await;
        put_setup(&store, br#"{"version":1,"roles":["compute","storage"]}"#).await;
        for (name, registered, want) in [
            ("n1", Some(registration(&[], &[("rack", "r1")])), vec![]),
            (
                "n2",
                Some(registration(&[Role::Gateway], &[])),
                vec![Role::Gateway],
            ),
            ("n3", None, vec![Role::Compute, Role::Storage]),
        ] {
            let node = Name::new(name).unwrap();
            if let Some(r) = &registered {
                put_registration(&store, &node, r).await;
            }
            let (tkey, revision, ident) = token_and_identity_for(&store, &node).await;
            let given = enroll_in_one_write(&store, tkey, revision, ("tok-1", true), &node, &ident)
                .await
                .unwrap();
            let want: BTreeSet<Role> = want.into_iter().collect();
            assert_eq!(given.roles, want, "{name}");
            assert_eq!(given.registered, registered.is_some(), "{name}");
            let r = record(&store, &node).await;
            assert_eq!(r.spec.roles, want, "{name}");
            assert_eq!(r.metadata.labels.is_empty(), name != "n1", "{name}");
        }
        store.shutdown().await.unwrap();
    }

    /// The join's log line says where the roles came from.
    #[test]
    fn the_join_log_says_where_the_roles_came_from() {
        let given = |roles: &[Role], registered| Given {
            roles: roles.iter().copied().collect(),
            registered,
        };
        assert_eq!(given(&[], false).to_string(), "none");
        assert_eq!(
            given(&[Role::Compute, Role::Storage], false).to_string(),
            "compute, storage, from the automatic setup"
        );
        assert_eq!(given(&[], true).to_string(), "none, from its registration");
        assert_eq!(
            given(&[Role::Compute], true).to_string(),
            "compute, from its registration"
        );
    }

    /// #167, case 13 (owner's decision Q253 b): a registration made between the check of an
    /// unbound token and the join's write fails the write on "the registration is absent"; the
    /// join reads again and is refused as any token problem. Nothing is written: the token at
    /// its revision, no identity, no record, the registration as made.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_registration_made_during_a_join_refuses_an_unbound_token() {
        let (_dir, store) = crate::node_index::tests::store().await;
        let node = Name::new("n1").unwrap();
        let (tkey, revision, ident) = token_and_identity(&store, &node).await;
        let made = registration(&[Role::Compute], &[]);
        let mut tries = 0;
        let s = enroll_with(
            &store,
            tkey.clone(),
            revision,
            ("tok-1", false),
            &node,
            &ident,
            async || {
                tries += 1;
                put_registration(&store, &node, &made).await;
            },
        )
        .await
        .unwrap_err();
        assert_eq!(tries, 1, "refused at the reading after the failed write");
        assert_eq!(s.code(), tonic::Code::PermissionDenied, "{s:?}");
        assert_eq!(s.message(), "invalid join token");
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
        let rkey = keys::node_registration(&node).unwrap();
        assert_eq!(store.get(&rkey).await.unwrap().unwrap().value, made);
        store.shutdown().await.unwrap();
    }

    /// The same, when the readings changed on every try before: the registration is made before
    /// the last write, which fails on it; the join reads once more after its last try and is
    /// refused, never answered "retry" (which would only defer the refusal). With a bound token
    /// the same changes end in "retry", having written nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_registration_made_before_the_last_try_still_refuses_an_unbound_token() {
        let (_dir, store) = crate::node_index::tests::store().await;
        for (bound, code) in [
            (false, tonic::Code::PermissionDenied),
            (true, tonic::Code::Aborted),
        ] {
            let node = Name::new(if bound { "n2" } else { "n1" }).unwrap();
            let (tkey, revision, ident) = token_and_identity_for(&store, &node).await;
            let mut tries = 0;
            let s = enroll_with(
                &store,
                tkey.clone(),
                revision,
                ("tok-1", bound),
                &node,
                &ident,
                async || {
                    tries += 1;
                    if tries < READING_TRIES {
                        let roles = if tries % 2 == 0 { "compute" } else { "storage" };
                        let v = format!(r#"{{"version":1,"roles":["{roles}"]}}"#);
                        put_setup(&store, v.as_bytes()).await;
                    } else {
                        let r = registration(&[Role::Compute], &[]);
                        put_registration(&store, &node, &r).await;
                    }
                },
            )
            .await
            .unwrap_err();
            assert_eq!(tries, READING_TRIES, "bound: {bound}");
            assert_eq!(s.code(), code, "bound: {bound}: {s:?}");
            assert_eq!(store.get(&tkey).await.unwrap().unwrap().revision, revision);
            let ikey = keys::node_identity(&node).unwrap();
            assert!(store.get(&ikey).await.unwrap().is_none());
        }
        store.shutdown().await.unwrap();
    }

    /// #167, case 11: a registration deleted, or made again with other roles, while its node
    /// joins (with a token bound to the name): the write fails on the registration's condition,
    /// the join reads again and decides from what is there.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_registration_changed_during_a_join_decides_by_what_is_there() {
        let (_dir, store) = crate::node_index::tests::store().await;
        put_setup(&store, br#"{"version":1,"roles":["storage"]}"#).await;
        for (name, then, want) in [
            ("n1", None, (vec![Role::Storage], false)),
            (
                "n2",
                Some(registration(&[Role::Gateway], &[])),
                (vec![Role::Gateway], true),
            ),
        ] {
            let node = Name::new(name).unwrap();
            put_registration(&store, &node, &registration(&[Role::Compute], &[])).await;
            let (tkey, revision, ident) = token_and_identity_for(&store, &node).await;
            let rkey = keys::node_registration(&node).unwrap();
            let mut tries = 0;
            let given = enroll_with(
                &store,
                tkey,
                revision,
                ("tok-1", true),
                &node,
                &ident,
                async || {
                    tries += 1;
                    if tries == 1 {
                        match &then {
                            None => store.delete(rkey.clone(), Precondition::None).await,
                            Some(v) => store.put(rkey.clone(), v.clone(), Precondition::None).await,
                        }
                        .unwrap();
                    }
                },
            )
            .await
            .unwrap();
            assert_eq!(tries, 2, "{name}");
            let roles: BTreeSet<Role> = want.0.into_iter().collect();
            assert_eq!((given.roles, given.registered), (roles.clone(), want.1));
            assert_eq!(record(&store, &node).await.spec.roles, roles, "{name}");
            assert!(store.get(&rkey).await.unwrap().is_none(), "{name}");
        }
        store.shutdown().await.unwrap();
    }

    /// The answer to a failed write that names the registration's condition (4): alone or with
    /// the setup's, `ABORTED` "retry" (the token is untouched); with the name's, the name is
    /// taken; with the token's, the token is refused.
    #[test]
    fn a_join_write_that_failed_on_the_registration_alone_is_answered_retry() {
        let node = Name::new("n1").unwrap();
        let failed = |positions: &[usize]| StoreError::ConditionFailed {
            failed: positions
                .iter()
                .map(|&position| torngat_store::FailedCondition {
                    position,
                    current: None,
                })
                .collect(),
        };
        for p in [&[4][..], &[3, 4]] {
            assert!(only_readings_failed(&failed(p)), "{p:?}");
            let s = write_failed("tok-1", &node, failed(p));
            assert_eq!(s.code(), tonic::Code::Aborted, "{p:?}");
            assert!(s.message().ends_with("retry"), "{s:?}");
        }
        for p in [&[1, 4][..], &[2, 3, 4]] {
            assert!(!only_readings_failed(&failed(p)), "{p:?}");
            let s = write_failed("tok-1", &node, failed(p));
            assert_eq!(s.code(), tonic::Code::AlreadyExists, "{p:?}");
        }
        let s = write_failed("tok-1", &node, failed(&[0, 4]));
        assert_eq!(s.code(), tonic::Code::PermissionDenied);
    }

    /// A stored registration that cannot be read (another version, an identity field set, not
    /// JSON) refuses the join of its name, with a token bound to it: the administrator's intent
    /// is never guessed, and nothing is written (the registration is not used up unread). With
    /// an unbound token, the token rule answers first.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_registration_that_cannot_be_read_refuses_the_join() {
        let (_dir, store) = crate::node_index::tests::store().await;
        let stored = |version: u32, serial: Option<&str>| {
            serde_json::json!({"version": version, "roles": [], "labels": {}, "ek_sha256": null,
                "serial": serial, "bmc_address": null, "create_time": "2026-12-14T10:00:00Z"})
            .to_string()
        };
        for (name, value) in [
            ("n1", stored(2, None)),
            ("n2", stored(1, Some("s1"))),
            ("n3", "not json".to_owned()),
        ] {
            let node = Name::new(name).unwrap();
            put_registration(&store, &node, value.as_bytes()).await;
            let (tkey, revision, ident) = token_and_identity_for(&store, &node).await;
            for (bound, code) in [
                (false, tonic::Code::PermissionDenied),
                (true, tonic::Code::FailedPrecondition),
            ] {
                let token = ("tok-1", bound);
                let s = enroll_in_one_write(&store, tkey.clone(), revision, token, &node, &ident)
                    .await
                    .unwrap_err();
                assert_eq!(s.code(), code, "{name}: {s:?}");
            }
            assert_eq!(store.get(&tkey).await.unwrap().unwrap().revision, revision);
            let rkey = keys::node_registration(&node).unwrap();
            assert_eq!(
                store.get(&rkey).await.unwrap().unwrap().value,
                value.as_bytes()
            );
        }
        store.shutdown().await.unwrap();
    }

    /// #74, #167 (`docs/SECURITY-NOTES.md`, **advance registration**): the registration's key
    /// (`noderegistrations`) and its key function (`keys::node_registration`) appear in the
    /// workspace's Rust code only in these files, outside the integration tests: the controller's
    /// keys, the join, which reads and uses it up; the API's registrations, which write, list and
    /// delete it for an administrator; the type in `api/`, which names it in its documentation;
    /// the restore (`crates/torngatd/src/backup.rs`), which leaves out the registration of the
    /// name it enrolls; the serving program's handle (`crates/seam/src/lib.rs`, #144 S2-2), whose
    /// read and write lists name the prefix so that the API's registrations pass through it (it
    /// reads and writes nothing of it itself). Nothing a node sends (`Register`, its reports, its
    /// streams) reads or changes it. A source check: a signal, not a proof (a key built from parts
    /// would pass it; the backup, a prefix reader, copies every key, this one included, without
    /// naming it).
    #[test]
    fn a_registration_is_named_only_by_the_join_and_the_api() {
        const ALLOWED: [&str; 6] = [
            "crates/controller/src/keys.rs",
            "crates/controller/src/join.rs",
            "crates/apiserver/src/platform/registrations.rs",
            "api/src/registration.rs",
            "crates/torngatd/src/backup.rs",
            "crates/seam/src/lib.rs",
        ];
        let mut found = platform_files_naming("noderegistrations");
        found.extend(platform_files_naming("keys::node_registration"));
        let outside: Vec<_> = found
            .iter()
            .filter(|f| !ALLOWED.contains(&f.as_str()))
            .collect();
        assert!(
            outside.is_empty(),
            "the registration is named in {outside:?}"
        );
        for f in ALLOWED {
            assert!(found.iter().any(|x| x == f), "{f} not found: {found:?}");
        }
    }
}
