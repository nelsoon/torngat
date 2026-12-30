//! Boot attestation on the controller: the node's TPM vouches that it booted with Secure Boot on, through
//! components accepted by this platform's signers only (`torngat_attest::boot` checks it, against
//! the cluster's [`BootPolicy`]).
//!
//! - At join ([`at_join`]): the proof comes with the TPM join's answer, by the attestation key the
//!   join just proved, over the challenge's nonce. A cluster that requires it refuses a join
//!   without it or whose proof fails; otherwise the join goes on and the result is recorded.
//! - On request ([`prove_boot`], [`prove_boot_on`]): "prove the boot of node N now", before the
//!   keys a leader needs are given to a controller member (`crate::controller_keys`). The node
//!   quotes over a fresh nonce with the attestation key its identity records; the answer is
//!   checked and recorded.
//!
//! The controller makes the nonce, takes it once and checks the quote, here; what carries the
//! nonce to the node's `Requests` stream and the quote back is a [`BootRelay`] (#144 S2-4c), which
//! decides nothing: a quote over another nonce, or by another key, fails here as from the node.
//! The relay is the seam's trait (`torngat_seam::relay`, #144 S2-6b): the node links of this
//! process ([`crate::links::Links`]), or the relay across the seam's socket
//! (`torngat_seam::relay::RelayOverSeam`). How long a proof may take is bounded here
//! ([`PROVE_WITHIN`]), not by the relay, so that a relay that never answers frees its nonce.
//!
//! The last check of each node is kept in its [`BootRecord`] (`platform/bootchecks/<node>`), which
//! node status shows (`status.boot`); nothing decides from that record. A failure does nothing
//! else here.

use std::time::{Duration, Instant};

use time::OffsetDateTime;
use tonic::Status;
use torngat_api::Name;
use torngat_api::node::{BootCheck, BootReason, BootResult};
use torngat_attest::boot::{Evidence, MAX_AK_PUBLIC_BYTES, Quoted, Refusal};
use torngat_pki::{BootPolicy, BootRecord, KeyStorage, NodeIdentity, TpmPolicy};
use torngat_proto::v1::BootQuote;
use torngat_store::{Precondition, Store, StoreError};

pub use torngat_seam::relay::{BootRelay, RelayFailure, RelayFuture, StreamFuture};

use crate::Controller;
use crate::keys;

/// How long a boot attestation waits for its relay's answer (the node's quote): past it, no answer
/// (`timed_out`), and its nonce is taken. The bound of the decision, whatever the relay does
/// (#144 S2-6b; a node's link waits as long, `crate::links`).
pub const PROVE_WITHIN: Duration = Duration::from_secs(10);

/// The cluster's boot policy; without a record, [`BootPolicy::missing`] (as required as TPMs are,
/// nothing accepted).
pub async fn policy(store: &Store) -> Result<BootPolicy, PolicyError> {
    if let Some(v) = store.get(&keys::boot_policy()?).await? {
        return BootPolicy::decode(&v.value).map_err(PolicyError::Record);
    }
    let tpm = match store.get(&keys::tpm_policy()?).await? {
        Some(v) => {
            serde_json::from_slice(&v.value).map_err(|e| PolicyError::Record(e.to_string()))?
        }
        None => TpmPolicy::default(),
    };
    Ok(BootPolicy::missing(&tpm))
}

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("store: {0}")]
    Store(#[from] StoreError),
    #[error("key: {0}")]
    Key(#[from] torngat_store::KeyError),
    #[error("the boot policy record cannot be read: {0}")]
    Record(String),
}

impl From<PolicyError> for Status {
    fn from(e: PolicyError) -> Self {
        match e {
            PolicyError::Store(e) => crate::service::store_err(e),
            e => crate::service::internal(e),
        }
    }
}

fn evidence(q: &BootQuote) -> Evidence<'_> {
    Evidence {
        quote: &q.quote,
        signature: &q.signature,
        pcr7: &q.pcr7,
        pcr11: &q.pcr11,
        log: &q.event_log,
    }
}

/// A check's outcome as node status shows it.
fn check_of(result: Result<Quoted, Refusal>, time: OffsetDateTime) -> BootCheck {
    let (result, reason, quoted) = match result {
        Ok(q) => (BootResult::Passed, None, Some(q)),
        Err(r) => (BootResult::Failed, Some(r.reason), r.quoted),
    };
    BootCheck {
        time,
        result,
        reason,
        pcr7: quoted.map(|q| torngat_pki::hex(&q.pcr7)),
        pcr11: quoted.map(|q| torngat_pki::hex(&q.pcr11)),
        reset_count: quoted.map(|q| q.reset_count),
        restart_count: quoted.map(|q| q.restart_count),
        clock_safe: quoted.map(|q| q.safe),
    }
}

fn not_passed(result: BootResult, reason: BootReason, time: OffsetDateTime) -> BootCheck {
    BootCheck {
        time,
        result,
        reason: Some(reason),
        pcr7: None,
        pcr11: None,
        reset_count: None,
        restart_count: None,
        clock_safe: None,
    }
}

/// What a TPM join's boot attestation gives: the attestation key to record (only when the node sent a
/// proof, so kept the key) and the check to record; or the join's refusal while the cluster
/// requires boot attestation. `attest` has passed (`Pending::finish`): its AK lives in the node's TPM.
pub(crate) fn at_join(
    policy: &BootPolicy,
    attest: &torngat_attest::Pending,
    boot: Option<&BootQuote>,
) -> Result<Option<(String, BootCheck)>, Status> {
    let Some(q) = boot else {
        if policy.required {
            return Err(Status::failed_precondition(
                "this cluster requires boot attestation, and the node sent none: its TPM could not \
                 quote its boot (the node's join error says why), or it runs a torngatd release \
                 without boot attestation",
            ));
        }
        return Ok(None);
    };
    let checked = torngat_attest::boot::check(attest.ak(), attest.nonce(), &evidence(q), policy);
    if let (true, Err(r)) = (policy.required, &checked) {
        return Err(Status::permission_denied(format!(
            "boot attestation refused: {}",
            r.reason.describe()
        )));
    }
    let ak = torngat_attest::boot::ak_sha256_of(attest.ak());
    Ok(Some((ak, check_of(checked, OffsetDateTime::now_utc()))))
}

/// Records `check` as `node`'s last, or removes its record (a node that joined without a proof:
/// no check of an earlier node of that name stays shown). Status only: a failure is logged. At
/// join it is a write of its own after the enrollment, so a node can be enrolled without its
/// record: a missing record means "not checked, or the record was lost", and nothing may decide
/// from its absence (a check that matters is made again, `prove_boot`).
pub(crate) async fn record(store: &Store, node: &Name, check: Option<&BootCheck>) {
    let written = async {
        let key = keys::boot_record(node)?;
        match check {
            Some(c) => {
                let value = serde_json::to_vec(&BootRecord::new(c))
                    .map_err(|e| StoreError::Raft(e.to_string()))?;
                store.put(key, value, Precondition::None).await?;
            }
            None => match store.delete(key, Precondition::None).await {
                Ok(_) | Err(StoreError::PreconditionFailed { current: None }) => {}
                Err(e) => return Err(e.into()),
            },
        }
        Ok::<_, ProveError>(())
    };
    if let Err(e) = written.await {
        tracing::warn!(%node, error = %e, "cannot record the node's boot check");
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ProveError {
    #[error("store: {0}")]
    Store(#[from] StoreError),
    #[error("key: {0}")]
    Key(#[from] torngat_store::KeyError),
    #[error("{0}")]
    Policy(#[from] PolicyError),
    #[error("node {0} is not enrolled")]
    NotEnrolled(Name),
    #[error("the node's identity record cannot be read")]
    Identity,
    #[error("randomness unavailable")]
    Random,
}

/// Proves the boot of `node` now: asks it (over its `Requests` stream, at most [`PROVE_WITHIN`])
/// for a quote
/// over a fresh nonce by the attestation key its identity records, checks the answer against the
/// cluster's policy, records the result as the node's last check, and returns it: passed, failed
/// with the reason, cannot prove (a file key, no attestation key on record, a node that cannot
/// answer or does not know the request), or no answer. An error is a controller-side problem
/// (the store, a node not enrolled); nothing is recorded then.
pub async fn prove_boot(ctl: &Controller, node: &Name) -> Result<BootCheck, ProveError> {
    Ok(prove_boot_on(ctl, node).await?.0)
}

/// [`prove_boot`], with the node's `Requests` stream that carried the answer (the id
/// [`BootRelay::stream_of`] gives while it is open), when one came: a caller that acts
/// on a passed proof checks afterwards that the node's stream is still that one.
pub async fn prove_boot_on(
    ctl: &Controller,
    node: &Name,
) -> Result<(BootCheck, Option<u64>), ProveError> {
    let (check, stream) = check_now(ctl, node).await?;
    record(&ctl.store, node, Some(&check)).await;
    tracing::info!(%node, result = ?check.result, reason = ?check.reason, "boot check");
    Ok((check, stream))
}

async fn check_now(ctl: &Controller, node: &Name) -> Result<(BootCheck, Option<u64>), ProveError> {
    let now = OffsetDateTime::now_utc;
    let ident = ctl
        .store
        .get(&keys::node_identity(node)?)
        .await?
        .ok_or_else(|| ProveError::NotEnrolled(node.clone()))?;
    let ident: NodeIdentity =
        serde_json::from_slice(&ident.value).map_err(|_| ProveError::Identity)?;
    if ident.key_storage == KeyStorage::File {
        return Ok((
            not_passed(BootResult::CannotProve, BootReason::FileKey, now()),
            None,
        ));
    }
    let Some(ak_sha256) = ident.ak_sha256 else {
        return Ok((
            not_passed(BootResult::CannotProve, BootReason::NoAttestationKey, now()),
            None,
        ));
    };
    let policy = policy(&ctl.store).await?;
    let Some(nonce) = ctl
        .boot_nonces
        .issue(Instant::now())
        .map_err(|_| ProveError::Random)?
    else {
        return Ok((
            not_passed(BootResult::NoAnswer, BootReason::Busy, now()),
            None,
        ));
    };
    // Asked of the node this identity admits, by its id (#181); an identity without one admits
    // no node, so no node of it is connected. A relay that does not answer within the bound is
    // no answer.
    let answer = match ident.node_uid {
        Some(uid) => tokio::time::timeout(PROVE_WITHIN, ctl.boot_relay.prove(uid, &nonce))
            .await
            .unwrap_or(Err(RelayFailure::NoAnswer)),
        None => Err(RelayFailure::NotConnected),
    };
    // Taken whatever came back: a nonce is used once.
    let fresh = ctl.boot_nonces.redeem(&nonce, Instant::now());
    let (q, stream) = match answer {
        Ok(a) => a,
        Err(e) => {
            let (result, reason) = match e {
                RelayFailure::NotConnected => (BootResult::NoAnswer, BootReason::NotConnected),
                RelayFailure::NoAnswer => (BootResult::NoAnswer, BootReason::TimedOut),
                RelayFailure::Busy => (BootResult::NoAnswer, BootReason::Busy),
                RelayFailure::Failed => (BootResult::CannotProve, BootReason::NotAnswered),
            };
            return Ok((not_passed(result, reason, now()), None));
        }
    };
    let checked = check_answer(&ak_sha256, &q.ak_public, &nonce, &evidence(&q), &policy);
    // A nonce taken late (or twice) is not fresh: the answer is not a proof of now.
    let checked = match checked {
        Ok(_) if !fresh => Err(Refusal {
            reason: BootReason::Nonce,
            quoted: None,
        }),
        c => c,
    };
    Ok((check_of(checked, now()), Some(stream)))
}

/// The checks of a node's answer to a request to prove its boot over `nonce` (those of
/// [`prove_boot`], but for the nonce's freshness, which is the caller's): the answer must come
/// with the attestation key (`ak_public`) whose SHA-256 the node's identity records
/// (`ak_sha256`, compared in constant time, then parsed: `attestation_key` otherwise), and its
/// quote and log (`ev`) must pass [`torngat_attest::boot::check`] against `policy`.
pub fn check_answer(
    ak_sha256: &str,
    ak_public: &[u8],
    nonce: &[u8],
    ev: &Evidence<'_>,
    policy: &BootPolicy,
) -> Result<Quoted, Refusal> {
    let attestation_key = || Refusal {
        reason: BootReason::AttestationKey,
        quoted: None,
    };
    if ak_public.len() > MAX_AK_PUBLIC_BYTES
        || !torngat_pki::digest_eq(&torngat_attest::boot::ak_sha256(ak_public), ak_sha256)
    {
        return Err(attestation_key());
    }
    let ak = torngat_attest::wire::EccPublic::parse(ak_public).map_err(|_| attestation_key())?;
    torngat_attest::boot::check(&ak, nonce, ev, policy)
}

#[cfg(test)]
mod tests {
    //! The request path with nodes played here on the `Requests` link: a software attestation key
    //! (`torngat_attest::testing`) and a real boot's event log. With a real (software) TPM:
    //! `tests/join_tpm.rs`.
    #![allow(clippy::unwrap_used)]

    use std::sync::Arc;

    use tempfile::TempDir;
    use torngat_attest::testing::{BOOT_LOG, SoftAk, policy_of};
    use torngat_proto::v1::{Failed, NodeAnswer, node_answer, node_request};

    use super::*;

    async fn controller() -> (TempDir, Controller) {
        let (dir, store) = crate::node_index::tests::store().await;
        let key = Arc::new(torngat_keys::PlatformKey::generate().unwrap());
        let ctl = Controller::new(store, key);
        let policy = serde_json::to_vec(&policy_of(BOOT_LOG)).unwrap();
        ctl.store
            .put(keys::boot_policy().unwrap(), policy, Precondition::None)
            .await
            .unwrap();
        (dir, ctl)
    }

    fn n(s: &str) -> Name {
        Name::new(s).unwrap()
    }

    /// `node` as the control service sees it: its id is the one [`enroll`] records (#181).
    fn caller(node: &Name) -> crate::identity::Caller {
        crate::identity::Caller {
            name: node.clone(),
            uid: uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, node.as_str().as_bytes()),
        }
    }

    /// Records `node`'s identity: its key held as `storage`, with `ak` as its attestation key.
    async fn enroll(ctl: &Controller, node: &Name, storage: KeyStorage, ak: Option<&SoftAk>) {
        let now = OffsetDateTime::now_utc();
        let ident = NodeIdentity {
            spki_sha256: "00".repeat(32),
            key_storage: storage,
            issue_time: now,
            not_after: now + time::Duration::days(365),
            ek_sha256: None,
            renewal_token: None,
            ak_sha256: ak.map(|a| torngat_attest::boot::ak_sha256(a.public())),
            node_uid: Some(caller(node).uid),
        };
        crate::identity::enroll(&ctl.store, node, &ident)
            .await
            .unwrap();
    }

    /// Plays `node` on its `Requests` link: each boot attestation request is answered with
    /// `answer(nonce)`, if it gives one.
    fn serve(
        ctl: &Controller,
        node: &Name,
        answer: impl Fn(Vec<u8>) -> Option<node_answer::Answer> + Send + 'static,
    ) {
        let (opened, mut rx) = ctl.links.open(&caller(node));
        tokio::spawn(async move {
            while let Some(r) = rx.recv().await {
                let Some(node_request::Request::ProveBoot(p)) = r.request else {
                    continue;
                };
                if let Some(a) = answer(p.nonce) {
                    opened.answer(NodeAnswer {
                        id: r.id,
                        answer: Some(a),
                    });
                }
            }
        });
    }

    /// A node of this release: `ak` quotes over the nonce it is sent (or over `nonce` if given)
    /// and sends `log`.
    fn quoting(
        ak: Arc<SoftAk>,
        nonce: Option<Vec<u8>>,
        log: &'static [u8],
    ) -> impl Fn(Vec<u8>) -> Option<node_answer::Answer> {
        move |sent| {
            let p = ak.prove(nonce.as_deref().unwrap_or(&sent), log);
            Some(node_answer::Answer::BootQuote(BootQuote {
                quote: p.quote,
                signature: p.signature,
                pcr7: p.pcr7.to_vec(),
                pcr11: p.pcr11.to_vec(),
                event_log: log.to_vec(),
                ak_public: ak.public().to_vec(),
            }))
        }
    }

    async fn recorded(ctl: &Controller, node: &Name) -> Option<BootCheck> {
        let v = ctl
            .store
            .get(&keys::boot_record(node).unwrap())
            .await
            .unwrap()?;
        Some(BootRecord::decode(&v.value).unwrap().check())
    }

    #[tokio::test]
    async fn a_node_proves_its_boot_on_request_and_it_is_recorded() {
        let (_dir, ctl) = controller().await;
        let ak = Arc::new(SoftAk::new());
        enroll(&ctl, &n("n1"), KeyStorage::Tpm, Some(&ak)).await;
        serve(&ctl, &n("n1"), quoting(ak.clone(), None, BOOT_LOG));
        let check = prove_boot(&ctl, &n("n1")).await.unwrap();
        assert_eq!((check.result, check.reason), (BootResult::Passed, None));
        let pcr7 = check.pcr7.clone().unwrap();
        assert!(pcr7.starts_with("78b692cb"), "{pcr7}");
        assert_eq!(check.pcr11.as_deref(), Some(&*"bb".repeat(32)));
        assert_eq!(
            (check.reset_count, check.restart_count, check.clock_safe),
            (Some(3), Some(5), Some(true))
        );
        assert_eq!(recorded(&ctl, &n("n1")).await, Some(check));
        // Each request has its own nonce: a second one passes too.
        let again = prove_boot(&ctl, &n("n1")).await.unwrap();
        assert_eq!(again.result, BootResult::Passed);
    }

    /// A relay that carries the first answer it gets, then answers that same quote to every later
    /// request: an earlier, genuine quote replayed by what carries the proof.
    #[derive(Debug)]
    struct Replaying {
        links: crate::links::Links,
        kept: std::sync::Mutex<Option<(BootQuote, u64)>>,
    }

    impl BootRelay for Replaying {
        fn prove<'a>(&'a self, node: uuid::Uuid, nonce: &'a [u8]) -> RelayFuture<'a> {
            Box::pin(async move {
                let kept = self.kept.lock().unwrap().clone();
                if let Some(kept) = kept {
                    return Ok(kept);
                }
                let answer = self.links.prove(node, nonce).await?;
                *self.kept.lock().unwrap() = Some(answer.clone());
                Ok(answer)
            })
        }

        fn stream_of(&self, node: uuid::Uuid) -> StreamFuture<'_> {
            BootRelay::stream_of(&self.links, node)
        }
    }

    /// #144 S2-4c (spec-144-s2-4 5.2): the relay decides nothing. One that answers a request with
    /// the quote of an earlier one, by the node's own key on its own stream, gets the proof
    /// refused for its nonce: the nonce is made and compared by the boot attestation's code, here.
    #[tokio::test]
    async fn a_relay_that_answers_another_nonce_s_quote_is_refused() {
        let (_dir, mut ctl) = controller().await;
        let ak = Arc::new(SoftAk::new());
        enroll(&ctl, &n("n1"), KeyStorage::Tpm, Some(&ak)).await;
        serve(&ctl, &n("n1"), quoting(ak.clone(), None, BOOT_LOG));
        ctl.boot_relay = Arc::new(Replaying {
            links: ctl.links.clone(),
            kept: std::sync::Mutex::default(),
        });
        let first = prove_boot(&ctl, &n("n1")).await.unwrap();
        assert_eq!((first.result, first.reason), (BootResult::Passed, None));
        let again = prove_boot(&ctl, &n("n1")).await.unwrap();
        assert_eq!(
            (again.result, again.reason, again.pcr7.as_deref()),
            (BootResult::Failed, Some(BootReason::Nonce), None)
        );
        assert_eq!(recorded(&ctl, &n("n1")).await, Some(again));
    }

    #[tokio::test]
    async fn an_answer_for_another_nonce_or_by_another_key_fails() {
        let (_dir, ctl) = controller().await;
        let ak = Arc::new(SoftAk::new());
        enroll(&ctl, &n("n1"), KeyStorage::Tpm, Some(&ak)).await;
        // A quote over another nonce (an earlier request's, replayed).
        serve(
            &ctl,
            &n("n1"),
            quoting(ak.clone(), Some(vec![9; 32]), BOOT_LOG),
        );
        let check = prove_boot(&ctl, &n("n1")).await.unwrap();
        assert_eq!(
            (check.result, check.reason, check.pcr7.as_deref()),
            (BootResult::Failed, Some(BootReason::Nonce), None)
        );
        assert_eq!(recorded(&ctl, &n("n1")).await, Some(check));
        // Quoted by another attestation key than the one recorded at join.
        serve(
            &ctl,
            &n("n1"),
            quoting(Arc::new(SoftAk::new()), None, BOOT_LOG),
        );
        let check = prove_boot(&ctl, &n("n1")).await.unwrap();
        assert_eq!(check.reason, Some(BootReason::AttestationKey));
        // A node of an earlier release (or one that cannot quote) answers Failed.
        serve(&ctl, &n("n1"), |_| {
            Some(node_answer::Answer::Failed(Failed {}))
        });
        let check = prove_boot(&ctl, &n("n1")).await.unwrap();
        assert_eq!(
            (check.result, check.reason),
            (BootResult::CannotProve, Some(BootReason::NotAnswered))
        );
    }

    #[tokio::test]
    async fn a_node_without_an_attestation_key_or_with_a_file_key_cannot_prove() {
        let (_dir, ctl) = controller().await;
        // Joined before boot attestation: no attestation key recorded. Not even asked.
        enroll(&ctl, &n("old"), KeyStorage::Tpm, None).await;
        serve(&ctl, &n("old"), |_| unreachable!("not asked"));
        let check = prove_boot(&ctl, &n("old")).await.unwrap();
        assert_eq!(
            (check.result, check.reason),
            (BootResult::CannotProve, Some(BootReason::NoAttestationKey))
        );
        assert_eq!(recorded(&ctl, &n("old")).await, Some(check));
        enroll(&ctl, &n("file"), KeyStorage::File, None).await;
        let check = prove_boot(&ctl, &n("file")).await.unwrap();
        assert_eq!(
            (check.result, check.reason),
            (BootResult::CannotProve, Some(BootReason::FileKey))
        );
        // Not enrolled: an error, nothing recorded.
        assert!(matches!(
            prove_boot(&ctl, &n("nobody")).await,
            Err(ProveError::NotEnrolled(_))
        ));
        assert_eq!(recorded(&ctl, &n("nobody")).await, None);
    }

    #[tokio::test]
    async fn a_node_that_does_not_answer() {
        let (_dir, ctl) = controller().await;
        let ak = SoftAk::new();
        enroll(&ctl, &n("n1"), KeyStorage::Tpm, Some(&ak)).await;
        // Not connected.
        let check = prove_boot(&ctl, &n("n1")).await.unwrap();
        assert_eq!(
            (check.result, check.reason),
            (BootResult::NoAnswer, Some(BootReason::NotConnected))
        );
        // Connected, silent: no answer after 10 s.
        serve(&ctl, &n("n1"), |_| None);
        let started = std::time::Instant::now();
        let check = prove_boot(&ctl, &n("n1")).await.unwrap();
        assert_eq!(
            (check.result, check.reason),
            (BootResult::NoAnswer, Some(BootReason::TimedOut))
        );
        assert!(started.elapsed() >= std::time::Duration::from_secs(10));
        assert_eq!(recorded(&ctl, &n("n1")).await, Some(check));
    }
    #[tokio::test]
    async fn too_many_checks_waiting_is_no_answer_busy() {
        let (_dir, ctl) = controller().await;
        let ak = Arc::new(SoftAk::new());
        enroll(&ctl, &n("n1"), KeyStorage::Tpm, Some(&ak)).await;
        serve(&ctl, &n("n1"), quoting(ak.clone(), None, BOOT_LOG));
        // Every nonce taken by checks still waiting: no new check starts.
        let now = Instant::now();
        let mut held = Vec::new();
        while let Some(nonce) = ctl.boot_nonces.issue(now).unwrap() {
            held.extend([nonce]);
        }
        let check = prove_boot(&ctl, &n("n1")).await.unwrap();
        assert_eq!(
            (check.result, check.reason),
            (BootResult::NoAnswer, Some(BootReason::Busy))
        );
        for nonce in &held {
            assert!(ctl.boot_nonces.redeem(nonce, now));
        }
        // Too many requests waiting for the node's answers: the link refuses another.
        let (_opened, _silent) = ctl.links.open(&caller(&n("n1")));
        for _ in 0..16 {
            let links = ctl.links.clone();
            tokio::spawn(async move {
                let _ = links
                    .console_output(caller(&n("n1")).uid, uuid::Uuid::now_v7(), 1)
                    .await;
            });
        }
        while ctl.links.pending(caller(&n("n1")).uid) < 16 {
            tokio::task::yield_now().await;
        }
        let check = prove_boot(&ctl, &n("n1")).await.unwrap();
        assert_eq!(
            (check.result, check.reason),
            (BootResult::NoAnswer, Some(BootReason::Busy))
        );
    }

    /// An answer whose nonce was taken before it came (taken twice, or past its time) is no proof
    /// of now, even when the quote is over that nonce.
    #[tokio::test]
    async fn an_answer_for_a_nonce_taken_already_fails() {
        let (_dir, ctl) = controller().await;
        let ak = Arc::new(SoftAk::new());
        enroll(&ctl, &n("n1"), KeyStorage::Tpm, Some(&ak)).await;
        let nonces = ctl.boot_nonces.clone();
        let quote = quoting(ak.clone(), None, BOOT_LOG);
        serve(&ctl, &n("n1"), move |sent| {
            assert!(nonces.redeem(&sent, Instant::now()));
            quote(sent)
        });
        let check = prove_boot(&ctl, &n("n1")).await.unwrap();
        assert_eq!(
            (check.result, check.reason, check.pcr7),
            (BootResult::Failed, Some(BootReason::Nonce), None)
        );
    }

    /// An attestation key description that does not parse, even one whose digest is the
    /// recorded one.
    #[tokio::test]
    async fn an_attestation_key_that_does_not_parse_fails() {
        let (_dir, ctl) = controller().await;
        let now = OffsetDateTime::now_utc();
        let ident = NodeIdentity {
            spki_sha256: "00".repeat(32),
            key_storage: KeyStorage::Tpm,
            issue_time: now,
            not_after: now + time::Duration::days(365),
            ek_sha256: None,
            renewal_token: None,
            ak_sha256: Some(torngat_attest::boot::ak_sha256(b"not a TPMT_PUBLIC")),
            node_uid: Some(caller(&n("n1")).uid),
        };
        crate::identity::enroll(&ctl.store, &n("n1"), &ident)
            .await
            .unwrap();
        let ak = Arc::new(SoftAk::new());
        let quote = quoting(ak, None, BOOT_LOG);
        serve(&ctl, &n("n1"), move |sent| {
            let mut a = quote(sent);
            if let Some(node_answer::Answer::BootQuote(q)) = &mut a {
                q.ak_public = b"not a TPMT_PUBLIC".to_vec();
            }
            a
        });
        let check = prove_boot(&ctl, &n("n1")).await.unwrap();
        assert_eq!(
            (check.result, check.reason),
            (BootResult::Failed, Some(BootReason::AttestationKey))
        );
    }

    /// The controller program's side of the relay across the seam's socket (#144 S2-6b): a seam
    /// server of `ctl`'s store, whose client serves the relay with `relay` (the serving program's
    /// links), given to `ctl` as its relay. The socket, and the client's task.
    async fn over_seam(
        ctl: &mut Controller,
        relay: Arc<dyn BootRelay>,
    ) -> (
        torngat_seam::testing::OverSocket,
        tokio::task::JoinHandle<Result<torngat_seam::client::Ended, torngat_store::StoreError>>,
    ) {
        let over = torngat_seam::testing::over_socket(
            torngat_seam::Seam::serving(ctl.store.clone(), None),
            Arc::new(torngat_seam::testing::LeaderReads(ctl.store.clone())),
            Arc::new(|_| None),
            torngat_store::ClusterUid::from_bytes([1; 16]),
            "the CA's certificate".into(),
        )
        .await;
        let client = over.seam.client().unwrap().clone();
        let task = tokio::spawn(async move { client.serve_relay(relay).await });
        let side = over.relay();
        while !side.attached() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        ctl.boot_relay = Arc::new(side);
        (over, task)
    }

    /// A check as it compares across the two forms: all but its time.
    fn shown(c: BootCheck) -> BootCheck {
        BootCheck {
            time: OffsetDateTime::UNIX_EPOCH,
            ..c
        }
    }

    /// #144 S2-6b (spec section 7): the relay of this process (the links) and the relay across the
    /// seam's socket, whose serving side is the same links, give the same answers: a proof that
    /// passes, with the stream it came on, which the relay names for the node afterwards; a node
    /// not connected; a node that cannot quote. The stream's number is the links' own in one
    /// process and the relay's own across the seam (review round 1, S1): each form names the
    /// number its proof gave.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_two_forms_of_the_relay_give_the_same_answers() {
        let (_dir, mut ctl) = controller().await;
        let ak = Arc::new(SoftAk::new());
        for node in ["n1", "n2", "n3"] {
            enroll(&ctl, &n(node), KeyStorage::Tpm, Some(&ak)).await;
        }
        serve(&ctl, &n("n1"), quoting(ak.clone(), None, BOOT_LOG));
        serve(&ctl, &n("n3"), |_| {
            Some(node_answer::Answer::Failed(Failed {}))
        });
        let links: Arc<dyn BootRelay> = Arc::new(ctl.links.clone());
        let uid = caller(&n("n1")).uid;
        let mut answers = Vec::new();
        let mut streams = Vec::new();
        for across in [false, true] {
            let _seam = if across {
                Some(over_seam(&mut ctl, links.clone()).await)
            } else {
                None
            };
            let (check, stream) = prove_boot_on(&ctl, &n("n1")).await.unwrap();
            let named = ctl.boot_relay.stream_of(uid).await;
            let off = prove_boot(&ctl, &n("n2")).await.unwrap();
            let failed = prove_boot(&ctl, &n("n3")).await.unwrap();
            assert!(stream.is_some(), "{across}");
            assert_eq!(named, stream, "{across}");
            streams.push(stream);
            answers.push((shown(check), shown(off), shown(failed)));
        }
        assert_eq!(answers[0], answers[1]);
        assert_eq!(streams[0], ctl.links.stream_of(uid));
        let (check, off, failed) = answers.remove(0);
        assert_eq!(check.result, BootResult::Passed);
        assert_eq!(off.reason, Some(BootReason::NotConnected));
        assert_eq!(failed.reason, Some(BootReason::NotAnswered));
    }

    /// #144 S2-6b, H19 over the wire: a serving program whose relay answers a request with the
    /// quote of an earlier one (by the node's own key, on its own stream) gets the proof refused
    /// for its nonce, as from the node: the controller program's code decides, not the relay.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_relay_across_the_seam_that_answers_another_nonce_s_quote_is_refused() {
        let (_dir, mut ctl) = controller().await;
        let ak = Arc::new(SoftAk::new());
        enroll(&ctl, &n("n1"), KeyStorage::Tpm, Some(&ak)).await;
        serve(&ctl, &n("n1"), quoting(ak.clone(), None, BOOT_LOG));
        let replaying = Arc::new(Replaying {
            links: ctl.links.clone(),
            kept: std::sync::Mutex::default(),
        });
        let _seam = over_seam(&mut ctl, replaying).await;
        let first = prove_boot(&ctl, &n("n1")).await.unwrap();
        assert_eq!((first.result, first.reason), (BootResult::Passed, None));
        let again = prove_boot(&ctl, &n("n1")).await.unwrap();
        assert_eq!(
            (again.result, again.reason, again.pcr7.as_deref()),
            (BootResult::Failed, Some(BootReason::Nonce), None)
        );
    }

    /// A relay that never answers, as a serving program taken over or stuck could be.
    #[derive(Debug)]
    struct Silent;

    impl BootRelay for Silent {
        fn prove<'a>(&'a self, _: uuid::Uuid, _: &'a [u8]) -> RelayFuture<'a> {
            Box::pin(std::future::pending())
        }

        fn stream_of(&self, _: uuid::Uuid) -> StreamFuture<'_> {
            Box::pin(std::future::pending())
        }
    }

    /// #144 S2-6b, N5 (fails first: the bound was the links' own, and a relay that never answered
    /// held the proof and its nonce for ever): the boot attestation's code bounds the relay's answer
    /// ([`PROVE_WITHIN`]): a relay that never answers is no answer (`timed_out`) once the bound
    /// passed, and its nonce is taken, so every nonce can be issued again.
    #[tokio::test]
    async fn a_silent_relay_frees_its_nonce_within_the_bound() {
        let (_dir, mut ctl) = controller().await;
        let ak = SoftAk::new();
        enroll(&ctl, &n("n1"), KeyStorage::Tpm, Some(&ak)).await;
        ctl.boot_relay = Arc::new(Silent);
        let started = std::time::Instant::now();
        let check = tokio::time::timeout(PROVE_WITHIN * 2, prove_boot(&ctl, &n("n1")))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (check.result, check.reason),
            (BootResult::NoAnswer, Some(BootReason::TimedOut))
        );
        assert!(started.elapsed() >= PROVE_WITHIN);
        let now = Instant::now();
        let mut issued = 0;
        while ctl.boot_nonces.issue(now).unwrap().is_some() {
            issued += 1;
        }
        assert_eq!(issued, torngat_attest::boot::MAX_NONCES);
    }

    /// #144 S2-6b: a relay's answer that carries a node's quote at its largest (the log, the
    /// quote, the signature and the attestation key at the bounds the check takes, the largest
    /// id and stream number) fits the seam's bound for it.
    #[test]
    fn a_relay_answer_at_its_largest_fits_its_bound() {
        use prost::Message;
        use torngat_proto::seam::{max_bytes, v1 as seam};
        let largest = seam::RelayAnswer {
            id: u64::MAX,
            answer: Some(seam::relay_answer::Answer::Proved(seam::RelayProved {
                quote: Some(seam::BootQuote {
                    quote: vec![1; torngat_attest::boot::MAX_QUOTE_BYTES],
                    signature: vec![1; torngat_attest::boot::MAX_SIGNATURE_BYTES],
                    pcr7: vec![1; 32],
                    pcr11: vec![1; 32],
                    event_log: vec![1; torngat_attest::boot::MAX_LOG_BYTES],
                }),
                ak_public: vec![1; MAX_AK_PUBLIC_BYTES],
                stream: u64::MAX,
            })),
        };
        let bound = max_bytes::<seam::RelayAnswer>().unwrap();
        assert!(
            largest.encoded_len() <= bound,
            "{} > {bound}",
            largest.encoded_len()
        );
    }
}
