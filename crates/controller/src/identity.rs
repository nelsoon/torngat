//! Node identity from mTLS client certificates.
//!
//! The TLS layer has already verified the chain against the cluster CA. Here we read the node name
//! from the leaf certificate: exactly one DNS subject alternative name of the form
//! `<node>.node.torngat`, where `<node>` is a valid [`Name`]. Then [`authenticate`] checks the
//! certificate's public key against the one recorded when the node joined: a certificate is only
//! accepted for the key it was enrolled with, and deleting the record revokes the node.
//! Message fields never carry identity.
//!
//! The certificate must also be valid on the controller's clock at each call. TLS checks that only
//! in a full handshake: a resumed TLS session carries the certificate of the session it resumes,
//! and a stream lives on after its certificate expired.

use ::time::OffsetDateTime;
use torngat_api::Name;
use torngat_pki::{NodeIdentity, Validity};
use torngat_store::Store;
use uuid::Uuid;
use x509_parser::prelude::*;

pub use torngat_pki::NODE_SAN_SUFFIX;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdentityError {
    #[error("no client certificate")]
    NoCertificate,
    #[error("client certificate cannot be parsed")]
    Unparsable,
    #[error("client certificate must carry exactly one node name")]
    NotOneNodeName,
    #[error("node name in certificate is invalid")]
    BadName,
}

/// Whether a node in `phase` is served what a node asks of the controller (a volume key, its host
/// target): only an `active` one (#167, owner's decision Q266 a). Every phase is listed, so that a
/// new one gets a decision.
pub(crate) fn in_service(phase: torngat_api::node::NodePhase) -> bool {
    use torngat_api::node::NodePhase;
    match phase {
        NodePhase::Active => true,
        NodePhase::Provisioning | NodePhase::Joining | NodePhase::Decommissioned => false,
    }
}

/// Whether a node in `phase` has registered: its first `Register` turned `joining` (its join made
/// the record, #167) or `provisioning` (the first node's, made by `init`) into `active`, and every
/// later phase comes after that. A heartbeat is answered only for such a node (owner's decision
/// Q272 b). Every phase is listed, so that a new one gets a decision.
pub(crate) fn registered(phase: torngat_api::node::NodePhase) -> bool {
    use torngat_api::node::NodePhase;
    match phase {
        NodePhase::Provisioning | NodePhase::Joining => false,
        NodePhase::Active | NodePhase::Decommissioned => true,
    }
}

/// Extracts the node name from a DER-encoded leaf certificate.
pub fn node_name(leaf_der: &[u8]) -> Result<Name, IdentityError> {
    let (_, cert) = X509Certificate::from_der(leaf_der).map_err(|_| IdentityError::Unparsable)?;
    let san = cert
        .subject_alternative_name()
        .map_err(|_| IdentityError::Unparsable)?
        .ok_or(IdentityError::NotOneNodeName)?;
    let mut names = san.value.general_names.iter().filter_map(|g| match g {
        GeneralName::DNSName(d) => d.strip_suffix(NODE_SAN_SUFFIX),
        _ => None,
    });
    let (Some(first), None) = (names.next(), names.next()) else {
        return Err(IdentityError::NotOneNodeName);
    };
    Name::new(first).map_err(|_| IdentityError::BadName)
}

fn leaf<T>(req: &tonic::Request<T>) -> Result<Vec<u8>, tonic::Status> {
    let certs = req
        .peer_certs()
        .ok_or_else(|| tonic::Status::unauthenticated(IdentityError::NoCertificate.to_string()))?;
    let leaf = certs
        .first()
        .ok_or_else(|| tonic::Status::unauthenticated(IdentityError::NoCertificate.to_string()))?;
    Ok(leaf.as_ref().to_vec())
}

/// Extracts the caller's node name from a tonic request, without checking enrollment.
pub fn caller<T>(req: &tonic::Request<T>) -> Result<Name, tonic::Status> {
    node_name(&leaf(req)?).map_err(|e| tonic::Status::permission_denied(e.to_string()))
}

/// An authenticated node (#181, owner's decision Q183 a): the name its certificate carries and
/// the unique id of the identity that admitted it. Whether an object is the caller's is decided on
/// the id ([`Caller::holds`]); the name is for the store keys and for people. Derefs to the name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    pub name: Name,
    pub uid: Uuid,
}

impl std::ops::Deref for Caller {
    type Target = Name;

    fn deref(&self) -> &Name {
        &self.name
    }
}

impl std::fmt::Display for Caller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.name.fmt(f)
    }
}

impl Caller {
    /// Whether a reference to a node (its `node` and `node_uid`) is to this caller: both, the id
    /// deciding. A reference without an id is on no node.
    pub fn holds(&self, node: Option<&Name>, node_uid: Option<Uuid>) -> bool {
        node_uid == Some(self.uid) && node == Some(&self.name)
    }

    /// Whether `uid`, the id the name's identity admits the caller with now, is still the
    /// caller's: a stream opened by one enrollment of a name ends when another's identity takes
    /// the name.
    pub(crate) fn still(&self, uid: Uuid) -> Result<(), tonic::Status> {
        if uid == self.uid {
            Ok(())
        } else {
            Err(crate::service::another_enrollment())
        }
    }
}

/// The caller, if its certificate is for the key the node was enrolled with: its name and the
/// unique id of its identity.
pub async fn authenticate<T>(
    store: &Store,
    req: &tonic::Request<T>,
) -> Result<Caller, tonic::Status> {
    let (name, der) = presented(req)?;
    let uid = check_enrolled(store, &name, &der).await?;
    Ok(Caller { name, uid })
}

/// The node name and the certificate (DER) the caller presented, without checking enrollment:
/// for [`authenticate`], or for the same check against the node index's copy of the identities
/// (heartbeats).
pub(crate) fn presented<T>(req: &tonic::Request<T>) -> Result<(Name, Vec<u8>), tonic::Status> {
    let der = leaf(req)?;
    let name = node_name(&der).map_err(|e| tonic::Status::permission_denied(e.to_string()))?;
    Ok((name, der))
}

/// Checks that `cert_der` is valid now and carries the public key recorded for `name`; the
/// node's unique id, from that identity.
pub async fn check_enrolled(
    store: &Store,
    name: &Name,
    cert_der: &[u8],
) -> Result<Uuid, tonic::Status> {
    check_valid(cert_der, OffsetDateTime::now_utc())?;
    let key = crate::keys::node_identity(name).map_err(|_| not_enrolled())?;
    let rec = store.get(&key).await.map_err(crate::service::store_err)?;
    let rec = rec
        .map(|r| serde_json::from_slice::<NodeIdentity>(&r.value))
        .transpose()
        .map_err(crate::service::internal)?;
    admits(
        cert_der,
        rec.as_ref()
            .map(|r| Ok((r.spki_sha256.as_str(), r.node_uid))),
    )
}

fn not_enrolled() -> tonic::Status {
    tonic::Status::permission_denied("node is not enrolled with this key")
}

/// Whether `cert_der` carries the key recorded in a node's identity (`recorded`: its
/// `spki_sha256` and its node id, `Err` if the identity does not decode, `None` if there is
/// none); the node's id. Compared in constant time. An identity without an id (made by an earlier
/// release, #181) admits no one. Its validity is checked apart ([`check_valid`]).
pub(crate) fn admits(
    cert_der: &[u8],
    recorded: Option<Result<(&str, Option<Uuid>), ()>>,
) -> Result<Uuid, tonic::Status> {
    let Some(recorded) = recorded else {
        return Err(not_enrolled());
    };
    let (recorded, uid) =
        recorded.map_err(|()| crate::service::internal("a node identity does not decode"))?;
    let spki = torngat_pki::spki_sha256(cert_der).map_err(|_| not_enrolled())?;
    if !torngat_pki::digest_eq(recorded, &spki) {
        return Err(not_enrolled());
    }
    uid.ok_or_else(|| {
        tonic::Status::permission_denied(
            "the node's identity has no node id (made by an earlier release): set the cluster \
             up again",
        )
    })
}

/// Refuses a certificate that is not valid at `now` (the controller's clock).
pub fn check_valid(cert_der: &[u8], now: OffsetDateTime) -> Result<(), tonic::Status> {
    match Validity::of(cert_der) {
        Ok(v) if v.contains(now) => Ok(()),
        Ok(_) => Err(tonic::Status::unauthenticated(
            "node certificate is expired or not yet valid",
        )),
        Err(_) => Err(tonic::Status::unauthenticated(
            IdentityError::Unparsable.to_string(),
        )),
    }
}

#[derive(Debug, thiserror::Error)]
pub enum EnrollError {
    #[error("node is already enrolled")]
    AlreadyEnrolled,
    #[error(transparent)]
    Store(#[from] torngat_store::StoreError),
    #[error("encoding: {0}")]
    Encoding(String),
}

/// Records `identity` for `name`, failing if the node is already enrolled.
pub async fn enroll(
    store: &Store,
    name: &Name,
    identity: &NodeIdentity,
) -> Result<u64, EnrollError> {
    let key = crate::keys::node_identity(name).map_err(|e| EnrollError::Encoding(e.to_string()))?;
    let value = serde_json::to_vec(identity).map_err(|e| EnrollError::Encoding(e.to_string()))?;
    match store
        .put(key, value, torngat_store::Precondition::Absent)
        .await
    {
        Ok(rev) => Ok(rev),
        Err(torngat_store::StoreError::PreconditionFailed { .. }) => {
            Err(EnrollError::AlreadyEnrolled)
        }
        Err(e) => Err(e.into()),
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ResignError {
    #[error("node is not enrolled")]
    NotEnrolled,
    /// The identity is of another enrollment of the name than the caller's (#181).
    #[error("node is not enrolled")]
    AnotherEnrollment,
    #[error("the key is not the one the node is enrolled with")]
    OtherKey,
    #[error("the node's identity changed meanwhile, try again")]
    Changed,
    #[error("no node of that name is registered")]
    NoNode,
    #[error("node is decommissioned")]
    Decommissioned,
    #[error("no valid renewal token with that secret")]
    BadToken,
    #[error(transparent)]
    Pki(#[from] torngat_pki::PkiError),
    #[error(transparent)]
    Store(#[from] torngat_store::StoreError),
    #[error("encoding: {0}")]
    Encoding(String),
}

/// Logs a warning for each node whose certificate renewal has not succeeded
/// ([`NodeIdentity::certificate_status`], with what the node reports holding). How many.
pub async fn warn_expiring_once(
    store: &Store,
    now: OffsetDateTime,
) -> Result<usize, torngat_store::StoreError> {
    let prefix = |p: Result<torngat_store::Prefix, torngat_store::KeyError>| {
        p.map_err(|e| torngat_store::StoreError::Raft(format!("prefix: {e}")))
    };
    // What each node reports holding.
    let mut held = std::collections::HashMap::new();
    for (_, v) in crate::scheduler::list_all(store, &prefix(crate::keys::nodes())?).await? {
        if let Ok(node) = serde_json::from_slice::<torngat_api::node::Node>(&v.value) {
            held.insert(node.metadata.name, node.status.held_certificate_expire_time);
        }
    }
    let mut n = 0;
    for (k, v) in
        crate::scheduler::list_all(store, &prefix(crate::keys::node_identities())?).await?
    {
        // Possibly written by a newer controller: left out.
        let Ok(ident) = serde_json::from_slice::<NodeIdentity>(&v.value) else {
            continue;
        };
        let node = k.as_str().rsplit('/').next().unwrap_or_default().to_owned();
        let node_held = Name::new(node.as_str())
            .ok()
            .and_then(|name| held.get(&name).copied().flatten());
        let status = ident.certificate_status(now, node_held);
        if status.warning {
            tracing::warn!(%node, expire_time = %status.expire_time, held = ?node_held,
                "node certificate expires soon: its renewal has not succeeded");
            n += 1;
        }
    }
    Ok(n)
}

/// Renewal tokens removed at most per [`expire_renewal_tokens_once`] pass of housekeeping (every
/// minute): more wait for the next passes.
pub const MAX_TOKEN_EXPIRIES: usize = 64;

/// Removes the renewal tokens that have expired at `now` from the identities that hold one, at
/// most `max` (each with a compare-and-swap on the identity read: one changed meanwhile is left
/// for the next pass). An expired token is refused anyway; removing it leaves the identity as one
/// that never had a token, which the previous version can read again. How many were removed.
pub async fn expire_renewal_tokens_once(
    store: &Store,
    now: OffsetDateTime,
    max: usize,
) -> Result<usize, torngat_store::StoreError> {
    let prefix = crate::keys::node_identities()
        .map_err(|e| torngat_store::StoreError::Raft(format!("node identity prefix: {e}")))?;
    let mut n = 0;
    for (key, v) in crate::scheduler::list_all(store, &prefix).await? {
        if n >= max {
            break;
        }
        if expire_renewal_token(store, key, v, now).await? {
            n += 1;
        }
    }
    Ok(n)
}

/// [`expire_renewal_tokens_once`] for one identity, as read (`current`, under `key`): whether its
/// token was removed. Not when the identity changed since it was read, nor when it does not decode
/// (possibly written by a newer controller: left alone).
pub async fn expire_renewal_token(
    store: &Store,
    key: torngat_store::Key,
    current: torngat_store::Versioned,
    now: OffsetDateTime,
) -> Result<bool, torngat_store::StoreError> {
    let Ok(mut ident) = serde_json::from_slice::<NodeIdentity>(&current.value) else {
        return Ok(false);
    };
    if !ident.drop_expired_renewal_token(now) {
        return Ok(false);
    }
    let value = serde_json::to_vec(&ident)
        .map_err(|e| torngat_store::StoreError::Raft(format!("encoding: {e}")))?;
    match store
        .put(
            key,
            value,
            torngat_store::Precondition::Revision(current.revision),
        )
        .await
    {
        Ok(_) => Ok(true),
        Err(torngat_store::StoreError::PreconditionFailed { .. }) => Ok(false),
        Err(e) => Err(e),
    }
}

/// The identity record of `name` as stored now, to give to [`reissue`].
pub async fn identity_record(
    store: &Store,
    name: &Name,
) -> Result<torngat_store::Versioned, ResignError> {
    let key = crate::keys::node_identity(name).map_err(|e| ResignError::Encoding(e.to_string()))?;
    store.get(&key).await?.ok_or(ResignError::NotEnrolled)
}

/// [`identity_record`] of `caller`'s enrollment only (#181): an identity of another enrollment of
/// the name (made since the caller was authenticated, or one without a node id) is refused
/// ([`ResignError::AnotherEnrollment`]), as `Register` refuses it.
pub async fn caller_identity(
    store: &Store,
    caller: &Caller,
) -> Result<torngat_store::Versioned, ResignError> {
    let current = identity_record(store, caller).await?;
    let held = serde_json::from_slice::<NodeIdentity>(&current.value)
        .ok()
        .and_then(|i| i.node_uid);
    if held != Some(caller.uid) {
        return Err(ResignError::AnotherEnrollment);
    }
    Ok(current)
}

/// A new certificate for `name`, valid from `now`, for the key it is enrolled with in `current`
/// (its identity record, read before): `csr_der` must be for that key (its signature proves the
/// key is held). Records the new expiry in the identity, never its `issue_time`, with a
/// compare-and-swap on `current`: if the identity changed or went in between (the node was
/// removed), there is no certificate.
pub async fn reissue(
    store: &Store,
    ca: &torngat_pki::Ca,
    name: &Name,
    csr_der: &[u8],
    current: torngat_store::Versioned,
    now: OffsetDateTime,
) -> Result<torngat_pki::Issued, ResignError> {
    reissue_if(store, ca, name, csr_der, current, now, |_| Ok(())).await
}

/// A new certificate for the node a renewal token was made for, valid from `now`, for the key it
/// is enrolled with (`csr_der` must be for it): the way back for a node whose certificate has
/// expired, which cannot ask over the control connection. Only while the node is registered and
/// not decommissioned, and its identity holds a renewal token with `token`'s secret that has not
/// expired at `now` (constant-time comparison of the hashes). The token is spent by the
/// compare-and-swap of [`reissue`] that records the new expiry, and only by it: a refused request
/// leaves it as it was, and two requests with one token give one certificate. The decommission
/// check reads the node record, which the compare-and-swap does not cover (as for
/// `RenewCertificate`): removal deletes the identity right after decommissioning, which revokes
/// a certificate given in between.
pub async fn redeem(
    store: &Store,
    ca: &torngat_pki::Ca,
    token: &torngat_pki::RenewalToken,
    csr_der: &[u8],
    now: OffsetDateTime,
) -> Result<torngat_pki::Issued, ResignError> {
    let name = token.node();
    let enc = |e: &dyn std::fmt::Display| ResignError::Encoding(e.to_string());
    let nkey = crate::keys::node(name).map_err(|e| enc(&e))?;
    let node = store.get(&nkey).await?.ok_or(ResignError::NoNode)?;
    let node: torngat_api::node::Node = serde_json::from_slice(&node.value).map_err(|e| enc(&e))?;
    if node.status.phase == torngat_api::node::NodePhase::Decommissioned {
        return Err(ResignError::Decommissioned);
    }
    let current = identity_record(store, name).await?;
    reissue_if(
        store,
        ca,
        name,
        csr_der,
        current,
        now,
        |ident| match ident.renewal_token.take() {
            Some(t) if t.admits(token.secret(), now) => Ok(()),
            _ => Err(ResignError::BadToken),
        },
    )
    .await
}

/// [`reissue`], once `check` accepts the identity (and changes it: what it changes is written
/// with the new expiry).
async fn reissue_if(
    store: &Store,
    ca: &torngat_pki::Ca,
    name: &Name,
    csr_der: &[u8],
    current: torngat_store::Versioned,
    now: OffsetDateTime,
    check: impl FnOnce(&mut NodeIdentity) -> Result<(), ResignError>,
) -> Result<torngat_pki::Issued, ResignError> {
    let enc = |e: &dyn std::fmt::Display| ResignError::Encoding(e.to_string());
    let mut ident: NodeIdentity = serde_json::from_slice(&current.value).map_err(|e| enc(&e))?;
    check(&mut ident)?;
    // Written anyway: an expired renewal token goes with it.
    ident.drop_expired_renewal_token(now);
    let spki = torngat_pki::ca::csr_spki_sha256(csr_der)?;
    if !torngat_pki::digest_eq(&ident.spki_sha256, &spki) {
        return Err(ResignError::OtherKey);
    }
    // The CA signs only for the confirmed leader (leader-only work); the certificate is given only
    // once the compare-and-swap below is committed.
    store.confirm_leader().await?;
    let issued = ca.sign_node_csr_with(
        csr_der,
        name,
        Validity::starting(now, torngat_pki::LEAF_LIFETIME),
    )?;
    ident.not_after = issued.not_after;
    let key = crate::keys::node_identity(name).map_err(|e| enc(&e))?;
    let value = serde_json::to_vec(&ident).map_err(|e| enc(&e))?;
    match store
        .put(
            key,
            value,
            torngat_store::Precondition::Revision(current.revision),
        )
        .await
    {
        Ok(_) => Ok(issued),
        Err(torngat_store::StoreError::PreconditionFailed { .. }) => Err(ResignError::Changed),
        Err(e) => Err(e.into()),
    }
}

/// On the controller's own machine, which holds the CA (and whose node `init` enrolled without
/// attestation): [`reissue`] for its node `name` once the certificate it has (`cert_der`) is due
/// for renewal at `now` (two thirds of its lifetime, or expired). For an expired certificate,
/// which cannot ask over the control connection. `None` while `cert_der` is not due.
///
/// Renewing before expiry gives nothing that holding the key does not already give: the
/// certificate is only good for that key, which the identity already accepts.
pub async fn resign_due(
    store: &Store,
    ca: &torngat_pki::Ca,
    name: &Name,
    cert_der: &[u8],
    csr_der: &[u8],
    now: OffsetDateTime,
) -> Result<Option<torngat_pki::Issued>, ResignError> {
    if !torngat_pki::renew_due(&Validity::of(cert_der)?, now) {
        return Ok(None);
    }
    let current = identity_record(store, name).await?;
    Ok(Some(reissue(store, ca, name, csr_der, current, now).await?))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use rcgen::{CertificateParams, KeyPair};

    /// #167 PR 6 (owner's decision Q266 a; it replaces `a_node_is_in_service_only_in_three_phases`
    /// with the phases `maintenance`, `draining` and `failed` gone): only an `active` node is in
    /// service. A node in maintenance (R4) stays `active`, with a placement.
    #[test]
    fn a_node_is_in_service_only_when_active() {
        use torngat_api::node::NodePhase::*;
        for (phase, served) in [
            (Active, true),
            (Provisioning, false),
            (Joining, false),
            (Decommissioned, false),
        ] {
            assert_eq!(in_service(phase), served, "{phase:?}");
        }
        // The `match` in `in_service` names every phase, so a phase added later does not compile
        // until it is decided there. The phases gone are not read at all:
        for word in ["maintenance", "draining", "failed"] {
            let phase = serde_json::from_value::<torngat_api::node::NodePhase>(word.into());
            assert!(phase.is_err(), "{word}");
        }
    }

    /// Owner's decision Q272 b: a node registered once its first `Register` took it past
    /// `joining` (its join's record) and `provisioning` (the first node's, by `init`).
    #[test]
    fn a_node_is_registered_past_joining_and_provisioning() {
        use torngat_api::node::NodePhase::*;
        for (phase, done) in [
            (Provisioning, false),
            (Joining, false),
            (Active, true),
            (Decommissioned, true),
        ] {
            assert_eq!(registered(phase), done, "{phase:?}");
        }
    }

    fn cert(sans: &[&str]) -> Vec<u8> {
        let p =
            CertificateParams::new(sans.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
        p.self_signed(&KeyPair::generate().unwrap())
            .unwrap()
            .der()
            .to_vec()
    }

    #[test]
    fn only_certificates_valid_now_are_accepted() {
        let ca = torngat_pki::Ca::generate().unwrap();
        let key = torngat_pki::ca::node_key().unwrap();
        let csr = torngat_pki::ca::node_csr(&key).unwrap();
        let t = |s| OffsetDateTime::from_unix_timestamp(s).unwrap();
        let v = Validity {
            not_before: t(1_000),
            not_after: t(2_000),
        };
        let der = ca
            .sign_node_csr_with(&csr, &Name::new("n1").unwrap(), v)
            .unwrap()
            .cert_der;
        assert!(check_valid(&der, t(1_000)).is_ok());
        assert!(check_valid(&der, t(2_000)).is_ok());
        for now in [t(999), t(2_001)] {
            let e = check_valid(&der, now).unwrap_err();
            assert_eq!(e.code(), tonic::Code::Unauthenticated);
        }
        assert!(check_valid(b"junk", t(1_500)).is_err());
    }

    /// A member's peer certificate has client authentication, so it passes the control port's TLS
    /// client verifier: it is refused here, by its name, before any record is read. (A member's
    /// controller and API certificates have server authentication only and are refused in the
    /// handshake: `torngat_pki::member` tests.)
    #[test]
    fn a_peer_certificate_names_no_node() {
        let ca = torngat_pki::Ca::generate().unwrap();
        let key = torngat_pki::ca::node_key().unwrap();
        let n1 = Name::new("n1").unwrap();
        let peer = ca
            .sign_peer(
                &n1,
                &rcgen::PublicKeyData::subject_public_key_info(&key),
                OffsetDateTime::now_utc(),
            )
            .unwrap();
        assert_eq!(
            node_name(&peer.cert_der),
            Err(IdentityError::NotOneNodeName)
        );
        // The node certificate for the same key and name is the node's.
        let node = ca
            .sign_node_csr(&torngat_pki::ca::node_csr(&key).unwrap(), &n1)
            .unwrap();
        assert_eq!(node_name(&node.cert_der), Ok(n1));
    }

    #[test]
    fn extracts_exactly_one_valid_node_name() {
        assert_eq!(
            node_name(&cert(&["n1.node.torngat"])).map(|n| n.to_string()),
            Ok("n1".into())
        );
        assert_eq!(
            node_name(&cert(&["n1.node.torngat", "x.example"])).map(|n| n.to_string()),
            Ok("n1".into())
        );
        assert_eq!(
            node_name(&cert(&["n1.node.torngat", "n2.node.torngat"])),
            Err(IdentityError::NotOneNodeName)
        );
        assert_eq!(
            node_name(&cert(&["controller.torngat"])),
            Err(IdentityError::NotOneNodeName)
        );
        assert_eq!(
            node_name(&cert(&["N1.node.torngat"])),
            Err(IdentityError::BadName)
        );
        assert_eq!(
            node_name(&cert(&["a.b.node.torngat"])),
            Err(IdentityError::BadName)
        );
        assert_eq!(
            node_name(&cert(&[".node.torngat"])),
            Err(IdentityError::BadName)
        );
        assert_eq!(
            node_name(b"not a certificate"),
            Err(IdentityError::Unparsable)
        );
    }
}
