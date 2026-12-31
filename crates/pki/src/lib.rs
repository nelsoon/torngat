//! Torngat internal PKI.
//!
//! - [`ca::Ca`]: the cluster CA. Self-signed, ECDSA P-256, path length 0, and name-constrained to
//!   the `torngat` DNS subtree, so even a misissued certificate cannot name anything outside it.
//! - Controller certificates: `controller.torngat`, server authentication only.
//! - API certificates: `api.torngat`, and `platform.torngat` for the operators' side of the API,
//!   server authentication only ([`ServerRole`]).
//! - Node certificates: exactly `<node>.node.torngat`, client authentication only, issued from a
//!   CSR whose requested names and extensions are ignored. Only its public key is used.
//! - [`member`]: the certificates of a Raft member (controller or standby), 30 days each: its peer
//!   certificate `<node>.peer.torngat` (server and client authentication, for the node's own key),
//!   its controller certificate `<node>.controller.torngat` and its operators' API certificate
//!   `platform.torngat` (server authentication, keys of their own); and the TLS 1.3 between
//!   members, whose dialer pins the member's name and recorded key.
//! - [`tls`]: the one place that decides the TLS backend (aws-lc-rs) and the key exchanges (the
//!   hybrid X25519 + ML-KEM-768 first, then the classical ones) of every TLS configuration.
//! - [`token`]: single-use join tokens. The cluster stores a SHA-256 of the secret, never the
//!   secret. The token text also pins the CA, so a joining node can authenticate the controller
//!   before it sends the secret. Renewal tokens ([`RenewalToken`]) give a node that is already
//!   enrolled a certificate for its enrolled key once, also when its certificate has expired.
//! - [`session`]: the token of a signed-in person's session, stored as a hash like a join token's.
//!
//! A node's identity is its certificate name **and** the public key recorded at join
//! ([`NodeIdentity`]): the controller checks both on every call, which also makes deleting the
//! record a revocation.

#![forbid(unsafe_code)]

pub mod admin;
pub mod ca;
pub mod member;
pub mod session;
pub mod tls;
pub mod token;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

pub use ca::{Ca, Issued, LEAF_LIFETIME, ServerRole, Validity, renew_due};
pub use member::{MEMBER_LIFETIME, MemberServer, PeerCert};
pub use session::{Holder, SessionId, SessionToken, SwitchToken};
pub use token::{CaHash, JoinToken, JoinTokenRecord, RenewalToken, RenewalTokenRecord};

/// DNS name the controller's certificate is issued for.
pub const CONTROLLER_NAME: &str = "controller.torngat";
/// DNS name the API's certificate is issued for; clients verify it whatever address they connect
/// to. Node names hold no dot, so no node's name (`<node>.node.torngat`) is this one.
pub const API_NAME: &str = "api.torngat";
/// DNS name of the certificate of the operators' side of the API (#571): not [`API_NAME`], so that
/// neither side of the API can be taken for the other.
pub const PLATFORM_NAME: &str = "platform.torngat";
/// Suffix of node certificate names: `<node>.node.torngat`.
pub const NODE_SAN_SUFFIX: &str = ".node.torngat";
/// DNS subtree the CA may issue for.
pub const DNS_ROOT: &str = "torngat";

#[derive(Debug, thiserror::Error)]
pub enum PkiError {
    #[error("certificate: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("malformed certificate")]
    BadCertificate,
    #[error("malformed or unsupported certificate signing request")]
    BadCsr,
    #[error("unsupported key type: only ECDSA P-256 is accepted")]
    UnsupportedKey,
    #[error("malformed join token")]
    BadToken,
    #[error("malformed renewal token")]
    BadRenewalToken,
    #[error("malformed session token")]
    BadSessionToken,
    #[error("tls: {0}")]
    Tls(#[from] rustls::Error),
    #[error("randomness unavailable")]
    Random,
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

/// How a node's private key is held. Recorded at join; policy decides what is acceptable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyStorage {
    /// A file on the node's disk (lower assurance).
    File,
    /// Non-exportable key in the node's TPM.
    Tpm,
}

/// What the cluster knows about a node's credential. Server-written only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeIdentity {
    /// SHA-256 of the DER SubjectPublicKeyInfo, lowercase hex.
    pub spki_sha256: String,
    pub key_storage: KeyStorage,
    #[serde(with = "time::serde::rfc3339")]
    pub issue_time: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub not_after: OffsetDateTime,
    /// For TPM keys: SHA-256 (hex) of the attested TPM's endorsement key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ek_sha256: Option<String>,
    /// The node's outstanding renewal token, if an admin made one: only the SHA-256 of its secret.
    /// Spent by the compare-and-swap that records the certificate it gives, so a token gives at
    /// most one certificate; gone with the identity when the node is removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renewal_token: Option<RenewalTokenRecord>,
    /// For TPM keys joined with boot attestation: SHA-256 (hex) of the marshalled `TPMT_PUBLIC` of the
    /// attestation key the join proved to live in the node's TPM (the digest of its TPM name),
    /// which the node keeps to quote its boot. Absent for nodes joined before boot attestation and for
    /// file keys, so that such an identity is stored byte for byte as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ak_sha256: Option<String>,
    /// The node's unique id (#181, owner's decision Q183 a): made once when the node is enrolled
    /// and written by the same write as its node record, whose `metadata.uid` is the same. A
    /// stored reference to the node (`status.node_uid` of an instance, an image, a storage pool, a
    /// host network) is the node's only while it holds this id. Optional in the type so that the
    /// forms of earlier releases still decode (their known answers are kept); an identity without
    /// it admits no caller, and a store or a backup that holds one is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_uid: Option<uuid::Uuid>,
}

/// How long the certificate a node holds may stay behind the newest one issued to it, past its
/// own renewal time, before status warns: the node reports what it holds about every half hour.
pub const HELD_GRACE: time::Duration = time::Duration::days(1);

impl NodeIdentity {
    /// Drops the renewal token if it has expired at `now`; whether it did. An expired token is
    /// refused anyway: dropping it leaves the identity as if it never had one (which the previous
    /// version can read).
    pub fn drop_expired_renewal_token(&mut self, now: OffsetDateTime) -> bool {
        let expired = self.renewal_token.as_ref().is_some_and(|t| t.expired(now));
        if expired {
            self.renewal_token = None;
        }
        expired
    }

    /// What node status shows of the node's certificate: the newest one issued, from when it is
    /// renewed (as the node computes it), and a warning when its renewal has not succeeded and
    /// expiry is near.
    ///
    /// `held` is when the certificate the node reports holding expires (untrusted; the caller
    /// keeps it only if it is not later than [`NodeIdentity::not_after`]). The warning is raised
    /// when less than a sixth of the lifetime is left of the newest certificate issued, or when
    /// the node holds an older one than the newest issued for longer than [`HELD_GRACE`] past its
    /// renewal time (a renewal whose answer it never kept). A held certificate in its last sixth
    /// is either the newest one or long past its renewal time: both cases are covered.
    pub fn certificate_status(
        &self,
        now: OffsetDateTime,
        held: Option<OffsetDateTime>,
    ) -> torngat_api::node::NodeCertificate {
        let expire_time = self.not_after;
        let near = |t: OffsetDateTime| now >= t - ca::LEAF_LIFETIME / 6;
        let behind = held.is_some_and(|h| {
            h < expire_time && now >= ca::Validity::issued_until(h).renew_time() + HELD_GRACE
        });
        torngat_api::node::NodeCertificate {
            expire_time,
            renew_time: ca::Validity::issued_until(expire_time).renew_time(),
            warning: near(expire_time) || behind,
        }
    }
}

/// Store location of the cluster [`TpmPolicy`]: keyspace and path segments.
pub const TPM_POLICY_KEY: (&str, [&str; 2]) = ("platform", ["settings", "tpm"]);

/// Cluster policy on node keys. Server-written only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TpmPolicy {
    /// Only TPM-held, attested node keys may join.
    pub required: bool,
}

impl Default for TpmPolicy {
    /// Secure by default: a cluster without a recorded policy requires TPMs.
    fn default() -> Self {
        Self { required: true }
    }
}

/// Store location of the cluster [`BootPolicy`]: keyspace and path segments.
pub const BOOT_POLICY_KEY: (&str, [&str; 2]) = ("platform", ["settings", "boot"]);
/// The one version of [`BootPolicy`] this release writes and reads.
pub const BOOT_POLICY_VERSION: u32 = 1;

/// Cluster policy on what nodes booted (`platform/settings/boot`). Server-written only. Each list
/// holds the SHA-256 (lowercase hex) of the DER encoding of the Secure Boot certificates accepted
/// there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootPolicy {
    /// [`BOOT_POLICY_VERSION`]; a record of another version is refused, never guessed at.
    pub version: u32,
    /// A node must prove its boot at join.
    pub required: bool,
    /// Accepted in the firmware's PK, KEK and db: every certificate there must be in its list.
    pub pk: std::collections::BTreeSet<String>,
    pub kek: std::collections::BTreeSet<String>,
    pub db: std::collections::BTreeSet<String>,
    /// Accepted to verify boot components (the db entries the firmware measures as authorities).
    pub boot: std::collections::BTreeSet<String>,
}

impl BootPolicy {
    /// The policy of a cluster without a record: required when TPMs are (`tpm`), and no
    /// certificate accepted, so that no node proves its boot until an administrator names them.
    pub fn missing(tpm: &TpmPolicy) -> Self {
        Self {
            version: BOOT_POLICY_VERSION,
            required: tpm.required,
            pk: Default::default(),
            kek: Default::default(),
            db: Default::default(),
            boot: Default::default(),
        }
    }

    /// Reads a stored record: only [`BOOT_POLICY_VERSION`].
    pub fn decode(b: &[u8]) -> Result<Self, String> {
        let p: Self = serde_json::from_slice(b).map_err(|e| e.to_string())?;
        if p.version != BOOT_POLICY_VERSION {
            return Err(format!("boot policy version {} is not known", p.version));
        }
        Ok(p)
    }
}

/// Store location of a node's last [`BootRecord`]: `platform/bootchecks/<node>`.
pub fn boot_record_path(node: &torngat_api::Name) -> (&'static str, [&str; 2]) {
    ("platform", ["bootchecks", node.as_str()])
}
/// The one version of [`BootRecord`] this release writes and reads.
pub const BOOT_RECORD_VERSION: u32 = 1;

/// The last check of a node's boot, as the controller keeps it (`status.boot` shows it).
/// Server-written only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootRecord {
    /// [`BOOT_RECORD_VERSION`].
    pub version: u32,
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    pub result: torngat_api::node::BootResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<torngat_api::node::BootReason>,
    /// PCR 7 and PCR 11 (lowercase hex), only when the quote vouches for them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pcr7: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pcr11: Option<String>,
    /// The quote's `resetCount`, `restartCount` and clock `safe` flag: recorded, not judged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock_safe: Option<bool>,
}

impl BootRecord {
    pub fn new(check: &torngat_api::node::BootCheck) -> Self {
        Self {
            version: BOOT_RECORD_VERSION,
            time: check.time,
            result: check.result,
            reason: check.reason,
            pcr7: check.pcr7.clone(),
            pcr11: check.pcr11.clone(),
            reset_count: check.reset_count,
            restart_count: check.restart_count,
            clock_safe: check.clock_safe,
        }
    }

    /// Reads a stored record: only [`BOOT_RECORD_VERSION`].
    pub fn decode(b: &[u8]) -> Result<Self, String> {
        let r: Self = serde_json::from_slice(b).map_err(|e| e.to_string())?;
        if r.version != BOOT_RECORD_VERSION {
            return Err(format!("boot record version {} is not known", r.version));
        }
        Ok(r)
    }

    /// As node status shows it.
    pub fn check(&self) -> torngat_api::node::BootCheck {
        torngat_api::node::BootCheck {
            time: self.time,
            result: self.result,
            reason: self.reason,
            pcr7: self.pcr7.clone(),
            pcr11: self.pcr11.clone(),
            reset_count: self.reset_count,
            restart_count: self.restart_count,
            clock_safe: self.clock_safe,
        }
    }
}

pub(crate) fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// Lowercase. Allocates once, so that callers with a secret can erase it.
pub fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(H[usize::from(x >> 4)] as char);
        s.push(H[usize::from(x & 0xf)] as char);
    }
    s
}

/// Lowercase only.
pub fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let b = s.as_bytes();
    if b.len() != N * 2 {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = (nib(b[2 * i])? << 4) | nib(b[2 * i + 1])?;
    }
    Some(out)
}

/// `N` bytes from the operating system's CSPRNG.
pub fn random<const N: usize>() -> Result<[u8; N], PkiError> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| PkiError::Random)?;
    Ok(b)
}

/// Every certificate (DER) in a PEM bundle; anything else in it, or no certificate at all, is
/// an error.
pub fn pem_certs(pem: &[u8]) -> Result<Vec<Vec<u8>>, PkiError> {
    let blocks = pem::parse_many(pem).map_err(|_| PkiError::BadCertificate)?;
    if blocks.is_empty() || blocks.iter().any(|b| b.tag() != "CERTIFICATE") {
        return Err(PkiError::BadCertificate);
    }
    Ok(blocks.into_iter().map(pem::Pem::into_contents).collect())
}

/// A certificate (DER) as PEM.
pub fn cert_pem(der: &[u8]) -> String {
    pem::encode(&pem::Pem::new("CERTIFICATE", der.to_vec()))
}

/// A certificate request (DER) as PEM.
pub fn csr_pem(der: &[u8]) -> String {
    pem::encode(&pem::Pem::new("CERTIFICATE REQUEST", der.to_vec()))
}

/// A fresh random secret: 32 bytes, lowercase hex.
pub fn random_secret() -> Result<String, PkiError> {
    Ok(hex(&random::<32>()?))
}

/// SHA-256 of `b`, lowercase hex.
pub fn hex_sha256(b: &[u8]) -> String {
    hex(&sha256(b))
}

/// SHA-256 (lowercase hex) of a certificate's SubjectPublicKeyInfo, as recorded in
/// [`NodeIdentity::spki_sha256`].
pub fn spki_sha256(cert_der: &[u8]) -> Result<String, PkiError> {
    Ok(hex_sha256(&spki_der(cert_der)?))
}

/// A certificate's public key: its DER SubjectPublicKeyInfo, as the certificate encodes it.
pub fn spki_der(cert_der: &[u8]) -> Result<Vec<u8>, PkiError> {
    let (rest, cert) =
        x509_parser::parse_x509_certificate(cert_der).map_err(|_| PkiError::BadCertificate)?;
    if !rest.is_empty() {
        return Err(PkiError::BadCertificate);
    }
    Ok(cert.tbs_certificate.subject_pki.raw.to_vec())
}

/// A certificate's subject name (DER). Ours carry the name they are issued for, which is also their
/// only DNS name.
pub fn subject(cert_der: &[u8]) -> Result<Vec<u8>, PkiError> {
    let (rest, cert) =
        x509_parser::parse_x509_certificate(cert_der).map_err(|_| PkiError::BadCertificate)?;
    if !rest.is_empty() {
        return Err(PkiError::BadCertificate);
    }
    Ok(cert.tbs_certificate.subject.as_raw().to_vec())
}

/// Whether `cert_der` is signed by the CA certificate `ca_der`.
pub fn issued_by(cert_der: &[u8], ca_der: &[u8]) -> bool {
    let (Ok((_, cert)), Ok((_, ca))) = (
        x509_parser::parse_x509_certificate(cert_der),
        x509_parser::parse_x509_certificate(ca_der),
    ) else {
        return false;
    };
    cert.issuer() == ca.subject() && cert.verify_signature(Some(ca.public_key())).is_ok()
}

/// Constant-time comparison of two hex digests.
pub fn digest_eq(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn certificate_status_warns_in_the_last_sixth() {
        let at = |s| OffsetDateTime::from_unix_timestamp(s).unwrap();
        let ident = NodeIdentity {
            spki_sha256: String::new(),
            key_storage: KeyStorage::File,
            issue_time: at(0),
            not_after: at(0) + ca::LEAF_LIFETIME,
            ek_sha256: None,
            renewal_token: None,
            ak_sha256: None,
            node_uid: None,
        };
        let warn_from = ident.not_after - ca::LEAF_LIFETIME / 6;
        let s = ident.certificate_status(warn_from - time::Duration::seconds(1), None);
        assert_eq!(s.expire_time, ident.not_after);
        // When the node renews it: from the certificate's real validity, as the agent does.
        assert_eq!(
            s.renew_time,
            Validity::starting(at(0), ca::LEAF_LIFETIME).renew_time()
        );
        assert!(!s.warning);
        assert!(ident.certificate_status(warn_from, None).warning);
        assert!(ident.certificate_status(ident.not_after, None).warning);
        // Holding the newest one changes nothing.
        let held = Some(ident.not_after);
        assert!(
            !ident
                .certificate_status(warn_from - time::Duration::seconds(1), held)
                .warning
        );
    }

    #[test]
    fn certificate_status_warns_when_the_node_holds_an_older_one() {
        let at = |s| OffsetDateTime::from_unix_timestamp(s).unwrap();
        // Renewed (the newest one expires in a year); the node kept the old one.
        let old = Validity::starting(at(0), ca::LEAF_LIFETIME);
        let renewed_at = old.renew_time();
        let ident = NodeIdentity {
            spki_sha256: String::new(),
            key_storage: KeyStorage::File,
            issue_time: at(0),
            not_after: Validity::starting(renewed_at, ca::LEAF_LIFETIME).not_after,
            ek_sha256: None,
            renewal_token: None,
            ak_sha256: None,
            node_uid: None,
        };
        let held = Some(old.not_after);
        // Within the grace: the node reports what it holds about every half hour.
        assert!(
            !ident
                .certificate_status(renewed_at + HELD_GRACE - time::Duration::seconds(1), held)
                .warning
        );
        assert!(
            ident
                .certificate_status(renewed_at + HELD_GRACE, held)
                .warning
        );
        // Without a report, only the newest certificate counts.
        assert!(
            !ident
                .certificate_status(renewed_at + HELD_GRACE, None)
                .warning
        );
        // The certificate held is in its last sixth while a later one was issued: it is far past its
        // renewal time, so warned about.
        let held_late = Some(at(0) + ca::LEAF_LIFETIME);
        let late = at(0) + ca::LEAF_LIFETIME - ca::LEAF_LIFETIME / 6;
        let fresh = NodeIdentity {
            not_after: late + ca::LEAF_LIFETIME,
            ..ident.clone()
        };
        assert!(fresh.certificate_status(late, held_late).warning);
    }

    /// Known-answer vector (only ever added to): an identity with the attestation key of a join
    /// with boot attestation. Without the key it is stored as before
    /// (`an_identity_without_a_renewal_token_is_stored_as_before`).
    #[test]
    fn an_identity_with_an_attestation_key_known_answer() {
        let v1 = r#"{"spki_sha256":"00","key_storage":"tpm","issue_time":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z","ek_sha256":"11","ak_sha256":"2222222222222222222222222222222222222222222222222222222222222222"}"#;
        let ident: NodeIdentity = serde_json::from_str(v1).unwrap();
        assert_eq!(ident.ak_sha256.as_deref(), Some(&*"2".repeat(64)));
        assert_eq!(ident.key_storage, KeyStorage::Tpm);
        assert_eq!(serde_json::to_string(&ident).unwrap(), v1);
        let without = NodeIdentity {
            ak_sha256: None,
            ..ident
        };
        assert!(
            !serde_json::to_string(&without)
                .unwrap()
                .contains("ak_sha256")
        );
    }

    /// Known-answer vector (only ever added to; #181, owner's decision Q183 a): an identity with
    /// the node's unique id, read and written byte for byte. The forms without it
    /// (`an_identity_without_a_renewal_token_is_stored_as_before`,
    /// `an_identity_with_an_attestation_key_known_answer`) still decode, with no id.
    #[test]
    fn an_identity_with_a_node_uid_known_answer() {
        let v = r#"{"spki_sha256":"00","key_storage":"file","issue_time":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z","node_uid":"0193a5b0-7e00-7000-8000-000000000001"}"#;
        let ident: NodeIdentity = serde_json::from_str(v).unwrap();
        assert_eq!(
            ident.node_uid,
            Some(uuid::Uuid::parse_str("0193a5b0-7e00-7000-8000-000000000001").unwrap())
        );
        assert_eq!(serde_json::to_string(&ident).unwrap(), v);
        let tpm = r#"{"spki_sha256":"00","key_storage":"tpm","issue_time":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z","ek_sha256":"11","ak_sha256":"22","node_uid":"0193a5b0-7e00-7000-8000-000000000002"}"#;
        let ident: NodeIdentity = serde_json::from_str(tpm).unwrap();
        assert_eq!(ident.ak_sha256.as_deref(), Some("22"));
        assert_eq!(serde_json::to_string(&ident).unwrap(), tpm);
        // An earlier release's form: no id (refused where an identity is used, not here).
        let old = r#"{"spki_sha256":"00","key_storage":"file","issue_time":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z"}"#;
        assert_eq!(
            serde_json::from_str::<NodeIdentity>(old).unwrap().node_uid,
            None
        );
    }

    /// Known-answer vectors of the boot policy (version 1; only ever added to): read and written
    /// byte for byte; another version is refused.
    #[test]
    fn the_boot_policy_known_answer() {
        let v1 =
            r#"{"version":1,"required":true,"pk":["aa"],"kek":["bb","cc"],"db":[],"boot":["dd"]}"#;
        let p = BootPolicy::decode(v1.as_bytes()).unwrap();
        assert!(p.required);
        assert_eq!(p.kek.iter().collect::<Vec<_>>(), ["bb", "cc"]);
        assert!(p.db.is_empty());
        assert_eq!(serde_json::to_string(&p).unwrap(), v1);
        let v2 = v1.replace(r#""version":1"#, r#""version":2"#);
        assert!(BootPolicy::decode(v2.as_bytes()).is_err());
        let extra = v1.replace(r#""boot":["dd"]"#, r#""boot":["dd"],"x":1"#);
        assert!(BootPolicy::decode(extra.as_bytes()).is_err());
        // No record: as required as TPMs are, and nothing accepted.
        for required in [true, false] {
            let m = BootPolicy::missing(&TpmPolicy { required });
            assert_eq!(m.required, required);
            assert!(m.pk.is_empty() && m.kek.is_empty() && m.db.is_empty() && m.boot.is_empty());
        }
    }

    /// Known-answer vectors of a node's boot record (version 1; only ever added to).
    #[test]
    fn the_boot_record_known_answer() {
        use torngat_api::node::{BootReason, BootResult};
        let passed = r#"{"version":1,"time":"2026-12-01T10:00:00Z","result":"passed","pcr7":"77","pcr11":"bb"}"#;
        let r = BootRecord::decode(passed.as_bytes()).unwrap();
        assert_eq!((r.result, r.reason), (BootResult::Passed, None));
        assert_eq!(serde_json::to_string(&r).unwrap(), passed);
        assert_eq!(BootRecord::new(&r.check()), r);
        let failed = r#"{"version":1,"time":"2026-12-01T10:00:00Z","result":"failed","reason":"foreign_signer","pcr7":"77","pcr11":"bb"}"#;
        let r = BootRecord::decode(failed.as_bytes()).unwrap();
        assert_eq!(
            (r.result, r.reason),
            (BootResult::Failed, Some(BootReason::ForeignSigner))
        );
        assert_eq!(serde_json::to_string(&r).unwrap(), failed);
        let cannot = r#"{"version":1,"time":"2026-12-01T10:00:00Z","result":"cannot_prove","reason":"no_attestation_key"}"#;
        let r = BootRecord::decode(cannot.as_bytes()).unwrap();
        assert_eq!(r.pcr7, None);
        assert_eq!(serde_json::to_string(&r).unwrap(), cannot);
        let v2 = cannot.replace(r#""version":1"#, r#""version":2"#);
        assert!(BootRecord::decode(v2.as_bytes()).is_err());
    }

    /// Known-answer vector (only ever added to): a record with the quote's counters.
    #[test]
    fn the_boot_record_with_counters_known_answer() {
        let v1 = r#"{"version":1,"time":"2026-12-06T10:00:00Z","result":"passed","pcr7":"77","pcr11":"bb","reset_count":12,"restart_count":3,"clock_safe":true}"#;
        let r = BootRecord::decode(v1.as_bytes()).unwrap();
        assert_eq!(
            (r.reset_count, r.restart_count, r.clock_safe),
            (Some(12), Some(3), Some(true))
        );
        assert_eq!(serde_json::to_string(&r).unwrap(), v1);
        assert_eq!(BootRecord::new(&r.check()), r);
    }

    #[test]
    fn an_identity_without_a_renewal_token_is_stored_as_before() {
        // What the previous version wrote and reads (it refuses unknown fields).
        let old = r#"{"spki_sha256":"00","key_storage":"file","issue_time":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z"}"#;
        let ident: NodeIdentity = serde_json::from_str(old).unwrap();
        assert_eq!(ident.renewal_token, None);
        assert_eq!(serde_json::to_string(&ident).unwrap(), old);
        // With one: only its hash and times.
        let t = RenewalToken::generate(torngat_api::Name::new("n1").unwrap()).unwrap();
        let with = NodeIdentity {
            renewal_token: Some(t.record(ident.issue_time, token::DEFAULT_TTL)),
            ..ident
        };
        let json = serde_json::to_string(&with).unwrap();
        assert!(json.contains("renewal_token") && !json.contains(&hex(t.secret())));
        assert_eq!(serde_json::from_str::<NodeIdentity>(&json).unwrap(), with);
    }

    #[test]
    fn only_an_expired_renewal_token_is_dropped() {
        let at = |s| OffsetDateTime::from_unix_timestamp(s).unwrap();
        let t = RenewalToken::generate(torngat_api::Name::new("n1").unwrap()).unwrap();
        let rec = t.record(at(1_000), time::Duration::seconds(100));
        let mut ident = NodeIdentity {
            spki_sha256: String::new(),
            key_storage: KeyStorage::File,
            issue_time: at(0),
            not_after: at(5_000),
            ek_sha256: None,
            renewal_token: Some(rec.clone()),
            ak_sha256: None,
            node_uid: None,
        };
        assert!(!ident.drop_expired_renewal_token(at(1_099)));
        assert_eq!(ident.renewal_token, Some(rec));
        assert!(ident.drop_expired_renewal_token(at(1_100)));
        assert_eq!(ident.renewal_token, None);
        assert!(!ident.drop_expired_renewal_token(at(1_100)), "nothing left");
    }

    #[test]
    fn issued_by_checks_the_signature() {
        let ca = Ca::generate().unwrap();
        let other = Ca::generate().unwrap();
        let leaf = ca.issue_controller().unwrap().cert_der;
        assert!(issued_by(&leaf, ca.cert_der()));
        assert!(!issued_by(&leaf, other.cert_der()));
        let mut bad = leaf.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(!issued_by(&bad, ca.cert_der()));
        assert!(!issued_by(b"junk", ca.cert_der()));
    }

    #[test]
    fn hex_roundtrip() {
        let b = [0u8, 1, 0xab, 0xff];
        assert_eq!(hex(&b), "0001abff");
        assert_eq!(unhex::<4>("0001abff"), Some(b));
        assert_eq!(unhex::<4>("0001ABFF"), None);
        assert_eq!(unhex::<4>("0001abf"), None);
        assert_eq!(unhex::<4>("0001abfg"), None);
    }
}
