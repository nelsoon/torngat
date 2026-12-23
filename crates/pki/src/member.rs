//! Member certificates: what a node that is a Raft member (a controller or a standby) holds
//! besides its node certificate, and the TLS that members speak to each other with.
//!
//! Three profiles, all issued by the cluster CA for [`MEMBER_LIFETIME`]:
//!
//! | Profile | Name | Extended key usage | Key |
//! |---|---|---|---|
//! | peer ([`Ca::sign_peer`]) | `<node>.peer.torngat` | server and client authentication | the node's own key (its TPM key in production), the one of its node certificate |
//! | controller ([`MemberServer::Controller`]) | `<node>.controller.torngat` | server authentication | a key of its own, from a CSR |
//! | operators' API ([`MemberServer::Platform`]) | `platform.torngat` | server authentication | a
//! key of its own, from a CSR |
//!
//! Each has exactly one DNS name, so every verifier checks an exact name: a node certificate
//! (`<node>.node.torngat`, client authentication only) is never a member's, a file key never
//! passes for a peer, and no profile's name is another's. The peer certificate is signed over a
//! public key the caller already holds (in the issuing call, the one of the client certificate the
//! node authenticated with), never over a key named in a request.
//!
//! Between members, TLS 1.3 only, with the hybrid key exchange X25519 + ML-KEM-768 only
//! ([`crate::tls::member_provider`]): a peer without it is refused. The dialer
//! ([`peer_client_config`]) accepts a server only if its certificate chains to the cluster CA, is
//! a peer certificate for exactly the member it dials, and carries the public key recorded for
//! that node; the listener ([`peer_server_config`]) accepts a
//! client only with a peer certificate of the cluster CA (which member it is, and whether it is one
//! now, is the caller's authorization, from [`peer_name`] and the node's identity record). Both
//! present a [`PeerCert`], whose key can be one that signs elsewhere (the TPM): it only signs, and
//! only in full handshakes, since sessions are resumed.

use std::sync::{Arc, PoisonError, RwLock};

use rcgen::{ExtendedKeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PublicKeyData};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ResolvesClientCert, WebPkiServerVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::{CertifiedKey, SigningKey};
use rustls::time_provider::{DefaultTimeProvider, TimeProvider};
use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, SignatureScheme};
use time::{Duration, OffsetDateTime};
use torngat_api::Name;
use x509_parser::prelude::{GeneralName, X509Certificate};

use crate::ca::{Ca, Issued, Validity, leaf_params, parse_csr, validity};
use crate::tls::member_provider;
use crate::{PLATFORM_NAME, PkiError, digest_eq};

/// Lifetime of every member certificate (owner's decision). There is no revocation; the member
/// asks again after two thirds of it, and the leader checks again that it is still a member. This
/// bounds what a removed or demoted member keeps only where each call is checked: a resumed TLS
/// session keeps the certificate of its first handshake, and rustls' listener checks neither the
/// session's age nor that certificate's validity, and gives each resumption fresh tickets, so a
/// member that keeps resuming keeps its first certificate past its expiry. The peer listener's
/// caller checks, at each call, the presented certificate's validity on the controller's clock,
/// the membership and the recorded key.
pub const MEMBER_LIFETIME: Duration = Duration::days(30);
/// Suffix of peer certificate names: `<node>.peer.torngat`.
pub const PEER_SAN_SUFFIX: &str = ".peer.torngat";
/// Suffix of a member's own controller name: `<node>.controller.torngat`.
pub const CONTROLLER_SAN_SUFFIX: &str = ".controller.torngat";

/// The name a member's peer certificate is issued for, and that its dialers verify.
pub fn peer_dns_name(node: &Name) -> String {
    format!("{node}{PEER_SAN_SUFFIX}")
}

/// A member's server certificates with a key of their own (from a CSR): server authentication
/// only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberServer {
    /// `<node>.controller.torngat`: the member's control and join endpoints.
    Controller,
    /// `platform.torngat`, the name of the operators' API on every member, so that an operator can
    /// use any of them (#571). Never `api.torngat`: a member the leader signs for serves no
    /// customers' API.
    Platform,
}

impl MemberServer {
    /// The name the certificate is issued for, and that clients verify.
    pub fn dns_name(self, node: &Name) -> String {
        match self {
            Self::Controller => format!("{node}{CONTROLLER_SAN_SUFFIX}"),
            Self::Platform => PLATFORM_NAME.to_owned(),
        }
    }
}

/// `spki_der` as a peer key: P-256, encoded as given (the certificate carries the key that was
/// proven). Checked before a key is pinned for a member: a pin is only ever of a key the CA signs.
pub fn check_peer_key(spki_der: &[u8]) -> Result<(), PkiError> {
    peer_key(spki_der).map(drop)
}

fn peer_key(spki_der: &[u8]) -> Result<rcgen::SubjectPublicKeyInfo, PkiError> {
    let key =
        rcgen::SubjectPublicKeyInfo::from_der(spki_der).map_err(|_| PkiError::UnsupportedKey)?;
    // Re-encoded exactly as given: the certificate carries the key that was proven.
    if key.algorithm() != &PKCS_ECDSA_P256_SHA256 || key.subject_public_key_info() != spki_der {
        return Err(PkiError::UnsupportedKey);
    }
    Ok(key)
}

impl Ca {
    /// Issues `node`'s peer certificate, from `now` for [`MEMBER_LIFETIME`], for the public key
    /// `spki_der` (DER SubjectPublicKeyInfo, P-256, encoded canonically): the member's own peer
    /// key, whose possession its CSR's signature proved ([`crate::ca::csr_spki_der`]), checked by
    /// the caller against the key pinned for the member.
    pub fn sign_peer(
        &self,
        node: &Name,
        spki_der: &[u8],
        now: OffsetDateTime,
    ) -> Result<Issued, PkiError> {
        let key = peer_key(spki_der)?;
        let mut p = leaf_params(
            &peer_dns_name(node),
            &[
                ExtendedKeyUsagePurpose::ServerAuth,
                ExtendedKeyUsagePurpose::ClientAuth,
            ],
        )?;
        let na = validity(&mut p, Validity::starting(now, MEMBER_LIFETIME));
        self.sign(&p, &key, None, na)
    }

    /// Issues `node`'s `role` certificate, from `now` for [`MEMBER_LIFETIME`], for the key of a
    /// CSR (DER). Only the CSR's public key is used; its signature (possession) is checked.
    pub fn sign_member_csr(
        &self,
        role: MemberServer,
        node: &Name,
        csr_der: &[u8],
        now: OffsetDateTime,
    ) -> Result<Issued, PkiError> {
        let csr = parse_csr(csr_der)?;
        let mut p = leaf_params(&role.dns_name(node), &[ExtendedKeyUsagePurpose::ServerAuth])?;
        let na = validity(&mut p, Validity::starting(now, MEMBER_LIFETIME));
        self.sign(&p, &csr.public_key, None, na)
    }
}

/// Why a certificate is not a peer certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NotPeer {
    Unparsable,
    /// Not exactly one name, the one name not a peer's, or a CA.
    Name,
    /// Not exactly server and client authentication.
    Usage,
}

impl From<NotPeer> for rustls::Error {
    fn from(e: NotPeer) -> Self {
        rustls::Error::InvalidCertificate(match e {
            NotPeer::Unparsable => CertificateError::BadEncoding,
            NotPeer::Name => CertificateError::NotValidForName,
            NotPeer::Usage => CertificateError::InvalidPurpose,
        })
    }
}

fn peer_profile(cert_der: &[u8]) -> Result<Name, NotPeer> {
    let (rest, cert) =
        x509_parser::parse_x509_certificate(cert_der).map_err(|_| NotPeer::Unparsable)?;
    if !rest.is_empty() {
        return Err(NotPeer::Unparsable);
    }
    let name = one_peer_name(&cert).ok_or(NotPeer::Name)?;
    let eku = cert
        .extended_key_usage()
        .ok()
        .flatten()
        .ok_or(NotPeer::Usage)?
        .value;
    if !(eku.server_auth && eku.client_auth)
        || eku.any
        || eku.code_signing
        || eku.email_protection
        || eku.time_stamping
        || eku.ocsp_signing
        || !eku.other.is_empty()
    {
        return Err(NotPeer::Usage);
    }
    Ok(name)
}

/// Whether `cert_der` has the profile of the operators' API's certificate: exactly one subject
/// alternative name, the DNS name `platform.torngat` ([`PLATFORM_NAME`]), server authentication and
/// nothing else, not a CA. It does not check the chain, the key or the validity (#144 8c: what a
/// member keeps and presents on its operators' listeners).
pub fn is_platform_certificate(cert_der: &[u8]) -> bool {
    let Ok((rest, cert)) = x509_parser::parse_x509_certificate(cert_der) else {
        return false;
    };
    if !rest.is_empty() || cert.is_ca() {
        return false;
    }
    let Ok(Some(san)) = cert.subject_alternative_name() else {
        return false;
    };
    if !matches!(san.value.general_names.as_slice(), [GeneralName::DNSName(dns)] if *dns == PLATFORM_NAME)
    {
        return false;
    }
    let Ok(Some(eku)) = cert.extended_key_usage() else {
        return false;
    };
    let eku = eku.value;
    eku.server_auth
        && !(eku.client_auth
            || eku.any
            || eku.code_signing
            || eku.email_protection
            || eku.time_stamping
            || eku.ocsp_signing
            || !eku.other.is_empty())
}

/// The node named by exactly one subject alternative name, a DNS name `<node>.peer.torngat`, in a
/// certificate that is not a CA's.
fn one_peer_name(cert: &X509Certificate<'_>) -> Option<Name> {
    if cert.is_ca() {
        return None;
    }
    let san = cert.subject_alternative_name().ok()??;
    let [GeneralName::DNSName(dns)] = san.value.general_names.as_slice() else {
        return None;
    };
    Name::new(dns.strip_suffix(PEER_SAN_SUFFIX)?).ok()
}

/// The member a peer certificate (DER) names, if it is a peer certificate: exactly one subject
/// alternative name, `<node>.peer.torngat` with a valid node name, server and client
/// authentication and nothing else, not a CA. It does not check the chain or the validity: the
/// TLS verifiers of this module do.
pub fn peer_name(cert_der: &[u8]) -> Result<Name, PkiError> {
    peer_profile(cert_der).map_err(|_| PkiError::BadCertificate)
}

fn roots(ca_der: &[u8]) -> Result<Arc<rustls::RootCertStore>, PkiError> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der.to_vec()))?;
    Ok(Arc::new(roots))
}

/// The dialer's check of the member it dials: the chain to the cluster CA, the validity, server
/// authentication and the exact name (rustls' WebPKI verifier), then the peer profile and the
/// public key recorded for that node.
#[derive(Debug)]
struct PeerServerVerifier {
    inner: Arc<WebPkiServerVerifier>,
    name: ServerName<'static>,
    node: Name,
    spki_sha256: String,
}

impl ServerCertVerifier for PeerServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // Dialled under another name than the member this configuration is for: a mistake.
        if *server_name != self.name {
            return Err(CertificateError::NotValidForName.into());
        }
        let ok = self
            .inner
            .verify_server_cert(end_entity, intermediates, &self.name, ocsp, now)?;
        if peer_profile(end_entity)? != self.node {
            return Err(CertificateError::NotValidForName.into());
        }
        let spki = crate::spki_sha256(end_entity).map_err(|_| CertificateError::BadEncoding)?;
        if !digest_eq(&spki, &self.spki_sha256) {
            return Err(CertificateError::ApplicationVerificationFailure.into());
        }
        Ok(ok)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// The listener's check of a client: a certificate is required, its chain to the cluster CA, its
/// validity and client authentication (rustls' WebPKI verifier), then the peer profile. Which member
/// it is, and whether that member may call, is for the caller to decide from [`peer_name`].
#[derive(Debug)]
struct PeerClientVerifier {
    inner: Arc<dyn ClientCertVerifier>,
}

impl ClientCertVerifier for PeerClientVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let ok = self
            .inner
            .verify_client_cert(end_entity, intermediates, now)?;
        peer_profile(end_entity)?;
        Ok(ok)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// The peer certificate a member presents, as dialer and as listener, with its key. The key is any
/// rustls signing key: the node's TPM key (it signs in the TPM; the private key never leaves it),
/// or a file key. Renewal replaces the certificate for the same key.
pub struct PeerCert {
    current: RwLock<Arc<CertifiedKey>>,
}

impl std::fmt::Debug for PeerCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerCert").finish_non_exhaustive()
    }
}

/// A peer certificate chain (leaf first) with its key: the leaf must be a peer certificate and the
/// key must report its public key, which must be the leaf's.
fn peer_certified(
    chain: Vec<CertificateDer<'static>>,
    key: Arc<dyn SigningKey>,
) -> Result<Arc<CertifiedKey>, PkiError> {
    let leaf = chain.first().ok_or(PkiError::BadCertificate)?;
    peer_name(leaf)?;
    let certified = CertifiedKey::new(chain, key);
    certified.keys_match()?;
    Ok(Arc::new(certified))
}

impl PeerCert {
    /// `chain` (DER, leaf first) for `key`.
    pub fn new(
        chain: Vec<CertificateDer<'static>>,
        key: Arc<dyn SigningKey>,
    ) -> Result<Self, PkiError> {
        Ok(Self {
            current: RwLock::new(peer_certified(chain, key)?),
        })
    }

    /// Presents `chain` (a renewed certificate, for the same key and member) from the next
    /// handshake on; open connections keep theirs. Refused, keeping what it had, if it is not a
    /// peer certificate for that key and that member's name.
    pub fn replace(&self, chain: Vec<CertificateDer<'static>>) -> Result<(), PkiError> {
        let current = self.get();
        let new = peer_certified(chain, current.key.clone())?;
        if peer_name(new.end_entity_cert()?)? != peer_name(current.end_entity_cert()?)? {
            return Err(PkiError::BadCertificate);
        }
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = new;
        Ok(())
    }

    fn get(&self) -> Arc<CertifiedKey> {
        self.current
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl ResolvesServerCert for PeerCert {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.get())
    }
}

impl ResolvesClientCert for PeerCert {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(self.get())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// TLS for dialing the member `peer`, whose recorded public key has the SHA-256 `peer_spki_sha256`
/// (as in its identity record), presenting `cert`, trusting only the cluster CA `ca_der`. TLS 1.3
/// only, hybrid key exchange only. One configuration per member and recorded key: its sessions,
/// resumed without a new check, were verified for them; make a new one when the record changes.
pub fn peer_client_config(
    ca_der: &[u8],
    cert: Arc<PeerCert>,
    peer: &Name,
    peer_spki_sha256: &str,
) -> Result<rustls::ClientConfig, PkiError> {
    peer_client_config_at(
        ca_der,
        cert,
        peer,
        peer_spki_sha256,
        Arc::new(DefaultTimeProvider),
    )
}

fn peer_client_config_at(
    ca_der: &[u8],
    cert: Arc<PeerCert>,
    peer: &Name,
    peer_spki_sha256: &str,
    time: Arc<dyn TimeProvider>,
) -> Result<rustls::ClientConfig, PkiError> {
    let provider = member_provider();
    let inner = WebPkiServerVerifier::builder_with_provider(roots(ca_der)?, provider.clone())
        .build()
        .map_err(|e| PkiError::Tls(rustls::Error::General(e.to_string())))?;
    let name = ServerName::try_from(peer_dns_name(peer)).map_err(|_| PkiError::BadCertificate)?;
    let verifier = PeerServerVerifier {
        inner,
        name,
        node: peer.clone(),
        spki_sha256: peer_spki_sha256.to_owned(),
    };
    Ok(rustls::ClientConfig::builder_with_details(provider, time)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_cert_resolver(cert))
}

/// What a probe's handshake ([`peer_probe_config`]) saw of the server's certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeSeen {
    /// A peer certificate of the cluster CA, valid now, for `node`; `recorded` when that node is
    /// the member dialed and its key the one recorded for it. Its key is proven only if the
    /// handshake completed (its signature verified).
    Member { node: Name, recorded: bool },
    /// A peer certificate of the cluster CA for `node` that fails on time only: expired, not valid
    /// yet, or this node's clock is wrong.
    OutOfTime { node: Name },
    /// Another certificate the cluster CA signed, refused (another profile, a name or usage not
    /// the peer profile's).
    Cluster,
    /// A certificate the cluster CA did not sign: another CA's, or not a certificate.
    Stranger,
}

/// What [`peer_probe_config`]'s verifier saw of the server's certificate, if it got one.
pub type ProbeSeenCell = Arc<std::sync::Mutex<Option<ProbeSeen>>>;

/// TLS for probing the member `peer` (recorded key `peer_spki_sha256`) before a recovery of the
/// store (`torngatd recover-store`): as [`peer_client_config`], except that a server holding any
/// valid peer certificate of the cluster CA completes the handshake, and that the verifier writes
/// what it saw of the server's certificate ([`ProbeSeen`]) to the cell returned, also when it
/// refuses it (whether the cluster CA signed it, whatever its profile or time). Only for that
/// probe: it authenticates no member.
pub fn peer_probe_config(
    ca_der: &[u8],
    cert: Arc<PeerCert>,
    peer: &Name,
    peer_spki_sha256: &str,
) -> Result<(rustls::ClientConfig, ProbeSeenCell), PkiError> {
    let provider = member_provider();
    let inner = WebPkiServerVerifier::builder_with_provider(roots(ca_der)?, provider.clone())
        .build()
        .map_err(|e| PkiError::Tls(rustls::Error::General(e.to_string())))?;
    let seen = ProbeSeenCell::default();
    let verifier = ProbeServerVerifier {
        inner,
        ca_der: ca_der.to_vec(),
        node: peer.clone(),
        spki_sha256: peer_spki_sha256.to_owned(),
        seen: seen.clone(),
    };
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_cert_resolver(cert);
    Ok((config, seen))
}

/// The probe's check of a server: the peer profile, then the chain to the cluster CA, the
/// validity and server authentication for the name its own peer certificate names (rustls'
/// WebPKI verifier); it records which node and key that is. A certificate it refuses is recorded
/// by whether the cluster CA signed it ([`crate::issued_by`], whatever its profile or time). The
/// handshake signature is checked as always, so a completed handshake proves the key.
#[derive(Debug)]
struct ProbeServerVerifier {
    inner: Arc<WebPkiServerVerifier>,
    ca_der: Vec<u8>,
    node: Name,
    spki_sha256: String,
    seen: ProbeSeenCell,
}

impl ProbeServerVerifier {
    fn saw(&self, seen: ProbeSeen) {
        *self.seen.lock().unwrap_or_else(PoisonError::into_inner) = Some(seen);
    }

    /// Records a refused certificate, `cluster` (what it is if the cluster CA signed it) or a
    /// stranger, and returns `e`.
    fn refused(&self, cert: &[u8], cluster: ProbeSeen, e: rustls::Error) -> rustls::Error {
        self.saw(if crate::issued_by(cert, &self.ca_der) {
            cluster
        } else {
            ProbeSeen::Stranger
        });
        e
    }
}

/// Whether `e` refuses a certificate for its time only.
fn out_of_time(e: &rustls::Error) -> bool {
    matches!(
        e,
        rustls::Error::InvalidCertificate(
            CertificateError::Expired
                | CertificateError::ExpiredContext { .. }
                | CertificateError::NotValidYet
                | CertificateError::NotValidYetContext { .. }
        )
    )
}

impl ServerCertVerifier for ProbeServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let Ok(node) = peer_profile(end_entity) else {
            let e = CertificateError::InvalidPurpose.into();
            return Err(self.refused(end_entity, ProbeSeen::Cluster, e));
        };
        let Ok(name) = ServerName::try_from(peer_dns_name(&node)) else {
            let e = CertificateError::NotValidForName.into();
            return Err(self.refused(end_entity, ProbeSeen::Cluster, e));
        };
        let checked = self
            .inner
            .verify_server_cert(end_entity, intermediates, &name, ocsp, now);
        let ok = match checked {
            Ok(ok) => ok,
            Err(e) if out_of_time(&e) => {
                return Err(self.refused(end_entity, ProbeSeen::OutOfTime { node }, e));
            }
            Err(e) => return Err(self.refused(end_entity, ProbeSeen::Cluster, e)),
        };
        let spki = crate::spki_sha256(end_entity).map_err(|_| CertificateError::BadEncoding)?;
        let recorded = node == self.node && digest_eq(&spki, &self.spki_sha256);
        self.saw(ProbeSeen::Member { node, recorded });
        Ok(ok)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// TLS for a member's peer listener, presenting `cert`, requiring a client peer certificate of the
/// cluster CA `ca_der`. TLS 1.3 only, hybrid key exchange only.
pub fn peer_server_config(
    ca_der: &[u8],
    cert: Arc<PeerCert>,
) -> Result<rustls::ServerConfig, PkiError> {
    peer_server_config_at(ca_der, cert, Arc::new(DefaultTimeProvider))
}

fn peer_server_config_at(
    ca_der: &[u8],
    cert: Arc<PeerCert>,
    time: Arc<dyn TimeProvider>,
) -> Result<rustls::ServerConfig, PkiError> {
    let provider = member_provider();
    let inner = WebPkiClientVerifier::builder_with_provider(roots(ca_der)?, provider.clone())
        .build()
        .map_err(|e| PkiError::Tls(rustls::Error::General(e.to_string())))?;
    Ok(rustls::ServerConfig::builder_with_details(provider, time)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(PeerClientVerifier { inner }))
        .with_cert_resolver(cert))
}

#[cfg(test)]
mod tests;
