//! The cluster certificate authority.

use std::path::Path;

use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    NameConstraints, PKCS_ECDSA_P256_SHA256, PublicKeyData, SanType, SerialNumber,
};
use time::{Duration, OffsetDateTime};
use torngat_api::Name;

use crate::{
    API_NAME, CONTROLLER_NAME, CaHash, DNS_ROOT, KeyStorage, NODE_SAN_SUFFIX, NodeIdentity,
    PLATFORM_NAME, PkiError, random, sha256, spki_sha256,
};

/// Lifetime of the CA certificate.
pub const CA_LIFETIME: Duration = Duration::days(3650);
/// Lifetime of controller and node certificates. They are renewed with the same key once two
/// thirds of it have passed ([`renew_due`]).
pub const LEAF_LIFETIME: Duration = Duration::days(365);
/// Tolerated clock skew between nodes when a certificate starts being valid.
pub(crate) const BACKDATE: Duration = Duration::minutes(5);
/// Largest CSR accepted.
pub const MAX_CSR: usize = 4096;

/// The cluster CA: its certificate and signing key.
pub struct Ca {
    cert_pem: String,
    cert_der: Vec<u8>,
    key_pem: String,
    issuer: Issuer<'static, KeyPair>,
}

impl std::fmt::Debug for Ca {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ca")
            .field("hash", &self.hash())
            .finish_non_exhaustive()
    }
}

/// A freshly issued certificate.
#[derive(Clone)]
pub struct Issued {
    /// Leaf certificate followed by the CA certificate (PEM).
    pub chain_pem: String,
    /// The leaf alone (DER).
    pub cert_der: Vec<u8>,
    /// Private key (PEM), only when the CA generated it.
    pub key_pem: Option<String>,
    pub not_after: OffsetDateTime,
}

impl std::fmt::Debug for Issued {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Issued")
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

impl Issued {
    /// The identity record to store for a node holding this certificate, whose unique id is
    /// `node_uid` (#181: made once by whoever enrolls the node, and given to its node record too).
    pub fn identity(
        &self,
        key_storage: KeyStorage,
        node_uid: uuid::Uuid,
    ) -> Result<NodeIdentity, PkiError> {
        Ok(NodeIdentity {
            spki_sha256: spki_sha256(&self.cert_der)?,
            key_storage,
            issue_time: OffsetDateTime::now_utc(),
            not_after: self.not_after,
            ek_sha256: None,
            renewal_token: None,
            ak_sha256: None,
            node_uid: Some(node_uid),
        })
    }
}

/// The server certificates the CA issues. Each has one DNS name and server authentication only,
/// so that none is a node's (`<node>.node.torngat`, client authentication only) or another
/// server's: TLS refuses it for the wrong use by its extended key usage, and by its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerRole {
    /// The controller's control and join endpoints ([`CONTROLLER_NAME`]).
    Controller,
    /// The API ([`API_NAME`]).
    Api,
    /// The operators' side of the API ([`PLATFORM_NAME`], #571). No listener presents it yet.
    Platform,
}

impl ServerRole {
    /// The name the certificate is issued for, and that clients verify.
    pub const fn dns_name(self) -> &'static str {
        match self {
            Self::Controller => CONTROLLER_NAME,
            Self::Api => API_NAME,
            Self::Platform => PLATFORM_NAME,
        }
    }
}

fn serial() -> Result<SerialNumber, PkiError> {
    let mut b = random::<16>()?;
    b[0] &= 0x7f; // positive INTEGER
    b[0] |= 0x01; // and never shortened by a leading zero
    Ok(SerialNumber::from_slice(&b))
}

/// When a certificate is valid, both ends included (as in X.509).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Validity {
    pub not_before: OffsetDateTime,
    pub not_after: OffsetDateTime,
}

impl Validity {
    /// A certificate issued at `now` for `lifetime`, backdated by the tolerated clock skew. In
    /// whole seconds, as certificates hold them: exactly what the certificate will say.
    pub fn starting(now: OffsetDateTime, lifetime: Duration) -> Self {
        let now = now - Duration::nanoseconds(now.nanosecond().into());
        Self {
            not_before: now - BACKDATE,
            not_after: now + lifetime,
        }
    }

    /// The validity of a certificate (DER).
    pub fn of(cert_der: &[u8]) -> Result<Self, PkiError> {
        let (_, cert) =
            x509_parser::parse_x509_certificate(cert_der).map_err(|_| PkiError::BadCertificate)?;
        let v = cert.validity();
        Ok(Self {
            not_before: v.not_before.to_datetime(),
            not_after: v.not_after.to_datetime(),
        })
    }

    /// The validity of a certificate this CA issued for [`LEAF_LIFETIME`] that expires at
    /// `not_after` (as [`Validity::starting`] makes it): what a node's identity knows of it.
    pub fn issued_until(not_after: OffsetDateTime) -> Self {
        Self {
            not_before: not_after - LEAF_LIFETIME - BACKDATE,
            not_after,
        }
    }

    /// From when a certificate valid for this is renewed: two thirds of its lifetime.
    pub fn renew_time(&self) -> OffsetDateTime {
        self.not_before + (self.not_after - self.not_before) * 2 / 3
    }

    /// Whether `now` is within the validity.
    pub fn contains(&self, now: OffsetDateTime) -> bool {
        self.not_before <= now && now <= self.not_after
    }
}

/// Whether a certificate valid for `v` should be renewed at `now`: once two thirds of its
/// lifetime have passed (also once it has expired).
pub fn renew_due(v: &Validity, now: OffsetDateTime) -> bool {
    now >= v.renew_time()
}

pub(crate) fn validity(p: &mut CertificateParams, v: Validity) -> OffsetDateTime {
    p.not_before = v.not_before;
    p.not_after = v.not_after;
    p.not_after
}

fn now_for(lifetime: Duration) -> Validity {
    Validity::starting(OffsetDateTime::now_utc(), lifetime)
}

pub(crate) fn leaf_params(
    san: &str,
    ekus: &[ExtendedKeyUsagePurpose],
) -> Result<CertificateParams, PkiError> {
    let mut p = CertificateParams::new(Vec::<String>::new())?;
    p.subject_alt_names = vec![SanType::DnsName(san.try_into()?)];
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, san);
    p.distinguished_name = dn;
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = ekus.to_vec();
    p.use_authority_key_identifier_extension = true;
    p.serial_number = Some(serial()?);
    Ok(p)
}

fn write_private(path: &Path, data: &[u8]) -> Result<(), PkiError> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

impl Ca {
    /// Creates a new CA with a fresh P-256 key.
    pub fn generate() -> Result<Self, PkiError> {
        Self::generate_at(OffsetDateTime::now_utc())
    }

    /// [`Ca::generate`], valid from `now`: for tests of certificates older than a CA made now.
    pub(crate) fn generate_at(now: OffsetDateTime) -> Result<Self, PkiError> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let mut p = CertificateParams::new(Vec::<String>::new())?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "Torngat cluster CA");
        p.distinguished_name = dn;
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        p.name_constraints = Some(NameConstraints {
            permitted_subtrees: vec![GeneralSubtree::DnsName(DNS_ROOT.into())],
            excluded_subtrees: vec![],
        });
        p.serial_number = Some(serial()?);
        validity(&mut p, Validity::starting(now, CA_LIFETIME));
        let cert = p.self_signed(&key)?;
        let key_pem = key.serialize_pem();
        Ok(Self {
            cert_pem: cert.pem(),
            cert_der: cert.der().to_vec(),
            key_pem,
            issuer: Issuer::new(p, key),
        })
    }

    /// Loads a CA from its certificate and key (PEM).
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self, PkiError> {
        let key = KeyPair::from_pem(key_pem)?;
        let der = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes())
            .map_err(|_| PkiError::BadCertificate)?
            .1
            .contents;
        // The key must belong to the certificate.
        let (_, cert) =
            x509_parser::parse_x509_certificate(&der).map_err(|_| PkiError::BadCertificate)?;
        if cert.tbs_certificate.subject_pki.raw != key.subject_public_key_info().as_slice() {
            return Err(PkiError::BadCertificate);
        }
        let issuer = Issuer::from_ca_cert_der(&der.as_slice().into(), key)?;
        Ok(Self {
            cert_pem: cert_pem.to_owned(),
            cert_der: der,
            key_pem: key_pem.to_owned(),
            issuer,
        })
    }

    /// Loads `ca.pem` and `ca.key` from `dir`.
    pub fn load(dir: &Path) -> Result<Self, PkiError> {
        Self::from_pem(
            &std::fs::read_to_string(dir.join("ca.pem"))?,
            &std::fs::read_to_string(dir.join("ca.key"))?,
        )
    }

    /// Writes `ca.pem` and `ca.key` (both 0600) into `dir`, refusing to overwrite.
    pub fn save(&self, dir: &Path) -> Result<(), PkiError> {
        write_private(&dir.join("ca.pem"), self.cert_pem.as_bytes())?;
        write_private(&dir.join("ca.key"), self.key_pem.as_bytes())
    }

    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// The CA's signing key (PEM, as `ca.key` holds it), in memory that is zeroed when dropped:
    /// only to give it to a controller member over its authenticated peer connection
    /// (`Cluster.TakeControllerKeys`), never to log or to write anywhere but a key file.
    pub fn key_pem(&self) -> zeroize::Zeroizing<String> {
        zeroize::Zeroizing::new(self.key_pem.clone())
    }

    /// The pin a joining node checks the CA against.
    pub fn hash(&self) -> CaHash {
        CaHash(sha256(&self.cert_der))
    }

    pub(crate) fn sign(
        &self,
        p: &CertificateParams,
        public: &impl PublicKeyData,
        key_pem: Option<String>,
        not_after: OffsetDateTime,
    ) -> Result<Issued, PkiError> {
        let cert = p.signed_by(public, &self.issuer)?;
        Ok(Issued {
            chain_pem: format!("{}{}", cert.pem(), self.cert_pem),
            cert_der: cert.der().to_vec(),
            key_pem,
            not_after,
        })
    }

    /// Issues the controller's server certificate with a new key.
    pub fn issue_controller(&self) -> Result<Issued, PkiError> {
        self.issue_server(ServerRole::Controller)
    }

    /// Issues a server certificate for `role` with a new key.
    pub fn issue_server(&self, role: ServerRole) -> Result<Issued, PkiError> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let mut p = leaf_params(role.dns_name(), &[ExtendedKeyUsagePurpose::ServerAuth])?;
        let na = validity(&mut p, now_for(LEAF_LIFETIME));
        self.sign(&p, &key, Some(key.serialize_pem()), na)
    }

    /// Issues a server certificate for `role` again for its existing key (PEM, P-256). The key is
    /// not returned. No production caller since #144 Q364 c (the controller's own certificates
    /// are signed from a CSR, [`Ca::sign_server_csr`]): kept as the reference the CSR path is
    /// compared with, byte for byte (`a_server_certificate_from_a_csr_is_the_one_from_the_key`).
    pub fn reissue_server(
        &self,
        role: ServerRole,
        key_pem: &str,
        v: Validity,
    ) -> Result<Issued, PkiError> {
        let key = parse_node_key(key_pem)?;
        let mut p = leaf_params(role.dns_name(), &[ExtendedKeyUsagePurpose::ServerAuth])?;
        let na = validity(&mut p, v);
        self.sign(&p, &key, None, na)
    }

    /// Signs a server certificate for `role`, valid for `v`, from a CSR (DER) of its key: the
    /// certificate [`Ca::reissue_server`] signs for that key. Only the CSR's public key is used
    /// (its names, subject and extensions are ignored); its signature (proof of key possession)
    /// is checked. The key is not returned: the CA never had it (`Server.Certificate`, #144
    /// Q364 c).
    pub fn sign_server_csr(
        &self,
        role: ServerRole,
        csr_der: &[u8],
        v: Validity,
    ) -> Result<Issued, PkiError> {
        let csr = parse_csr(csr_der)?;
        let mut p = leaf_params(role.dns_name(), &[ExtendedKeyUsagePurpose::ServerAuth])?;
        let na = validity(&mut p, v);
        self.sign(&p, &csr.public_key, None, na)
    }

    /// Issues a node client certificate with a new key (for the node running `init`).
    pub fn issue_node(&self, node: &Name) -> Result<Issued, PkiError> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let mut p = node_params(node)?;
        let na = validity(&mut p, now_for(LEAF_LIFETIME));
        self.sign(&p, &key, Some(key.serialize_pem()), na)
    }

    /// Signs a node's CSR (DER). Only the CSR's public key is used: names, subject and
    /// extensions all come from here. The CSR's signature (proof of key possession) is checked.
    pub fn sign_node_csr(&self, csr_der: &[u8], node: &Name) -> Result<Issued, PkiError> {
        self.sign_node_csr_with(csr_der, node, now_for(LEAF_LIFETIME))
    }

    /// [`Ca::sign_node_csr`], valid for `v`.
    pub fn sign_node_csr_with(
        &self,
        csr_der: &[u8],
        node: &Name,
        v: Validity,
    ) -> Result<Issued, PkiError> {
        let csr = parse_csr(csr_der)?;
        let mut p = node_params(node)?;
        let na = validity(&mut p, v);
        self.sign(&p, &csr.public_key, None, na)
    }
}

/// Parses and checks a node CSR: size, signature (proof of key possession), P-256 key encoded
/// canonically.
pub(crate) fn parse_csr(csr_der: &[u8]) -> Result<CertificateSigningRequestParams, PkiError> {
    if csr_der.len() > MAX_CSR {
        return Err(PkiError::BadCsr);
    }
    let csr =
        CertificateSigningRequestParams::from_der(&csr_der.into()).map_err(|_| PkiError::BadCsr)?;
    if csr.public_key.algorithm() != &PKCS_ECDSA_P256_SHA256 {
        return Err(PkiError::UnsupportedKey);
    }
    // The algorithm above is derived from the *signature* algorithm. Make sure the key itself
    // is a P-256 key encoded exactly as we would encode it, so the certificate is coherent.
    let (_, parsed) =
        x509_parser::certification_request::X509CertificationRequest::from_der(csr_der)
            .map_err(|_| PkiError::BadCsr)?;
    if parsed.certification_request_info.subject_pki.raw
        != csr.public_key.subject_public_key_info().as_slice()
    {
        return Err(PkiError::UnsupportedKey);
    }
    Ok(csr)
}

/// Checks a node CSR without signing anything; returns the SHA-256 (hex) of its public key, as
/// recorded in [`NodeIdentity::spki_sha256`] for a certificate issued from it.
pub fn csr_spki_sha256(csr_der: &[u8]) -> Result<String, PkiError> {
    Ok(crate::hex_sha256(&csr_spki_der(csr_der)?))
}

/// Checks a node CSR as [`csr_spki_sha256`] does; returns its public key (DER
/// SubjectPublicKeyInfo, P-256, encoded canonically), whose possession its signature proved: what
/// [`Ca::sign_peer`] takes for a member's own peer key.
pub fn csr_spki_der(csr_der: &[u8]) -> Result<Vec<u8>, PkiError> {
    Ok(parse_csr(csr_der)?.public_key.subject_public_key_info())
}

use x509_parser::prelude::FromDer;

fn node_params(node: &Name) -> Result<CertificateParams, PkiError> {
    leaf_params(
        &format!("{node}{NODE_SAN_SUFFIX}"),
        &[ExtendedKeyUsagePurpose::ClientAuth],
    )
}

/// Builds a CSR (DER) for a node key. The CA ignores everything in it but the public key.
pub fn node_csr(key: &KeyPair) -> Result<Vec<u8>, PkiError> {
    let p = CertificateParams::new(Vec::<String>::new())?;
    Ok(p.serialize_request(key)?.der().to_vec())
}

/// Parses a node key (PEM), requiring P-256.
pub fn parse_node_key(pem: &str) -> Result<KeyPair, PkiError> {
    let k = KeyPair::from_pem(pem)?;
    if k.algorithm() != &PKCS_ECDSA_P256_SHA256 {
        return Err(PkiError::UnsupportedKey);
    }
    Ok(k)
}

/// The public key (DER SubjectPublicKeyInfo) of a node key in PEM ([`parse_node_key`]).
pub fn node_key_spki(pem: &str) -> Result<Vec<u8>, PkiError> {
    use rcgen::PublicKeyData;
    Ok(parse_node_key(pem)?.subject_public_key_info())
}

/// Generates a node key (P-256).
pub fn node_key() -> Result<KeyPair, PkiError> {
    Ok(KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use rcgen::BasicConstraints;
    use x509_parser::prelude::{GeneralName, X509Certificate};

    fn parse(der: &[u8]) -> X509Certificate<'_> {
        x509_parser::parse_x509_certificate(der).unwrap().1
    }

    fn dns_sans(c: &X509Certificate<'_>) -> Vec<String> {
        c.subject_alternative_name()
            .unwrap()
            .unwrap()
            .value
            .general_names
            .iter()
            .filter_map(|g| match g {
                GeneralName::DNSName(d) => Some(d.to_string()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn csr_names_are_ignored_and_key_is_kept() {
        let ca = Ca::generate().unwrap();
        let key = node_key().unwrap();
        // A CSR asking for the controller name and CA powers.
        let mut p = CertificateParams::new(vec![CONTROLLER_NAME.to_owned()]).unwrap();
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let csr = p.serialize_request(&key).unwrap();
        let issued = ca
            .sign_node_csr(csr.der(), &Name::new("n1").unwrap())
            .unwrap();
        let c = parse(&issued.cert_der);
        assert_eq!(dns_sans(&c), vec!["n1.node.torngat".to_owned()]);
        assert!(!c.is_ca());
        let eku = c.extended_key_usage().unwrap().unwrap().value;
        assert!(eku.client_auth && !eku.server_auth);
        assert_eq!(
            c.tbs_certificate.subject_pki.raw,
            key.subject_public_key_info().as_slice()
        );
        assert!(issued.key_pem.is_none());
        // Chain: leaf then CA.
        assert!(issued.chain_pem.ends_with(ca.cert_pem()));
    }

    #[test]
    fn csr_signature_and_key_type_are_checked() {
        let ca = Ca::generate().unwrap();
        let n = Name::new("n1").unwrap();
        let key = node_key().unwrap();
        let mut der = node_csr(&key).unwrap();
        let last = der.len() - 1;
        der[last] ^= 1; // break the signature
        assert!(matches!(ca.sign_node_csr(&der, &n), Err(PkiError::BadCsr)));
        assert!(matches!(
            ca.sign_node_csr(b"junk", &n),
            Err(PkiError::BadCsr)
        ));
        let ed = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let csr = CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .serialize_request(&ed)
            .unwrap();
        assert!(matches!(
            ca.sign_node_csr(csr.der(), &n),
            Err(PkiError::UnsupportedKey)
        ));
        let p384 = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let csr = CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .serialize_request(&p384)
            .unwrap();
        assert!(matches!(
            ca.sign_node_csr(csr.der(), &n),
            Err(PkiError::UnsupportedKey)
        ));
        assert!(matches!(
            ca.sign_node_csr(&vec![0u8; MAX_CSR + 1], &n),
            Err(PkiError::BadCsr)
        ));
    }

    #[test]
    fn ca_is_constrained_and_roundtrips() {
        let ca = Ca::generate().unwrap();
        let c = parse(ca.cert_der());
        let bc = c.basic_constraints().unwrap().unwrap().value;
        assert!(bc.ca && bc.path_len_constraint == Some(0));
        assert!(c.name_constraints().unwrap().is_some());

        let dir = tempfile::tempdir().unwrap();
        ca.save(dir.path()).unwrap();
        assert!(ca.save(dir.path()).is_err(), "must not overwrite");
        let loaded = Ca::load(dir.path()).unwrap();
        assert_eq!(loaded.hash(), ca.hash());
        // A loaded CA issues certificates that chain to the same root.
        let issued = loaded.issue_controller().unwrap();
        let leaf = parse(&issued.cert_der);
        assert_eq!(leaf.issuer(), c.subject());
        assert!(
            leaf.verify_signature(Some(c.public_key())).is_ok(),
            "leaf not signed by CA"
        );
        // A key that does not match the certificate is refused.
        let other = Ca::generate().unwrap();
        assert!(Ca::from_pem(ca.cert_pem(), &other.key_pem).is_err());
    }

    #[test]
    fn csr_spki_matches_the_issued_certificate() {
        let ca = Ca::generate().unwrap();
        let key = node_key().unwrap();
        let csr = node_csr(&key).unwrap();
        let issued = ca.sign_node_csr(&csr, &Name::new("n1").unwrap()).unwrap();
        assert_eq!(
            csr_spki_sha256(&csr).unwrap(),
            spki_sha256(&issued.cert_der).unwrap()
        );
        assert!(csr_spki_sha256(b"junk").is_err());
        // The key as a member's peer certificate takes it (#144, S1-3): the one the CSR proves.
        let spki = csr_spki_der(&csr).unwrap();
        let peer = ca
            .sign_peer(&Name::new("n1").unwrap(), &spki, OffsetDateTime::now_utc())
            .unwrap();
        assert_eq!(
            spki_sha256(&peer.cert_der).unwrap(),
            csr_spki_sha256(&csr).unwrap()
        );
        assert!(csr_spki_der(b"junk").is_err());
    }

    fn at(unix: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(unix).unwrap()
    }

    #[test]
    fn renewal_is_due_at_two_thirds_of_the_lifetime() {
        let v = Validity {
            not_before: at(0),
            not_after: at(300),
        };
        assert!(!renew_due(&v, at(0)));
        assert!(!renew_due(&v, at(199)));
        assert!(renew_due(&v, at(200)));
        assert!(renew_due(&v, at(301)), "an expired certificate is due too");
        // As issued: backdated by 5 minutes, so due 100 s before two thirds after issue.
        let now = at(1_000_000_000);
        let v = Validity::starting(now, LEAF_LIFETIME);
        let two_thirds = now + LEAF_LIFETIME * 2 / 3;
        assert!(!renew_due(&v, two_thirds - Duration::seconds(101)));
        assert!(renew_due(&v, two_thirds - Duration::seconds(100)));
        assert!(v.contains(now) && v.contains(v.not_after) && v.contains(v.not_before));
        assert!(!v.contains(v.not_after + Duration::seconds(1)));
        assert!(!v.contains(v.not_before - Duration::seconds(1)));
    }

    #[test]
    fn node_certificate_with_a_given_validity_keeps_key_and_name() {
        let ca = Ca::generate().unwrap();
        let key = node_key().unwrap();
        let csr = node_csr(&key).unwrap();
        let n = Name::new("n1").unwrap();
        let v = Validity::starting(at(1_700_000_000), Duration::days(3));
        let issued = ca.sign_node_csr_with(&csr, &n, v).unwrap();
        assert_eq!(Validity::of(&issued.cert_der).unwrap(), v);
        assert_eq!(issued.not_after, v.not_after);
        let c = parse(&issued.cert_der);
        assert_eq!(dns_sans(&c), vec!["n1.node.torngat".to_owned()]);
        assert_eq!(
            c.tbs_certificate.subject_pki.raw,
            key.subject_public_key_info().as_slice()
        );
        // A time with a fraction of a second: the validity is what the certificate says.
        let v = Validity::starting(
            at(1_700_000_000) + Duration::milliseconds(750),
            LEAF_LIFETIME,
        );
        let issued = ca.sign_node_csr_with(&csr, &n, v).unwrap();
        assert_eq!(Validity::of(&issued.cert_der).unwrap(), v);
        assert_eq!(issued.not_after, v.not_after);
        // What the default lifetime gives.
        let fresh = ca.sign_node_csr(&csr, &n).unwrap();
        let fv = Validity::of(&fresh.cert_der).unwrap();
        assert_eq!(fv.not_after - fv.not_before, LEAF_LIFETIME + BACKDATE);
        assert!(Validity::of(b"junk").is_err());
    }

    #[test]
    fn controller_certificate_is_reissued_for_the_same_key() {
        let ca = Ca::generate().unwrap();
        let first = ca.issue_controller().unwrap();
        let key_pem = first.key_pem.clone().unwrap();
        let v = Validity::starting(at(1_700_000_000), LEAF_LIFETIME);
        let again = ca
            .reissue_server(ServerRole::Controller, &key_pem, v)
            .unwrap();
        assert!(again.key_pem.is_none(), "the key is not handed out again");
        assert_eq!(
            spki_sha256(&again.cert_der).unwrap(),
            spki_sha256(&first.cert_der).unwrap()
        );
        assert_eq!(Validity::of(&again.cert_der).unwrap(), v);
        let c = parse(&again.cert_der);
        assert_eq!(dns_sans(&c), vec![CONTROLLER_NAME.to_owned()]);
        let eku = c.extended_key_usage().unwrap().unwrap().value;
        assert!(eku.server_auth && !eku.client_auth);
        assert!(
            c.verify_signature(Some(parse(ca.cert_der()).public_key()))
                .is_ok()
        );
        assert!(again.chain_pem.ends_with(ca.cert_pem()));
        assert_ne!(
            parse(&first.cert_der).tbs_certificate.serial,
            c.tbs_certificate.serial
        );
        // Only P-256 keys.
        let ed = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        assert!(
            ca.reissue_server(ServerRole::Controller, &ed.serialize_pem(), v)
                .is_err()
        );
        assert!(
            ca.reissue_server(ServerRole::Controller, "junk", v)
                .is_err()
        );
    }

    #[test]
    fn the_api_certificate_is_a_server_certificate_apart_from_nodes_and_the_controller() {
        let ca = Ca::generate().unwrap();
        let api = ca.issue_server(ServerRole::Api).unwrap();
        let key_pem = api.key_pem.clone().unwrap();
        let v = Validity::starting(at(1_700_000_000), LEAF_LIFETIME);
        let again = ca.reissue_server(ServerRole::Api, &key_pem, v).unwrap();
        assert!(again.key_pem.is_none(), "the key is not handed out again");
        assert_eq!(
            spki_sha256(&again.cert_der).unwrap(),
            spki_sha256(&api.cert_der).unwrap(),
            "renewed for the same key"
        );
        for der in [&api.cert_der, &again.cert_der] {
            let c = parse(der);
            // One name, which no node's name and not the controller's is.
            assert_eq!(dns_sans(&c), vec![API_NAME.to_owned()]);
            assert!(!API_NAME.ends_with(NODE_SAN_SUFFIX) && API_NAME != CONTROLLER_NAME);
            // Server authentication only: never a client (node) certificate.
            let eku = c.extended_key_usage().unwrap().unwrap().value;
            assert!(eku.server_auth && !eku.client_auth && !eku.any);
            assert!(!c.is_ca());
            assert!(crate::issued_by(der, ca.cert_der()));
        }
        // A node certificate is for client authentication only, under its own name.
        let node = ca.issue_node(&Name::new("api").unwrap()).unwrap();
        let c = parse(&node.cert_der);
        assert_eq!(dns_sans(&c), vec!["api.node.torngat".to_owned()]);
        let eku = c.extended_key_usage().unwrap().unwrap().value;
        assert!(eku.client_auth && !eku.server_auth);
    }

    /// The key identifier rcgen writes for a public key (DER SubjectPublicKeyInfo): the first 20
    /// bytes of its SHA-256.
    fn key_id(spki: &[u8]) -> String {
        crate::hex(&sha256(spki)[..20])
    }

    /// The profile of a server certificate as literal values that can be compared: version,
    /// signature algorithms, serial's length, issuer and subject (raw), DNS names, lifetime, the
    /// public key's algorithm and curve, and each extension in order (its OID, whether it is
    /// critical, and its value in hex), but for the values that depend on a key, which are
    /// checked against the keys instead: the authority key identifier must be the CA's key's,
    /// the subject key identifier the certificate's own key's.
    fn profile(der: &[u8], ca: &Ca) -> Vec<String> {
        // The authority key identifier: SEQUENCE { [0] keyIdentifier (20 bytes) }.
        const AKI: &str = "301680";
        let c = parse(der);
        let tbs = &c.tbs_certificate;
        let ca_key = key_id(parse(ca.cert_der()).tbs_certificate.subject_pki.raw);
        let own_key = key_id(tbs.subject_pki.raw);
        let serial = tbs.raw_serial();
        let v = Validity::of(der).unwrap();
        let curve = c
            .public_key()
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.as_oid().ok())
            .map(|o| o.to_id_string())
            .unwrap_or_default();
        let mut out = vec![
            format!("version {}", c.version().0),
            format!(
                "signature {}",
                c.signature_algorithm.algorithm.to_id_string()
            ),
            format!("tbs signature {}", tbs.signature.algorithm.to_id_string()),
            format!(
                "serial {} bytes, first {}",
                serial.len(),
                if serial[0] & 0x80 == 0 && serial[0] != 0 {
                    "positive, not zero"
                } else {
                    "other"
                }
            ),
            format!("issuer {}", crate::hex(tbs.issuer.as_raw())),
            format!("subject {}", crate::hex(tbs.subject.as_raw())),
            format!("dns {}", dns_sans(&c).join(",")),
            format!(
                "lifetime {} s",
                (v.not_after - v.not_before).whole_seconds()
            ),
            format!(
                "key {} {curve}",
                c.public_key().algorithm.algorithm.to_id_string()
            ),
        ];
        for e in c.extensions() {
            let value = crate::hex(e.value);
            let value = match e.oid.to_id_string().as_str() {
                "2.5.29.35" if value == format!("{AKI}14{ca_key}") => "the CA's key".to_owned(),
                "2.5.29.14" if value == format!("0414{own_key}") => "its own key".to_owned(),
                _ => value,
            };
            out.push(format!(
                "extension {} critical {} {value}",
                e.oid.to_id_string(),
                e.critical
            ));
        }
        out
    }

    const ROLES: [ServerRole; 3] = [
        ServerRole::Controller,
        ServerRole::Api,
        ServerRole::Platform,
    ];

    /// The profile of the controller's server certificate (`controller.torngat`), taken from the
    /// old path (`Ca::issue_server`, `Ca::reissue_server`) on the base of #144's
    /// `Server.Certificate` (`913c9f4d`). Never edited.
    const CONTROLLER_PROFILE: &[&str] = &[
        "version 2",
        "signature 1.2.840.10045.4.3.2",
        "tbs signature 1.2.840.10045.4.3.2",
        "serial 16 bytes, first positive, not zero",
        "issuer 301d311b301906035504030c12546f726e67617420636c7573746572204341",
        "subject 301d311b301906035504030c12636f6e74726f6c6c65722e746f726e676174",
        "dns controller.torngat",
        "lifetime 31536300 s",
        "key 1.2.840.10045.2.1 1.2.840.10045.3.1.7",
        "extension 2.5.29.35 critical false the CA's key",
        "extension 2.5.29.17 critical false 30148212636f6e74726f6c6c65722e746f726e676174",
        "extension 2.5.29.15 critical true 03020780",
        "extension 2.5.29.37 critical false 300a06082b06010505070301",
        "extension 2.5.29.14 critical false its own key",
        "extension 2.5.29.19 critical true 3000",
    ];

    /// The profile of the API's server certificate (`api.torngat`), taken as
    /// [`CONTROLLER_PROFILE`]. Never edited.
    const API_PROFILE: &[&str] = &[
        "version 2",
        "signature 1.2.840.10045.4.3.2",
        "tbs signature 1.2.840.10045.4.3.2",
        "serial 16 bytes, first positive, not zero",
        "issuer 301d311b301906035504030c12546f726e67617420636c7573746572204341",
        "subject 30163114301206035504030c0b6170692e746f726e676174",
        "dns api.torngat",
        "lifetime 31536300 s",
        "key 1.2.840.10045.2.1 1.2.840.10045.3.1.7",
        "extension 2.5.29.35 critical false the CA's key",
        "extension 2.5.29.17 critical false 300d820b6170692e746f726e676174",
        "extension 2.5.29.15 critical true 03020780",
        "extension 2.5.29.37 critical false 300a06082b06010505070301",
        "extension 2.5.29.14 critical false its own key",
        "extension 2.5.29.19 critical true 3000",
    ];

    /// The profile of the operators' API's server certificate (`platform.torngat`, #571):
    /// [`API_PROFILE`] but for the name, in the subject and in the extension.
    fn platform_profile() -> Vec<&'static str> {
        let mut profile = API_PROFILE.to_vec();
        profile[5] = "subject 301b3119301706035504030c10706c6174666f726d2e746f726e676174";
        profile[6] = "dns platform.torngat";
        profile[10] = "extension 2.5.29.17 critical false 30128210706c6174666f726d2e746f726e676174";
        profile
    }

    /// #144 Q364 c: the profile of the server certificates is written down, and each path
    /// that makes one meets it: the CA making the key (`init`, a restore), a renewal for a key
    /// given as PEM (the old path), and a CSR of the key (`Server.Certificate`).
    #[test]
    fn the_server_certificate_profile_known_answer() {
        let ca = Ca::generate().unwrap();
        let v = Validity::starting(at(1_700_000_000), LEAF_LIFETIME);
        for (role, expected) in [
            (ServerRole::Controller, CONTROLLER_PROFILE),
            (ServerRole::Api, API_PROFILE),
            (ServerRole::Platform, &platform_profile()),
        ] {
            let made = ca.issue_server(role).unwrap();
            let key_pem = made.key_pem.clone().unwrap();
            let again = ca.reissue_server(role, &key_pem, v).unwrap();
            let csr = node_csr(&parse_node_key(&key_pem).unwrap()).unwrap();
            let from_csr = ca.sign_server_csr(role, &csr, v).unwrap();
            for (what, issued) in [
                ("issue_server", &made),
                ("reissue_server", &again),
                ("sign_server_csr", &from_csr),
            ] {
                assert_eq!(profile(&issued.cert_der, &ca), expected, "{role:?} {what}");
            }
        }
    }

    /// A certificate's to-be-signed part (DER) with its serial's bytes blanked, and the serial.
    fn tbs_without_serial(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let c = parse(der);
        let serial = c.tbs_certificate.raw_serial().to_vec();
        let mut tbs = c.tbs_certificate.as_ref().to_vec();
        assert_eq!(serial.len(), 16);
        let at = tbs.windows(16).position(|w| w == serial).unwrap();
        tbs[at..at + 16].fill(0);
        (tbs, serial)
    }

    /// #144 Q364 c: a server certificate signed from a CSR of a key is, but for its serial, the
    /// one signed from the key itself, byte for byte: every field of today's, also those no test
    /// lists.
    #[test]
    fn a_server_certificate_from_a_csr_is_the_one_from_the_key() {
        let ca = Ca::generate().unwrap();
        let ca_cert = parse(ca.cert_der());
        let key = node_key().unwrap();
        let key_pem = key.serialize_pem();
        let v = Validity::starting(at(1_700_000_000), LEAF_LIFETIME);
        for role in ROLES {
            let old = ca.reissue_server(role, &key_pem, v).unwrap();
            let new = ca
                .sign_server_csr(role, &node_csr(&key).unwrap(), v)
                .unwrap();
            let (old_tbs, old_serial) = tbs_without_serial(&old.cert_der);
            let (new_tbs, new_serial) = tbs_without_serial(&new.cert_der);
            assert_eq!(new_tbs, old_tbs, "{role:?}");
            assert_ne!(new_serial, old_serial, "{role:?}");
            for issued in [&old, &new] {
                assert!(
                    parse(&issued.cert_der)
                        .verify_signature(Some(ca_cert.public_key()))
                        .is_ok()
                );
                assert!(issued.chain_pem.ends_with(ca.cert_pem()));
                assert!(issued.key_pem.is_none());
                assert_eq!(issued.not_after, v.not_after);
            }
        }
    }

    /// #144 Q364 c: of a CSR, only its key is used: a request for other names, for a CA and for
    /// client authentication gives the role's one name, server authentication only, not a CA. A
    /// CSR whose signature does not hold, of another key type, too long, or junk is refused.
    #[test]
    fn a_server_csr_gives_only_its_key() {
        let ca = Ca::generate().unwrap();
        let v = Validity::starting(at(1_700_000_000), LEAF_LIFETIME);
        let key = node_key().unwrap();
        let mut p =
            CertificateParams::new(vec!["other.torngat".to_owned(), CONTROLLER_NAME.to_owned()])
                .unwrap();
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let csr = p.serialize_request(&key).unwrap();
        for role in ROLES {
            let issued = ca.sign_server_csr(role, csr.der(), v).unwrap();
            let c = parse(&issued.cert_der);
            assert_eq!(dns_sans(&c), vec![role.dns_name().to_owned()]);
            assert!(!c.is_ca());
            let eku = c.extended_key_usage().unwrap().unwrap().value;
            assert!(eku.server_auth && !eku.client_auth && !eku.any);
            assert_eq!(
                c.tbs_certificate.subject_pki.raw,
                key.subject_public_key_info().as_slice()
            );
            assert_eq!(Validity::of(&issued.cert_der).unwrap(), v);
            assert!(issued.key_pem.is_none());
        }
        let role = ServerRole::Api;
        let mut broken = node_csr(&key).unwrap();
        let last = broken.len() - 1;
        broken[last] ^= 1;
        assert!(matches!(
            ca.sign_server_csr(role, &broken, v),
            Err(PkiError::BadCsr)
        ));
        assert!(matches!(
            ca.sign_server_csr(role, b"junk", v),
            Err(PkiError::BadCsr)
        ));
        assert!(matches!(
            ca.sign_server_csr(role, &vec![0u8; MAX_CSR + 1], v),
            Err(PkiError::BadCsr)
        ));
        for alg in [&rcgen::PKCS_ED25519, &rcgen::PKCS_ECDSA_P384_SHA384] {
            let other = KeyPair::generate_for(alg).unwrap();
            let csr = CertificateParams::new(Vec::<String>::new())
                .unwrap()
                .serialize_request(&other)
                .unwrap();
            assert!(matches!(
                ca.sign_server_csr(role, csr.der(), v),
                Err(PkiError::UnsupportedKey)
            ));
        }
    }

    #[test]
    fn identity_pins_the_public_key() {
        let ca = Ca::generate().unwrap();
        let n = Name::new("n1").unwrap();
        let a = ca.issue_node(&n).unwrap();
        let b = ca.issue_node(&n).unwrap();
        let uid = uuid::Uuid::now_v7();
        let ia = a.identity(KeyStorage::File, uid).unwrap();
        assert_eq!(ia.spki_sha256, spki_sha256(&a.cert_der).unwrap());
        assert_ne!(ia.spki_sha256, spki_sha256(&b.cert_der).unwrap());
        // #181: the identity the CA builds always carries the node's id it was given.
        assert_eq!(ia.node_uid, Some(uid));
    }
}
