//! The administrator's key: an ECDSA P-256 key made on the administrator's own machine
//! ([`new_admin_key`]), presented as a self-signed client certificate in the TLS handshake with the
//! API, and known to the cluster only by the SHA-256 of its public key ([`AdminFingerprint`]).
//!
//! The API's listeners ask for a client certificate and do not require one ([`AdminVerifier`]).
//! The handshake takes any single certificate with a P-256 key and has rustls check, with the
//! signature algorithms of [`crate::tls::provider`], that the client signed the handshake with that
//! key (its CertificateVerify): no issuer, name or date is checked, and nothing is trusted because
//! the handshake passed. What makes a caller the administrator is that the fingerprint of the key
//! it proved is one the cluster keeps; the API checks it on every request.

use std::sync::Arc;

use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair,
    PKCS_ECDSA_P256_SHA256, PublicKeyData,
};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName as TlsDn, SignatureScheme,
};
use zeroize::Zeroizing;

use crate::{PkiError, hex, sha256, unhex};

/// How a fingerprint is written: `torngatk1-sha256:<64 lowercase hex>`.
pub const FINGERPRINT_PREFIX: &str = "torngatk1-sha256:";

/// The SHA-256 of an administrator key's public key (its DER SubjectPublicKeyInfo, as the
/// certificate encodes it). Public: it is not a secret, and a certificate made again for the same
/// key (other dates, another name) has the same one.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AdminFingerprint(pub [u8; 32]);

impl AdminFingerprint {
    /// The fingerprint of a certificate's key, which must be ECDSA P-256.
    pub fn of_cert(cert_der: &[u8]) -> Result<Self, PkiError> {
        let spki = crate::spki_der(cert_der)?;
        p256_spki(&spki)?;
        Ok(Self(sha256(&spki)))
    }

    /// From its written form, `torngatk1-sha256:<64 lowercase hex>`; anything else is refused.
    pub fn parse(s: &str) -> Result<Self, String> {
        s.strip_prefix(FINGERPRINT_PREFIX)
            .and_then(unhex::<32>)
            .map(Self)
            .ok_or_else(|| {
                format!("not a key fingerprint: expected {FINGERPRINT_PREFIX}<64 lowercase hex>")
            })
    }

    /// The 64 lowercase hex digits alone, as the store keeps them.
    pub fn hex(&self) -> String {
        hex(&self.0)
    }
}

impl std::fmt::Display for AdminFingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{FINGERPRINT_PREFIX}{}", self.hex())
    }
}

impl std::fmt::Debug for AdminFingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AdminFingerprint({self})")
    }
}

impl std::str::FromStr for AdminFingerprint {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        Self::parse(s)
    }
}

/// Refuses a public key that is not ECDSA P-256, encoded as rcgen encodes one (as for a node's CSR).
fn p256_spki(spki: &[u8]) -> Result<(), PkiError> {
    let key = rcgen::SubjectPublicKeyInfo::from_der(spki).map_err(|_| PkiError::UnsupportedKey)?;
    if key.algorithm() != &PKCS_ECDSA_P256_SHA256 || key.subject_public_key_info() != spki {
        return Err(PkiError::UnsupportedKey);
    }
    Ok(())
}

/// A new administrator key and its self-signed certificate, both PEM in one text (the certificate
/// first), and the key's fingerprint. `label` is the certificate's common name, for the
/// administrator's own use: the cluster reads nothing in the certificate but its public key.
pub fn new_admin_key(label: &str) -> Result<(Zeroizing<String>, AdminFingerprint), PkiError> {
    let key = Zeroizing::new(KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?);
    let mut p = CertificateParams::new(Vec::<String>::new())?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, label);
    p.distinguished_name = dn;
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cert = p.self_signed(&*key)?;
    let fingerprint = AdminFingerprint::of_cert(cert.der())?;
    let key_pem = Zeroizing::new(key.serialize_pem());
    let mut text = Zeroizing::new(String::with_capacity(cert.pem().len() + key_pem.len()));
    text.push_str(&cert.pem());
    text.push_str(&key_pem);
    Ok((text, fingerprint))
}

/// The API's TLS server configuration, as the controller serves it (and the tests, from the same
/// function): `cert` presented, HTTP/1.1, a client certificate asked for and not required, one
/// given checked by [`AdminVerifier`], the protocol versions rustls deems safe and no early data
/// (TLS 1.3 0-RTT data can be replayed: a request is only taken once the handshake is done).
pub fn api_server_config(
    cert: Arc<dyn rustls::server::ResolvesServerCert>,
) -> Result<rustls::ServerConfig, rustls::Error> {
    let mut config = rustls::ServerConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(AdminVerifier::new())
        .with_cert_resolver(cert);
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.max_early_data_size = 0;
    Ok(config)
}

/// The API listeners' client verifier: a client certificate is asked for, not required; one that
/// is given must be alone (no chain) and hold a P-256 key, and the client must prove that key in
/// the handshake, which rustls checks with [`crate::tls::provider`]'s algorithms. Nothing else is
/// checked: see the module's documentation.
#[derive(Debug)]
pub struct AdminVerifier {
    provider: Arc<CryptoProvider>,
}

impl AdminVerifier {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            provider: crate::tls::provider(),
        })
    }
}

impl ClientCertVerifier for AdminVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        // A caller without a certificate is answered `401` by the API, not refused here.
        false
    }

    fn root_hint_subjects(&self) -> &[TlsDn] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if !intermediates.is_empty() {
            return Err(rustls::Error::General(
                "an administrator certificate comes alone".into(),
            ));
        }
        AdminFingerprint::of_cert(end_entity).map_err(|e| match e {
            PkiError::UnsupportedKey => {
                rustls::Error::General("an administrator key is ECDSA P-256".into())
            }
            _ => rustls::Error::InvalidCertificate(CertificateError::BadEncoding),
        })?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        // The key is P-256 (checked above); its scheme alone.
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

#[cfg(test)]
mod tests;
