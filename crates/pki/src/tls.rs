//! The one place that decides the TLS backend and the key exchanges of every TLS configuration of
//! the workspace (servers, clients, the image fetcher): [`provider`], and of the TLS between
//! members, which takes the hybrid exchange only: [`member_provider`].
//!
//! The backend is aws-lc-rs: rustls offers the hybrid key exchange X25519 + ML-KEM-768 (ML-KEM is
//! NIST FIPS 203) only with it. The key exchanges are offered in the order of [`KX_GROUPS`]: the
//! hybrid first, then the classical ones that the ring backend of the previous release offered,
//! so that a peer of that release (which offers only those) still connects. Traffic recorded
//! today can then not be decrypted later by a quantum computer, between two peers of this
//! release. Signatures and certificates stay classical (ECDSA P-256): what a peer's signature is
//! checked against is the same list of algorithms the ring backend accepted, so that no verifier
//! accepts more than it did.
//!
//! TLS versions are not decided here: each configuration keeps its own (rustls' safe defaults,
//! TLS 1.3 only between members). The hybrid exchange exists in TLS 1.3 only; a TLS 1.2
//! handshake uses the classical groups.

use std::sync::Arc;

use rustls::SignatureScheme;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, WebPkiSupportedAlgorithms};
use webpki::aws_lc_rs as alg;

/// The key exchanges every configuration offers, in order of preference: X25519 + ML-KEM-768
/// first, then X25519, P-256 and P-384 (the groups the ring backend offered, in its order). The
/// order is the client's; a server chooses by rustls' own rank (since 0.23.49: a hybrid, then
/// P-384, then X25519 and P-256), not by this order, and by the client's order within a rank.
pub static KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    kx_group::X25519MLKEM768,
    kx_group::X25519,
    kx_group::SECP256R1,
    kx_group::SECP384R1,
];

/// The signature algorithms a peer's certificate chain and handshake signature may use: those the
/// ring backend of rustls accepted, with aws-lc-rs' implementations. aws-lc-rs' own list adds
/// ECDSA with P-521 or SHA-512 and ML-DSA, which no certificate of the platform uses: they are
/// left out so that the change of backend accepts nothing more.
static SIGNATURE_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        alg::ECDSA_P256_SHA256,
        alg::ECDSA_P256_SHA384,
        alg::ECDSA_P384_SHA256,
        alg::ECDSA_P384_SHA384,
        alg::ED25519,
        alg::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        alg::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        alg::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
        alg::RSA_PKCS1_2048_8192_SHA256,
        alg::RSA_PKCS1_2048_8192_SHA384,
        alg::RSA_PKCS1_2048_8192_SHA512,
        alg::RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
        alg::RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
        alg::RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
    ],
    mapping: &[
        // For TLS 1.2 the curve is not fixed by the scheme; for TLS 1.3 it is.
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[alg::ECDSA_P384_SHA384, alg::ECDSA_P256_SHA384],
        ),
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[alg::ECDSA_P256_SHA256, alg::ECDSA_P384_SHA256],
        ),
        (SignatureScheme::ED25519, &[alg::ED25519]),
        (
            SignatureScheme::RSA_PSS_SHA512,
            &[alg::RSA_PSS_2048_8192_SHA512_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PSS_SHA384,
            &[alg::RSA_PSS_2048_8192_SHA384_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PSS_SHA256,
            &[alg::RSA_PSS_2048_8192_SHA256_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA512,
            &[alg::RSA_PKCS1_2048_8192_SHA512],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA384,
            &[alg::RSA_PKCS1_2048_8192_SHA384],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA256,
            &[alg::RSA_PKCS1_2048_8192_SHA256],
        ),
    ],
};

/// The crypto provider of every TLS configuration: aws-lc-rs, its cipher suites, the key
/// exchanges of [`KX_GROUPS`] and the signature algorithms the ring backend accepted. Build every
/// `rustls::ClientConfig`, `rustls::ServerConfig` and verifier with it
/// (`builder_with_provider`, `builder_with_details`); a test refuses any other way.
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: KX_GROUPS.to_vec(),
        signature_verification_algorithms: SIGNATURE_ALGORITHMS,
        ..aws_lc_rs::default_provider()
    })
}

/// The provider of the TLS between members (controllers and standbys, which send each other the
/// CA key and the platform key): [`provider`] with the hybrid key exchange X25519 + ML-KEM-768
/// alone. Members are all of this release or later, so none needs a classical exchange; a peer
/// that offers none is refused in the handshake rather than settled with one.
pub fn member_provider() -> Arc<CryptoProvider> {
    let mut p = (*provider()).clone();
    p.kx_groups = vec![kx_group::X25519MLKEM768];
    Arc::new(p)
}

#[cfg(test)]
mod tests;
