#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{
    CipherSuite, ClientConnection, HandshakeKind, NamedGroup, ProtocolVersion, ServerConnection,
};

use super::*;
use crate::{CONTROLLER_NAME, Ca};

/// The previous release ran on rustls' ring backend, which rustls 0.23.48 deprecates and the
/// workspace no longer builds. What that backend offered and accepted is pinned here, as rustls
/// 0.23.46's ring provider had it (`default_provider`, with `tls12`), for the tests below.
///
/// Provenance: compared line by line with rustls 0.23.46's `src/crypto/ring/mod.rs`
/// (`ALL_KX_GROUPS`, `ALL_CIPHER_SUITES` with `tls12`, `SUPPORTED_SIG_ALGS`).
///
/// Its key exchanges, in its order: the classical ones only.
const PREVIOUS_KX_GROUPS: &[NamedGroup] = &[
    NamedGroup::X25519,
    NamedGroup::secp256r1,
    NamedGroup::secp384r1,
];

/// Its cipher suites, in its order.
const PREVIOUS_CIPHER_SUITES: &[CipherSuite] = &[
    CipherSuite::TLS13_AES_256_GCM_SHA384,
    CipherSuite::TLS13_AES_128_GCM_SHA256,
    CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
];

/// The signature algorithms it accepted (its `SUPPORTED_SIG_ALGS`), named by webpki's aws-lc-rs
/// implementations, which carry the same algorithm identifiers as its ring ones.
static PREVIOUS_SIGNATURE_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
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

/// A peer of the previous release in what it offers only: [`provider`] with the classical key
/// exchanges alone. Its cipher suites and signature algorithms are [`provider`]'s, which the tests
/// below check against the pinned lists above. Its crypto (key exchanges, cipher suites, signature
/// checks, random generator) is our aws-lc-rs, not ring's: the tests that use it show that the
/// lists the previous release offered still meet ours, not interoperability with ring's own code.
fn previous_release() -> Arc<CryptoProvider> {
    let mut p = (*provider()).clone();
    p.kx_groups
        .retain(|g| PREVIOUS_KX_GROUPS.contains(&g.name()));
    Arc::new(p)
}

/// A server of the previous release, in the group it chose. Its rustls (0.23.48 and before) took
/// the first group of the client's list that it had: X25519, for a client of either release.
/// rustls 0.23.49 ranks the groups itself (P-384 before X25519, whatever either side's order), so
/// [`previous_release`] as a server would choose P-384, which the previous release never did.
/// Limited to X25519, the stand-in chooses as the previous release did, for a client that offers
/// X25519 (every use here); not for a client without it.
fn previous_release_server() -> Arc<CryptoProvider> {
    let mut p = (*previous_release()).clone();
    p.kx_groups.retain(|g| g.name() == NamedGroup::X25519);
    Arc::new(p)
}

fn names(groups: &[&'static dyn SupportedKxGroup]) -> Vec<NamedGroup> {
    groups.iter().map(|g| g.name()).collect()
}

#[test]
fn the_hybrid_exchange_comes_first_then_the_classical_ones_of_the_previous_release() {
    assert_eq!(
        names(&provider().kx_groups),
        [
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ]
    );
    // The previous release offered exactly the classical ones, in the same order.
    assert_eq!(names(&provider().kx_groups)[1..], *PREVIOUS_KX_GROUPS);
    assert_eq!(names(&previous_release().kx_groups), PREVIOUS_KX_GROUPS);
}

/// The change of backend accepts no signature algorithm the previous release did not, and drops
/// none: the same schemes in handshakes, the same algorithms in certificate chains.
#[test]
fn signatures_are_checked_as_in_the_previous_release() {
    let ours = provider().signature_verification_algorithms;
    let before = PREVIOUS_SIGNATURE_ALGORITHMS;
    assert_eq!(ours.supported_schemes(), before.supported_schemes());
    let ids = |a: &WebPkiSupportedAlgorithms| {
        a.all
            .iter()
            .map(|v| (v.public_key_alg_id(), v.signature_alg_id()))
            .collect::<Vec<_>>()
    };
    assert_eq!(ids(&ours), ids(&before));
    for (scheme, algs) in ours.mapping {
        let (_, old) = before
            .mapping
            .iter()
            .find(|(s, _)| s == scheme)
            .expect("a scheme of the previous release");
        let ids = |a: &[&dyn rustls::pki_types::SignatureVerificationAlgorithm]| {
            a.iter()
                .map(|v| (v.public_key_alg_id(), v.signature_alg_id()))
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(algs), ids(old), "{scheme:?}");
    }
}

#[test]
fn the_cipher_suites_are_those_of_the_previous_release() {
    let suites = |p: &CryptoProvider| {
        p.cipher_suites
            .iter()
            .map(|s| s.suite())
            .collect::<Vec<_>>()
    };
    assert_eq!(suites(&provider()), PREVIOUS_CIPHER_SUITES);
}

/// A server presenting the controller's certificate, built with `provider` and `versions`.
fn server(
    ca: &Ca,
    provider: Arc<CryptoProvider>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Arc<rustls::ServerConfig> {
    let issued = ca.issue_controller().unwrap();
    let chain = CertificateDer::pem_slice_iter(issued.chain_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(issued.key_pem.unwrap().as_bytes()).unwrap();
    Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap(),
    )
}

/// A client trusting `ca`, built with `provider` and `versions`.
fn client(
    ca: &Ca,
    provider: Arc<CryptoProvider>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca.cert_der().to_vec()))
        .unwrap();
    Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

const BOTH: &[&rustls::SupportedProtocolVersion] =
    &[&rustls::version::TLS13, &rustls::version::TLS12];

/// A handshake in memory; the group and version each side settled on, and the client's kind of
/// handshake.
fn negotiate(
    c: &Arc<rustls::ClientConfig>,
    s: &Arc<rustls::ServerConfig>,
) -> (NamedGroup, ProtocolVersion, HandshakeKind) {
    let mut c =
        ClientConnection::new(c.clone(), ServerName::try_from(CONTROLLER_NAME).unwrap()).unwrap();
    let mut s = ServerConnection::new(s.clone()).unwrap();
    for _ in 0..8 {
        let mut buf = Vec::new();
        c.write_tls(&mut buf).unwrap();
        s.read_tls(&mut buf.as_slice()).unwrap();
        s.process_new_packets().unwrap();
        let mut buf = Vec::new();
        s.write_tls(&mut buf).unwrap();
        c.read_tls(&mut buf.as_slice()).unwrap();
        c.process_new_packets().unwrap();
        if !c.is_handshaking() && !s.is_handshaking() {
            let group = c.negotiated_key_exchange_group().unwrap().name();
            assert_eq!(s.negotiated_key_exchange_group().unwrap().name(), group);
            let version = c.protocol_version().unwrap();
            assert_eq!(s.protocol_version(), Some(version));
            return (group, version, c.handshake_kind().unwrap());
        }
    }
    panic!("the handshake did not end");
}

#[test]
fn two_endpoints_of_this_release_negotiate_the_hybrid_exchange() {
    let ca = Ca::generate().unwrap();
    // Also when both would take TLS 1.2: TLS 1.3 is chosen, with the hybrid in the first flight.
    for versions in [BOTH, &[&rustls::version::TLS13]] {
        assert_eq!(
            negotiate(
                &client(&ca, provider(), versions),
                &server(&ca, provider(), versions)
            ),
            (
                NamedGroup::X25519MLKEM768,
                ProtocolVersion::TLSv1_3,
                HandshakeKind::Full
            )
        );
    }
}

/// During a rolling upgrade: either side of the previous release, which offers the classical
/// exchanges only, still connects. A client of the previous release gets P-384 from a server of
/// this release, which ranks it before X25519 (rustls' rank, since 0.23.49). Its first connection
/// takes one more round trip, since it sent an X25519 share only; it then remembers P-384 (in its
/// session store) and the next connections, full handshakes too, take none. A client of this
/// release gets X25519 from a server of the previous release, with no extra round trip on a first
/// connection (it sends an X25519 share beside the hybrid one) or on one whose last server chose a
/// classical group; see the next test for one whose last server chose the hybrid.
#[test]
fn a_peer_of_the_previous_release_still_connects_with_a_classical_exchange() {
    let ca = Ca::generate().unwrap();
    let previous = client(&ca, previous_release(), BOTH);
    assert_eq!(
        negotiate(&previous, &server(&ca, provider(), BOTH)),
        (
            NamedGroup::secp384r1,
            ProtocolVersion::TLSv1_3,
            HandshakeKind::FullWithHelloRetryRequest
        )
    );
    // A server that does not know the session: a full handshake, with no extra round trip.
    assert_eq!(
        negotiate(&previous, &server(&ca, provider(), BOTH)),
        (
            NamedGroup::secp384r1,
            ProtocolVersion::TLSv1_3,
            HandshakeKind::Full
        )
    );
    assert_eq!(
        negotiate(
            &client(&ca, provider(), BOTH),
            &server(&ca, previous_release_server(), BOTH)
        ),
        (
            NamedGroup::X25519,
            ProtocolVersion::TLSv1_3,
            HandshakeKind::Full
        )
    );
}

/// The hybrid exchange exists in TLS 1.3 only: a peer that speaks TLS 1.2 alone gets a classical
/// one, P-384, which the server ranks before X25519 (rustls' rank, since 0.23.49).
#[test]
fn a_tls12_peer_gets_a_classical_exchange() {
    let ca = Ca::generate().unwrap();
    let tls12 = &[&rustls::version::TLS12];
    let expected = (
        NamedGroup::secp384r1,
        ProtocolVersion::TLSv1_2,
        HandshakeKind::Full,
    );
    assert_eq!(
        negotiate(
            &client(&ca, provider(), tls12),
            &server(&ca, provider(), BOTH)
        ),
        expected
    );
    assert_eq!(
        negotiate(
            &client(&ca, provider(), BOTH),
            &server(&ca, provider(), tls12)
        ),
        expected
    );
}

/// A client of this release whose last server chose the hybrid remembers it and, since rustls
/// 0.23.49 (its `kx_selector`), offers a share of the hybrid alone, without the X25519 share 0.23.48
/// took from it: a server of the previous release then asks again for X25519. An agent, with one
/// client configuration and one server name for every controller, pays that each time it moves
/// from an updated controller to one of the previous release.
#[test]
fn a_client_that_last_met_the_hybrid_pays_a_retry_with_the_previous_release() {
    let ca = Ca::generate().unwrap();
    let c = client(&ca, provider(), BOTH);
    assert_eq!(
        negotiate(&c, &server(&ca, provider(), BOTH)),
        (
            NamedGroup::X25519MLKEM768,
            ProtocolVersion::TLSv1_3,
            HandshakeKind::Full
        )
    );
    assert_eq!(
        negotiate(&c, &server(&ca, previous_release_server(), BOTH)),
        (
            NamedGroup::X25519,
            ProtocolVersion::TLSv1_3,
            HandshakeKind::FullWithHelloRetryRequest
        )
    );
}

/// A client that lists classical groups before the hybrid still gets the hybrid from a server of
/// this release, which ranks it first whatever the client's order (rustls' rank, since 0.23.49).
#[test]
fn a_client_listing_classical_groups_first_still_gets_the_hybrid() {
    let ca = Ca::generate().unwrap();
    let mut classical_first = (*provider()).clone();
    classical_first.kx_groups = vec![kx_group::SECP384R1, kx_group::X25519MLKEM768];
    assert_eq!(
        negotiate(
            &client(&ca, Arc::new(classical_first), BOTH),
            &server(&ca, provider(), BOTH)
        ),
        (
            NamedGroup::X25519MLKEM768,
            ProtocolVersion::TLSv1_3,
            HandshakeKind::Full
        )
    );
}

/// A peer that offers only P-256 (no X25519, no hybrid) still connects: the server of this release
/// asks it again for a share of a group it offers.
#[test]
fn a_peer_offering_only_p256_still_connects() {
    let ca = Ca::generate().unwrap();
    let mut p256 = (*provider()).clone();
    p256.kx_groups = vec![kx_group::SECP256R1];
    let p256 = Arc::new(p256);
    let (group, version, _) = negotiate(
        &client(&ca, p256.clone(), BOTH),
        &server(&ca, provider(), BOTH),
    );
    assert_eq!(
        (group, version),
        (NamedGroup::secp256r1, ProtocolVersion::TLSv1_3)
    );
    let (group, version, kind) =
        negotiate(&client(&ca, provider(), BOTH), &server(&ca, p256, BOTH));
    assert_eq!(
        (group, version),
        (NamedGroup::secp256r1, ProtocolVersion::TLSv1_3)
    );
    // The client of this release sent hybrid and X25519 shares; the server wants P-256.
    assert_eq!(kind, HandshakeKind::FullWithHelloRetryRequest);
}

/// A long-lived client (one configuration, so one session store) that met a server of the previous
/// release remembers the group that server chose (X25519) and offers a share of it alone: once that
/// server is updated, the first handshake takes one more round trip (a HelloRetryRequest for the
/// hybrid), then the client remembers the hybrid and needs none: the next connection resumes that
/// session (with a hybrid exchange of its own), and a full handshake (a server that does not know
/// the session, as after its restart) settles on the hybrid in one round trip. The server of the
/// previous release is [`previous_release_server`], which chooses X25519 as that release did.
#[test]
fn a_client_that_met_the_previous_release_gets_the_hybrid_once_its_peer_is_updated() {
    let ca = Ca::generate().unwrap();
    let c = client(&ca, provider(), BOTH);
    let tls13 = |group, kind| (group, ProtocolVersion::TLSv1_3, kind);
    assert_eq!(
        negotiate(&c, &server(&ca, previous_release_server(), BOTH)),
        tls13(NamedGroup::X25519, HandshakeKind::Full)
    );
    let updated = server(&ca, provider(), BOTH);
    assert_eq!(
        negotiate(&c, &updated),
        tls13(
            NamedGroup::X25519MLKEM768,
            HandshakeKind::FullWithHelloRetryRequest
        )
    );
    assert_eq!(
        negotiate(&c, &updated),
        tls13(NamedGroup::X25519MLKEM768, HandshakeKind::Resumed)
    );
    assert_eq!(
        negotiate(&c, &server(&ca, provider(), BOTH)),
        tls13(NamedGroup::X25519MLKEM768, HandshakeKind::Full)
    );
}

/// Members take the hybrid alone, with everything else of [`provider`].
#[test]
fn members_offer_the_hybrid_alone() {
    let (member, all) = (member_provider(), provider());
    assert_eq!(names(&member.kx_groups), [NamedGroup::X25519MLKEM768]);
    let suites = |p: &CryptoProvider| {
        p.cipher_suites
            .iter()
            .map(|s| s.suite())
            .collect::<Vec<_>>()
    };
    assert_eq!(suites(&member), suites(&all));
    assert_eq!(
        member.signature_verification_algorithms.supported_schemes(),
        all.signature_verification_algorithms.supported_schemes()
    );
}

/// Files that build a previous-release peer for the tests above, the members' and the
/// controller's: a provider with fewer key exchanges. Nothing else may set the key exchanges, and
/// none of them may name a backend.
const PREVIOUS_RELEASE_TESTS: &[&str] = &[
    "crates/pki/src/tls/tests.rs",
    "crates/pki/src/member/tests.rs",
    "crates/controller/tests/key_exchange.rs",
];

/// Every TLS configuration of the workspace is built with [`provider`] or [`member_provider`]: no
/// file but `tls.rs` names a backend, makes a provider or sets its key exchanges, and nothing
/// builds a configuration with the process' default provider or with tonic's own TLS (which picks
/// its provider itself). This is a text check of the sources (`.rs` under `crates/` and `api/`)
/// and of the manifests: a configuration built by a new dependency (an HTTP client with its own
/// TLS) is not seen by it.
#[test]
fn every_tls_configuration_is_built_with_the_one_provider() {
    let marks = [
        // A backend named (split so that this file does not match itself).
        ["crypto::", "aws_lc_rs"].concat(),
        ["crypto::", "ring"].concat(),
        // A backend's own provider, or one made field by field.
        ["default_", "provider("].concat(),
        ["CryptoProvider", " {"].concat(),
        // Key exchanges set on a provider.
        ["kx_groups", " ="].concat(),
        ["kx_groups", ":"].concat(),
        // The process' default provider.
        ["Config::", "builder()"].concat(),
        ["Config::", "builder_with_protocol_versions("].concat(),
        ["Verifier::", "builder("].concat(),
        ["get_", "default"].concat(),
        ["install_", "default"].concat(),
        // tonic's own TLS, which takes no provider.
        ["Client", "TlsConfig"].concat(),
        ["Server", "TlsConfig"].concat(),
    ];
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut bad = Vec::new();
    let mut seen = 0;
    let mut dirs = vec![root.join("crates"), root.join("api")];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                if path.file_name().is_some_and(|n| n != "target") {
                    dirs.push(path);
                }
                continue;
            }
            let manifest_file = path.file_name().is_some_and(|n| n == "Cargo.toml");
            if !manifest_file && path.extension().is_none_or(|e| e != "rs") {
                continue;
            }
            seen += 1;
            let rel = path
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let text = std::fs::read_to_string(&path).unwrap();
            if manifest_file {
                manifest(&rel, &text, &mut bad);
                continue;
            }
            if rel == "crates/pki/src/tls.rs" {
                assert!(text.contains(&["aws_lc_rs::default_", "provider("].concat()));
                continue;
            }
            let previous = PREVIOUS_RELEASE_TESTS.contains(&rel.as_str());
            for (n, line) in text.lines().enumerate() {
                // Fewer key exchanges, for the previous release, in its tests only.
                let stand_in = previous && line.contains("kx_groups");
                let made = marks.iter().any(|m| line.contains(m.as_str())) && !stand_in;
                // tonic turns on its own TLS for an `https` address.
                let tonic_tls = (line.contains("Channel::") || line.contains("Endpoint::"))
                    && line.contains("https");
                if made || tonic_tls {
                    bad.push(format!("{rel}:{}: {}", n + 1, line.trim()));
                }
            }
        }
    }
    assert!(seen > 100, "the scan read {seen} files");
    assert!(
        bad.is_empty(),
        "TLS built without torngat_pki::tls::provider:\n{}",
        bad.join("\n")
    );
}

/// No crate of the workspace turns on the ring backend of rustls or tonic's TLS other than
/// through aws-lc-rs, in any section (dev-dependencies too).
fn manifest(rel: &str, text: &str, bad: &mut Vec<String>) {
    for (n, line) in text.lines().enumerate() {
        let t = line.trim();
        let tls_crate = ["rustls", "tokio-rustls", "tonic"]
            .iter()
            .any(|c| t.starts_with(&format!("{c} =")) || t.starts_with(&format!("{c}.")));
        let ring = [["\"", "ring\""].concat(), ["\"tls-", "ring\""].concat()];
        let other_tls = ["\"tls-native-roots\"", "\"tls-webpki-roots\""];
        let forbidden =
            ring.iter().any(|r| t.contains(r.as_str())) || other_tls.iter().any(|r| t.contains(r));
        if tls_crate && forbidden {
            bad.push(format!("{rel}:{}: {t}", n + 1));
        }
    }
}
