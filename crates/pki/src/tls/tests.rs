#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConnection, HandshakeKind, NamedGroup, ProtocolVersion, ServerConnection};

use super::*;
use crate::{CONTROLLER_NAME, Ca};

/// The provider of the previous release: rustls' ring backend as it was used, which offers the
/// classical key exchanges only.
fn previous_release() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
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
    assert_eq!(
        names(&previous_release().kx_groups),
        names(&provider().kx_groups)[1..]
    );
}

/// The change of backend accepts no signature algorithm the previous release did not, and drops
/// none: the same schemes in handshakes, the same algorithms in certificate chains.
#[test]
fn signatures_are_checked_as_in_the_previous_release() {
    let ours = provider().signature_verification_algorithms;
    let before = previous_release().signature_verification_algorithms;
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
    assert_eq!(suites(&provider()), suites(&previous_release()));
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
/// exchanges only, still connects, with X25519 and no extra round trip (the client of this release
/// sends an X25519 share beside the hybrid one).
#[test]
fn a_peer_of_the_previous_release_still_connects_with_a_classical_exchange() {
    let ca = Ca::generate().unwrap();
    let classical = (
        NamedGroup::X25519,
        ProtocolVersion::TLSv1_3,
        HandshakeKind::Full,
    );
    assert_eq!(
        negotiate(
            &client(&ca, previous_release(), BOTH),
            &server(&ca, provider(), BOTH)
        ),
        classical
    );
    assert_eq!(
        negotiate(
            &client(&ca, provider(), BOTH),
            &server(&ca, previous_release(), BOTH)
        ),
        classical
    );
}

/// The hybrid exchange exists in TLS 1.3 only: a peer that speaks TLS 1.2 alone gets a classical
/// one, as before.
#[test]
fn a_tls12_peer_gets_a_classical_exchange() {
    let ca = Ca::generate().unwrap();
    let tls12 = &[&rustls::version::TLS12];
    let expected = (
        NamedGroup::X25519,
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
/// the session, as after its restart) settles on the hybrid in one round trip.
#[test]
fn a_client_that_met_the_previous_release_gets_the_hybrid_once_its_peer_is_updated() {
    let ca = Ca::generate().unwrap();
    let c = client(&ca, provider(), BOTH);
    let tls13 = |group, kind| (group, ProtocolVersion::TLSv1_3, kind);
    assert_eq!(
        negotiate(&c, &server(&ca, previous_release(), BOTH)),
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
/// controller's: rustls' ring backend, standing for the previous release, or a provider with fewer
/// key exchanges. Nothing else may name a backend or set the key exchanges.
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
    // Split so that this file does not match itself.
    let ring = ["crypto::", "ring"].concat();
    let marks = [
        // A backend named.
        ["crypto::", "aws_lc_rs"].concat(),
        ring.clone(),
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
                // The previous release's provider, or fewer key exchanges, in its tests only.
                let stand_in =
                    previous && (line.contains(ring.as_str()) || line.contains("kx_groups"));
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
/// through aws-lc-rs, except as a dev-dependency (the previous release, in tests).
fn manifest(rel: &str, text: &str, bad: &mut Vec<String>) {
    let mut section = "";
    for (n, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.starts_with('[') {
            section = t;
            continue;
        }
        let tls_crate = ["rustls", "tokio-rustls", "tonic"]
            .iter()
            .any(|c| t.starts_with(&format!("{c} =")) || t.starts_with(&format!("{c}.")));
        let ring = [["\"", "ring\""].concat(), ["\"tls-", "ring\""].concat()];
        let other_tls = ["\"tls-native-roots\"", "\"tls-webpki-roots\""];
        let forbidden = (ring.iter().any(|r| t.contains(r.as_str()))
            && section != "[dev-dependencies]")
            || other_tls.iter().any(|r| t.contains(r));
        if tls_crate && forbidden {
            bad.push(format!("{rel}:{}: {t}", n + 1));
        }
    }
}
