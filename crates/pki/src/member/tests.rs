#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicUsize, Ordering};

use rcgen::{KeyPair, SanType};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::PrivateKeyDer;
use rustls::sign::SingleCertAndKey;
use rustls::{ClientConnection, HandshakeKind, ServerConnection};
use x509_parser::prelude::X509Certificate;

use super::*;
use crate::ca::{BACKDATE, node_csr, node_key};
use crate::tls::provider;
use crate::{API_NAME, CONTROLLER_NAME, NODE_SAN_SUFFIX, issued_by, spki_sha256};

fn name(s: &str) -> Name {
    Name::new(s).unwrap()
}

fn at(unix: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(unix).unwrap()
}

/// A fixed time for issuing; handshakes run at the time given to them.
const T: i64 = 1_800_000_000;

fn parse(der: &[u8]) -> X509Certificate<'_> {
    x509_parser::parse_x509_certificate(der).unwrap().1
}

fn dns_sans(der: &[u8]) -> Vec<String> {
    parse(der)
        .subject_alternative_name()
        .unwrap()
        .unwrap()
        .value
        .general_names
        .iter()
        .map(|g| match g {
            GeneralName::DNSName(d) => d.to_string(),
            other => format!("{other:?}"),
        })
        .collect()
}

/// (server, client) authentication of a certificate's extended key usage, and whether it has any
/// other.
fn ekus(der: &[u8]) -> (bool, bool, bool) {
    let c = parse(der);
    let e = c.extended_key_usage().unwrap().unwrap().value;
    let other = e.any
        || e.code_signing
        || e.email_protection
        || e.time_stamping
        || e.ocsp_signing
        || !e.other.is_empty();
    (e.server_auth, e.client_auth, other)
}

/// A file key as rustls signs with it.
fn tls_key(key: &KeyPair) -> Arc<dyn SigningKey> {
    provider()
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(key.serialize_der().into()))
        .unwrap()
}

/// The chain (DER, leaf then CA) of an issued certificate.
fn chain(ca: &Ca, issued: &Issued) -> Vec<CertificateDer<'static>> {
    vec![
        CertificateDer::from(issued.cert_der.clone()),
        CertificateDer::from(ca.cert_der().to_vec()),
    ]
}

/// A member's peer certificate over a new file key, issued at `now`.
struct Member {
    node: Name,
    key: KeyPair,
    issued: Issued,
}

impl Member {
    fn new(ca: &Ca, node: &str, now: OffsetDateTime) -> Self {
        let key = node_key().unwrap();
        let issued = ca
            .sign_peer(&name(node), &key.subject_public_key_info(), now)
            .unwrap();
        Self {
            node: name(node),
            key,
            issued,
        }
    }

    fn spki(&self) -> String {
        spki_sha256(&self.issued.cert_der).unwrap()
    }

    fn cert(&self, ca: &Ca) -> Arc<PeerCert> {
        Arc::new(PeerCert::new(chain(ca, &self.issued), tls_key(&self.key)).unwrap())
    }
}

/// A certificate the CA's profiles never make, signed by the CA: `sans` (DNS names) and `ekus`,
/// for a new key, issued at `now` for [`MEMBER_LIFETIME`].
fn misissued(
    ca: &Ca,
    sans: &[&str],
    ekus: &[ExtendedKeyUsagePurpose],
    now: OffsetDateTime,
) -> (Issued, KeyPair) {
    let key = node_key().unwrap();
    let mut p = leaf_params(sans[0], ekus).unwrap();
    p.subject_alt_names = sans
        .iter()
        .map(|s| SanType::DnsName((*s).try_into().unwrap()))
        .collect();
    let na = validity(&mut p, Validity::starting(now, MEMBER_LIFETIME));
    (ca.sign(&p, &key, None, na).unwrap(), key)
}

/// A clock the test moves.
#[derive(Debug)]
struct Clock(std::sync::Mutex<UnixTime>);

impl Clock {
    fn new(t: OffsetDateTime) -> Arc<Self> {
        Arc::new(Self(std::sync::Mutex::new(unix(t))))
    }

    fn set(&self, t: OffsetDateTime) {
        *self.0.lock().unwrap() = unix(t);
    }
}

impl TimeProvider for Clock {
    fn current_time(&self) -> Option<UnixTime> {
        Some(*self.0.lock().unwrap())
    }
}

fn unix(t: OffsetDateTime) -> UnixTime {
    UnixTime::since_unix_epoch(std::time::Duration::from_secs(
        u64::try_from(t.unix_timestamp()).unwrap(),
    ))
}

fn at_time(t: OffsetDateTime) -> Arc<dyn TimeProvider> {
    Clock::new(t)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    Client,
    Server,
}

/// Runs a TLS handshake in memory, and on until the server's session tickets have reached the
/// client. The first error, with the side that found it.
fn handshake(
    client: &Arc<rustls::ClientConfig>,
    server: &Arc<rustls::ServerConfig>,
    dial: &str,
) -> Result<(ClientConnection, ServerConnection), (Side, rustls::Error)> {
    let mut c = ClientConnection::new(
        client.clone(),
        ServerName::try_from(dial.to_owned()).unwrap(),
    )
    .unwrap();
    let mut s = ServerConnection::new(server.clone()).unwrap();
    for _ in 0..16 {
        let mut buf = Vec::new();
        c.write_tls(&mut buf).unwrap();
        let mut rd = buf.as_slice();
        while !rd.is_empty() {
            s.read_tls(&mut rd).unwrap();
            s.process_new_packets().map_err(|e| (Side::Server, e))?;
        }
        let mut buf = Vec::new();
        s.write_tls(&mut buf).unwrap();
        let mut rd = buf.as_slice();
        while !rd.is_empty() {
            c.read_tls(&mut rd).unwrap();
            c.process_new_packets().map_err(|e| (Side::Client, e))?;
        }
        if !c.is_handshaking() && !s.is_handshaking() && !c.wants_write() && !s.wants_write() {
            return Ok((c, s));
        }
    }
    panic!("the handshake did not end");
}

/// The certificate error, without its context.
fn why(e: &rustls::Error) -> &'static str {
    use CertificateError::*;
    match e {
        rustls::Error::InvalidCertificate(c) => match c {
            Expired | ExpiredContext { .. } => "expired",
            NotValidYet | NotValidYetContext { .. } => "not yet valid",
            NotValidForName | NotValidForNameContext { .. } => "name",
            InvalidPurpose | InvalidPurposeContext { .. } => "purpose",
            UnknownIssuer => "issuer",
            BadSignature => "signature",
            ApplicationVerificationFailure => "recorded key",
            BadEncoding => "encoding",
            _ => "other certificate error",
        },
        rustls::Error::NoCertificatesPresented => "no certificate",
        rustls::Error::PeerIncompatible(_) => "incompatible",
        _ => "other",
    }
}

fn refused(
    r: Result<(ClientConnection, ServerConnection), (Side, rustls::Error)>,
) -> (Side, &'static str) {
    match r {
        Ok(_) => panic!("the handshake went through"),
        Err((side, e)) => (side, why(&e)),
    }
}

/// Dialer and listener configurations: `dialer` dials `listener`, expecting `expect` with the key
/// hash `spki`, at `now`.
fn configs(
    ca: &Ca,
    dialer: &Member,
    listener: &Member,
    expect: &Name,
    spki: &str,
    now: OffsetDateTime,
) -> (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>) {
    let c =
        peer_client_config_at(ca.cert_der(), dialer.cert(ca), expect, spki, at_time(now)).unwrap();
    let s = peer_server_config_at(ca.cert_der(), listener.cert(ca), at_time(now)).unwrap();
    (Arc::new(c), Arc::new(s))
}

/// A server presenting any chain, with no client authentication, TLS 1.3.
fn any_server(
    chain: Vec<CertificateDer<'static>>,
    key: &KeyPair,
    now: OffsetDateTime,
) -> Arc<rustls::ServerConfig> {
    let ck = CertifiedKey::new(chain, tls_key(key));
    Arc::new(
        rustls::ServerConfig::builder_with_details(provider(), at_time(now))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(ck))),
    )
}

/// A client presenting any chain (or none), verifying the server with rustls' WebPKI verifier
/// against `ca`.
fn any_client(
    ca: &Ca,
    chain: Option<(Vec<CertificateDer<'static>>, &KeyPair)>,
    now: OffsetDateTime,
) -> Arc<rustls::ClientConfig> {
    let b = rustls::ClientConfig::builder_with_details(provider(), at_time(now))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots(ca.cert_der()).unwrap());
    Arc::new(match chain {
        Some((chain, key)) => b.with_client_cert_resolver(Arc::new(SingleCertAndKey::from(
            CertifiedKey::new(chain, tls_key(key)),
        ))),
        None => b.with_no_client_auth(),
    })
}

#[test]
fn member_certificates_have_their_profiles() {
    assert_eq!(MEMBER_LIFETIME, Duration::days(30));
    let ca = Ca::generate().unwrap();
    let m1 = name("m1");
    let now = at(T);
    let lifetime = |der: &[u8]| {
        let v = Validity::of(der).unwrap();
        assert_eq!(v, Validity::starting(now, MEMBER_LIFETIME));
        v.not_after - v.not_before
    };
    let common = |issued: &Issued| {
        assert!(issued.key_pem.is_none(), "the CA makes no key");
        assert!(issued.chain_pem.ends_with(ca.cert_pem()));
        assert!(issued_by(&issued.cert_der, ca.cert_der()));
        assert!(!parse(&issued.cert_der).is_ca());
        assert_eq!(lifetime(&issued.cert_der), MEMBER_LIFETIME + BACKDATE);
    };

    // Peer: the node's own key, both usages, its own name.
    let key = node_key().unwrap();
    let peer = ca
        .sign_peer(&m1, &key.subject_public_key_info(), now)
        .unwrap();
    common(&peer);
    assert_eq!(dns_sans(&peer.cert_der), ["m1.peer.torngat"]);
    assert_eq!(ekus(&peer.cert_der), (true, true, false));
    assert_eq!(
        parse(&peer.cert_der).tbs_certificate.subject_pki.raw,
        key.subject_public_key_info().as_slice()
    );
    assert_eq!(peer_name(&peer.cert_der).unwrap(), m1);
    // The same key as the node's certificate, under another name.
    let node = ca.sign_node_csr(&node_csr(&key).unwrap(), &m1).unwrap();
    assert_eq!(
        spki_sha256(&node.cert_der).unwrap(),
        spki_sha256(&peer.cert_der).unwrap()
    );

    // Controller and API: a key of their own (from a CSR), server authentication only.
    for (role, dns) in [
        (MemberServer::Controller, "m1.controller.torngat"),
        (MemberServer::Platform, PLATFORM_NAME),
    ] {
        assert_eq!(role.dns_name(&m1), dns);
        let own = node_key().unwrap();
        let issued = ca
            .sign_member_csr(role, &m1, &node_csr(&own).unwrap(), now)
            .unwrap();
        common(&issued);
        assert_eq!(dns_sans(&issued.cert_der), [dns]);
        assert_eq!(ekus(&issued.cert_der), (true, false, false), "{role:?}");
        assert_eq!(
            parse(&issued.cert_der).tbs_certificate.subject_pki.raw,
            own.subject_public_key_info().as_slice()
        );
        assert!(peer_name(&issued.cert_der).is_err(), "{role:?}");
    }

    // No profile's name is another's: the node's, the shared controller's.
    assert_eq!(dns_sans(&node.cert_der), [format!("m1{NODE_SAN_SUFFIX}")]);
    assert_eq!(ekus(&node.cert_der), (false, true, false));
    assert!(peer_name(&node.cert_der).is_err());
    let names = [
        peer_dns_name(&m1),
        MemberServer::Controller.dns_name(&m1),
        MemberServer::Platform.dns_name(&m1),
        format!("m1{NODE_SAN_SUFFIX}"),
        CONTROLLER_NAME.to_owned(),
    ];
    for (i, a) in names.iter().enumerate() {
        for b in &names[i + 1..] {
            assert_ne!(a, b);
        }
    }
}

#[test]
fn a_peer_certificate_is_only_for_a_p256_key_given_as_it_is_encoded() {
    let ca = Ca::generate().unwrap();
    let m1 = name("m1");
    let now = at(T);
    let p256 = node_key().unwrap().subject_public_key_info();
    assert!(ca.sign_peer(&m1, &p256, now).is_ok());
    for other in [&rcgen::PKCS_ED25519, &rcgen::PKCS_ECDSA_P384_SHA384] {
        let spki = KeyPair::generate_for(other)
            .unwrap()
            .subject_public_key_info();
        assert!(matches!(
            ca.sign_peer(&m1, &spki, now),
            Err(PkiError::UnsupportedKey)
        ));
    }
    let mut trailing = p256.clone();
    trailing.push(0);
    for bad in [&b"junk"[..], &[], &trailing, &p256[..p256.len() - 1]] {
        assert!(
            matches!(ca.sign_peer(&m1, bad, now), Err(PkiError::UnsupportedKey)),
            "{bad:?}"
        );
    }
    // Controller and API keys come from a CSR, checked as node CSRs are.
    let mut csr = node_csr(&node_key().unwrap()).unwrap();
    let last = csr.len() - 1;
    csr[last] ^= 1;
    assert!(matches!(
        ca.sign_member_csr(MemberServer::Controller, &m1, &csr, now),
        Err(PkiError::BadCsr)
    ));
}

#[test]
fn peer_name_requires_exactly_the_peer_profile() {
    use ExtendedKeyUsagePurpose::{Any, ClientAuth, CodeSigning, ServerAuth};
    let ca = Ca::generate().unwrap();
    let now = at(T);
    let both = [ServerAuth, ClientAuth];
    let (ok, _) = misissued(&ca, &["m1.peer.torngat"], &both, now);
    assert_eq!(peer_name(&ok.cert_der).unwrap(), name("m1"));
    let cases: &[(&[&str], &[ExtendedKeyUsagePurpose])] = &[
        (&["m1.peer.torngat", CONTROLLER_NAME], &both),
        (&["m1.peer.torngat", "m2.peer.torngat"], &both),
        (&["m1.peer.torngat"], &[ServerAuth]),
        (&["m1.peer.torngat"], &[ClientAuth]),
        (&["m1.peer.torngat"], &[ServerAuth, ClientAuth, CodeSigning]),
        (&["m1.peer.torngat"], &[ServerAuth, ClientAuth, Any]),
        (&["m1.peer.torngat"], &[]),
        (&["a.b.peer.torngat"], &both),
        (&["1m.peer.torngat"], &both),
        (&["peer.torngat"], &both),
        (&["m1.peer.torngat.evil"], &both),
        (&["m1.node.torngat"], &both),
    ];
    for (sans, usages) in cases {
        let (bad, _) = misissued(&ca, sans, usages, now);
        assert!(
            peer_name(&bad.cert_der).is_err(),
            "{sans:?} {usages:?} taken for a peer certificate"
        );
    }
    // A CA certificate is never a peer's.
    assert!(peer_name(ca.cert_der()).is_err());
    assert!(peer_name(b"junk").is_err());
}

/// #144 8c, #571: what a member keeps for its operators' listeners has exactly their profile: the
/// one name `platform.torngat`, server authentication only, not a CA. The certificate a leader
/// signs for a member has it; the server certificate a voter signs itself too; the customers'
/// API's, a controller's, a peer's or a node's does not.
#[test]
fn the_platform_profile_is_one_name_and_server_authentication_only() {
    use ExtendedKeyUsagePurpose::{Any, ClientAuth, CodeSigning, ServerAuth};
    let ca = Ca::generate().unwrap();
    let now = at(T);
    let csr = node_csr(&node_key().unwrap()).unwrap();
    let n = name("m1");
    let platform = ca
        .sign_member_csr(MemberServer::Platform, &n, &csr, now)
        .unwrap();
    assert!(is_platform_certificate(&platform.cert_der));
    let own = ca.issue_server(crate::ServerRole::Platform).unwrap();
    assert!(is_platform_certificate(&own.cert_der));
    let customers = ca.issue_server(crate::ServerRole::Api).unwrap();
    assert!(!is_platform_certificate(&customers.cert_der));
    let controller = ca
        .sign_member_csr(MemberServer::Controller, &n, &csr, now)
        .unwrap();
    assert!(!is_platform_certificate(&controller.cert_der));
    let (ok, _) = misissued(&ca, &[PLATFORM_NAME], &[ServerAuth], now);
    assert!(is_platform_certificate(&ok.cert_der));
    let cases: &[(&[&str], &[ExtendedKeyUsagePurpose])] = &[
        (&[PLATFORM_NAME, CONTROLLER_NAME], &[ServerAuth]),
        (&[PLATFORM_NAME, API_NAME], &[ServerAuth]),
        (&[API_NAME], &[ServerAuth]),
        (&[PLATFORM_NAME], &[ServerAuth, ClientAuth]),
        (&[PLATFORM_NAME], &[ServerAuth, CodeSigning]),
        (&[PLATFORM_NAME], &[ServerAuth, Any]),
        (&[PLATFORM_NAME], &[ClientAuth]),
        (&[PLATFORM_NAME], &[]),
        (&["m1.peer.torngat"], &[ServerAuth, ClientAuth]),
        (&["platform.torngat.evil"], &[ServerAuth]),
    ];
    for (sans, usages) in cases {
        let (bad, _) = misissued(&ca, sans, usages, now);
        assert!(
            !is_platform_certificate(&bad.cert_der),
            "{sans:?} {usages:?} taken for the operators' API's"
        );
    }
    assert!(!is_platform_certificate(ca.cert_der()));
    assert!(!is_platform_certificate(b"junk"));
}

/// The TLS between members (the dialer's and the listener's configurations) settles on the hybrid
/// key exchange X25519 + ML-KEM-768, in a full handshake with no extra round trip.
#[test]
fn members_negotiate_the_hybrid_key_exchange() {
    let ca = Ca::generate().unwrap();
    let now = at(T);
    let (m1, m2) = (Member::new(&ca, "m1", now), Member::new(&ca, "m2", now));
    let (c, s) = configs(&ca, &m2, &m1, &m1.node, &m1.spki(), now);
    let (client, server) = handshake(&c, &s, "m1.peer.torngat").unwrap();
    for group in [
        client.negotiated_key_exchange_group(),
        server.negotiated_key_exchange_group(),
    ] {
        assert_eq!(group.unwrap().name(), rustls::NamedGroup::X25519MLKEM768);
    }
    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
}

/// Members take the hybrid key exchange only: a peer that offers only classical exchanges (those of
/// the previous release: [`provider`] without the hybrid) is refused in the handshake, in either
/// direction, at once (no group in common: no HelloRetryRequest either).
#[test]
fn a_member_refuses_a_peer_without_the_hybrid() {
    let ca = Ca::generate().unwrap();
    let now = at(T);
    let (m1, m2) = (Member::new(&ca, "m1", now), Member::new(&ca, "m2", now));
    let (dialer, listener) = configs(&ca, &m2, &m1, &m1.node, &m1.spki(), now);
    // The previous release's offer only (no hybrid); its crypto is our aws-lc-rs, not ring's.
    let mut classical = (*provider()).clone();
    classical
        .kx_groups
        .retain(|g| g.name() != rustls::NamedGroup::X25519MLKEM768);
    let classical = Arc::new(classical);
    let no_group = |r| {
        matches!(
            r,
            Err((
                Side::Server,
                rustls::Error::PeerIncompatible(rustls::PeerIncompatible::NoKxGroupsInCommon)
            ))
        )
    };

    // A classical dialer, with m2's peer certificate, against m1's listener.
    let client = Arc::new(
        rustls::ClientConfig::builder_with_details(classical.clone(), at_time(now))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots(ca.cert_der()).unwrap())
            .with_client_cert_resolver(m2.cert(&ca)),
    );
    assert!(no_group(handshake(&client, &listener, "m1.peer.torngat")));

    // m2's dialer against a classical listener with m1's peer certificate.
    let server = Arc::new(
        rustls::ServerConfig::builder_with_details(classical, at_time(now))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(m1.cert(&ca)),
    );
    assert!(no_group(handshake(&dialer, &server, "m1.peer.torngat")));
}

/// Two members connect; the dialer verifies the name and recorded key of the one it dials, and the
/// listener learns which member called.
#[test]
fn members_connect_and_the_dialer_pins_name_and_recorded_key() {
    let ca = Ca::generate().unwrap();
    let now = at(T);
    let (m1, m2) = (Member::new(&ca, "m1", now), Member::new(&ca, "m2", now));
    let (c, s) = configs(&ca, &m2, &m1, &m1.node, &m1.spki(), now);
    let (client, server) = handshake(&c, &s, "m1.peer.torngat").unwrap();
    assert_eq!(
        client.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    let presented = server.peer_certificates().unwrap();
    assert_eq!(peer_name(&presented[0]).unwrap(), m2.node);
    assert_eq!(spki_sha256(&presented[0]).unwrap(), m2.spki());
    assert_eq!(
        peer_name(&client.peer_certificates().unwrap()[0]).unwrap(),
        m1.node
    );

    // Expecting another member (m3) at that address: refused on the name, whatever key it pins.
    let m3 = name("m3");
    let (c, _) = configs(&ca, &m2, &m1, &m3, &m1.spki(), now);
    assert_eq!(
        refused(handshake(&c, &s, "m3.peer.torngat")),
        (Side::Client, "name")
    );
    // Dialled under another name than the one configured: refused.
    let (c, _) = configs(&ca, &m2, &m1, &m1.node, &m1.spki(), now);
    assert_eq!(
        refused(handshake(&c, &s, "m2.peer.torngat")),
        (Side::Client, "name")
    );
    // The right name with another key than the recorded one (the CA misused, or a key replaced).
    let impostor = Member::new(&ca, "m1", now);
    let (c, s) = configs(&ca, &m2, &impostor, &m1.node, &m1.spki(), now);
    assert_eq!(
        refused(handshake(&c, &s, "m1.peer.torngat")),
        (Side::Client, "recorded key")
    );
    // The recorded hash is compared whole.
    let (c, s) = configs(&ca, &m2, &m1, &m1.node, &m1.spki()[..63], now);
    assert_eq!(
        refused(handshake(&c, &s, "m1.peer.torngat")),
        (Side::Client, "recorded key")
    );
}

/// What the dialer refuses as a server: every certificate that is not the peer certificate of the
/// member it dials, of this cluster's CA.
#[test]
fn the_dialer_refuses_any_other_server_certificate() {
    use ExtendedKeyUsagePurpose::{ClientAuth, ServerAuth};
    let ca = Ca::generate().unwrap();
    let now = at(T);
    let (m1, m2) = (Member::new(&ca, "m1", now), Member::new(&ca, "m2", now));
    let dial = |chain: Vec<CertificateDer<'static>>, key: &KeyPair| {
        let spki = spki_sha256(&chain[0]).unwrap();
        let c = Arc::new(
            peer_client_config_at(ca.cert_der(), m2.cert(&ca), &m1.node, &spki, at_time(now))
                .unwrap(),
        );
        refused(handshake(
            &c,
            &any_server(chain, key, now),
            "m1.peer.torngat",
        ))
    };
    // A client certificate presented as a server: m1's node certificate (same key as its peer
    // certificate) is refused for its usage before its name.
    let node = ca
        .sign_node_csr(&node_csr(&m1.key).unwrap(), &m1.node)
        .unwrap();
    assert_eq!(dial(chain(&ca, &node), &m1.key), (Side::Client, "purpose"));
    // The right name, client authentication only.
    let (client_only, k) = misissued(&ca, &["m1.peer.torngat"], &[ClientAuth], now);
    assert_eq!(
        dial(chain(&ca, &client_only), &k),
        (Side::Client, "purpose")
    );
    // The right name and usage among other names.
    let (two, k) = misissued(
        &ca,
        &["m1.peer.torngat", "m9.peer.torngat"],
        &[ServerAuth, ClientAuth],
        now,
    );
    assert_eq!(dial(chain(&ca, &two), &k), (Side::Client, "name"));
    // The right name, server authentication only (the peer profile has both).
    let (server_only, k) = misissued(&ca, &["m1.peer.torngat"], &[ServerAuth], now);
    assert_eq!(
        dial(chain(&ca, &server_only), &k),
        (Side::Client, "purpose")
    );
    // m1's other server certificates: their own names.
    for role in [MemberServer::Controller, MemberServer::Platform] {
        let own = node_key().unwrap();
        let issued = ca
            .sign_member_csr(role, &m1.node, &node_csr(&own).unwrap(), now)
            .unwrap();
        assert_eq!(dial(chain(&ca, &issued), &own), (Side::Client, "name"));
    }
    let shared = ca.issue_controller().unwrap();
    let k = KeyPair::from_pem(shared.key_pem.as_deref().unwrap()).unwrap();
    assert_eq!(dial(chain(&ca, &shared), &k), (Side::Client, "name"));
    // m1's peer certificate from another CA (another cluster), with the recorded key. Every
    // cluster's CA has the same subject, so its issuer names this cluster's CA: the signature
    // refuses it.
    let other = Ca::generate_at(now - Duration::days(365)).unwrap();
    let foreign = other
        .sign_peer(&m1.node, &m1.key.subject_public_key_info(), now)
        .unwrap();
    assert_eq!(
        dial(chain(&other, &foreign), &m1.key),
        (Side::Client, "signature")
    );
    // Also when the chain carries this cluster's CA after it.
    let mut mixed = chain(&other, &foreign);
    mixed.push(CertificateDer::from(ca.cert_der().to_vec()));
    assert_eq!(dial(mixed, &m1.key), (Side::Client, "signature"));
}

/// What the listener refuses as a client: no certificate, and every certificate that is not a peer
/// certificate of this cluster's CA.
#[test]
fn the_listener_refuses_any_other_client_certificate() {
    use ExtendedKeyUsagePurpose::{ClientAuth, ServerAuth};
    let ca = Ca::generate().unwrap();
    let now = at(T);
    let m1 = Member::new(&ca, "m1", now);
    let s = Arc::new(peer_server_config_at(ca.cert_der(), m1.cert(&ca), at_time(now)).unwrap());
    let call = |c: Option<(Vec<CertificateDer<'static>>, &KeyPair)>| {
        refused(handshake(&any_client(&ca, c, now), &s, "m1.peer.torngat"))
    };
    assert_eq!(call(None), (Side::Server, "no certificate"));
    // A server certificate presented as a client: a member's controller and API certificates.
    for role in [MemberServer::Controller, MemberServer::Platform] {
        let own = node_key().unwrap();
        let issued = ca
            .sign_member_csr(role, &name("m2"), &node_csr(&own).unwrap(), now)
            .unwrap();
        assert_eq!(
            call(Some((chain(&ca, &issued), &own))),
            (Side::Server, "purpose"),
            "{role:?}"
        );
    }
    // A peer name with server authentication only.
    let (server_only, k) = misissued(&ca, &["m2.peer.torngat"], &[ServerAuth], now);
    assert_eq!(
        call(Some((chain(&ca, &server_only), &k))),
        (Side::Server, "purpose")
    );
    // A node certificate: a client certificate, but not a peer's.
    let key = node_key().unwrap();
    let node = ca
        .sign_node_csr(&node_csr(&key).unwrap(), &name("m2"))
        .unwrap();
    assert_eq!(
        call(Some((chain(&ca, &node), &key))),
        (Side::Server, "name")
    );
    // A peer name with client authentication only.
    let (client_only, k) = misissued(&ca, &["m2.peer.torngat"], &[ClientAuth], now);
    assert_eq!(
        call(Some((chain(&ca, &client_only), &k))),
        (Side::Server, "purpose")
    );
    // A peer certificate of another cluster's CA (same subject as this one's: refused on its
    // signature).
    let other = Ca::generate().unwrap();
    let foreign = Member::new(&other, "m2", now);
    assert_eq!(
        call(Some((chain(&other, &foreign.issued), &foreign.key))),
        (Side::Server, "signature")
    );
    // A real peer certificate goes through.
    let m2 = Member::new(&ca, "m2", now);
    let (_, server) = handshake(
        &any_client(&ca, Some((chain(&ca, &m2.issued), &m2.key)), now),
        &s,
        "m1.peer.torngat",
    )
    .unwrap();
    assert_eq!(
        peer_name(&server.peer_certificates().unwrap()[0]).unwrap(),
        m2.node
    );
}

/// Validity is checked on both sides, at its bounds: valid from `not_before` to `not_after`, both
/// included, refused a second outside. The dialer checks the listener's certificate, the listener
/// the dialer's; the other side's own is valid a day inside its validity.
#[test]
fn validity_is_checked_at_its_bounds_on_both_sides() {
    let ca = Ca::generate().unwrap();
    let issued_at = at(T);
    let v = Validity::starting(issued_at, MEMBER_LIFETIME);
    let s1 = time::Duration::seconds(1);
    let day = time::Duration::days(1);
    for checker in [Side::Client, Side::Server] {
        for (now, outcome) in [
            (v.not_before - s1, Err("not yet valid")),
            (v.not_before, Ok(())),
            (v.not_after, Ok(())),
            (v.not_after + s1, Err("expired")),
        ] {
            let valid_now = if now < issued_at {
                now - day
            } else {
                now - MEMBER_LIFETIME + day
            };
            // m2 dials m1: the client checks m1's certificate, the server m2's.
            let (m1_at, m2_at) = match checker {
                Side::Client => (issued_at, valid_now),
                Side::Server => (valid_now, issued_at),
            };
            let (m1, m2) = (Member::new(&ca, "m1", m1_at), Member::new(&ca, "m2", m2_at));
            let (c, s) = configs(&ca, &m2, &m1, &m1.node, &m1.spki(), now);
            let got = handshake(&c, &s, "m1.peer.torngat");
            match outcome {
                Ok(()) => assert!(got.is_ok(), "{checker:?} {now}"),
                Err(why) => assert_eq!(refused(got), (checker, why), "{now}"),
            }
        }
    }
}

/// Members speak TLS 1.3 only, as dialer and as listener.
#[test]
fn members_speak_tls13_only() {
    let ca = Ca::generate().unwrap();
    let now = at(T);
    let (m1, m2) = (Member::new(&ca, "m1", now), Member::new(&ca, "m2", now));
    let (c, s) = configs(&ca, &m2, &m1, &m1.node, &m1.spki(), now);
    let tls12 = &[&rustls::version::TLS12];
    // A TLS 1.2 client with a valid peer certificate.
    let old_client = Arc::new(
        rustls::ClientConfig::builder_with_details(provider(), at_time(now))
            .with_protocol_versions(tls12)
            .unwrap()
            .with_root_certificates(roots(ca.cert_der()).unwrap())
            .with_client_cert_resolver(Arc::new(SingleCertAndKey::from(CertifiedKey::new(
                chain(&ca, &m2.issued),
                tls_key(&m2.key),
            )))),
    );
    assert_eq!(
        refused(handshake(&old_client, &s, "m1.peer.torngat")),
        (Side::Server, "incompatible")
    );
    // A TLS 1.2 server with a valid peer certificate.
    let old_server = Arc::new(
        rustls::ServerConfig::builder_with_details(provider(), at_time(now))
            .with_protocol_versions(tls12)
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(CertifiedKey::new(
                chain(&ca, &m1.issued),
                tls_key(&m1.key),
            )))),
    );
    assert_eq!(
        refused(handshake(&c, &old_server, "m1.peer.torngat")),
        (Side::Server, "incompatible")
    );
}

/// A key that counts its signatures (the TPM signs slowly: only full handshakes may use it).
#[derive(Debug)]
struct Counting {
    inner: Arc<dyn SigningKey>,
    signed: Arc<AtomicUsize>,
}

impl SigningKey for Counting {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn rustls::sign::Signer>> {
        let inner = self.inner.choose_scheme(offered)?;
        Some(Box::new(CountingSigner {
            inner,
            signed: self.signed.clone(),
        }))
    }

    fn public_key(&self) -> Option<rustls::pki_types::SubjectPublicKeyInfoDer<'_>> {
        self.inner.public_key()
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        self.inner.algorithm()
    }
}

#[derive(Debug)]
struct CountingSigner {
    inner: Box<dyn rustls::sign::Signer>,
    signed: Arc<AtomicUsize>,
}

impl rustls::sign::Signer for CountingSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        self.signed.fetch_add(1, Ordering::SeqCst);
        self.inner.sign(message)
    }

    fn scheme(&self) -> SignatureScheme {
        self.inner.scheme()
    }
}

#[test]
fn a_resumed_connection_needs_no_signature() {
    let ca = Ca::generate().unwrap();
    let (m1, m2) = (
        Member::new(&ca, "m1", OffsetDateTime::now_utc()),
        Member::new(&ca, "m2", OffsetDateTime::now_utc()),
    );
    let counting = |m: &Member| {
        let signed = Arc::new(AtomicUsize::new(0));
        let key = Arc::new(Counting {
            inner: tls_key(&m.key),
            signed: signed.clone(),
        });
        let cert = Arc::new(PeerCert::new(chain(&ca, &m.issued), key).unwrap());
        (cert, signed)
    };
    let (server_cert, server_signed) = counting(&m1);
    let (client_cert, client_signed) = counting(&m2);
    let s = Arc::new(peer_server_config(ca.cert_der(), server_cert).unwrap());
    let c = Arc::new(peer_client_config(ca.cert_der(), client_cert, &m1.node, &m1.spki()).unwrap());
    let (first, _) = handshake(&c, &s, "m1.peer.torngat").unwrap();
    assert_eq!(first.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(server_signed.load(Ordering::SeqCst), 1);
    assert_eq!(client_signed.load(Ordering::SeqCst), 1);
    for _ in 0..2 {
        let (again, server) = handshake(&c, &s, "m1.peer.torngat").unwrap();
        assert_eq!(again.handshake_kind(), Some(HandshakeKind::Resumed));
        // The listener still knows which member called.
        assert_eq!(
            peer_name(&server.peer_certificates().unwrap()[0]).unwrap(),
            m2.node
        );
    }
    assert_eq!(server_signed.load(Ordering::SeqCst), 1, "no new signature");
    assert_eq!(client_signed.load(Ordering::SeqCst), 1, "no new signature");
}

#[test]
fn a_peer_cert_holds_a_peer_certificate_for_its_key_only() {
    let ca = Ca::generate().unwrap();
    let now = OffsetDateTime::now_utc();
    let m1 = Member::new(&ca, "m1", now);
    // Not a peer certificate: m1's node certificate, for the same key.
    let node = ca
        .sign_node_csr(&node_csr(&m1.key).unwrap(), &m1.node)
        .unwrap();
    assert!(PeerCert::new(chain(&ca, &node), tls_key(&m1.key)).is_err());
    // Another key than the certificate's.
    assert!(PeerCert::new(chain(&ca, &m1.issued), tls_key(&node_key().unwrap())).is_err());
    assert!(PeerCert::new(vec![], tls_key(&m1.key)).is_err());
    // A key that does not say its public key cannot be checked: refused.
    #[derive(Debug)]
    struct Silent(Arc<dyn SigningKey>);
    impl SigningKey for Silent {
        fn choose_scheme(
            &self,
            offered: &[SignatureScheme],
        ) -> Option<Box<dyn rustls::sign::Signer>> {
            self.0.choose_scheme(offered)
        }
        fn algorithm(&self) -> rustls::SignatureAlgorithm {
            self.0.algorithm()
        }
    }
    assert!(PeerCert::new(chain(&ca, &m1.issued), Arc::new(Silent(tls_key(&m1.key)))).is_err());

    // Renewal: a new certificate for the same key, presented from the next handshake on.
    let cert = m1.cert(&ca);
    let m2 = Member::new(&ca, "m2", now);
    let dial = || {
        let c = Arc::new(
            peer_client_config(ca.cert_der(), m2.cert(&ca), &m1.node, &m1.spki()).unwrap(),
        );
        let s = Arc::new(peer_server_config(ca.cert_der(), cert.clone()).unwrap());
        let (client, _) = handshake(&c, &s, "m1.peer.torngat").unwrap();
        client.peer_certificates().unwrap()[0].to_vec()
    };
    assert_eq!(dial(), m1.issued.cert_der);
    let renewed = ca
        .sign_peer(&m1.node, &m1.key.subject_public_key_info(), now)
        .unwrap();
    cert.replace(chain(&ca, &renewed)).unwrap();
    assert_eq!(dial(), renewed.cert_der);
    // Another key's certificate, another profile, or another member's name over the same key, is
    // refused and the slot keeps what it had.
    let other = Member::new(&ca, "m1", now);
    assert!(cert.replace(chain(&ca, &other.issued)).is_err());
    assert!(cert.replace(chain(&ca, &node)).is_err());
    let renamed = ca
        .sign_peer(&name("m9"), &m1.key.subject_public_key_info(), now)
        .unwrap();
    assert!(cert.replace(chain(&ca, &renamed)).is_err());
    assert_eq!(dial(), renewed.cert_der);
    assert_eq!(format!("{cert:?}"), "PeerCert { .. }");
}

/// The verifiers the rest of the workspace uses take no member certificate for another server
/// name: the agent's control connection and the join channel verify `controller.torngat`, the CLI
/// `api.torngat` or `platform.torngat`, each with rustls' WebPKI verifier (the only other verifier
/// is the join's CA discovery, which wraps it:
/// [`no_verifier_accepts_a_server_by_its_chain_alone`]). The control port's client verifier
/// requires client authentication: a member's server certificates are refused there; a peer
/// certificate passes it and is refused by its name in `identity::node_name` (`crates/controller`).
#[test]
fn the_workspace_s_other_verifiers_refuse_member_certificates_for_other_names() {
    let ca = Ca::generate().unwrap();
    let now = OffsetDateTime::now_utc();
    let m1 = Member::new(&ca, "m1", now);
    let issue = |role| {
        let own = node_key().unwrap();
        ca.sign_member_csr(role, &m1.node, &node_csr(&own).unwrap(), now)
            .unwrap()
    };
    let controller = issue(MemberServer::Controller);
    let platform = issue(MemberServer::Platform);
    let server =
        WebPkiServerVerifier::builder_with_provider(roots(ca.cert_der()).unwrap(), provider())
            .build()
            .unwrap();
    let verify = |der: &[u8], dns: &str| {
        server.verify_server_cert(
            &CertificateDer::from(der.to_vec()),
            &[],
            &ServerName::try_from(dns.to_owned()).unwrap(),
            &[],
            unix(now),
        )
    };
    for der in [&m1.issued.cert_der, &controller.cert_der] {
        for dns in [CONTROLLER_NAME, API_NAME, PLATFORM_NAME] {
            assert_eq!(why(&verify(der, dns).unwrap_err()), "name", "{dns}");
        }
    }
    // The operators' API's is that one's on every member, as the shared name intends, and never the
    // customers' API's.
    verify(&platform.cert_der, PLATFORM_NAME).unwrap();
    for dns in [CONTROLLER_NAME, API_NAME] {
        assert_eq!(
            why(&verify(&platform.cert_der, dns).unwrap_err()),
            "name",
            "{dns}"
        );
    }

    let client =
        WebPkiClientVerifier::builder_with_provider(roots(ca.cert_der()).unwrap(), provider())
            .build()
            .unwrap();
    let verify =
        |der: &[u8]| client.verify_client_cert(&CertificateDer::from(der.to_vec()), &[], unix(now));
    assert_eq!(why(&verify(&controller.cert_der).unwrap_err()), "purpose");
    assert_eq!(why(&verify(&platform.cert_der).unwrap_err()), "purpose");
    verify(&m1.issued.cert_der).unwrap();
}

/// Every TLS verifier in the workspace is one of these files: a new one (or a `dangerous()`
/// configuration, which is how rustls takes one) must be reviewed and added here, so that no
/// server is accepted by its chain alone (or a name pattern) without anyone noticing.
#[test]
fn no_verifier_accepts_a_server_by_its_chain_alone() {
    // The exemption is per file, not per verifier: a new verifier written in one of these files
    // passes this test unseen, so a change that adds one there needs the same review.
    const REVIEWED: &[&str] = &[
        // The join's CA discovery: WebPKI with `controller.torngat`, once the pinned CA is found.
        "crates/agent/src/join.rs",
        // `torngat ca download`: a server verifier that refuses every server; it only keeps the chain
        // presented, of which one certificate is written if its SHA-256 is the one given.
        "crates/cli/src/http.rs",
        // The administrator's client verifier on the API: no issuer by design; it checks the
        // handshake's proof of the key, and every request compares the key with the stored ones.
        "crates/pki/src/admin.rs",
        // The peer dialer and listener: WebPKI, then the exact peer profile and the recorded key.
        // The recovery's probe (`peer_probe_config`): WebPKI for the name the server's own peer
        // certificate names, then the peer profile; it reports what it saw and authenticates no
        // member (`a_probe_sees_any_member_of_its_cluster_and_no_other`,
        // `the_probe_s_tls_is_used_only_by_the_probe`).
        "crates/pki/src/member.rs",
    ];
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut found = Vec::new();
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
            if path.extension().is_none_or(|e| e != "rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let marks = [
                ["ServerCert", "Verifier for"].concat(),
                ["ClientCert", "Verifier for"].concat(),
                [".danger", "ous()"].concat(),
            ];
            if marks.iter().any(|m| text.contains(m.as_str())) {
                let rel = path
                    .strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                found.push(rel);
            }
        }
    }
    found.sort();
    let unreviewed: Vec<_> = found
        .iter()
        .filter(|f| !REVIEWED.contains(&f.as_str()))
        .collect();
    assert!(
        unreviewed.is_empty(),
        "TLS verifiers not reviewed: {unreviewed:?}"
    );
    // The scan sees the ones it knows of.
    assert_eq!(found, REVIEWED);
}

/// What rustls does on resumption, which the peer listener's caller must make up for: the listener
/// checks neither a resumed session's age nor its certificate's validity, and each resumption gets
/// fresh tickets carrying the first certificate. Only the dialer drops a ticket, 24 hours after it
/// got it by its own clock (the lifetime the listener gives tickets it keeps itself). So a member
/// that resumes at least once a day keeps its first certificate past its expiry.
#[test]
fn a_resumed_session_keeps_its_first_certificate_past_its_expiry() {
    let ca = Ca::generate().unwrap();
    let issued_at = at(T);
    let v = Validity::starting(issued_at, MEMBER_LIFETIME);
    let (m1, m2) = (
        Member::new(&ca, "m1", issued_at),
        Member::new(&ca, "m2", issued_at),
    );
    let (server_clock, client_clock) = (Clock::new(issued_at), Clock::new(issued_at));
    let s =
        Arc::new(peer_server_config_at(ca.cert_der(), m1.cert(&ca), server_clock.clone()).unwrap());
    let client = |clock: Arc<Clock>| {
        Arc::new(
            peer_client_config_at(ca.cert_der(), m2.cert(&ca), &m1.node, &m1.spki(), clock)
                .unwrap(),
        )
    };
    let c = client(client_clock.clone());
    let (first, _) = handshake(&c, &s, "m1.peer.torngat").unwrap();
    assert_eq!(first.handshake_kind(), Some(HandshakeKind::Full));
    let resumed_with_the_first_certificate = |when: &str| {
        let (client, server) = handshake(&c, &s, "m1.peer.torngat").unwrap();
        assert_eq!(
            client.handshake_kind(),
            Some(HandshakeKind::Resumed),
            "{when}"
        );
        assert_eq!(
            server.peer_certificates().unwrap()[0].as_ref(),
            m2.issued.cert_der.as_slice(),
            "{when}"
        );
    };

    // The listener's clock alone moves (the dialer's ticket is an hour old by its own): a day before
    // and a day after the certificates expire, the listener resumes the session.
    client_clock.set(issued_at + Duration::hours(1));
    for now in [
        v.not_after - Duration::days(1),
        v.not_after + Duration::days(1),
    ] {
        server_clock.set(now);
        resumed_with_the_first_certificate(&format!("listener at {now}"));
    }

    // Both clocks move, a resumption every 20 hours: each one renews the dialer's tickets, so the
    // session outlives its certificates.
    let mut now = issued_at + Duration::hours(1);
    while now <= v.not_after + Duration::days(1) {
        now += Duration::hours(20);
        server_clock.set(now);
        client_clock.set(now);
        resumed_with_the_first_certificate(&format!("both at {now}"));
    }

    // A full handshake then is refused: the listener's certificate has expired.
    let fresh = client(client_clock.clone());
    assert_eq!(
        refused(handshake(&fresh, &s, "m1.peer.torngat")),
        (Side::Client, "expired")
    );
}

/// The recovery's probe ([`peer_probe_config`]) completes a handshake with any member of the
/// cluster CA whose key the server proves, and says whether it is the member and key recorded. A
/// peer certificate of the cluster CA that fails on time only (expired, not valid yet) fails the
/// handshake and is seen as such; any other certificate the cluster CA signed (another profile)
/// fails it and is seen as the cluster's (owner's decision, 2026-12-08); one of another CA, expired
/// or not, fails it and is seen as a stranger.
#[test]
fn a_probe_sees_any_member_of_its_cluster_and_no_other() {
    let now = OffsetDateTime::now_utc();
    // A CA of a year ago, so that a certificate that expired is inside its validity.
    let ca = Ca::generate_at(now - Duration::days(365)).unwrap();
    let (m1, m2, m3) = (
        Member::new(&ca, "m1", now),
        Member::new(&ca, "m2", now),
        Member::new(&ca, "m3", now),
    );
    let probe = |server: &Member, server_ca: &Ca, spki: &str| {
        let (c, seen) = peer_probe_config(ca.cert_der(), m2.cert(&ca), &m1.node, spki).unwrap();
        let s = peer_server_config(server_ca.cert_der(), server.cert(server_ca)).unwrap();
        let ok = handshake(&Arc::new(c), &Arc::new(s), "m1.peer.torngat").is_ok();
        let seen = seen.lock().unwrap().clone();
        (ok, seen)
    };
    let member = |m: &Member, recorded| {
        Some(ProbeSeen::Member {
            node: m.node.clone(),
            recorded,
        })
    };
    assert_eq!(probe(&m1, &ca, &m1.spki()), (true, member(&m1, true)));
    assert_eq!(probe(&m3, &ca, &m1.spki()), (true, member(&m3, false)));
    assert_eq!(
        probe(&m1, &ca, &m3.spki()),
        (true, member(&m1, false)),
        "another key"
    );
    let expired = Member::new(&ca, "m1", now - MEMBER_LIFETIME - Duration::days(2));
    assert_eq!(
        probe(&expired, &ca, &m1.spki()),
        (
            false,
            Some(ProbeSeen::OutOfTime {
                node: m1.node.clone()
            })
        ),
        "expired"
    );
    let early = Member::new(&ca, "m1", now + Duration::days(2));
    assert_eq!(
        probe(&early, &ca, &m1.spki()),
        (
            false,
            Some(ProbeSeen::OutOfTime {
                node: m1.node.clone()
            })
        ),
        "not valid yet: this node's clock is behind"
    );
    let other = Ca::generate().unwrap();
    let stranger = Member::new(&other, "m1", now);
    assert_eq!(
        probe(&stranger, &other, &m1.spki()),
        (false, Some(ProbeSeen::Stranger)),
        "another CA"
    );
    let old_stranger = Member::new(&other, "m1", now - MEMBER_LIFETIME - Duration::days(2));
    assert_eq!(
        probe(&old_stranger, &other, &m1.spki()),
        (false, Some(ProbeSeen::Stranger)),
        "another CA's expired certificate"
    );

    // Any chain and key as the server.
    use ExtendedKeyUsagePurpose::ServerAuth;
    let served = |chain: Vec<CertificateDer<'static>>, key: &KeyPair| {
        let (c, seen) =
            peer_probe_config(ca.cert_der(), m2.cert(&ca), &m1.node, &m1.spki()).unwrap();
        let ok = handshake(
            &Arc::new(c),
            &any_server(chain, key, now),
            "m1.peer.torngat",
        )
        .is_ok();
        let seen = seen.lock().unwrap().clone();
        (ok, seen)
    };
    let cluster = (false, Some(ProbeSeen::Cluster));
    let node = ca
        .sign_node_csr(&node_csr(&m1.key).unwrap(), &m1.node)
        .unwrap();
    assert_eq!(served(chain(&ca, &node), &m1.key), cluster, "node");
    for role in [MemberServer::Controller, MemberServer::Platform] {
        let own = node_key().unwrap();
        let issued = ca
            .sign_member_csr(role, &m1.node, &node_csr(&own).unwrap(), now)
            .unwrap();
        assert_eq!(served(chain(&ca, &issued), &own), cluster, "{role:?}");
    }
    let shared = ca.issue_controller().unwrap();
    let k = KeyPair::from_pem(shared.key_pem.as_deref().unwrap()).unwrap();
    assert_eq!(served(chain(&ca, &shared), &k), cluster, "shared");
    let (server_only, k) = misissued(&ca, &["m1.peer.torngat"], &[ServerAuth], now);
    assert_eq!(
        served(chain(&ca, &server_only), &k),
        cluster,
        "the peer name, server authentication only"
    );
    // Another CA's (with the same subject as every cluster CA's): a stranger, whatever profile.
    let foreign = other
        .sign_node_csr(&node_csr(&m1.key).unwrap(), &m1.node)
        .unwrap();
    assert_eq!(
        served(chain(&other, &foreign), &m1.key),
        (false, Some(ProbeSeen::Stranger)),
        "another CA's node certificate"
    );
}

/// The probe's TLS, which authenticates no member, is used only by the recovery's probe:
/// `peer_probe_config` and `ProbeSeen` appear only in this module, its tests and
/// `crates/torngatd/src/recover.rs`.
#[test]
fn the_probe_s_tls_is_used_only_by_the_probe() {
    const ALLOWED: &[&str] = &[
        "crates/pki/src/member.rs",
        "crates/pki/src/member/tests.rs",
        "crates/torngatd/src/recover.rs",
    ];
    let marks = [
        ["peer_probe", "_config"].concat(),
        ["Probe", "Seen"].concat(),
    ];
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut found = Vec::new();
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
            if path.extension().is_none_or(|e| e != "rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            if marks.iter().any(|m| text.contains(m.as_str())) {
                let rel = path.strip_prefix(&root).unwrap().to_string_lossy();
                found.push(rel.into_owned());
            }
        }
    }
    found.sort();
    let outside: Vec<_> = found
        .iter()
        .filter(|f| !ALLOWED.contains(&f.as_str()))
        .collect();
    assert!(outside.is_empty(), "the probe's TLS used in {outside:?}");
    assert!(
        found.iter().any(|f| f == "crates/torngatd/src/recover.rs"),
        "the check sees the probe: {found:?}"
    );
}
