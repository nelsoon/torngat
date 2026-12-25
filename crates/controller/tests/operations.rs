//! The controller program's operations that sign (#144 S2-3a-1): `Node.RenewCertificate` and
//! `Member.FirstCertificates`, called as the control service calls them, on the serving program's
//! handle (`Controller.seam`, given the operations by `Controller::with_ca`). Each checks its
//! evidence on its own reads: the renewal reads the node record and the identity itself and takes
//! no identity from its caller; the first certificates pin before they sign. Over the control
//! endpoint: `tests/renewal.rs`, `tests/member_certs.rs`; the functions they call:
//! `tests/leader_guards.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{Env, env_with, n, node_cfg, node_uid, set_phase};
use time::OffsetDateTime;
use torngat_api::node::MemberKind;
use torngat_controller::keys;
use torngat_seam::OpError;
use torngat_store::{Precondition, StoreError};

/// The CSR of `cfg`'s node key.
fn csr_of(cfg: &torngat_agent::AgentConfig) -> Vec<u8> {
    #[allow(irrefutable_let_patterns)]
    let torngat_agent::NodeKey::File(pem) = &cfg.key else {
        unreachable!()
    };
    let key = torngat_pki::ca::parse_node_key(std::str::from_utf8(pem).unwrap()).unwrap();
    torngat_pki::ca::node_csr(&key).unwrap()
}

/// A CSR for a key of its own.
fn fresh_csr() -> Vec<u8> {
    torngat_pki::ca::node_csr(&torngat_pki::ca::node_key().unwrap()).unwrap()
}

/// `node`'s identity as stored: its value and revision.
async fn identity(e: &Env, node: &str) -> torngat_store::Versioned {
    e.store
        .get(&keys::node_identity(&n(node)).unwrap())
        .await
        .unwrap()
        .unwrap()
}

/// `node`'s identity, as another enrollment of its name (another node id) holds it.
async fn enrolled_again(e: &Env, node: &str) {
    let mut ident = e.identity(node).await;
    ident.node_uid = Some(uuid::Uuid::now_v7());
    e.store
        .put(
            keys::node_identity(&n(node)).unwrap(),
            serde_json::to_vec(&ident).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
}

fn denied(r: Result<impl std::fmt::Debug, OpError>, message: &str) {
    match r {
        Err(OpError::Denied(m)) => assert_eq!(m, message),
        r => panic!("not denied ({message}): {r:?}"),
    }
}

/// N4 a: the operation takes the node's name, the caller's enrollment id and the CSR, and reads
/// the identity itself: an identity of another enrollment of the name (another id, or the name
/// joined again since) is refused, and so is a CSR of another key; nothing is written. The
/// caller's enrollment and key: a certificate for the recorded key, its expiry recorded, and an
/// answer that holds no private key (a chain and a time only).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_renewal_reads_the_identity_itself() {
    let e = env().await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let before = identity(&e, "n1").await;
    let seam = &e.ctl.seam;
    seam.renews_certificates().unwrap();

    // Another id than the identity's.
    let r = seam
        .renew_certificate(n("n1"), uuid::Uuid::now_v7(), csr_of(&cfg))
        .await;
    denied(r, "node is not enrolled");
    // A CSR of another key.
    let r = seam
        .renew_certificate(n("n1"), node_uid("n1"), fresh_csr())
        .await;
    denied(r, "the CSR is not for the key this node is enrolled with");
    // A CSR that does not parse.
    let r = seam
        .renew_certificate(n("n1"), node_uid("n1"), b"junk".to_vec())
        .await;
    assert!(matches!(r, Err(OpError::Invalid(_))), "{r:?}");
    // A name with no identity.
    let r = seam
        .renew_certificate(n("n9"), node_uid("n9"), fresh_csr())
        .await;
    denied(r, "node is not enrolled with this key");
    assert_eq!(identity(&e, "n1").await, before, "nothing written");

    // The caller's enrollment and key.
    let got = seam
        .renew_certificate(n("n1"), node_uid("n1"), csr_of(&cfg))
        .await
        .unwrap();
    let leaf = torngat_pki::pem_certs(got.chain_pem.as_bytes())
        .unwrap()
        .remove(0);
    let after = e.identity("n1").await;
    assert_eq!(
        torngat_pki::spki_sha256(&leaf).unwrap(),
        after.spki_sha256,
        "the recorded key"
    );
    assert!(torngat_pki::issued_by(&leaf, e.ca.cert_der()));
    assert_eq!(after.not_after, got.not_after, "its expiry recorded");
    assert_eq!(
        torngat_pki::Validity::of(&leaf).unwrap().not_after,
        got.not_after
    );
    // The answer is a chain and a time: no field of it can hold a key.
    let torngat_seam::Certificate {
        chain_pem,
        not_after: _,
    } = got;
    assert!(!chain_pem.contains("PRIVATE KEY"));

    // The name joined again since: the caller's id no longer admits it.
    enrolled_again(&e, "n1").await;
    let joined = identity(&e, "n1").await;
    let r = seam
        .renew_certificate(n("n1"), node_uid("n1"), csr_of(&cfg))
        .await;
    denied(r, "node is not enrolled");
    assert_eq!(identity(&e, "n1").await, joined, "nothing written");
    e.store.shutdown().await.unwrap();
}

/// A node being removed (decommissioned first) gets no certificate from the operation, and its
/// identity stays as it was. The refusal says so first, also when the identity is of another
/// enrollment: the order of the control service's checks before the operation (#144 S2-3a-1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_decommissioned_node_gets_no_renewal_from_the_operation() {
    let e = env().await;
    let cfg = node_cfg(&e, "n1", "active").await;
    set_phase(&e, "n1", "decommissioned").await;
    let before = identity(&e, "n1").await;
    let seam = &e.ctl.seam;
    let r = seam
        .renew_certificate(n("n1"), node_uid("n1"), csr_of(&cfg))
        .await;
    denied(r, "node is decommissioned");
    let r = seam
        .renew_certificate(n("n1"), uuid::Uuid::now_v7(), csr_of(&cfg))
        .await;
    denied(r, "node is decommissioned");
    assert_eq!(identity(&e, "n1").await, before, "nothing written");
    // Back in service: renewed.
    set_phase(&e, "n1", "active").await;
    seam.renew_certificate(n("n1"), node_uid("n1"), csr_of(&cfg))
        .await
        .unwrap();
    e.store.shutdown().await.unwrap();
}

/// The operation's write is a compare-and-swap on the identity it read: an identity written
/// between that read and the write (here, while the operation reads the node record, after the
/// identity) gives no certificate (`ABORTED` to the node: try again), and the identity stays as the
/// other writer left it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_identity_changed_between_the_operation_s_read_and_its_write_gives_no_certificate() {
    let e = env().await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let (reached, release) = e.store.pause_next_get(keys::node(&n("n1")).unwrap());
    let seam = e.ctl.seam.clone();
    let csr = csr_of(&cfg);
    let renewal =
        tokio::spawn(async move { seam.renew_certificate(n("n1"), node_uid("n1"), csr).await });
    reached.await.unwrap();
    // The same identity, written again: a new revision.
    let ident = e.identity("n1").await;
    e.store
        .put(
            keys::node_identity(&n("n1")).unwrap(),
            serde_json::to_vec(&ident).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    let written = identity(&e, "n1").await;
    release.send(()).unwrap();
    match renewal.await.unwrap() {
        Err(OpError::Conflict(m)) => assert_eq!(m, "the node's identity changed, retry"),
        r => panic!("{r:?}"),
    }
    assert_eq!(
        identity(&e, "n1").await,
        written,
        "as the other writer left it"
    );
    e.store.shutdown().await.unwrap();
}

/// A member whose record names `cert`'s key, as `init` makes the first one: `c1`, a controller,
/// member 1.
async fn first_member(e: &Env, cert: &[u8]) {
    torngat_members::init_first(
        &e.store,
        torngat_members::NewMember {
            node: n("c1"),
            kind: MemberKind::Controller,
            address: None,
            spki_sha256: torngat_pki::spki_sha256(cert).unwrap(),
        },
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
}

/// A self-signed certificate for a key of its own: what a node authenticated its control
/// connection with, as the member record names it.
fn node_cert() -> Vec<u8> {
    let key = torngat_pki::ca::node_key().unwrap();
    rcgen::CertificateParams::new(Vec::<String>::new())
        .unwrap()
        .self_signed(&key)
        .unwrap()
        .der()
        .to_vec()
}

/// A member key's CSR and the hash of its key.
fn member_csr() -> (Vec<u8>, String) {
    let csr = fresh_csr();
    let hash = torngat_pki::ca::csr_spki_sha256(&csr).unwrap();
    (csr, hash)
}

async fn pinned(e: &Env, id: u64) -> Option<String> {
    torngat_members::read(&e.store)
        .await
        .unwrap()
        .pin(id)
        .map(str::to_owned)
}

/// The leadership guard through the operations, as `tests/leader_guards.rs` pins it for the
/// functions: while the leadership is not confirmed (a leader just deposed), neither signs; the
/// renewal leaves the identity's revision as it was and the member's key is not pinned; the
/// refusal is the store's (`UNAVAILABLE` to the node). Confirmed again, both sign.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_operations_sign_only_for_the_confirmed_leader() {
    let e = env().await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let cert = node_cert();
    first_member(&e, &cert).await;
    let (peer, _) = member_csr();
    let before = identity(&e, "n1").await;
    let seam = &e.ctl.seam;
    e.store.refuse_confirmations(true);
    let r = seam
        .renew_certificate(n("n1"), node_uid("n1"), csr_of(&cfg))
        .await;
    assert!(
        matches!(r, Err(OpError::Store(StoreError::NotLeader { .. }))),
        "{r:?}"
    );
    assert_eq!(identity(&e, "n1").await.revision, before.revision);
    let r = seam
        .first_certificates(n("c1"), cert.clone(), peer.clone(), Vec::new())
        .await;
    assert!(matches!(r, Err(OpError::Unavailable(_))), "{r:?}");
    assert_eq!(pinned(&e, 1).await, None, "nothing pinned");
    e.store.refuse_confirmations(false);
    seam.renew_certificate(n("n1"), node_uid("n1"), csr_of(&cfg))
        .await
        .unwrap();
    let got = seam
        .first_certificates(n("c1"), cert, peer, Vec::new())
        .await
        .unwrap();
    assert_eq!(got.member, 1);
    e.store.shutdown().await.unwrap();
}

/// `Member.FirstCertificates` pins the member's peer key before it signs: held right after the
/// pin's write, the operation has answered nothing and the pin is there. The certificate is for
/// that key; a controller certificate is refused to a voter, as today. A second key is refused and leaves the
/// pin as it was (`PERMISSION_DENIED` to the node, the message of today).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_certificates_pin_before_they_sign_through_the_operation() {
    let e = env().await;
    let cert = node_cert();
    first_member(&e, &cert).await;
    let (k1, h1) = member_csr();
    let (reached, release) = e
        .store
        .pause_after_next_put(torngat_members::pin_key(1).unwrap());
    let seam = e.ctl.seam.clone();
    let (c, k) = (cert.clone(), k1.clone());
    let first =
        tokio::spawn(async move { seam.first_certificates(n("c1"), c, k, Vec::new()).await });
    reached.await.unwrap();
    assert_eq!(pinned(&e, 1).await, Some(h1.clone()), "pinned first");
    assert!(
        !first.is_finished(),
        "nothing signed before the pin is written"
    );
    release.send(()).unwrap();
    let got = first.await.unwrap().unwrap();
    assert_eq!(got.member, 1);
    assert!(got.controller.is_none(), "not asked");
    let leaf = torngat_pki::pem_certs(got.peer.chain_pem.as_bytes())
        .unwrap()
        .remove(0);
    assert_eq!(torngat_pki::spki_sha256(&leaf).unwrap(), h1);
    assert!(torngat_pki::issued_by(&leaf, e.ca.cert_der()));
    // A controller certificate for a voter (it signs its own): refused, today's message.
    let (ctl_csr, _) = member_csr();
    let r = e
        .ctl
        .seam
        .first_certificates(n("c1"), cert.clone(), k1.clone(), ctl_csr)
        .await;
    denied(
        r,
        "a controller certificate is issued only to a controller member that is a learner or \
         ready",
    );

    // A second key: refused, the pin unchanged.
    let (k2, _) = member_csr();
    let r = e
        .ctl
        .seam
        .first_certificates(n("c1"), cert, k2, Vec::new())
        .await;
    denied(r, "another peer key is pinned for this member");
    assert_eq!(pinned(&e, 1).await, Some(h1));
    e.store.shutdown().await.unwrap();
}

/// The leaf (DER) of a chain (PEM).
fn leaf_of(chain_pem: &str) -> Vec<u8> {
    torngat_pki::pem_certs(chain_pem.as_bytes())
        .unwrap()
        .remove(0)
}

/// A certificate's to-be-signed part (DER) with its serial's 16 bytes blanked.
fn tbs_without_serial(der: &[u8]) -> Vec<u8> {
    let (_, c) = x509_parser::parse_x509_certificate(der).unwrap();
    let serial = c.tbs_certificate.raw_serial().to_vec();
    assert_eq!(serial.len(), 16);
    let mut tbs = c.tbs_certificate.as_ref().to_vec();
    let at = tbs.windows(16).position(|w| w == serial).unwrap();
    tbs[at..at + 16].fill(0);
    tbs
}

thread_local! {
    /// What this thread logged since [`logged`] began to capture it; `None`: not capturing.
    static CAPTURED: std::cell::RefCell<Option<Vec<u8>>> = const { std::cell::RefCell::new(None) };
}

/// The log's writer: to this thread's capture, if it captures; else nowhere.
struct ThisThread;

impl std::io::Write for ThisThread {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        CAPTURED.with_borrow_mut(|c| {
            if let Some(c) = c {
                c.extend_from_slice(b);
            }
        });
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Sets this program's one subscriber, once, before its test logs anything ([`env`]): torngat's
/// lines, written to the capture of the thread that logs ([`ThisThread`]). tracing caches each
/// callsite's interest when it is first reached; with a subscriber of the test's thread alone
/// (`with_default` in [`logged`]) a callsite first reached on another thread meanwhile could be
/// cached as of no interest, and the test's line was lost (3 runs of 20 under load, #139). This
/// subscriber's interest does not depend on the thread, and it is there before any callsite.
fn subscriber() {
    use tracing_subscriber::Layer;
    use tracing_subscriber::layer::SubscriberExt;
    static SET: std::sync::Once = std::sync::Once::new();
    SET.call_once(|| {
        let layer = tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(|| ThisThread)
            .with_filter(tracing_subscriber::EnvFilter::new("torngat=trace"));
        tracing::subscriber::set_global_default(tracing_subscriber::registry().with(layer))
            .unwrap();
    });
}

/// The test environment, after the program's subscriber ([`subscriber`]).
async fn env() -> Env {
    subscriber();
    env_with(Vec::new(), false, false).await
}

/// What is written to the log while `f` runs on this thread.
fn logged<T>(f: impl FnOnce() -> T) -> (T, String) {
    subscriber();
    CAPTURED.set(Some(Vec::new()));
    let out = f();
    let text = String::from_utf8(CAPTURED.take().unwrap()).unwrap();
    (out, text)
}

const ROLES: [torngat_pki::ServerRole; 3] = [
    torngat_pki::ServerRole::Controller,
    torngat_pki::ServerRole::Api,
    torngat_pki::ServerRole::Platform,
];

/// The handle of the caller that may ask the certificate of `role`: the operators' and the
/// customers' (#571) for theirs, else the serving program's.
fn asks(e: &Env, role: torngat_pki::ServerRole) -> torngat_seam::Seam {
    let seam = e.ctl.seam.clone();
    match role {
        torngat_pki::ServerRole::Platform => seam.of_caller(torngat_seam::Caller::Platform),
        torngat_pki::ServerRole::Api => seam.of_caller(torngat_seam::Caller::Tenant),
        torngat_pki::ServerRole::Controller => seam,
    }
}

/// #144 Q364 c: `Server.Certificate` signs a server certificate for the CSR's key under the
/// role's one name: a chain of the leaf and the CA. Through the operation's function with a
/// fixed clock it is, but for its serial, the certificate the CA signed from the key itself
/// before (`Ca::reissue_server`, `LEAF_LIFETIME` from that time, backdated five minutes). Its
/// one log line names the role and the key's digest, and holds no PEM.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_certificate_is_signed_for_the_csr_s_key_under_the_role_s_name() {
    let e = env().await;
    for role in ROLES {
        let key = torngat_pki::ca::node_key().unwrap();
        let csr = torngat_pki::ca::node_csr(&key).unwrap();
        let got = asks(&e, role)
            .server_certificate(role, csr.clone())
            .await
            .unwrap();
        let certs = torngat_pki::pem_certs(got.chain_pem.as_bytes()).unwrap();
        assert_eq!(certs.len(), 2, "the leaf and the CA");
        assert_eq!(certs[1], e.ca.cert_der());
        let leaf = &certs[0];
        assert!(torngat_pki::issued_by(leaf, e.ca.cert_der()));
        assert_eq!(
            torngat_pki::spki_der(leaf).unwrap(),
            torngat_pki::ca::csr_spki_der(&csr).unwrap(),
            "the CSR's key"
        );
        assert_eq!(
            torngat_pki::subject(leaf).unwrap(),
            torngat_pki::subject(&e.ca.issue_server(role).unwrap().cert_der).unwrap()
        );
        assert_eq!(
            torngat_pki::Validity::of(leaf).unwrap().not_after,
            got.not_after
        );
        assert!(!got.chain_pem.contains("PRIVATE KEY"));

        // The function, at a fixed time: today's certificate.
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap()
            + time::Duration::milliseconds(250);
        let (signed, log) =
            logged(|| torngat_controller::signing::server_certificate(&e.ca, role, &csr, now));
        let signed = signed.unwrap();
        let v = torngat_pki::Validity::starting(now, torngat_pki::LEAF_LIFETIME);
        let before = e.ca.reissue_server(role, &key.serialize_pem(), v).unwrap();
        let leaf = leaf_of(&signed.chain_pem);
        assert_eq!(
            tbs_without_serial(&leaf),
            tbs_without_serial(&before.cert_der)
        );
        assert_eq!(signed.not_after, v.not_after);
        assert!(log.contains("server certificate signed"), "{log}");
        assert!(log.contains(role.dns_name()), "{log}");
        assert!(
            log.contains(&torngat_pki::ca::csr_spki_sha256(&csr).unwrap()),
            "{log}"
        );
        assert!(!log.contains("-----BEGIN"), "{log}");
        assert_eq!(log.lines().count(), 1, "{log}");
    }
    e.store.shutdown().await.unwrap();
}

/// The body of `fn <name>(` in `src`, to the end of its block (`\n    }\n` for a method,
/// `\n}\n` for a free function).
fn body<'a>(src: &'a str, start: &str, end: &str) -> &'a str {
    let at = src.find(start).unwrap_or_else(|| panic!("{start}"));
    let b = &src[at..];
    &b[..b.find(end).expect("its end")]
}

/// #144 Q364 c, by design (docs/SECURITY-NOTES.md, **leader-only work**): `Server.Certificate`
/// confirms no leadership and reads no store, so that a voter that does not lead, a controller
/// promoted while still a learner and a leader just deposed renew their own server
/// certificates. While the leadership is not confirmed it signs, and `Node.RenewCertificate`, in
/// the same state, is refused. A source check of both its bodies: neither names a store.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_voter_that_does_not_lead_gets_its_server_certificates() {
    let e = env().await;
    let cfg = node_cfg(&e, "n1", "active").await;
    e.store.refuse_confirmations(true);
    let r = e
        .ctl
        .seam
        .renew_certificate(n("n1"), node_uid("n1"), csr_of(&cfg))
        .await;
    assert!(
        matches!(r, Err(OpError::Store(StoreError::NotLeader { .. }))),
        "{r:?}"
    );
    for role in ROLES {
        let got = asks(&e, role)
            .server_certificate(role, fresh_csr())
            .await
            .unwrap();
        assert!(torngat_pki::issued_by(
            &leaf_of(&got.chain_pem),
            e.ca.cert_der()
        ));
    }
    e.store.refuse_confirmations(false);
    let src = include_str!("../src/signing.rs");
    for b in [
        body(src, "\npub fn server_certificate(", "\n}\n"),
        body(src, "\n    fn server_certificate(", "\n    }\n"),
    ] {
        assert!(b.contains("server_certificate"), "{b}");
        for word in ["store", "Store", "confirm_leader", "Joins", "joins"] {
            assert!(!b.contains(word), "names {word}: {b}");
        }
    }
    e.store.shutdown().await.unwrap();
}

/// #144 Q364 c: a CSR that does not parse, and one of a key the CA does not sign (Ed25519), are
/// `Invalid` (`INVALID_ARGUMENT`, as a renewal's CSR): nothing is signed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_server_certificate_s_refusals() {
    let e = env().await;
    let ed = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let ed_csr = rcgen::CertificateParams::new(Vec::<String>::new())
        .unwrap()
        .serialize_request(&ed)
        .unwrap()
        .der()
        .to_vec();
    for role in ROLES {
        for csr in [b"junk".to_vec(), ed_csr.clone(), vec![0u8; 4097]] {
            let r = asks(&e, role).server_certificate(role, csr).await;
            assert!(matches!(r, Err(OpError::Invalid(_))), "{role:?}: {r:?}");
        }
    }
    e.store.shutdown().await.unwrap();
}

/// #144 Q364 c, the stated limit (S2-N7): the operation checks the CSR's signature and nothing
/// else. It keeps no record of the keys it signed for and has no bound: two keys in a row for one
/// role are both signed, and the first key again for the other role.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_operation_signs_for_any_key_its_caller_proves() {
    let e = env().await;
    let (first, second) = (fresh_csr(), fresh_csr());
    let role = torngat_pki::ServerRole::Controller;
    for (role, csr) in [
        (role, &first),
        (role, &second),
        (torngat_pki::ServerRole::Api, &first),
    ] {
        let got = asks(&e, role).server_certificate(role, csr.clone()).await;
        assert_eq!(
            torngat_pki::spki_der(&leaf_of(&got.unwrap().chain_pem)).unwrap(),
            torngat_pki::ca::csr_spki_der(csr).unwrap()
        );
    }
    e.store.shutdown().await.unwrap();
}
