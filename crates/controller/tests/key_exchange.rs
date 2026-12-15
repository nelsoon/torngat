//! The key exchange of the controller's endpoints and of their clients: two endpoints of this
//! release settle on the hybrid X25519 + ML-KEM-768 (`torngat_pki::tls`), on the control endpoint
//! (the agent's connector, with its node certificate) and on the join endpoint (the agent's CA
//! discovery and its join channel); a peer of the previous release (which offered the classical
//! exchanges only) still connects on both sides: a client of the previous release with P-384,
//! which an endpoint of this release ranks before X25519 (rustls' rank, since 0.23.49), a client of
//! this release with X25519, which an endpoint of the previous release chose.
//!
//! The servers are the controller's own TLS (`tls::server_config` behind `tls::incoming`), which
//! the API's listeners share (`tls::api_incoming`; the CLI's side is in `crates/cli/tests`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{HandshakeKind, NamedGroup};
use tokio::sync::mpsc;
use tokio_stream::StreamExt;
use torngat_api::Name;
use torngat_controller::tls::{self, CertSlot, Handshakes};
use torngat_pki::{CONTROLLER_NAME, Ca, Issued, JoinToken};

const LIMITS: Handshakes = Handshakes {
    max: 8,
    timeout: Duration::from_secs(5),
};

/// The provider of the previous release in what it offers only: [`torngat_pki::tls::provider`]
/// without the hybrid, so the classical exchanges its ring backend offered (X25519, P-256, P-384),
/// in its order. Its crypto (key exchanges, cipher suites, signature checks, random generator) is
/// our aws-lc-rs, not ring's: these tests show that those offers still connect, not
/// interoperability with ring's own code.
fn previous_release() -> Arc<CryptoProvider> {
    let mut p = (*torngat_pki::tls::provider()).clone();
    p.kx_groups
        .retain(|g| g.name() != NamedGroup::X25519MLKEM768);
    Arc::new(p)
}

/// A controller of the previous release, in the group it chose. Its rustls (0.23.48 and before)
/// took the first group of the client's list that it had: X25519, for a client of either release.
/// rustls 0.23.49 ranks the groups itself (P-384 before X25519, whatever either side's order), so
/// [`previous_release`] as a server would choose P-384, which the previous release never did.
/// Limited to X25519, the stand-in chooses as the previous release did, for a client that offers
/// X25519 (every use here); not for a client without it.
fn previous_release_server() -> Arc<CryptoProvider> {
    let mut p = (*previous_release()).clone();
    p.kx_groups.retain(|g| g.name() == NamedGroup::X25519);
    Arc::new(p)
}

fn chain(issued: &Issued) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(issued.chain_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
}

fn key(issued: &Issued) -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_slice(issued.key_pem.as_ref().unwrap().as_bytes()).unwrap()
}

fn roots(ca: &Ca) -> Arc<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca.cert_der().to_vec()))
        .unwrap();
    Arc::new(roots)
}

/// `config` behind the controller's accept loop on loopback: its address, and the group of each
/// handshake that completed. The connections are kept open and never read: whatever the client
/// sends after the handshake goes unanswered.
async fn serve(config: rustls::ServerConfig) -> (String, mpsc::UnboundedReceiver<NamedGroup>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let mut conns = Box::pin(tls::incoming(l, config, LIMITS));
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut open = Vec::new();
        while let Some(Ok(s)) = conns.next().await {
            let group = s.get_ref().1.negotiated_key_exchange_group().unwrap();
            let _ = tx.send(group.name());
            open.push(s);
        }
    });
    (addr, rx)
}

/// The TLS of the controller's control endpoint (`client_ca`: node certificates required) or join
/// endpoint, with a controller certificate of `ca`.
fn controller_tls(ca: &Ca, client_ca: bool) -> rustls::ServerConfig {
    let issued = ca.issue_controller().unwrap();
    let slot = Arc::new(
        CertSlot::from_pem(
            issued.chain_pem.as_bytes(),
            issued.key_pem.unwrap().as_bytes(),
        )
        .unwrap(),
    );
    tls::server_config(slot, client_ca.then_some(ca.cert_pem().as_bytes())).unwrap()
}

/// The controller's control endpoint or join endpoint ([`controller_tls`]).
async fn endpoint(ca: &Ca, client_ca: bool) -> (String, mpsc::UnboundedReceiver<NamedGroup>) {
    serve(controller_tls(ca, client_ca)).await
}

/// A controller endpoint of the previous release: as `tls::server_config` was, choosing the key
/// exchange as it did ([`previous_release_server`]).
async fn previous_endpoint(
    ca: &Ca,
    client_ca: bool,
) -> (String, mpsc::UnboundedReceiver<NamedGroup>) {
    let issued = ca.issue_controller().unwrap();
    let b = rustls::ServerConfig::builder_with_provider(previous_release_server())
        .with_safe_default_protocol_versions()
        .unwrap();
    let b = if client_ca {
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            roots(ca),
            previous_release(),
        )
        .build()
        .unwrap();
        b.with_client_cert_verifier(verifier)
    } else {
        b.with_no_client_auth()
    };
    let mut config = b.with_single_cert(chain(&issued), key(&issued)).unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    serve(config).await
}

/// A node's credentials for the agent's connector to `addr`.
fn node(ca: &Ca, addr: &str) -> torngat_agent::AgentConfig {
    let issued = ca.issue_node(&Name::new("n1").unwrap()).unwrap();
    torngat_agent::AgentConfig {
        controller_url: format!("https://{addr}"),
        controller_name: CONTROLLER_NAME.into(),
        ca_pem: ca.cert_pem().as_bytes().to_vec(),
        cert_pem: issued.chain_pem.into_bytes(),
        key: torngat_agent::NodeKey::File(issued.key_pem.unwrap().into_bytes()),
        cert_path: None,
        reconnect: torngat_agent::backoff::Policy::AGENT,
        member: None,
        follow: None,
    }
}

/// The group of the next handshake, within 10 s.
async fn next(groups: &mut mpsc::UnboundedReceiver<NamedGroup>) -> NamedGroup {
    tokio::time::timeout(Duration::from_secs(10), groups.recv())
        .await
        .expect("a handshake")
        .unwrap()
}

/// The agent dials with its connector; what follows the handshake (HTTP/2 to a server that has
/// dropped the connection) does not matter here.
fn agent_dials(cfg: &torngat_agent::AgentConfig) {
    let connector = torngat_agent::Connector::new(cfg).unwrap();
    tokio::spawn(async move { connector.connect().await.map(|_| ()) });
}

/// The agent joins with a token pinning `ca`: its CA discovery, then its join channel.
fn agent_joins(ca: &Ca, addr: &str) {
    let token = JoinToken::generate().unwrap().encode(&ca.hash());
    let addr = addr.to_owned();
    let key = torngat_agent::NodeKey::File(
        ca.issue_node(&Name::new("n2").unwrap())
            .unwrap()
            .key_pem
            .unwrap()
            .into_bytes(),
    );
    tokio::spawn(async move {
        let n2 = Name::new("n2").unwrap();
        let root = torngat_agent::inventory::DiskProtection::NoMarker;
        torngat_agent::join::join(&addr, &token, &n2, &key, false, root)
            .await
            .map(|_| ())
    });
}

#[tokio::test]
async fn the_agent_and_the_control_endpoint_negotiate_the_hybrid_exchange() {
    let ca = Ca::generate().unwrap();
    let (addr, mut groups) = endpoint(&ca, true).await;
    agent_dials(&node(&ca, &addr));
    assert_eq!(next(&mut groups).await, NamedGroup::X25519MLKEM768);
}

#[tokio::test]
async fn the_agent_and_the_join_endpoint_negotiate_the_hybrid_exchange() {
    let ca = Ca::generate().unwrap();
    let (addr, mut groups) = endpoint(&ca, false).await;
    // The CA discovery alone.
    let found = torngat_agent::join::discover_ca(&addr, ca.hash())
        .await
        .unwrap();
    assert_eq!(found.as_ref(), ca.cert_der());
    assert_eq!(next(&mut groups).await, NamedGroup::X25519MLKEM768);
    // A join: the discovery again, then the channel that carries the token.
    agent_joins(&ca, &addr);
    assert_eq!(next(&mut groups).await, NamedGroup::X25519MLKEM768);
    assert_eq!(next(&mut groups).await, NamedGroup::X25519MLKEM768);
}

/// A node of the previous release dials the control endpoint of this one: it connects with P-384,
/// after one more round trip on its first connection (it sent an X25519 share only; it then
/// remembers P-384 in its session store). A node of this release dials a
/// controller of the previous one: it connects with X25519 (no extra round trip on a first
/// connection, or on one whose last server chose a classical group).
#[tokio::test]
async fn the_control_endpoint_and_a_peer_of_the_previous_release_connect_with_a_classical_exchange()
{
    let ca = Ca::generate().unwrap();

    let (addr, mut groups) = endpoint(&ca, true).await;
    let issued = ca.issue_node(&Name::new("n1").unwrap()).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(previous_release())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots(&ca))
        .with_client_auth_cert(chain(&issued), key(&issued))
        .unwrap();
    let tcp = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from(CONTROLLER_NAME).unwrap(), tcp)
        .await
        .unwrap();
    let client = tls.get_ref().1.negotiated_key_exchange_group().unwrap();
    assert_eq!(client.name(), NamedGroup::secp384r1);
    assert_eq!(
        tls.get_ref().1.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    assert_eq!(next(&mut groups).await, NamedGroup::secp384r1);

    let (addr, mut groups) = previous_endpoint(&ca, true).await;
    agent_dials(&node(&ca, &addr));
    assert_eq!(next(&mut groups).await, NamedGroup::X25519);
}

/// A node of this release joins through a controller of the previous one (its CA discovery and its
/// join channel), with X25519.
#[tokio::test]
async fn the_agent_joins_through_a_controller_of_the_previous_release_with_x25519() {
    let ca = Ca::generate().unwrap();
    let (addr, mut groups) = previous_endpoint(&ca, false).await;
    agent_joins(&ca, &addr);
    assert_eq!(next(&mut groups).await, NamedGroup::X25519);
    assert_eq!(next(&mut groups).await, NamedGroup::X25519);
}

/// `renew_with_token` of the node of `ca` (its certificate file in `dir`) with the join endpoint
/// at `addr`: the agent's token channel (`join::channel_trusting`), as it is used.
async fn renew(ca: &Ca, addr: &str, dir: &std::path::Path) -> torngat_agent::join::JoinError {
    let mut cfg = node(ca, addr);
    cfg.cert_path = Some(dir.join("node.pem"));
    let token = torngat_pki::RenewalToken::generate(Name::new("n1").unwrap()).unwrap();
    tokio::time::timeout(
        Duration::from_secs(5),
        torngat_agent::join::renew_with_token(addr, &cfg, &token),
    )
    .await
    .expect("an answer before the request's own timeout")
    .unwrap_err()
}

/// The token goes only to a controller of the node's own cluster: a join endpoint with a controller
/// certificate of another CA fails the handshake on the node's side, so no TLS session exists and
/// no request (no token) is sent.
#[tokio::test]
async fn renew_with_token_refuses_a_server_of_another_ca_before_sending_the_token() {
    let (ca, other) = (Ca::generate().unwrap(), Ca::generate().unwrap());
    let (addr, mut sessions) = serve(controller_tls(&other, false)).await;
    let dir = tempfile::tempdir().unwrap();
    let e = renew(&ca, &addr, dir.path()).await;
    assert!(
        matches!(e, torngat_agent::join::JoinError::Connect(_)),
        "{e:?}"
    );
    // No handshake completed on the server's side: nothing reached it over TLS.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(sessions.try_recv().is_err());
}

/// The token channel requires HTTP/2 by ALPN, as tonic's own TLS did: a server that negotiates no
/// application protocol is refused once the handshake ends, before a request is written. (Without
/// the check the request would go out and wait for its answer until the call's timeout.)
#[tokio::test]
async fn the_join_channel_requires_h2() {
    let ca = Ca::generate().unwrap();
    let mut config = controller_tls(&ca, false);
    config.alpn_protocols.clear();
    let (addr, mut sessions) = serve(config).await;
    let dir = tempfile::tempdir().unwrap();
    let e = renew(&ca, &addr, dir.path()).await;
    assert!(
        matches!(e, torngat_agent::join::JoinError::Connect(_)),
        "{e:?}"
    );
    // The handshake itself completed (the server's certificate is the cluster's).
    assert_eq!(next(&mut sessions).await, NamedGroup::X25519MLKEM768);
}
