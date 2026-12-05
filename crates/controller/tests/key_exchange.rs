//! The key exchange of the controller's endpoints and of their clients: two endpoints of this
//! release settle on the hybrid X25519 + ML-KEM-768 (`torngat_pki::tls`), on the control endpoint
//! (the agent's connector, with its node certificate) and on the join endpoint (the agent's CA
//! discovery and its join channel); a peer of the previous release (rustls' ring backend, which
//! offers the classical exchanges only) still connects on both sides, with X25519.
//!
//! The servers are the controller's own TLS (`tls::server_config` behind `tls::incoming`), which
//! the API's listeners share (`tls::api_incoming`; the CLI's side is in `crates/cli/tests`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use rustls::NamedGroup;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::sync::mpsc;
use tokio_stream::StreamExt;
use torngat_api::Name;
use torngat_controller::tls::{self, CertSlot, Handshakes};
use torngat_pki::{CONTROLLER_NAME, Ca, Issued, JoinToken};

const LIMITS: Handshakes = Handshakes {
    max: 8,
    timeout: Duration::from_secs(5),
};

/// The provider of the previous release: rustls' ring backend, classical exchanges only.
fn previous_release() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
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

/// `config` behind the controller's accept loop on loopback: its address, and the group each
/// handshake settled on (the connection is dropped right after).
async fn serve(config: rustls::ServerConfig) -> (String, mpsc::UnboundedReceiver<NamedGroup>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let mut conns = Box::pin(tls::incoming(l, config, LIMITS));
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(Ok(s)) = conns.next().await {
            let group = s.get_ref().1.negotiated_key_exchange_group().unwrap();
            let _ = tx.send(group.name());
        }
    });
    (addr, rx)
}

/// The controller's control endpoint (`client_ca`: node certificates required) or join endpoint.
async fn endpoint(ca: &Ca, client_ca: bool) -> (String, mpsc::UnboundedReceiver<NamedGroup>) {
    let issued = ca.issue_controller().unwrap();
    let slot = Arc::new(
        CertSlot::from_pem(
            issued.chain_pem.as_bytes(),
            issued.key_pem.unwrap().as_bytes(),
        )
        .unwrap(),
    );
    let config = tls::server_config(slot, client_ca.then_some(ca.cert_pem().as_bytes())).unwrap();
    serve(config).await
}

/// A controller endpoint of the previous release: as `tls::server_config` was, on ring.
async fn previous_endpoint(
    ca: &Ca,
    client_ca: bool,
) -> (String, mpsc::UnboundedReceiver<NamedGroup>) {
    let issued = ca.issue_controller().unwrap();
    let b = rustls::ServerConfig::builder_with_provider(previous_release())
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
        torngat_agent::join::join(&addr, &token, &n2, &key, false)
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

/// A node of the previous release dials the control endpoint of this one, and a node of this
/// release dials a controller of the previous one: both connect, with X25519.
#[tokio::test]
async fn the_control_endpoint_and_a_peer_of_the_previous_release_connect_with_x25519() {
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
    assert_eq!(client.name(), NamedGroup::X25519);
    assert_eq!(next(&mut groups).await, NamedGroup::X25519);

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
