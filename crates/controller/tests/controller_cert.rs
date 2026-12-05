//! The controller's certificate is replaced while it serves: the next handshakes on the control
//! and join endpoints present the new one, connections already open keep working, and nodes'
//! identities still reach the control service (`peer_certs`) through the controller's own TLS.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;

use common::{env, node_cfg};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use torngat_pki::Validity;
use torngat_proto::v1::HeartbeatRequest;

/// The leaf the server at `addr` presents, with the node credentials `client` if it needs some.
async fn served_leaf(addr: &str, ca_pem: &[u8], client: Option<(&[u8], &[u8])>) -> Vec<u8> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(ca_pem) {
        roots.add(c.unwrap()).unwrap();
    }
    let b = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let config = match client {
        Some((chain, key)) => b
            .with_client_auth_cert(
                CertificateDer::pem_slice_iter(chain)
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap(),
                PrivateKeyDer::from_pem_slice(key).unwrap(),
            )
            .unwrap(),
        None => b.with_no_client_auth(),
    };
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(
            ServerName::try_from(torngat_pki::CONTROLLER_NAME).unwrap(),
            tcp,
        )
        .await
        .unwrap();
    tls.get_ref().1.peer_certificates().unwrap()[0].to_vec()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_controller_certificate_is_replaced_while_serving() {
    let e = env(Vec::new(), false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    // Other kinds exist only with the `tpm` feature.
    #[allow(irrefutable_let_patterns)]
    let torngat_agent::NodeKey::File(node_key) = &cfg.key else {
        unreachable!()
    };
    let node = Some((cfg.cert_pem.as_slice(), node_key.as_slice()));
    let ca_pem = e.ca.cert_pem().as_bytes();
    let before = served_leaf(&e.join, ca_pem, None).await;
    assert_eq!(served_leaf(&e.control, ca_pem, node).await, before);
    assert_eq!(Validity::of(&before).unwrap(), e.cert.validity());

    // An open connection; its node's identity comes from the controller's own TLS.
    let mut open = torngat_agent::connect(&cfg).await.unwrap();
    open.heartbeat(HeartbeatRequest::default()).await.unwrap();

    // Another key here only to tell the two apart (the controller renews for its own key).
    let next = e.ca.issue_controller().unwrap();
    let next_key = next.key_pem.clone().unwrap();
    e.cert
        .replace(next.chain_pem.as_bytes(), next_key.as_bytes())
        .unwrap();

    let after = served_leaf(&e.join, ca_pem, None).await;
    assert_ne!(after, before);
    assert_eq!(after, next.cert_der);
    assert_eq!(served_leaf(&e.control, ca_pem, node).await, after);
    // The open connection goes on; a new one works.
    open.heartbeat(HeartbeatRequest::default()).await.unwrap();
    torngat_agent::connect(&cfg)
        .await
        .unwrap()
        .heartbeat(HeartbeatRequest::default())
        .await
        .unwrap();
    e.store.shutdown().await.unwrap();
}

/// Whether the control port at `addr` refuses, in TLS, a client presenting `client` (chain and
/// key, PEM) or no certificate.
async fn refused_on_the_control_port(
    addr: &str,
    ca_pem: &[u8],
    client: Option<(&[u8], &[u8])>,
) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(ca_pem) {
        roots.add(c.unwrap()).unwrap();
    }
    let b = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let mut config = match client {
        Some((chain, key)) => b
            .with_client_auth_cert(
                CertificateDer::pem_slice_iter(chain)
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap(),
                PrivateKeyDer::from_pem_slice(key).unwrap(),
            )
            .unwrap(),
        None => b.with_no_client_auth(),
    };
    config.alpn_protocols = vec![b"h2".to_vec()];
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let name = ServerName::try_from(torngat_pki::CONTROLLER_NAME).unwrap();
    // In TLS 1.3 the client may finish its side before the server refuses: then the refusal is
    // what it reads next.
    match tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await
    {
        Err(_) => true,
        Ok(mut tls) => {
            let _ = tls.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await;
            let mut b = [0u8; 64];
            match tokio::time::timeout(std::time::Duration::from_secs(5), tls.read(&mut b)).await {
                Ok(Ok(0) | Err(_)) => true,
                Ok(Ok(_)) | Err(_) => false,
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_without_a_certificate_is_refused_on_the_control_port() {
    let e = env(Vec::new(), false).await;
    assert!(
        refused_on_the_control_port(&e.control, e.ca.cert_pem().as_bytes(), None).await,
        "the control port must refuse a client without a certificate"
    );
    // The same port takes a client with one.
    let cfg = node_cfg(&e, "n1", "active").await;
    torngat_agent::connect(&cfg)
        .await
        .unwrap()
        .heartbeat(HeartbeatRequest::default())
        .await
        .unwrap();
    e.store.shutdown().await.unwrap();
}

/// The API's certificate is no node identity: issued by the cluster's CA, but for server
/// authentication only, the control port's TLS refuses it as a client certificate (before any
/// name check), while a node's certificate from the same CA passes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_api_certificate_is_refused_as_a_client_on_the_control_port() {
    let e = env(Vec::new(), false).await;
    let ca_pem = e.ca.cert_pem().as_bytes();
    let api = e.ca.issue_server(torngat_pki::ServerRole::Api).unwrap();
    let api_key = api.key_pem.clone().unwrap();
    assert!(
        refused_on_the_control_port(
            &e.control,
            ca_pem,
            Some((api.chain_pem.as_bytes(), api_key.as_bytes()))
        )
        .await,
        "the API's certificate must not be a client certificate"
    );
    // The same handshake with a node's certificate goes through.
    let cfg = node_cfg(&e, "n1", "active").await;
    #[allow(irrefutable_let_patterns)]
    let torngat_agent::NodeKey::File(node_key) = &cfg.key else {
        unreachable!()
    };
    assert!(
        !refused_on_the_control_port(
            &e.control,
            ca_pem,
            Some((cfg.cert_pem.as_slice(), node_key.as_slice()))
        )
        .await
    );
    e.store.shutdown().await.unwrap();
}
