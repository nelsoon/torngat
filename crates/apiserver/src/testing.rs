//! A single-node store and an `AppState` for tests (feature `test-util`), with an administrator
//! key.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tokio_rustls::rustls;
use torngat_pki::admin::AdminFingerprint;
use torngat_store::testnet::TestNet;
use torngat_store::{Node, Store, default_config};

use crate::admin_keys::{AdminKeys, admin_keys_key};
use crate::{AppState, Backup, ClientKey, ConsoleError, Consoles};

/// The administrator key of [`open_store`]: its key file (certificate and key, PEM) and its
/// fingerprint. Made once per test process.
pub fn admin_key() -> &'static (String, AdminFingerprint) {
    static KEY: OnceLock<(String, AdminFingerprint)> = OnceLock::new();
    KEY.get_or_init(|| {
        let (file, fp) = torngat_pki::admin::new_admin_key("test").unwrap();
        (file.to_string(), fp)
    })
}

/// What [`crate::serve_tls`] puts on a request of a connection whose client proved
/// [`admin_key`]: for tests that call the router directly.
pub fn admin() -> ClientKey {
    ClientKey(Some(admin_key().1))
}

/// A store of one node, in `dir`, with itself as leader, holding [`admin_key`] as the one
/// administrator key (named `test`), as `torngatd init` writes it.
pub async fn open_store(dir: &Path) -> Store {
    let net = TestNet::default();
    let store = Store::open(dir, 1, default_config(), net.factory(1))
        .await
        .unwrap();
    net.register(1, store.raft().clone());
    store
        .initialize(BTreeMap::from([(1, Node::default())]))
        .await
        .unwrap();
    store
        .raft()
        .wait(Some(Duration::from_secs(10)))
        .current_leader(1, "leader")
        .await
        .unwrap();
    write_admin_key(&store).await;
    // As `torngatd init` writes it: the cluster level, at release 2026.1.
    torngat_members::level::write_first(
        &store,
        torngat_members::level::Level::new(2026, 1).unwrap(),
    )
    .await
    .unwrap();
    store
}

/// Writes [`admin_key`] as the one administrator key (named `test`), as `torngatd init` writes it.
pub async fn write_admin_key(store: &Store) {
    write_keys(
        store,
        &AdminKeys::one(torngat_api::Name::new("test").unwrap(), admin_key().1),
    )
    .await;
}

/// Writes `keys` as the administrator keys, whatever was there.
pub async fn write_keys(store: &Store, keys: &AdminKeys) {
    store
        .put(
            admin_keys_key().unwrap(),
            keys.encode().unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
}

/// A client TLS configuration as the CLI's: it trusts the CA certificate `ca_der` alone and verifies
/// the server as `api.torngat`, and presents the key file `key` (certificate, then key, PEM) if
/// given.
pub fn client_config(ca_der: &[u8], key: Option<&str>) -> Arc<rustls::ClientConfig> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der.to_vec())).unwrap();
    let b = rustls::ClientConfig::builder_with_provider(torngat_pki::tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let mut c = match key {
        Some(file) => b
            .with_client_auth_cert(
                vec![CertificateDer::from_pem_slice(file.as_bytes()).unwrap()],
                PrivateKeyDer::from_pem_slice(file.as_bytes()).unwrap(),
            )
            .unwrap(),
        None => b.with_no_client_auth(),
    };
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(c)
}

/// The API's server TLS as the controller sets it up ([`torngat_pki::admin::api_server_config`]),
/// presenting `chain_pem` and `key_pem` (the API's certificate).
pub fn server_config(chain_pem: &str, key_pem: &str) -> Arc<rustls::ServerConfig> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let certified = rustls::sign::CertifiedKey::from_der(
        CertificateDer::pem_slice_iter(chain_pem.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap(),
        PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap(),
        &torngat_pki::tls::provider(),
    )
    .unwrap();
    Arc::new(
        torngat_pki::admin::api_server_config(Arc::new(rustls::sign::SingleCertAndKey::from(
            certified,
        )))
        .unwrap(),
    )
}

/// A state on `store` (its administrator keys written by [`open_store`]), no backup, uploads in
/// `dir/uploads` and consoles that are unreachable.
pub fn state(store: &Store, dir: &Path) -> AppState {
    AppState {
        store: store.clone(),
        admin_keys: crate::admin_keys::KeyCache::new().unwrap(),
        ca_hash: torngat_pki::CaHash([7; 32]),
        backup: Backup::new(|| async { Ok(None) }),
        uploads: Some(torngat_uploads::Uploads::new(dir.join("uploads"))),
        consoles: Consoles::new(
            |_, _, _| async { Err(ConsoleError::Unreachable) },
            |_, _, _| async { Err(ConsoleError::Unreachable) },
        ),
        controller_node: None,
        leader: torngat_members::leader::Leader::unnamed(store.clone()),
        current: torngat_members::leader::Current::new(store.clone()),
    }
}

/// [`crate::serve_tls`] of `app`: [`crate::router`] with a layer of the test's around it (one that
/// makes chosen requests fail, for example), each request still carrying the key its connection's
/// client proved.
pub async fn serve_tls_app<S>(
    incoming: S,
    app: axum::Router,
    listener: crate::Listener,
) -> Result<(), crate::ServeError>
where
    S: futures_util::Stream<
            Item = std::io::Result<tokio_rustls::server::TlsStream<tokio::net::TcpStream>>,
        >,
{
    crate::serve_app(incoming, app, listener).await
}
