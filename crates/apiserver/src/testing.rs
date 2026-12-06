//! A single-node store and an `AppState` for tests (feature `test-util`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use torngat_store::testnet::TestNet;
use torngat_store::{Node, Store, default_config};

use crate::{AdminToken, AppState, Backup, ConsoleError, Consoles};

/// The admin token of [`state`].
pub const TOKEN: &str = "test-token-0123456789-0123456789-abcdef";

/// A store of one node, in `dir`, with itself as leader, holding the digest of [`TOKEN`] as
/// `torngatd init` writes it.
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
    write_token(&store, TOKEN).await;
    // As `torngatd init` writes it: the cluster level, at release 2026.1.
    torngat_members::level::write_first(
        &store,
        torngat_members::level::Level::new(2026, 1).unwrap(),
    )
    .await
    .unwrap();
    store
}

/// Writes the digest of `token` as the admin token's, as `torngatd init` does.
pub async fn write_token(store: &Store, token: &str) {
    store
        .put(
            crate::auth::admin_token_key().unwrap(),
            crate::auth::TokenDigest::of(token)
                .unwrap()
                .encode()
                .unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
}

/// A state with the admin token of the store (written by [`open_store`]), no backup, uploads in `dir/uploads` and consoles that are unreachable.
pub fn state(store: &Store, dir: &Path) -> AppState {
    AppState {
        store: store.clone(),
        token: AdminToken::stored().unwrap(),
        ca_hash: torngat_pki::CaHash([7; 32]),
        backup: Backup::new(|| async { Ok(None) }),
        uploads: Some(torngat_uploads::Uploads::new(dir.join("uploads"))),
        consoles: Consoles::new(
            |_, _, _| async { Err(ConsoleError::Unreachable) },
            |_, _, _| async { Err(ConsoleError::Unreachable) },
        ),
        controller_node: None,
    }
}
