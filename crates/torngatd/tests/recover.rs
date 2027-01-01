//! `torngatd recover-store`: a controller that goes on alone after its cluster lost its majority,
//! with the real program (#234). Each test is named after its row of the spec's edge cases.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use rcgen::PublicKeyData;
use tempfile::TempDir;
use torngat_api::Name;
use torngat_api::node::{MemberKind, MemberState};
use torngat_members::Record;
use torngat_store::testnet::TestNet;
use torngat_store::{Key, NodeId, Precondition, Store};

mod common;

use common::free;

/// The administrator key of the clusters these tests make.
static KEY: LazyLock<(String, String)> = LazyLock::new(common::admin_key);

/// The prompt's last words, after which the command reads the confirmation.
const ASKED: &str = "type the first 8 digits of the cluster uid shown above: ";

fn name(n: &str) -> Name {
    Name::new(n).unwrap()
}

/// The real program, `args` on `data`, with `input` on its standard input.
fn torngatd(args: &[&str], data: &Path, input: &str) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args(common::halves(args))
        .arg("--data")
        .arg(data)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // It may refuse before it reads.
    let _ = c.stdin.take().unwrap().write_all(input.as_bytes());
    c.wait_with_output().unwrap()
}

/// What it wrote on both outputs, and whether it succeeded.
fn said(o: &Output) -> (bool, String) {
    (
        o.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
    )
}

/// Every file (its bytes) and directory (`None`) under `dir`, by path relative to `dir`.
fn tree(dir: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            let rel = p.strip_prefix(root).unwrap().to_path_buf();
            if p.is_dir() {
                out.insert(rel, None);
                walk(root, &p, out);
            } else {
                out.insert(rel, Some(std::fs::read(&p).unwrap()));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

/// Copies the directory `from` into `to`, file by file.
fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_dir() {
            copy_tree(&e.path(), &to.join(e.file_name()));
        } else {
            std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
        }
    }
}

/// A member's peer key (PKCS#8) and certificate from a CA, and its peer address.
#[derive(Clone)]
struct Peer {
    key: Vec<u8>,
    cert: Vec<u8>,
    ca_der: Vec<u8>,
    spki: String,
    address: SocketAddr,
}

impl Peer {
    fn new(ca: &torngat_pki::Ca, node: &str) -> Self {
        Self::issued_at(ca, node, time::OffsetDateTime::now_utc())
    }

    /// [`Peer::new`] with a certificate issued at `now`.
    fn issued_at(ca: &torngat_pki::Ca, node: &str, now: time::OffsetDateTime) -> Self {
        let key = torngat_pki::ca::node_key().unwrap();
        let issued = ca
            .sign_peer(&name(node), &key.subject_public_key_info(), now)
            .unwrap();
        Self {
            key: key.serialize_der(),
            spki: torngat_pki::spki_sha256(&issued.cert_der).unwrap(),
            cert: issued.cert_der,
            ca_der: ca.cert_der().to_vec(),
            address: free(),
        }
    }

    /// The same key and certificate at `address`.
    fn at(&self, address: SocketAddr) -> Self {
        Self {
            address,
            ..self.clone()
        }
    }

    fn peer_cert(&self) -> Arc<torngat_pki::PeerCert> {
        let key = torngat_pki::tls::provider()
            .key_provider
            .load_private_key(rustls::pki_types::PrivateKeyDer::Pkcs8(
                self.key.clone().into(),
            ))
            .unwrap();
        let chain = vec![self.cert.clone().into(), self.ca_der.clone().into()];
        Arc::new(torngat_pki::PeerCert::new(chain, key).unwrap())
    }
}

fn node_key(n: &str) -> Key {
    Key::new("platform", ["nodes", n]).unwrap()
}

/// A node record with `roles`, as the controller stores it.
fn node_row(n: &str, roles: &[&str]) -> (Key, Vec<u8>) {
    let v = serde_json::json!({
        "metadata": {"name": n, "scope": {"kind": "platform"}},
        "spec": {"roles": roles},
        "status": {"phase": "active"},
    });
    (node_key(n), serde_json::to_vec(&v).unwrap())
}

/// A member record, encoded.
fn record_row(
    id: NodeId,
    node: &str,
    kind: MemberKind,
    state: MemberState,
    address: SocketAddr,
    spki: &str,
) -> (Key, Vec<u8>) {
    let r = Record {
        node: name(node),
        kind,
        state,
        address: Some(address),
        spki_sha256: spki.to_owned(),
        since: time::OffsetDateTime::UNIX_EPOCH,
        keys_sent: Some(time::OffsetDateTime::UNIX_EPOCH),
    };
    (
        torngat_members::record_key(id).unwrap(),
        torngat_members::encode(&r).unwrap(),
    )
}

/// The row of the peer key pinned for member `id` (#144 S1-3).
fn pin_row(id: u64, spki: &str) -> (Key, Vec<u8>) {
    (
        torngat_members::pin_key(id).unwrap(),
        torngat_members::peerkeys::encode_pin(spki).unwrap(),
    )
}

/// A controller `n1` (member 1) of a cluster of three voters whose two others, `k2` and `k3`
/// (members 2 and 3, each with a peer address and a key of its own), are lost: made by `init`,
/// then grown in this process with two stores in directories of their own. The store also holds a
/// standby `s4` (member 4), a standby record `s5` (member 5) whose node no longer holds the role,
/// a node `n8` holding the role `controller` with no membership, a join token and a renewal token
/// on `k2`'s identity. Every store stopped.
struct Lost {
    _dir: TempDir,
    data: PathBuf,
    uid: String,
    /// `n1`'s peer address, as recorded before `more` (of [`Lost::with`]).
    n1: SocketAddr,
    k2: Peer,
    k3: Peer,
    /// The stores of `k2` and `k3`.
    others: [TempDir; 2],
}

impl Lost {
    fn new() -> Self {
        Self::with(async |_, _| ())
    }

    /// [`Lost::new`], then `more` on the three voters (member 1 first) and their network while
    /// they run.
    fn with(more: impl AsyncFnOnce(&[Store], &TestNet)) -> Self {
        let dir = TempDir::new().unwrap();
        let data = dir.path().join("n1");
        let n1 = free();
        let init = [
            "init",
            "--name",
            "n1",
            "--tpm",
            "optional",
            "--tpm-device",
            "none",
            "--allow-unsealed-root",
            "--admin-key",
            &KEY.1,
        ];
        let o = torngatd(&init, &data, "");
        assert!(o.status.success(), "{}", said(&o).1);
        let ca = torngat_pki::Ca::load(&common::ctl(&data).join("pki")).unwrap();
        let (k2, k3) = (Peer::new(&ca, "k2"), Peer::new(&ca, "k3"));
        let rows = rows(&k2, &k3);
        let others = [TempDir::new().unwrap(), TempDir::new().unwrap()];
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let net = TestNet::default();
            let mut stores = Vec::new();
            for (id, d) in [
                (1, common::ctl(&data).join("store")),
                (2, others[0].path().into()),
                (3, others[1].path().into()),
            ] {
                let s = Store::open(&d, id, torngat_store::default_config(), net.factory(id))
                    .await
                    .unwrap();
                net.register(id, s.raft().clone());
                stores.push(s);
            }
            let s = &stores[0];
            s.raft()
                .wait(Some(Duration::from_secs(30)))
                .current_leader(1, "leads")
                .await
                .unwrap();
            // Written first: a leader changes no membership before its own first entry in its term
            // is committed (`UncommittedLeaderLog`), and a write committed is committed after it.
            for (k, v) in rows {
                s.put(k, v, Precondition::None).await.unwrap();
            }
            for id in [2, 3] {
                s.raft()
                    .add_learner(id, torngat_store::Node::default(), true)
                    .await
                    .unwrap();
            }
            s.change_voters_if([1, 2, 3].into(), s.membership().id)
                .await
                .unwrap();
            // Its own peer address, on loopback (which `init --peer-address` refuses).
            let own = torngat_members::record_key(1).unwrap();
            let mut r =
                torngat_members::decode(&s.get(&own).await.unwrap().unwrap().value).unwrap();
            r.address = Some(n1);
            let r = torngat_members::encode(&r).unwrap();
            let last = s.put(own, r, Precondition::None).await.unwrap();
            // The others hold all that member 1 wrote so far (its address record too).
            for s in &stores[1..] {
                s.raft()
                    .wait(Some(Duration::from_secs(30)))
                    .applied_index_at_least(Some(last), "applied")
                    .await
                    .unwrap();
            }
            more(&stores, &net).await;
            for s in &stores {
                s.shutdown().await.unwrap();
            }
        });
        let cfg: serde_json::Value =
            serde_json::from_slice(&std::fs::read(data.join("node.json")).unwrap()).unwrap();
        let uid = cfg["member"]["cluster"].as_str().unwrap().to_owned();
        Self {
            _dir: dir,
            data,
            uid,
            n1,
            k2,
            k3,
            others,
        }
    }

    /// `recover-store` on `n1` with `args` (`--admin-key` added), and `input`.
    fn recover(&self, args: &[&str], input: &str) -> Output {
        torngatd(&self.args(args), &self.data, input)
    }

    fn args<'a>(&'a self, args: &[&'a str]) -> Vec<&'a str> {
        let mut all = vec!["recover-store", "--admin-key", &KEY.1];
        all.extend(args);
        all
    }

    /// [`Lost::recover`] that waits for the prompt, runs `meanwhile`, then types the confirmation.
    fn recover_after(&self, args: &[&str], meanwhile: impl FnOnce()) -> Output {
        let mut c = Command::new(env!("CARGO_BIN_EXE_torngatd"))
            .args(common::halves(&self.args(args)))
            .arg("--data")
            .arg(&self.data)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stderr = c.stderr.take().unwrap();
        let mut seen = Vec::new();
        while !String::from_utf8_lossy(&seen).contains(ASKED) {
            let mut b = [0u8; 256];
            let n = stderr.read(&mut b).unwrap();
            assert!(n > 0, "{}", String::from_utf8_lossy(&seen));
            seen.extend_from_slice(&b[..n]);
        }
        meanwhile();
        let mut stdin = c.stdin.take().unwrap();
        stdin.write_all(self.confirm().as_bytes()).unwrap();
        drop(stdin);
        stderr.read_to_end(&mut seen).unwrap();
        let mut o = c.wait_with_output().unwrap();
        o.stderr = seen;
        o
    }

    /// The typed confirmation: the first 8 digits of the cluster uid.
    fn confirm(&self) -> String {
        format!("{}\n", &self.uid[..8])
    }

    fn without() -> [&'static str; 4] {
        ["--without", "k2", "--without", "k3"]
    }

    /// The store of `n1`, opened alone with no network (it leads alone after a recovery), read
    /// with `read`, and stopped.
    fn read<T>(&self, read: impl AsyncFnOnce(&Store) -> T) -> T {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let s = Store::open(
                common::ctl(&self.data).join("store"),
                1,
                torngat_store::default_config(),
                torngat_store::nonet::NoNetwork,
            )
            .await
            .unwrap();
            s.raft()
                .wait(Some(Duration::from_secs(30)))
                .current_leader(1, "leads alone")
                .await
                .unwrap();
            let out = read(&s).await;
            s.shutdown().await.unwrap();
            out
        })
    }

    /// The roles of each node of `nodes`, as `n1`'s store holds them.
    fn roles(&self, nodes: &[&str]) -> Vec<serde_json::Value> {
        self.read(async |s| {
            let mut roles = Vec::new();
            for n in nodes {
                let v = s.get(&node_key(n)).await.unwrap().unwrap().value;
                let v: serde_json::Value = serde_json::from_slice(&v).unwrap();
                roles.push(v["spec"]["roles"].clone());
            }
            roles
        })
    }

    /// The real peer listener of `k2` (`torngat_peer::Wired` on its own store, which holds
    /// `n1`'s record and address), serving at its address once its roster admits `n1`'s address,
    /// until the result is dropped.
    fn serve_k2(&self) -> Serving {
        let n1 = self.n1;
        let rt = tokio::runtime::Runtime::new().unwrap();
        let dir = self.others[0].path();
        let uid = torngat_store::cluster::ClusterUid::read(&common::ctl(&self.data).join("store"))
            .unwrap()
            .unwrap();
        if torngat_store::cluster::ClusterUid::read(dir)
            .unwrap()
            .is_none()
        {
            uid.create(dir).unwrap();
        }
        let k2 = self.k2.clone();
        rt.block_on(async {
            let wired = torngat_peer::Wired::open(
                dir,
                2,
                uid,
                &k2.ca_der,
                k2.peer_cert(),
                torngat_store::default_config(),
            )
            .await
            .unwrap();
            let tcp = tokio::net::TcpListener::bind(k2.address).await.unwrap();
            let listener = wired.listener(None);
            tokio::spawn(async move {
                let _ = listener.serve(tcp, std::future::pending()).await;
            });
            // Its roster reads the records at its start: until then it admits no one.
            let deadline = Instant::now() + Duration::from_secs(30);
            while !torngat_peer::Roster::members(&*wired.roster)
                .is_some_and(|m| m.iter().any(|m| m.id == 1 && !m.removed && m.address == n1))
            {
                assert!(Instant::now() < deadline, "k2's roster never held n1");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            tokio::spawn(async move {
                let _wired = wired;
                std::future::pending::<()>().await;
            });
        });
        Serving(rt)
    }
}

/// The rows the lost cluster holds besides what `init` made.
fn rows(k2: &Peer, k3: &Peer) -> Vec<(Key, Vec<u8>)> {
    use MemberKind::{Controller, NonVoting};
    use MemberState::{Learner, Voter};
    let identity = torngat_pki::NodeIdentity {
        spki_sha256: k2.spki.clone(),
        key_storage: torngat_pki::KeyStorage::File,
        issue_time: time::OffsetDateTime::UNIX_EPOCH,
        not_after: time::OffsetDateTime::UNIX_EPOCH,
        ek_sha256: None,
        renewal_token: Some(torngat_pki::RenewalTokenRecord {
            secret_sha256: "cd".repeat(32),
            create_time: time::OffsetDateTime::UNIX_EPOCH,
            expire_time: time::OffsetDateTime::UNIX_EPOCH + time::Duration::days(36_500),
        }),
        ak_sha256: None,
        node_uid: Some(uuid::Uuid::now_v7()),
    };
    let s4: SocketAddr = "192.0.2.4:7445".parse().unwrap();
    let s5: SocketAddr = "192.0.2.5:7445".parse().unwrap();
    vec![
        record_row(2, "k2", Controller, Voter, k2.address, &k2.spki),
        record_row(3, "k3", Controller, Voter, k3.address, &k3.spki),
        pin_row(2, &k2.spki),
        pin_row(3, &k3.spki),
        record_row(4, "s4", NonVoting, Learner, s4, &"ab".repeat(32)),
        record_row(5, "s5", NonVoting, Learner, s5, &"ef".repeat(32)),
        (
            torngat_members::next_id_key().unwrap(),
            torngat_members::encode_next_id(6).unwrap(),
        ),
        node_row("k2", &["controller"]),
        node_row("k3", &["controller"]),
        node_row("s4", &["standby-controller", "compute"]),
        node_row("s5", &["compute"]),
        node_row("n8", &["controller", "compute"]),
        (
            Key::new("platform", ["jointokens", "t1"]).unwrap(),
            b"{}".to_vec(),
        ),
        (
            Key::new("platform", ["nodeidentities", "k2"]).unwrap(),
            serde_json::to_vec(&identity).unwrap(),
        ),
        // Role removal (RR-1): cleared marks, one that reads and one that does not, and a removal
        // record, as a store of a later step holds them.
        (
            torngat_members::cleared::mark_key(5).unwrap(),
            torngat_members::cleared::encode_mark(&torngat_members::cleared::Mark::new(
                torngat_members::cleared::How::Forced,
                time::OffsetDateTime::UNIX_EPOCH,
            ))
            .unwrap(),
        ),
        (
            torngat_members::cleared::mark_key(9).unwrap(),
            b"not a mark".to_vec(),
        ),
        (
            torngat_members::removal::removal_key(&name("s5"), torngat_api::node::Role::Compute)
                .unwrap(),
            torngat_members::removal::encode_removal(&torngat_members::removal::Removal::open(
                1,
                time::OffsetDateTime::UNIX_EPOCH,
            ))
            .unwrap(),
        ),
    ]
}

/// A runtime serving something until it is dropped.
struct Serving(#[allow(dead_code)] tokio::runtime::Runtime);

/// Serves `peer`'s peer certificate at its address as a member's listener does (TLS 1.3, its
/// CA's clients), completing each handshake, until the result is dropped.
fn answer_as(peer: &Peer) -> Serving {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let config = torngat_pki::member::peer_server_config(&peer.ca_der, peer.peer_cert()).unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = rt
        .block_on(tokio::net::TcpListener::bind(peer.address))
        .unwrap();
    rt.spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    use tokio::io::AsyncReadExt;
                    let mut b = [0u8; 16];
                    let _ = tls.read(&mut b).await;
                }
            });
        }
    });
    Serving(rt)
}

/// Accepts each TCP connection at `address` and closes it at once, before any TLS byte.
fn close_at(address: SocketAddr) -> Serving {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let listener = rt.block_on(tokio::net::TcpListener::bind(address)).unwrap();
    rt.spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            drop(tcp);
        }
    });
    Serving(rt)
}

/// Accepts each TCP connection at `address` and holds it open, sending nothing, until the result
/// is dropped.
fn silent_at(address: SocketAddr) -> Serving {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let listener = rt.block_on(tokio::net::TcpListener::bind(address)).unwrap();
    rt.spawn(async move {
        let mut held = Vec::new();
        while let Ok((tcp, _)) = listener.accept().await {
            held.push(tcp);
        }
    });
    Serving(rt)
}

/// Accepts each TCP connection at `address`, reads the client's first bytes, answers with a TLS
/// alert (fatal, handshake failure) and closes it.
fn alert_at(address: SocketAddr) -> Serving {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let rt = tokio::runtime::Runtime::new().unwrap();
    let listener = rt.block_on(tokio::net::TcpListener::bind(address)).unwrap();
    rt.spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let mut b = [0u8; 512];
            let _ = tcp.read(&mut b).await;
            let _ = tcp
                .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])
                .await;
        }
    });
    Serving(rt)
}

/// Serves the cluster's shared controller certificate (of `ca`, not a peer certificate) at
/// `address`, TLS 1.3, until the result is dropped.
fn controller_cert_at(ca: &torngat_pki::Ca, address: SocketAddr) -> Serving {
    let issued = ca.issue_controller().unwrap();
    let key = rcgen::KeyPair::from_pem(issued.key_pem.as_deref().unwrap()).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
    let chain = vec![issued.cert_der.into(), ca.cert_der().to_vec().into()];
    let config = rustls::ServerConfig::builder_with_provider(torngat_pki::tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let rt = tokio::runtime::Runtime::new().unwrap();
    let listener = rt.block_on(tokio::net::TcpListener::bind(address)).unwrap();
    rt.spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let _ = acceptor.accept(tcp).await;
        }
    });
    Serving(rt)
}

/// Rows 1 and 15 of the spec: two of three voters lost for good. The recovery keeps the cluster
/// uid and the member id, sets the original aside byte for byte, ends the other memberships (the
/// kept standby's too: it joins again under a new id), raises the counter past every id by 1000,
/// takes the roles away, drops the tokens, keeps one administrator key, starts a new history and
/// writes the recovery record; its output holds no key or digest. The controller then runs and
/// serves its API alone.
#[test]
fn a_recovery_keeps_the_uid_and_the_id_and_ends_the_others() {
    let lost = Lost::new();
    let d = &lost.data;
    let node_json = std::fs::read(d.join("node.json")).unwrap();
    let original = tree(&common::ctl(d).join("store"));
    // The copy of the membership before the recovery (S1-6b): set aside with `member/`.
    std::fs::write(common::ctl(d).join("member/membership.json"), b"{}").unwrap();
    let member_dir = tree(&common::ctl(d).join("member"));
    let member_key = std::fs::read(common::ctl(d).join("member/peer-1.key")).unwrap();
    // A copy a cut left behind, with no state file: removed and made again.
    std::fs::create_dir_all(common::ctl(d).join("store.new/junk")).unwrap();

    let mut args = Lost::without().to_vec();
    args.extend(["--keep-standby", "s4"]);
    let o = lost.recover(&args, &lost.confirm());
    let (ok, out) = said(&o);
    assert!(ok, "{out}");
    assert!(out.contains("k2 (member 2): no answer"), "{out}");
    assert!(out.contains("Recovered: controller n1 (member 1)"), "{out}");
    assert!(out.contains("Ids of new members start at 1006"), "{out}");
    for secret in [&lost.k2.spki, &lost.k3.spki, &"cd".repeat(32)] {
        assert!(
            !out.contains(secret.as_str()),
            "a digest in the output: {out}"
        );
    }
    assert!(!out.contains("PRIVATE"), "{out}");

    // Same node, same uid; the original set aside whole; nothing left of the recovery.
    assert_eq!(std::fs::read(d.join("node.json")).unwrap(), node_json);
    assert_eq!(
        Some(std::fs::read(common::ctl(d).join("store/cluster")).unwrap()),
        original[Path::new("cluster")]
    );
    let aside: Vec<_> = std::fs::read_dir(common::ctl(d).join("replaced"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(aside.len(), 1, "{aside:?}");
    let aside_name = aside[0].file_name().unwrap().to_str().unwrap().to_owned();
    assert!(
        aside_name.starts_with(&format!("{}-", lost.uid)),
        "{aside_name}"
    );
    assert!(
        tree(&aside[0].join("store")) == original,
        "the original changed"
    );
    // The member key copied back, the same bytes (#144 S1-3), and the set-aside `member/` as it
    // was: the key is now on disk twice.
    assert_eq!(
        std::fs::read(common::ctl(d).join("member/peer-1.key")).unwrap(),
        member_key
    );
    assert!(
        tree(&aside[0].join("member")) == member_dir,
        "the set-aside member directory changed"
    );
    assert!(aside[0].join("section.json").is_file());
    // The original's history, read from a copy of it (opening a store writes its files).
    let copy = TempDir::new().unwrap();
    copy_tree(&aside[0].join("store"), copy.path());
    let history = torngat_store::applied_rows(
        copy.path(),
        &torngat_controller::keys::sync_history_prefix().unwrap(),
    )
    .unwrap()
    .pop()
    .map(|(_, v)| v.value);
    assert!(history.is_some());
    assert!(
        !common::ctl(d).join("store.new").exists() && !common::ctl(d).join("recover.json").exists()
    );

    use torngat_members::recovery::{OldVoterState, RecoveryState, decode_recovery, recovery_key};
    let (records, first, next, recovery, token, identity, keys, new_history, voters) =
        lost.read(async |s| {
            let m = torngat_members::read(s).await.unwrap();
            let records: Vec<(NodeId, MemberState)> =
                m.records().map(|(id, r)| (id, r.state)).collect();
            let get = async |k: Key| s.get(&k).await.unwrap().map(|v| v.value);
            let voters = s.membership().voters;
            (
                records,
                m.first().unwrap(),
                m.counter().unwrap().0,
                decode_recovery(&get(recovery_key().unwrap()).await.unwrap()).unwrap(),
                get(Key::new("platform", ["jointokens", "t1"]).unwrap()).await,
                get(Key::new("platform", ["nodeidentities", "k2"]).unwrap()).await,
                get(torngat_apiserver::admin_keys::admin_keys_key().unwrap()).await,
                get(torngat_controller::keys::sync_history().unwrap()).await,
                voters,
            )
        });
    assert_eq!(
        records,
        vec![
            (1, MemberState::Voter),
            (2, MemberState::Removed),
            (3, MemberState::Removed),
            (4, MemberState::Removed),
            (5, MemberState::Removed),
        ]
    );
    assert_eq!(voters, [1].into());
    assert_eq!((first, next), (Some(1), 1006));
    assert_eq!(
        (recovery.generation, recovery.id, recovery.state),
        (1, 1, RecoveryState::Active)
    );
    assert_eq!(recovery.forced.leader, 1);
    let old: Vec<_> = recovery
        .old_voters
        .iter()
        .map(|v| {
            (
                v.id,
                v.node.to_string(),
                v.address,
                v.spki_sha256.clone(),
                v.state,
            )
        })
        .collect();
    assert_eq!(
        old,
        vec![
            (
                2,
                "k2".into(),
                Some(lost.k2.address),
                lost.k2.spki.clone(),
                OldVoterState::Waiting
            ),
            (
                3,
                "k3".into(),
                Some(lost.k3.address),
                lost.k3.spki.clone(),
                OldVoterState::Waiting
            ),
        ]
    );
    let roles = lost.roles(&["n1", "k2", "k3", "s4", "s5", "n8"]);
    assert_eq!(
        roles,
        vec![
            serde_json::json!(["controller", "compute"]),
            serde_json::json!([]),
            serde_json::json!([]),
            serde_json::json!(["standby-controller", "compute"]),
            serde_json::json!(["compute"]),
            serde_json::json!(["compute"]),
        ]
    );
    assert_eq!(token, None, "join tokens dropped");
    let identity: torngat_pki::NodeIdentity = serde_json::from_slice(&identity.unwrap()).unwrap();
    assert_eq!(identity.renewal_token, None, "renewal tokens dropped");
    let keys = torngat_apiserver::admin_keys::AdminKeys::decode(&keys.unwrap()).unwrap();
    assert_eq!(
        keys.keys()
            .iter()
            .map(|k| k.fingerprint.to_string())
            .collect::<Vec<_>>(),
        vec![KEY.1.clone()]
    );
    assert!(
        new_history.is_some() && new_history != history,
        "a new history"
    );

    // No copy of its membership comes back from the swap (S1-6b fix round 1): the recovered
    // controller writes a new one at its first start, from the agent's `hello`.
    let copy = common::ctl(d).join("member/membership.json");
    assert!(!copy.exists(), "a copy carried over the recovery");

    // It runs alone and serves its API with the key given.
    let running = Running::start(d);
    let (status, body) = running.get("/v1/platform/members");
    assert_eq!(status, 200, "{body}");
    let kept: serde_json::Value = serde_json::from_slice(&std::fs::read(&copy).unwrap()).unwrap();
    assert_eq!(
        (&kept["member"]["id"], &kept["ended"]),
        (&serde_json::json!(1), &serde_json::Value::Null),
        "{kept}"
    );
}

/// Row 16: run again after a recovery, the store has one voter: nothing to recover, nothing
/// changed.
#[test]
fn a_second_recovery_has_nothing_to_recover() {
    let lost = Lost::new();
    let (ok, out) = said(&lost.recover(&Lost::without(), &lost.confirm()));
    assert!(ok, "{out}");
    let before = trees(&lost.data);
    let (ok, out) = said(&lost.recover(&Lost::without(), &lost.confirm()));
    assert!(!ok && out.contains("nothing to recover"), "{out}");
    assert!(trees(&lost.data) == before, "a refusal changed the node");
}

/// A recovery drops what each node reported of its membership and when it was stored, as a restore
/// does (#240, owner's decisions Q120 b, Q190 a): a report stored before the recovery may predate
/// a join, so after it a report is believed only if it was stored after it. The rest of the record
/// is kept, and a record without a report byte for byte; until its node reports again, the member
/// gate refuses it.
#[test]
fn a_recovery_drops_the_nodes_membership_reports() {
    let reported = serde_json::to_vec(&serde_json::json!({
        "metadata": {"name": "r6", "scope": {"kind": "platform"}},
        "spec": {"roles": ["compute"]},
        "status": {
            "phase": "active",
            "agent_version": "2026.12.0",
            "membership": {},
            "membership_time": "2026-12-11T10:00:00Z"
        },
    }))
    .unwrap();
    let plain = node_row("r7", &["compute"]);
    let rows = [(node_key("r6"), reported), plain.clone()];
    let lost = Lost::with(async |stores, _| {
        for (k, v) in rows {
            stores[0].put(k, v, Precondition::None).await.unwrap();
        }
    });
    let (ok, out) = said(&lost.recover(&Lost::without(), &lost.confirm()));
    assert!(ok, "{out}");
    let (r6, r7, members) = lost.read(async |s| {
        let get = async |n: &str| s.get(&node_key(n)).await.unwrap().unwrap().value;
        (
            get("r6").await,
            get("r7").await,
            torngat_members::read(s).await.unwrap(),
        )
    });
    let r6: torngat_api::node::Node = serde_json::from_slice(&r6).unwrap();
    assert_eq!(r6.status.membership, None, "the report dropped");
    assert_eq!(r6.status.membership_time, None, "its time dropped");
    assert_eq!(r6.status.agent_version.as_deref(), Some("2026.12.0"));
    assert_eq!(
        r6.spec.roles,
        [torngat_api::node::Role::Compute].into_iter().collect()
    );
    assert_eq!(r7, plain.1, "kept byte for byte");
    let m = match torngat_members::admit::gate(&r6, &members) {
        Err(torngat_members::admit::Refusal::Precondition(m)) => m,
        other => format!("not refused as a precondition: {other:?}"),
    };
    assert!(
        m.contains("node r6 does not report its membership of the store"),
        "{m}"
    );
}

/// RR-5 (#240): a recovery drops what each node reported of its compute side, its sweep
/// included, as a restore does: a removal of `compute` is released only on a report sent after
/// the recovery. The rest of the record is kept, and a record without a report byte for byte.
#[test]
fn a_recovery_drops_the_nodes_compute_reports() {
    let reported = serde_json::to_vec(&serde_json::json!({
        "metadata": {"name": "r6", "scope": {"kind": "platform"}},
        "spec": {"roles": []},
        "status": {
            "phase": "active",
            "agent_version": "2026.12.0",
            "compute": {"state": "off", "instances": 0, "removal": 2, "swept": 2}
        },
    }))
    .unwrap();
    let plain = node_row("r7", &["compute"]);
    let rows = [(node_key("r6"), reported), plain.clone()];
    let lost = Lost::with(async |stores, _| {
        for (k, v) in rows {
            stores[0].put(k, v, Precondition::None).await.unwrap();
        }
    });
    let (ok, out) = said(&lost.recover(&Lost::without(), &lost.confirm()));
    assert!(ok, "{out}");
    let (r6, r7) = lost.read(async |s| {
        let get = async |n: &str| s.get(&node_key(n)).await.unwrap().unwrap().value;
        (get("r6").await, get("r7").await)
    });
    let r6: torngat_api::node::Node = serde_json::from_slice(&r6).unwrap();
    assert_eq!(r6.status.compute, None, "the report dropped");
    assert_eq!(r6.status.agent_version.as_deref(), Some("2026.12.0"));
    assert_eq!(r7, plain.1, "kept byte for byte");
}

/// N8 (#558): a recovery drops the session of everybody who signed in and the counts of them, of each
/// organization and of the platform: one that was ended in what it lost must not work again. Every other
/// key of `iam` stays byte for byte, whatever its name.
#[test]
fn a_recovery_drops_every_session_and_nothing_beside_them() {
    let rest = "0".repeat(62);
    let session = |of: &str, n: u8| format!("{of}/sessions/8a/{rest}/{n:032x}");
    // More than one page of them.
    let mut dropped: Vec<String> = (0..120).map(|n| session("orgs/acme", n)).collect();
    dropped.extend([
        session("orgs/beta", 1),
        session("orgs/acme/visits/beta", 1),
        session("platform", 1),
        "orgs/acme/sessioncount".into(),
        "orgs/acme/visits/beta/count".into(),
        "orgs/beta/sessioncount".into(),
        "platform/sessioncount".into(),
    ]);
    let kept = [
        "orgs/acme/bindings/b1",
        "orgs/acme/outside/visits",
        "orgs/acme/projects/sessions/bindings/b1",
        "orgs/acme/providers/sessions",
        "orgs/sessions/providers/idp",
        "gone/orgs/acme/providers/sessions",
        "platform/state",
    ];
    let key = |path: &str| Key::new("iam", path.split('/')).unwrap();
    let lost = Lost::with(async |stores, _| {
        for path in dropped.iter().map(String::as_str).chain(kept) {
            let value = path.as_bytes().to_vec();
            let put = stores[0].put(key(path), value, Precondition::None);
            put.await.unwrap();
        }
    });
    let (ok, out) = said(&lost.recover(&Lost::without(), &lost.confirm()));
    assert!(ok, "{out}");
    let there = lost.read(async |s| {
        let all = torngat_store::Prefix::new("iam", []).unwrap();
        s.read_prefixes(&[all]).await.unwrap().0
    });
    let there: Vec<_> = there.into_iter().map(|(k, v)| (k, v.value)).collect();
    let mut want = kept.map(|path| (key(path), path.as_bytes().to_vec()));
    want.sort();
    assert_eq!(there, want);
}

/// The roles and members are taken from what the store holds once its whole log is applied, not
/// from what it had applied when the command read it: entries `n1` appended while cut off from the
/// others (never committed, so not applied before the recovery) give a node `n9` the role
/// `controller` and make its member record (`adding`). After the recovery, both are gone.
#[test]
fn what_the_unapplied_tail_holds_is_recovered_too() {
    let lost = Lost::with(async |stores, net| {
        net.isolate(1);
        let s = &stores[0];
        let n9 = record_row(
            6,
            "n9",
            MemberKind::Controller,
            MemberState::Adding,
            "192.0.2.9:7445".parse().unwrap(),
            &"9a".repeat(32),
        );
        let counter = (
            torngat_members::next_id_key().unwrap(),
            torngat_members::encode_next_id(7).unwrap(),
        );
        for (k, v) in [node_row("n9", &["controller", "compute"]), n9, counter] {
            // Appended to n1's log; no majority commits it.
            let _ =
                tokio::time::timeout(Duration::from_millis(300), s.put(k, v, Precondition::None))
                    .await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    });
    let (ok, show) = said(&torngatd(&["recover-store", "--show"], &lost.data, ""));
    assert!(ok && !show.contains("; 0 entries after"), "{show}");
    let (ok, out) = said(&lost.recover(&Lost::without(), &lost.confirm()));
    assert!(ok, "{out}");
    assert!(out.contains("n9"), "the role taken is named: {out}");
    assert_eq!(
        lost.roles(&["n9", "n8"]),
        vec![
            serde_json::json!(["compute"]),
            serde_json::json!(["compute"])
        ]
    );
    let records = lost.read(async |s| {
        let m = torngat_members::read(s).await.unwrap();
        (
            m.records().map(|(id, r)| (id, r.state)).collect::<Vec<_>>(),
            m.counter().unwrap().0,
        )
    });
    assert_eq!(
        records.0.last(),
        Some(&(6, MemberState::Removed)),
        "{records:?}"
    );
    assert_eq!(records.1, 1007);
}

/// The old voters the recovered controller calls (the meeting rule, #234 10c) are at the address
/// and key their records hold once the whole log is applied: an entry `n1` appended while cut off
/// (never committed, so not applied when the command read the copy) moves `k2` to another address
/// with another key; the recovery record names k2 there, with that key.
#[test]
fn the_old_voters_are_recorded_as_the_applied_log_holds_them() {
    let moved: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let key = "2b".repeat(32);
    let (m, k) = (moved, key.clone());
    let lost = Lost::with(async move |stores, net| {
        net.isolate(1);
        let row = record_row(2, "k2", MemberKind::Controller, MemberState::Voter, m, &k);
        // Appended to n1's log; no majority commits it. The pin is written raw (the leader writes
        // one once): what the recovery records of a voter's key is what the applied log pins.
        let pin = pin_row(2, &k);
        for (key, value) in [row, pin] {
            let _ = tokio::time::timeout(
                Duration::from_millis(300),
                stores[0].put(key, value, Precondition::None),
            )
            .await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    });
    let (ok, out) = said(&lost.recover(&Lost::without(), &lost.confirm()));
    assert!(ok, "{out}");
    let recovery = lost.read(async |s| {
        let k = torngat_members::recovery::recovery_key().unwrap();
        let v = s.get(&k).await.unwrap().unwrap().value;
        torngat_members::recovery::decode_recovery(&v).unwrap()
    });
    let k2 = recovery.old_voters.iter().find(|v| v.id == 2).unwrap();
    assert_eq!(
        (k2.address, k2.spki_sha256.as_str()),
        (Some(moved), key.as_str())
    );
    let k3 = recovery.old_voters.iter().find(|v| v.id == 3).unwrap();
    assert_eq!(k3.address, Some(lost.k3.address));
}

/// Row 31, the real program: a controller that stood down (`recover.json` phase `void`, as the
/// meeting rule writes it once its recovery was refused) runs, at each start, its control endpoint
/// alone: the API never listens, its store is not opened (its lock is free while it runs), and it
/// says why. `torngatd recover-store` refuses on it.
#[test]
fn a_void_controller_runs_no_store_and_no_api() {
    let lost = Lost::new();
    let (ok, out) = said(&lost.recover(&Lost::without(), &lost.confirm()));
    assert!(ok, "{out}");
    let d = &lost.data;
    let cfg: serde_json::Value =
        serde_json::from_slice(&std::fs::read(d.join("node.json")).unwrap()).unwrap();
    let (id, cluster) = (&cfg["member"]["id"], &cfg["member"]["cluster"]);
    let void = serde_json::json!({
        "phase": "void", "version": 1, "cluster": cluster, "id": id,
        "forced": {"term": 1, "leader": id, "index": 1},
        "leader": {"id": 2, "node": "k2", "control": "127.0.0.1:9"},
    });
    std::fs::write(common::ctl(d).join("recover.json"), void.to_string()).unwrap();

    let addr = || free().to_string();
    let (api, control, join) = (common::Apis::free(), addr(), addr());
    let mut child = Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args([
            "run",
            "--controller-child",
            "--platform-api",
            &api.operators,
            "--control",
            &control,
            "--join",
            &join,
        ])
        .args(["--api-tls", &api.customers])
        .arg("--data")
        .arg(d)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let end = Instant::now() + Duration::from_secs(30);
    while TcpStream::connect(&control).is_err() {
        assert!(child.try_wait().unwrap().is_none(), "torngatd run ended");
        assert!(Instant::now() < end, "the control endpoint never listened");
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(Duration::from_secs(2));
    assert!(child.try_wait().unwrap().is_none(), "torngatd run ended");
    for a in [&api.customers, &api.operators, &join] {
        assert!(TcpStream::connect(a).is_err(), "{a} listens");
    }
    let store = torngat_store::lock(&common::ctl(d).join("store"));
    assert!(store.is_ok(), "the store is open: {:?}", store.err());
    drop(store);
    common::stop(&mut child);
    let mut log = String::new();
    let _ = child.stderr.take().unwrap().read_to_string(&mut log);
    let _ = child.wait();
    assert!(log.contains("this controller stood down"), "{log}");
    let (ok, out) = said(&lost.recover(&Lost::without(), &lost.confirm()));
    assert!(!ok && out.contains("stood down"), "{out}");
}

/// #181: `torngatd init` makes one node id for the first node, in its identity and its record.
#[test]
fn init_gives_one_uid_to_the_identity_and_the_record() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("n1");
    let init = [
        "init",
        "--name",
        "n1",
        "--tpm",
        "optional",
        "--tpm-device",
        "none",
        "--allow-unsealed-root",
        "--admin-key",
        &KEY.1,
    ];
    let o = torngatd(&init, &data, "");
    assert!(o.status.success(), "{}", said(&o).1);
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (identity, record) = rt.block_on(async {
        let s = Store::open(
            common::ctl(&data).join("store"),
            1,
            torngat_store::default_config(),
            torngat_store::nonet::NoNetwork,
        )
        .await
        .unwrap();
        s.raft()
            .wait(Some(Duration::from_secs(30)))
            .current_leader(1, "leads alone")
            .await
            .unwrap();
        let get = async |k: Key| s.get(&k).await.unwrap().unwrap().value;
        let i: torngat_pki::NodeIdentity = serde_json::from_slice(
            &get(torngat_controller::keys::node_identity(&name("n1")).unwrap()).await,
        )
        .unwrap();
        let r: torngat_api::node::Node =
            serde_json::from_slice(&get(node_key("n1")).await).unwrap();
        s.shutdown().await.unwrap();
        (i.node_uid, r.metadata.uid)
    });
    assert_eq!(identity, Some(record));
    assert_ne!(record, uuid::Uuid::nil());
}

/// #181: `recover-store` refuses a store that holds a node identity without a node id (made by
/// an earlier release), before anything is written, with the start's message.
#[test]
fn recover_store_refuses_an_identity_without_a_node_uid() {
    let lost = Lost::with(async |stores, _| {
        let k = torngat_controller::keys::node_identity(&name("k3")).unwrap();
        let old = serde_json::json!({
            "spki_sha256": "00".repeat(32), "key_storage": "file",
            "issue_time": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z",
        });
        let last = stores[0]
            .put(k, serde_json::to_vec(&old).unwrap(), Precondition::None)
            .await
            .unwrap();
        for s in &stores[1..] {
            s.raft()
                .wait(Some(Duration::from_secs(30)))
                .applied_index_at_least(Some(last), "applied")
                .await
                .unwrap();
        }
    });
    let before = trees(&lost.data);
    let (ok, out) = said(&lost.recover(&Lost::without(), &lost.confirm()));
    assert!(
        !ok && out.contains("holds a node identity without a node id")
            && out.contains("set the cluster up again"),
        "{out}"
    );
    assert!(trees(&lost.data) == before, "a refusal changed the node");
}

/// Row 12: another voter answers the probe: refused, every file of the node as it was. An answer
/// is, at the recorded peer address of a voter (owner's decision, 2026-12-08): the real peer
/// listener of that voter (its own store, which admits `n1`); a peer certificate of the cluster
/// that is not the recorded one (k2's at k3's address); a TCP connection accepted then closed
/// before any TLS byte. A certificate of another CA is no answer. A voter that comes back while
/// the prompt waits is found by the probe made again before the force.
#[test]
fn a_recovery_is_refused_when_another_voter_answers() {
    let lost = Lost::new();
    let before = trees(&lost.data);
    let refused = |o: Output, who: &str, why: &str| {
        let (ok, out) = said(&o);
        assert!(!ok && out.contains("refused: other voters answer"), "{out}");
        assert!(
            out.contains(who) && out.contains(why),
            "{who}, {why}: {out}"
        );
        assert!(trees(&lost.data) == before, "a refusal changed the node");
    };

    let k2 = lost.serve_k2();
    refused(
        lost.recover(&Lost::without(), &lost.confirm()),
        "k2 (member 2) answers",
        "answered as recorded",
    );
    drop(k2);

    let impostor = answer_as(&lost.k2.at(lost.k3.address));
    refused(
        lost.recover(&Lost::without(), &lost.confirm()),
        "k3 (member 3) answers",
        "not the one recorded (node k2",
    );
    drop(impostor);

    let closing = close_at(lost.k2.address);
    refused(
        lost.recover(&Lost::without(), &lost.confirm()),
        "k2 (member 2) answers",
        "then sent no TLS byte",
    );
    drop(closing);

    let other_ca = torngat_pki::Ca::generate().unwrap();
    let _stranger = answer_as(&Peer::new(&other_ca, "k3").at(lost.k3.address));
    let (ok, out) = said(&lost.recover(&Lost::without(), "no\n"));
    assert!(
        !ok && out.contains("k3 (member 3): no answer") && out.contains("not recovered"),
        "{out}"
    );
    assert!(trees(&lost.data) == before, "a refusal changed the node");

    let mut back = None;
    let o = lost.recover_after(&Lost::without(), || back = Some(answer_as(&lost.k2)));
    refused(o, "k2 (member 2) answers", "answered as recorded");
}

/// Any sign of life refuses the recovery (owner's decision, 2026-12-08, #234), also: a server that
/// accepts the connection then stays silent until the timeout, one that answers a TLS alert
/// before its certificate, one whose peer certificate of the cluster CA fails on time only (not
/// valid yet: this node's clock is behind; expired is the same check, see the probe's test in
/// `torngat-pki`), and one that shows another certificate of the cluster CA (owner's decision,
/// 2026-12-08: another profile).
#[test]
fn any_sign_of_life_refuses_the_recovery() {
    let lost = Lost::new();
    let before = trees(&lost.data);
    let refused = |who: &str, why: &str| {
        let (ok, out) = said(&lost.recover(&Lost::without(), &lost.confirm()));
        assert!(!ok && out.contains("refused: other voters answer"), "{out}");
        assert!(
            out.contains(who) && out.contains(why),
            "{who}, {why}: {out}"
        );
        assert!(trees(&lost.data) == before, "a refusal changed the node");
    };

    let silent = silent_at(lost.k2.address);
    refused("k2 (member 2) answers", "then sent no TLS byte");
    drop(silent);

    let alert = alert_at(lost.k3.address);
    refused(
        "k3 (member 3) answers",
        "answered TLS, then failed before its certificate",
    );
    drop(alert);

    let ca = torngat_pki::Ca::load(&common::ctl(&lost.data).join("pki")).unwrap();
    let ahead = time::OffsetDateTime::now_utc() + time::Duration::days(2);
    let early = answer_as(&Peer::issued_at(&ca, "k2", ahead).at(lost.k2.address));
    refused("k2 (member 2) answers", "fails on time only");
    drop(early);

    let controller = controller_cert_at(&ca, lost.k3.address);
    refused(
        "k3 (member 3) answers",
        "a certificate of this cluster that is not a peer certificate",
    );
    drop(controller);
}

/// This controller dials from its own recorded peer address; one it cannot bind is dialed from
/// any address, and an answer then refuses as any other. A fault of this node's own (that address
/// not bound and no answer, a member key it cannot load: the probe's peer key, #144 S1-3) refuses
/// the recovery too, and leaves the node as it was.
#[test]
fn a_source_not_bound_dials_from_any_address_and_a_local_fault_refuses() {
    // An address of TEST-NET-1, on no interface of this host.
    let lost = Lost::with(async |stores, _| {
        let s = &stores[0];
        let k = torngat_members::record_key(1).unwrap();
        let mut r = torngat_members::decode(&s.get(&k).await.unwrap().unwrap().value).unwrap();
        r.address = Some("192.0.2.1:7445".parse().unwrap());
        let r = torngat_members::encode(&r).unwrap();
        s.put(k, r, Precondition::None).await.unwrap();
    });
    let before = trees(&lost.data);
    let refused = |why: &[&str]| {
        let (ok, out) = said(&lost.recover(&Lost::without(), &lost.confirm()));
        assert!(!ok && out.contains("refused: other voters answer"), "{out}");
        for w in why {
            assert!(out.contains(w), "{w}: {out}");
        }
        assert!(trees(&lost.data) == before, "a refusal changed the node");
    };
    let unbound = "cannot be probed from this node: cannot dial from this controller's peer \
                   address 192.0.2.1";
    refused(&[
        &format!("k2 (member 2) {unbound}"),
        &format!("k3 (member 3) {unbound}"),
        "dialed from any address: no answer",
    ]);
    let k2 = answer_as(&lost.k2);
    refused(&[
        "k2 (member 2) answers",
        "answered as recorded",
        &format!("k3 (member 3) {unbound}"),
    ]);
    drop(k2);

    let key = common::ctl(&lost.data).join("member/peer-1.key");
    let kept = std::fs::read(&key).unwrap();
    std::fs::remove_file(&key).unwrap();
    let (ok, out) = said(&lost.recover(&Lost::without(), &lost.confirm()));
    assert!(
        !ok && out.contains("k2 (member 2) cannot be probed from this node: no peer certificate"),
        "{out}"
    );
    std::fs::write(&key, kept).unwrap();
    assert!(trees(&lost.data) == before, "a refusal changed the node");
}

/// A voter whose record has no peer address is not probed, and the recovery goes on (owner's
/// decision, 2026-12-08); the prompt says so.
#[test]
fn a_voter_without_an_address_is_not_probed() {
    let lost = Lost::with(async |stores, _| {
        let s = &stores[0];
        let k = torngat_members::record_key(3).unwrap();
        let mut r = torngat_members::decode(&s.get(&k).await.unwrap().unwrap().value).unwrap();
        r.address = None;
        let r = torngat_members::encode(&r).unwrap();
        s.put(k, r, Precondition::None).await.unwrap();
    });
    let (ok, out) = said(&lost.recover(&Lost::without(), "no\n"));
    assert!(
        !ok && out.contains("k3 (member 3): not probed: its record has no peer address"),
        "{out}"
    );
    assert!(out.contains("not recovered"), "{out}");
    let (ok, out) = said(&lost.recover(&Lost::without(), &lost.confirm()));
    assert!(ok, "{out}");
}

/// `args` on `d` with `input` is refused, saying `why`, and leaves every file and directory of `d`
/// as it was.
fn refused_on(d: &Path, args: &[&str], input: &str, why: &str) {
    refused_at(d, d, args, input, why);
}

/// [`refused_on`] for a command given `--data data`, on the node whose state directory is `d`:
/// nothing changes in that directory nor in its controller's.
fn refused_at(d: &Path, data: &Path, args: &[&str], input: &str, why: &str) {
    let before = trees(d);
    let (ok, out) = said(&torngatd(args, data, input));
    assert!(!ok && out.contains(why), "{args:?}: {out}");
    assert!(trees(d) == before, "{args:?}: a refusal changed the node");
}

/// [`tree`] of the node's directory `d` and of its controller's (none if it has none).
fn trees(d: &Path) -> [BTreeMap<PathBuf, Option<Vec<u8>>>; 2] {
    let c = common::ctl(d);
    [
        tree(d),
        if c.exists() {
            tree(&c)
        } else {
            BTreeMap::new()
        },
    ]
}

/// Rows 13 and 17: each other refusal leaves every file of the node as it was: other voters not
/// named exactly, a wrong confirmation, no or a bad administrator key, a standby to keep that is a
/// controller or whose node no longer holds the role, the state directory held by a running
/// torngatd, a store of another cluster uid than `node.json`'s, a cluster CA in `pki/` that is not
/// the node's own, a platform key that is not the stored one, a wrong confirmation with a temp
/// file of the platform key that a crash left (which the checks leave), stored settings this
/// release does not read, a voter without a member record or without a pinned peer key, a node
/// that is not a controller, a controller that is the only voter, and one that is not a voter in
/// every membership it holds (the refusal names the way out: a backup).
#[test]
fn a_recovery_refused_leaves_the_node_as_it_was() {
    let lost = Lost::new();
    let d = &lost.data;
    let refused = |args: &[&str], input: &str, why: &str| refused_on(d, args, input, why);
    let fp = KEY.1.as_str();
    let rs = "recover-store";
    let both = [rs, "--admin-key", fp, "--without", "k2", "--without", "k3"];
    let with = |more: &[&'static str]| -> Vec<&str> {
        let mut v = both.to_vec();
        v.extend(more);
        v
    };
    let confirm = lost.confirm();
    refused(
        &[rs, "--admin-key", fp, "--without", "k2"],
        &confirm,
        "--without k2 --without k3",
    );
    refused(&with(&["--without", "n8"]), &confirm, "--without must name");
    refused(&both, "12345678\n", "not recovered");
    refused(
        &[rs, "--without", "k2", "--without", "k3"],
        "",
        "--admin-key",
    );
    // Since #257 an armoured argument is refused before parsing, with its own message.
    refused(
        &[
            rs,
            "--admin-key",
            "-----BEGIN PRIVATE KEY-----",
            "--without",
            "k2",
        ],
        "",
        common::ARMOUR_REFUSED,
    );
    refused(
        &with(&["--keep-standby", "k2"]),
        &confirm,
        "not a standby controller",
    );
    refused(
        &with(&["--keep-standby", "s5"]),
        &confirm,
        "does not hold the role standby-controller",
    );
    {
        let held = std::fs::File::open(d).unwrap();
        held.try_lock().unwrap();
        refused(&both, &confirm, "torngatd is running");
        // Not only closed: a process that another test just started has a copy (#139).
        held.unlock().unwrap();
    }

    // Files of the node changed, each refused, then put back.
    let swapped = |path: &str, change: &dyn Fn(&Path), why: &str| {
        let p = common::file_of(d, path);
        let saved = TempDir::new().unwrap();
        let kept = saved.path().join("kept");
        if p.is_dir() {
            copy_tree(&p, &kept);
        } else {
            std::fs::copy(&p, &kept).unwrap();
        }
        change(&p);
        refused(&both, &confirm, why);
        if p.is_dir() {
            std::fs::remove_dir_all(&p).unwrap();
            copy_tree(&kept, &p);
        } else {
            std::fs::copy(&kept, &p).unwrap();
        }
    };
    swapped(
        "store/cluster",
        &|p| {
            std::fs::remove_file(p).unwrap();
            torngat_store::cluster::ClusterUid::from_bytes([9; 16])
                .create(p.parent().unwrap())
                .unwrap();
        },
        "the store is of cluster",
    );
    swapped(
        "pki",
        &|p| {
            std::fs::remove_dir_all(p).unwrap();
            std::fs::create_dir(p).unwrap();
            torngat_pki::Ca::generate().unwrap().save(p).unwrap();
        },
        "is not the one of its own identity",
    );
    swapped(
        "keys/platform.key",
        &|p| {
            std::fs::remove_file(p).unwrap();
            torngat_keys::PlatformKey::generate()
                .unwrap()
                .save(p)
                .unwrap();
        },
        "is not the platform key the store records",
    );
    // A second copy of the platform key that a crash while saving left: the checks read the key
    // and leave the copy where it is.
    let tmp = common::file_of(d, "keys/platform.tmp");
    std::fs::write(&tmp, "half").unwrap();
    refused(&both, "12345678\n", "not recovered");
    std::fs::remove_file(&tmp).unwrap();
    assert!(
        said(&lost.recover(&Lost::without(), "no\n"))
            .1
            .contains("not recovered"),
        "the node put back"
    );

    // What the store holds.
    let unread = Lost::with(async |stores, _| {
        let k = torngat_controller::tpm_roots::key().unwrap();
        stores[0]
            .put(k, b"not roots".to_vec(), Precondition::None)
            .await
            .unwrap();
    });
    refused_on(
        &unread.data,
        &unread.args(&Lost::without()),
        &unread.confirm(),
        "this controller's store does not hold",
    );
    let unrecorded = Lost::with(async |stores, _| {
        let k = torngat_members::record_key(3).unwrap();
        stores[0].delete(k, Precondition::None).await.unwrap();
    });
    refused_on(
        &unrecorded.data,
        &unrecorded.args(&Lost::without()),
        &unrecorded.confirm(),
        "voter 3 has no member record",
    );
    // A voter with no peer key pinned (a store of an earlier release, #144 S1-3).
    let unpinned = Lost::with(async |stores, _| {
        let k = torngat_members::pin_key(3).unwrap();
        stores[0].delete(k, Precondition::None).await.unwrap();
    });
    refused_on(
        &unpinned.data,
        &unpinned.args(&Lost::without()),
        &unpinned.confirm(),
        "voter 3 has no peer key pinned",
    );
    // Not a voter in every membership: member 1 was taken out of the voters by the others.
    let out_of = Lost::with(async |stores, _| {
        let s = &stores[0];
        s.change_voters_if([2, 3].into(), s.membership().id)
            .await
            .unwrap();
    });
    let o = out_of.recover(&Lost::without(), &out_of.confirm());
    let (ok, out) = said(&o);
    assert!(
        !ok && out.contains("not a voter in every membership") && out.contains("torngatd restore"),
        "{out}"
    );

    // A plain node.
    let plain = TempDir::new().unwrap();
    std::fs::write(
        plain.path().join("node.json"),
        r#"{"role":"agent","name":"p1","controller":"192.0.2.1:7443"}"#,
    )
    .unwrap();
    refused_on(
        plain.path(),
        &[rs, "--admin-key", fp, "--without", "k2"],
        "",
        "not a controller",
    );

    // The only voter.
    let alone = TempDir::new().unwrap();
    let init = [
        "init",
        "--name",
        "n1",
        "--tpm",
        "optional",
        "--tpm-device",
        "none",
        "--allow-unsealed-root",
        "--admin-key",
        fp,
    ];
    assert!(torngatd(&init, alone.path(), "").status.success());
    refused_on(
        alone.path(),
        &[rs, "--admin-key", fp, "--without", "k2"],
        "",
        "nothing to recover",
    );
}

/// Row 14: a recovery cut short. Cut before its swap (phase `forced`, with a copy that may have
/// been started, and the directory for the original that may have been named and made): a run
/// removes the copy, that directory and `recover.json` and stops (owner's decision, 2026-12-08);
/// run again, it recovers from the original, never touched. Cut inside its swap (the original set
/// aside, the copy not yet renamed): a run finishes the swap without asking anything.
#[test]
fn an_interrupted_recovery_is_finished_or_started_again() {
    let lost = Lost::new();
    let d = &lost.data;
    std::fs::create_dir(common::ctl(d).join("replaced")).unwrap();
    let before = trees(d);
    let named = format!(r#","aside":"{}-20270101T000005Z""#, lost.uid);
    for aside in ["", named.as_str()] {
        std::fs::create_dir_all(common::ctl(d).join("store.new/log")).unwrap();
        if !aside.is_empty() {
            let to = common::ctl(d).join(format!("replaced/{}-20270101T000005Z", lost.uid));
            std::fs::create_dir(&to).unwrap();
            std::fs::write(to.join("section.json"), b"{}").unwrap();
        }
        std::fs::write(
            common::ctl(d).join("recover.json"),
            format!(
                r#"{{"phase":"forced","version":1,"cluster":"{}","id":1,"forced":{{"term":9,"leader":1,"index":99}}{aside}}}"#,
                lost.uid
            ),
        )
        .unwrap();
        let (ok, out) = said(&lost.recover(&Lost::without(), &lost.confirm()));
        assert!(
            !ok && out.contains("its copy and recover.json were removed"),
            "{aside}: {out}"
        );
        assert!(
            trees(d) == before,
            "{aside}: the node as it was before the recovery"
        );
    }
    let (ok, out) = said(&lost.recover(&Lost::without(), &lost.confirm()));
    assert!(ok && out.contains("Recovered: controller n1"), "{out}");

    // Cut inside the swap: the store and `member/` moved aside, the copy not renamed yet (the
    // member key is copied back after the rename).
    let aside = std::fs::read_dir(common::ctl(d).join("replaced"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .file_name()
        .into_string()
        .unwrap();
    let kept = common::ctl(d).join("replaced").join(&aside).join("member");
    let set_aside = tree(&kept);
    let member_key = std::fs::read(kept.join("peer-1.key")).unwrap();
    let recovered = tree(&common::ctl(d).join("store"));
    let swap_state = format!(
        r#"{{"phase":"swap","version":1,"cluster":"{}","id":1,"forced":{{"term":9,"leader":1,"index":99}},"aside":"{aside}"}}"#,
        lost.uid
    );
    std::fs::rename(
        common::ctl(d).join("store"),
        common::ctl(d).join("store.new"),
    )
    .unwrap();
    std::fs::remove_dir_all(common::ctl(d).join("member")).unwrap();
    std::fs::write(common::ctl(d).join("recover.json"), &swap_state).unwrap();
    let (ok, out) = said(&lost.recover(&Lost::without(), ""));
    assert!(ok && out.contains("cut short was finished"), "{out}");
    assert!(tree(&common::ctl(d).join("store")) == recovered);
    assert!(
        !common::ctl(d).join("store.new").exists() && !common::ctl(d).join("recover.json").exists()
    );
    assert_eq!(
        std::fs::read(common::ctl(d).join("member/peer-1.key")).unwrap(),
        member_key
    );
    assert!(
        tree(&kept) == set_aside,
        "the set-aside member directory changed"
    );

    // Cut after the swap, before the member key was copied back: copied back by the run again.
    std::fs::remove_dir_all(common::ctl(d).join("member")).unwrap();
    std::fs::write(common::ctl(d).join("recover.json"), &swap_state).unwrap();
    let (ok, out) = said(&lost.recover(&Lost::without(), ""));
    assert!(ok && out.contains("cut short was finished"), "{out}");
    assert!(tree(&common::ctl(d).join("store")) == recovered);
    assert!(!common::ctl(d).join("recover.json").exists());
    assert_eq!(
        std::fs::read(common::ctl(d).join("member/peer-1.key")).unwrap(),
        member_key
    );
    assert!(
        tree(&kept) == set_aside,
        "the set-aside member directory changed"
    );
}

/// Row 14: while `recover.json` exists, in either phase, every command that opens or changes the
/// store refuses and names `torngatd recover-store`: the controller program (`torngatd
/// controller`, which `run` starts), `new-recovery-code`, `set-admin-key`, `member reset` and
/// `member reset --replaced`, a restore in place.
#[test]
fn run_refuses_an_interrupted_recovery() {
    let lost = Lost::new();
    let d = &lost.data;
    for phase in [r#""phase":"forced""#, r#""phase":"swap","aside":"x""#] {
        std::fs::write(
            common::ctl(d).join("recover.json"),
            format!(
                r#"{{{phase},"version":1,"cluster":"{}","id":1,"forced":{{"term":9,"leader":1,"index":99}}}}"#,
                lost.uid
            ),
        )
        .unwrap();
        let fp = KEY.1.as_str();
        // The controller program (`run` started it, and refused, before the split: #144 step 1,
        // S1-6): it refuses before it asks the agent anything.
        refused_at(
            d,
            &common::ctl(d),
            &["controller", "--socket", "/nonexistent"],
            "",
            "torngatd recover-store` again",
        );
        for args in [
            vec!["new-recovery-code"],
            vec!["set-admin-key", fp],
            vec!["member", "reset"],
            vec!["member", "reset", "--replaced"],
            vec!["restore", "--backup", "/nonexistent", "--admin-key", fp],
        ] {
            refused_on(d, &args, "yes\n", "torngatd recover-store` again");
        }
    }
}

/// #144 step 1, S1-7a, S7-2: the controller half never has the node half's standard error (the
/// operator's terminal): its standard error is a pipe, which the node half copies without control
/// characters. The half is not dumpable (S1-8), so its `/proc/<pid>/fd` is closed to its own user:
/// this is seen on what the node half writes instead. The half logs in colour (its environment
/// has no `NO_COLOR`), the node half does not (`NO_COLOR=1`): every escape character reaching the
/// node half's standard error would be one the half wrote there itself, and what is left of its
/// colour codes (`[2m`) shows its log went through the copy.
#[test]
fn the_half_s_standard_error_is_not_the_node_half_s() {
    let lost = Lost::new();
    let mut c = Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args(common::halves(&lost.args(&Lost::without())))
        .arg("--data")
        .arg(&lost.data)
        .env("NO_COLOR", "1")
        .env("RUST_LOG", "debug")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin
        .take()
        .unwrap()
        .write_all(lost.confirm().as_bytes())
        .unwrap();
    let o = c.wait_with_output().unwrap();
    let (ok, out) = said(&o);
    assert!(ok, "{out}");
    assert!(
        !o.stderr.contains(&0x1b),
        "the half wrote to the node half's standard error itself"
    );
    assert!(
        out.contains("[2m"),
        "nothing of the half's log came through the copy: {out}"
    );
}

/// #144 step 1, S1-7a: only a recovery checks the node's CA (`identity/ca.pem`); a swap cut short
/// is finished without it, and a recovery without it is refused, nothing changed.
#[test]
fn a_cut_swap_is_finished_without_the_node_s_ca() {
    let lost = Lost::new();
    let d = &lost.data;
    let ca = d.join("identity/ca.pem");
    let kept_ca = std::fs::read(&ca).unwrap();
    std::fs::remove_file(&ca).unwrap();
    let before = trees(d);
    let (ok, out) = said(&lost.recover(&Lost::without(), &lost.confirm()));
    assert!(!ok && out.contains("identity/ca.pem"), "{out}");
    assert!(trees(d) == before, "a recovery refused changes nothing");
    std::fs::write(&ca, &kept_ca).unwrap();
    let (ok, out) = said(&lost.recover(&Lost::without(), &lost.confirm()));
    assert!(ok, "{out}");

    // Cut inside the swap (as `an_interrupted_recovery_is_finished_or_started_again`), the node's
    // CA gone.
    let aside = std::fs::read_dir(common::ctl(d).join("replaced"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .file_name()
        .into_string()
        .unwrap();
    let recovered = tree(&common::ctl(d).join("store"));
    std::fs::rename(
        common::ctl(d).join("store"),
        common::ctl(d).join("store.new"),
    )
    .unwrap();
    std::fs::remove_dir_all(common::ctl(d).join("member")).unwrap();
    std::fs::write(
        common::ctl(d).join("recover.json"),
        format!(
            r#"{{"phase":"swap","version":1,"cluster":"{}","id":1,"forced":{{"term":9,"leader":1,"index":99}},"aside":"{aside}"}}"#,
            lost.uid
        ),
    )
    .unwrap();
    std::fs::remove_file(&ca).unwrap();
    let (ok, out) = said(&lost.recover(&Lost::without(), ""));
    assert!(ok && out.contains("cut short was finished"), "{out}");
    assert!(tree(&common::ctl(d).join("store")) == recovered);
    assert!(!common::ctl(d).join("recover.json").exists());
}

/// #144 step 1, S1-7a, O2c: the command's node half killed at the prompt (an SSH session that
/// drops): its controller half ends at once on its closed input (its directory's lock is free),
/// leaving a cut state the next run handles: its copy, no recovery state, the store untouched.
/// The recovery run again succeeds.
#[test]
fn a_recovery_whose_node_half_dies_is_a_cut_recovery() {
    let lost = Lost::new();
    let d = &lost.data;
    let ctl = common::ctl(d);
    let store = tree(&ctl.join("store"));
    let mut c = Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args(common::halves(&lost.args(&Lost::without())))
        .arg("--data")
        .arg(d)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = c.stderr.take().unwrap();
    let mut seen = Vec::new();
    while !String::from_utf8_lossy(&seen).contains(ASKED) {
        let mut b = [0u8; 256];
        let n = stderr.read(&mut b).unwrap();
        assert!(n > 0, "{}", String::from_utf8_lossy(&seen));
        seen.extend_from_slice(&b[..n]);
    }
    c.kill().unwrap();
    c.wait().unwrap();
    let dir = std::fs::File::open(&ctl).unwrap();
    let end = Instant::now() + Duration::from_secs(10);
    while dir.try_lock().is_err() {
        assert!(
            Instant::now() < end,
            "the controller half still holds its directory"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    dir.unlock().unwrap();
    assert!(ctl.join("store.new").is_dir(), "its copy is left");
    assert!(!ctl.join("recover.json").exists());
    assert!(tree(&ctl.join("store")) == store, "the store is untouched");
    let (ok, out) = said(&lost.recover(&Lost::without(), &lost.confirm()));
    assert!(ok, "{out}");
    assert!(!ctl.join("store.new").exists());
}

/// Row 35: `--show` prints the store's vote, last entry and voters, read from a copy, and changes
/// nothing; it takes no other argument.
#[test]
fn show_prints_and_changes_nothing() {
    let lost = Lost::new();
    let before = trees(&lost.data);
    let o = torngatd(&["recover-store", "--show"], &lost.data, "");
    let (ok, out) = said(&o);
    assert!(ok, "{out}");
    assert!(
        out.contains("vote: term")
            && out.contains("log: last entry")
            && out.contains("voters: n1 (member 1), k2 (member 2), k3 (member 3)")
            && out.contains("Nothing was changed."),
        "{out}"
    );
    assert!(trees(&lost.data) == before, "--show changed the node");
    let o = torngatd(
        &["recover-store", "--show", "--without", "k2"],
        &lost.data,
        "",
    );
    assert!(!o.status.success());
}

/// A recovered controller running: its API answers with the administrator key given.
struct Running {
    child: std::process::Child,
    api: common::Apis,
    ca_pem: Vec<u8>,
}

impl Drop for Running {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

impl Running {
    /// `torngatd run` on `data`, once `GET /v1/version` answers 200 with [`KEY`] (60 s at most).
    fn start(data: &Path) -> Self {
        let addr = || free().to_string();
        let (api, control, join) = (common::Apis::free(), addr(), addr());
        let mut child = Command::new(env!("CARGO_BIN_EXE_torngatd"))
            .args([
                "run",
                "--controller-child",
                "--platform-api",
                &api.operators,
                "--control",
                &control,
                "--join",
                &join,
            ])
            .args(["--api-tls", &api.customers])
            .arg("--data")
            .arg(data)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stderr = child.stderr.take().unwrap();
        let log = std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = stderr.read_to_end(&mut b);
            b
        });
        let r = Running {
            child,
            api,
            ca_pem: std::fs::read(data.join("identity/ca.pem")).unwrap(),
        };
        let end = Instant::now() + Duration::from_secs(60);
        let request = "GET /v1/version HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
        let mut r = r;
        loop {
            if let Ok(tcp) = TcpStream::connect(&r.api.operators) {
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(1)));
                let name = torngat_pki::PLATFORM_NAME;
                if common::over(tcp, name, &r.ca_pem, Some(&KEY.0), request.as_bytes())
                    .is_ok_and(|b| b.starts_with(b"HTTP/1.1 200 "))
                    && r.api.up()
                {
                    return r;
                }
            }
            if let Some(status) = r.child.try_wait().unwrap() {
                let said = String::from_utf8_lossy(&log.join().unwrap()).into_owned();
                panic!("torngatd run ended ({status}):\n{said}");
            }
            assert!(Instant::now() < end, "the API never came up");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn get(&self, path: &str) -> (u16, String) {
        let request = format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        let b = self
            .api
            .exchange(&self.ca_pem, Some(&KEY.0), request.as_bytes());
        let text = String::from_utf8_lossy(&b).into_owned();
        (text[9..12].parse().unwrap(), text)
    }
}
/// `torngatd run --controller-child` on `data` (the test form: its controller program binds the
/// seam's sockets in `<its directory>.seam`), its log gathered as it comes; and its control
/// endpoint's address.
fn run_logged(data: &Path) -> (std::process::Child, Arc<std::sync::Mutex<String>>, String) {
    let addr = || free().to_string();
    let (api, control, join) = (common::Apis::free(), addr(), addr());
    let mut child = Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args(["run", "--controller-child"])
        .args(["--platform-api", &api.operators])
        .args([
            "--control",
            &control,
            "--join",
            &join,
            "--api-tls",
            &api.customers,
        ])
        .arg("--data")
        .arg(data)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let log = Arc::new(std::sync::Mutex::new(String::new()));
    let mut stderr = child.stderr.take().unwrap();
    let kept = log.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n) = stderr.read(&mut buf) {
            if n == 0 {
                break;
            }
            kept.lock()
                .unwrap()
                .push_str(&String::from_utf8_lossy(&buf[..n]));
        }
    });
    (child, log, control)
}

/// #144 S2-6d (spec-144-s2-6 3.1, 3.7): the controller program binds the seam's two sockets
/// (mode 0660, each in its directory of mode 2750) once its keys' side started, and none while
/// its start waits on the cluster (a voter whose two others are lost: no leader). The test form:
/// both in the directory beside the controller's, for the test's user.
#[test]
fn the_controller_program_serves_its_two_sockets_once_its_keys_side_started() {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    let sockets = |data: &Path| {
        let seam = common::ctl(data).with_extension("seam");
        ["serve", "schedule"].map(|d| (seam.join(d), seam.join(d).join("seam.sock")))
    };
    // A start that waits: no socket, the directories made or not.
    let lost = Lost::new();
    let (mut child, log, _) = run_logged(&lost.data);
    let end = Instant::now() + Duration::from_secs(60);
    while !log
        .lock()
        .unwrap()
        .contains("the controller's services cannot start")
    {
        assert!(child.try_wait().unwrap().is_none(), "torngatd run ended");
        assert!(Instant::now() < end, "{}", log.lock().unwrap());
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(Duration::from_secs(1));
    for (_, socket) in sockets(&lost.data) {
        assert!(
            std::fs::symlink_metadata(&socket).is_err(),
            "{} while the start waits",
            socket.display()
        );
    }
    common::stop(&mut child);

    // A first controller: both once its services started (its control endpoint listens after).
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("n1");
    let init = [
        "init",
        "--name",
        "n1",
        "--tpm",
        "optional",
        "--tpm-device",
        "none",
        "--allow-unsealed-root",
        "--admin-key",
        &KEY.1,
    ];
    let (ok, out) = said(&torngatd(&init, &data, ""));
    assert!(ok, "{out}");
    let (mut child, log, control) = run_logged(&data);
    let end = Instant::now() + Duration::from_secs(60);
    while TcpStream::connect(&control).is_err() {
        assert!(child.try_wait().unwrap().is_none(), "torngatd run ended");
        assert!(Instant::now() < end, "{}", log.lock().unwrap());
        std::thread::sleep(Duration::from_millis(100));
    }
    for (dir, socket) in sockets(&data) {
        let d = std::fs::symlink_metadata(&dir).unwrap();
        assert!(d.is_dir());
        assert_eq!(d.permissions().mode() & 0o7777, 0o2750, "{}", dir.display());
        let s = std::fs::symlink_metadata(&socket).unwrap();
        assert!(s.file_type().is_socket(), "{}", socket.display());
        assert_eq!(
            s.permissions().mode() & 0o777,
            0o660,
            "{}",
            socket.display()
        );
    }
    // Which handle each socket serves: the serving socket the controller's own, which signs; the
    // operators' (bound as the other two are) the same under its own lists, with the backup, which
    // knows this node (its own node's removal refused); the scheduling socket the scheduling
    // code's, whose caller may not make an operation (refused by the server's gate before it
    // reaches the handle, which the client sees as no answer). Each refuses the other caller.
    let [(_, serve), (_, schedule)] = sockets(&data);
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        use torngat_seam::client::{Client, Config, ConnectError, Fault};
        use torngat_seam::{Caller, OpError};
        use torngat_store::StoreError;
        let at = |path: &PathBuf, caller| Config {
            path: path.clone(),
            server_uid: rustix::process::geteuid().as_raw(),
            caller,
        };
        let serving = Client::connect(at(&serve, Caller::Serving)).await.unwrap();
        assert_eq!(serving.caller(), Caller::Serving);
        assert!(serving.signs(), "the serving socket's handle signs");
        let own = Name::new("n1").unwrap();
        assert_eq!(serving.node(), Some(&own));
        // An administrator's operations are the operators' socket's alone (#571), whose handle knows
        // the node too and has the backup.
        let operators = common::ctl(&data).with_extension("seam");
        let operators = operators.join("platform").join("seam.sock");
        let operators = Client::connect(at(&operators, Caller::Platform))
            .await
            .unwrap();
        // By the server's gate, as the scheduling program's below.
        let removed = serving.remove_node(&own).await;
        assert!(
            matches!(removed, Err(OpError::Store(StoreError::Unavailable))),
            "{removed:?}"
        );
        let removed = operators.remove_node(&own).await;
        assert!(matches!(removed, Err(OpError::Refused(_))), "{removed:?}");
        // No handle is kept: each holds its connection.
        let backup = torngat_seam::Seam::connected(serving.clone())
            .make_backup()
            .await;
        assert!(
            matches!(backup, Err(OpError::Store(StoreError::Refused(_)))),
            "{:?}",
            backup.map(drop)
        );
        let backup = torngat_seam::Seam::connected(operators.clone())
            .make_backup()
            .await;
        assert!(
            backup.is_ok(),
            "the operators' socket's handle has the backup: {:?}",
            backup.err()
        );
        drop(operators);
        let scheduling = Client::connect(at(&schedule, Caller::Scheduling))
            .await
            .unwrap();
        assert_eq!(scheduling.caller(), Caller::Scheduling);
        assert!(!scheduling.signs());
        let removed = scheduling.remove_node(&own).await;
        assert!(
            matches!(removed, Err(OpError::Store(StoreError::Unavailable))),
            "{removed:?}"
        );
        // A socket takes two connections of its client's user at once, and the serving program
        // holds one of each (#144 S2-6e): these go first, their end seen by the server a moment
        // later.
        drop((serving, scheduling));
        for (path, caller) in [(&serve, Caller::Scheduling), (&schedule, Caller::Serving)] {
            let end = Instant::now() + Duration::from_secs(10);
            let other = loop {
                let other = Client::connect(at(path, caller)).await;
                if !matches!(other, Err(ConnectError::Unavailable(_))) || Instant::now() > end {
                    break other;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            };
            assert!(
                matches!(other, Err(ConnectError::Fault(Fault::OtherCaller))),
                "{} as {caller:?}: {other:?}",
                path.display()
            );
        }
    });
    // Not checked after the stop: in the child form the program ends at once with its agent
    // (`--with-parent`), as by a crash, and leaves its sockets' files, which its next bind
    // replaces; a server's own stop removes its file (`crates/seam`, and `split.rs`'s
    // external form).
    common::stop(&mut child);
}
