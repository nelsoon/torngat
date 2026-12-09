//! `torngatd recover-store`: a controller that goes on alone after its cluster lost its majority,
//! with the real program (#234).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use rcgen::PublicKeyData;
use tempfile::TempDir;
use torngat_api::Name;
use torngat_api::node::{MemberKind, MemberState};
use torngat_members::Record;
use torngat_store::{Key, NodeId, Precondition, Store};

mod common;

/// The administrator key of the clusters these tests make.
static KEY: LazyLock<(String, String)> = LazyLock::new(common::admin_key);

fn name(n: &str) -> Name {
    Name::new(n).unwrap()
}

/// The real program, `args` on `data`, with `input` on its standard input.
fn torngatd(args: &[&str], data: &Path, input: &str) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args(args)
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

fn free() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

/// Every file under `dir` with its bytes, by path relative to `dir`.
fn tree(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(root, &p, out);
            } else {
                let rel = p.strip_prefix(root).unwrap().to_path_buf();
                out.insert(rel, std::fs::read(&p).unwrap());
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

/// A member's peer key (PKCS#8) and certificate from the cluster CA.
struct Peer {
    key: Vec<u8>,
    cert: Vec<u8>,
    spki: String,
    address: SocketAddr,
}

impl Peer {
    fn new(ca: &torngat_pki::Ca, node: &str) -> Self {
        let key = torngat_pki::ca::node_key().unwrap();
        let issued = ca
            .sign_peer(
                &name(node),
                &key.subject_public_key_info(),
                time::OffsetDateTime::now_utc(),
            )
            .unwrap();
        Self {
            key: key.serialize_der(),
            spki: torngat_pki::spki_sha256(&issued.cert_der).unwrap(),
            cert: issued.cert_der,
            address: free(),
        }
    }
}

/// A controller `n1` (member 1) of a cluster of three voters whose two others, `k2` and `k3`
/// (members 2 and 3, each with a peer address and a key of its own), are lost: made by `init`,
/// then grown in this process with two stores that are thrown away. The store also holds a
/// standby `s4` (member 4), a node `n8` holding the role `controller` with no membership, a join
/// token and a renewal token on `k2`'s identity. Every store stopped.
struct Lost {
    _dir: TempDir,
    data: PathBuf,
    uid: String,
    k2: Peer,
    k3: Peer,
}

impl Lost {
    fn new() -> Self {
        Self::with(async |_| ())
    }

    /// [`Lost::new`], then `more` on the three voters (member 1 first) while they run.
    fn with(more: impl AsyncFnOnce(&[Store])) -> Self {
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
        let ca = torngat_pki::Ca::load(&data.join("pki")).unwrap();
        let (k2, k3) = (Peer::new(&ca, "k2"), Peer::new(&ca, "k3"));
        let rows = rows(&k2, &k3);
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let net = torngat_store::testnet::TestNet::default();
            let lost = [TempDir::new().unwrap(), TempDir::new().unwrap()];
            let mut stores = Vec::new();
            for (id, d) in [
                (1, data.join("store")),
                (2, lost[0].path().into()),
                (3, lost[1].path().into()),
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
            for id in [2, 3] {
                s.raft()
                    .add_learner(id, torngat_store::Node::default(), true)
                    .await
                    .unwrap();
            }
            s.change_voters_if([1, 2, 3].into(), s.membership().id)
                .await
                .unwrap();
            for (k, v) in rows {
                s.put(k, v, Precondition::None).await.unwrap();
            }
            // Its own peer address, on loopback (which `init --peer-address` refuses).
            let own = torngat_members::record_key(1).unwrap();
            let mut r =
                torngat_members::decode(&s.get(&own).await.unwrap().unwrap().value).unwrap();
            r.address = Some(n1);
            let r = torngat_members::encode(&r).unwrap();
            s.put(own, r, Precondition::None).await.unwrap();
            more(&stores).await;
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
            k2,
            k3,
        }
    }

    /// `recover-store` on `n1` with `args` (`--admin-key` added), and `input`.
    fn recover(&self, args: &[&str], input: &str) -> Output {
        let mut all = vec!["recover-store", "--admin-key", &KEY.1];
        all.extend(args);
        torngatd(&all, &self.data, input)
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
                self.data.join("store"),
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
}

fn node_key(n: &str) -> Key {
    Key::new("platform", ["nodes", n]).unwrap()
}

/// The rows the lost cluster holds besides what `init` made.
fn rows(k2: &Peer, k3: &Peer) -> Vec<(Key, Vec<u8>)> {
    let record = |node: &str, kind, state, address, spki: &str| Record {
        node: name(node),
        kind,
        state,
        address: Some(address),
        spki_sha256: spki.to_owned(),
        since: time::OffsetDateTime::UNIX_EPOCH,
        keys_sent: Some(time::OffsetDateTime::UNIX_EPOCH),
    };
    let node = |n: &str, roles: &[&str]| {
        let v = serde_json::json!({
            "metadata": {"name": n, "scope": {"kind": "platform"}},
            "spec": {"roles": roles},
            "status": {"phase": "active"},
        });
        (node_key(n), serde_json::to_vec(&v).unwrap())
    };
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
    };
    let enc = |r: Record| torngat_members::encode(&r).unwrap();
    vec![
        (
            torngat_members::record_key(2).unwrap(),
            enc(record(
                "k2",
                MemberKind::Controller,
                MemberState::Voter,
                k2.address,
                &k2.spki,
            )),
        ),
        (
            torngat_members::record_key(3).unwrap(),
            enc(record(
                "k3",
                MemberKind::Controller,
                MemberState::Voter,
                k3.address,
                &k3.spki,
            )),
        ),
        (
            torngat_members::record_key(4).unwrap(),
            enc(record(
                "s4",
                MemberKind::NonVoting,
                MemberState::Learner,
                "192.0.2.4:7445".parse().unwrap(),
                &"ab".repeat(32),
            )),
        ),
        (
            torngat_members::next_id_key().unwrap(),
            torngat_members::encode_next_id(5).unwrap(),
        ),
        node("k2", &["controller"]),
        node("k3", &["controller"]),
        node("s4", &["standby-controller", "compute"]),
        node("n8", &["controller", "compute"]),
        (
            Key::new("platform", ["jointokens", "t1"]).unwrap(),
            b"{}".to_vec(),
        ),
        (
            Key::new("platform", ["nodeidentities", "k2"]).unwrap(),
            serde_json::to_vec(&identity).unwrap(),
        ),
    ]
}

/// Serves `peer`'s peer certificate (as a member's listener does) at its address, completing TLS
/// handshakes with members of the cluster CA `ca_der`, until the result is dropped.
struct Answering(#[allow(dead_code)] tokio::runtime::Runtime);

fn answer_as(peer: &Peer, ca_der: Vec<u8>) -> Answering {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let key = torngat_pki::tls::provider()
        .key_provider
        .load_private_key(rustls::pki_types::PrivateKeyDer::Pkcs8(
            peer.key.clone().into(),
        ))
        .unwrap();
    let chain = vec![peer.cert.clone().into(), ca_der.clone().into()];
    let cert = Arc::new(torngat_pki::PeerCert::new(chain, key).unwrap());
    let config = torngat_pki::member::peer_server_config(&ca_der, cert).unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let address = peer.address;
    let listener = rt.block_on(tokio::net::TcpListener::bind(address)).unwrap();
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
    Answering(rt)
}

/// Row 1 and row 15 of the spec: two of three voters lost for good. The recovery keeps the cluster
/// uid and the member id, sets the original aside byte for byte, ends the other memberships (the
/// kept standby too: it joins again under a new id), raises the counter past every id by 1000,
/// takes the roles away, drops the tokens, keeps one administrator key, starts a new history and
/// writes the recovery record; its output holds no key or digest. The controller then runs and
/// serves its API alone, and a second recovery has nothing to recover.
#[test]
fn a_controller_goes_on_alone_after_two_of_three_are_lost() {
    let lost = Lost::new();
    let d = &lost.data;
    let node_json = std::fs::read(d.join("node.json")).unwrap();
    let original = tree(&d.join("store"));
    // A copy a cut left behind, with no state file: removed and made again.
    std::fs::create_dir_all(d.join("store.new/junk")).unwrap();

    let mut args = Lost::without().to_vec();
    args.extend(["--keep-standby", "s4"]);
    let o = lost.recover(&args, &lost.confirm());
    let (ok, out) = said(&o);
    assert!(ok, "{out}");
    assert!(out.contains("k2 (member 2): no answer"), "{out}");
    assert!(out.contains("Recovered: controller n1 (member 1)"), "{out}");
    assert!(out.contains("Ids of new members start at 1005"), "{out}");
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
        std::fs::read(d.join("store/cluster")).unwrap(),
        original[Path::new("cluster")]
    );
    let aside: Vec<_> = std::fs::read_dir(d.join("replaced"))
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
    assert!(!d.join("store.new").exists() && !d.join("recover.json").exists());

    use torngat_members::recovery::{OldVoterState, RecoveryState, decode_recovery, recovery_key};
    let (records, first, next, recovery, roles, token, identity, keys, new_history, voters) = lost
        .read(async |s| {
            let m = torngat_members::read(s).await.unwrap();
            let records: Vec<(NodeId, MemberState)> =
                m.records().map(|(id, r)| (id, r.state)).collect();
            let get = async |k: Key| s.get(&k).await.unwrap().map(|v| v.value);
            let mut roles = Vec::new();
            for n in ["n1", "k2", "k3", "s4", "n8"] {
                let v: serde_json::Value =
                    serde_json::from_slice(&get(node_key(n)).await.unwrap()).unwrap();
                roles.push(v["spec"]["roles"].clone());
            }
            let voters = s.membership().voters;
            (
                records,
                m.first().unwrap(),
                m.counter().unwrap().0,
                decode_recovery(&get(recovery_key().unwrap()).await.unwrap()).unwrap(),
                roles,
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
            (4, MemberState::Removed)
        ]
    );
    assert_eq!(voters, [1].into());
    assert_eq!((first, next), (Some(1), 1005));
    assert_eq!(
        (recovery.generation, recovery.id, recovery.state),
        (1, 1, RecoveryState::Active)
    );
    assert_eq!(recovery.forced.leader, 1);
    assert_eq!(
        recovery
            .old_voters
            .iter()
            .map(|v| (
                v.id,
                v.node.as_str(),
                v.address,
                v.spki_sha256.as_str(),
                v.state
            ))
            .collect::<Vec<_>>(),
        vec![
            (
                2,
                "k2",
                Some(lost.k2.address),
                lost.k2.spki.as_str(),
                OldVoterState::Waiting
            ),
            (
                3,
                "k3",
                Some(lost.k3.address),
                lost.k3.spki.as_str(),
                OldVoterState::Waiting
            ),
        ]
    );
    let json = |v: serde_json::Value| v;
    assert_eq!(
        roles,
        vec![
            json(serde_json::json!(["controller", "compute"])),
            json(serde_json::json!([])),
            json(serde_json::json!([])),
            json(serde_json::json!(["standby-controller", "compute"])),
            json(serde_json::json!(["compute"])),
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

    // It runs alone and serves its API with the key given.
    let running = Running::start(d);
    let (status, body) = running.get("/v1/platform/members");
    assert_eq!(status, 200, "{body}");
    drop(running);

    // A second run: one voter, nothing to recover; nothing changed.
    let before = tree(d);
    let o = lost.recover(&Lost::without(), &lost.confirm());
    let (ok, out) = said(&o);
    assert!(!ok && out.contains("nothing to recover"), "{out}");
    assert!(tree(d) == before, "a refusal changed the node");
}

/// Row 12: another voter answers the probe (a TLS handshake in which it proves the key its record
/// names): refused, every file of the node as it was.
#[test]
fn a_recovery_is_refused_when_another_voter_answers() {
    let lost = Lost::new();
    let ca = torngat_pki::Ca::load(&lost.data.join("pki")).unwrap();
    let answering = answer_as(&lost.k2, ca.cert_der().to_vec());
    let before = tree(&lost.data);
    let o = lost.recover(&Lost::without(), &lost.confirm());
    let (ok, out) = said(&o);
    assert!(
        !ok && out.contains("other voters answer: k2 (member 2)"),
        "{out}"
    );
    assert!(!out.contains("k3 (member 3)"), "{out}");
    assert!(tree(&lost.data) == before, "a refusal changed the node");
    drop(answering);
    // The same key at k3's address is not k3: no answer from it.
    let k3_as_k2 = Peer {
        address: lost.k3.address,
        key: lost.k2.key.clone(),
        cert: lost.k2.cert.clone(),
        spki: lost.k2.spki.clone(),
    };
    let _impostor = answer_as(&k3_as_k2, ca.cert_der().to_vec());
    let o = lost.recover(&Lost::without(), "no\n");
    let (ok, out) = said(&o);
    assert!(
        !ok && out.contains("k3 (member 3): no answer") && out.contains("not recovered"),
        "{out}"
    );
    assert!(tree(&lost.data) == before, "a refusal changed the node");
}

/// Rows 13 and 17: each other refusal leaves every file of the node as it was: other voters not
/// named exactly, a wrong confirmation, no or a bad administrator key, a standby to keep that is
/// a controller, the state directory held by a running torngatd, a node that is not a controller,
/// a controller that is the only voter, and one that is not a voter in every membership it holds
/// (the refusal names the way out: a backup).
#[test]
fn a_recovery_refused_leaves_the_node_as_it_was() {
    let lost = Lost::new();
    let d = &lost.data;
    let before = tree(d);
    let refused = |args: &[&str], input: &str, why: &str| {
        let o = torngatd(args, d, input);
        let (ok, out) = said(&o);
        assert!(!ok && out.contains(why), "{args:?}: {out}");
        assert!(tree(d) == before, "{args:?}: a refusal changed the node");
    };
    let fp = KEY.1.as_str();
    let rs = "recover-store";
    refused(
        &[rs, "--admin-key", fp, "--without", "k2"],
        &lost.confirm(),
        "--without k2 --without k3",
    );
    refused(
        &[
            rs,
            "--admin-key",
            fp,
            "--without",
            "k2",
            "--without",
            "k3",
            "--without",
            "n8",
        ],
        &lost.confirm(),
        "--without must name",
    );
    refused(
        &[rs, "--admin-key", fp, "--without", "k2", "--without", "k3"],
        "12345678\n",
        "not recovered",
    );
    refused(
        &[rs, "--without", "k2", "--without", "k3"],
        "",
        "--admin-key",
    );
    refused(
        &[
            rs,
            "--admin-key",
            "-----BEGIN PRIVATE KEY-----",
            "--without",
            "k2",
        ],
        "",
        "administrator key",
    );
    refused(
        &[
            rs,
            "--admin-key",
            fp,
            "--without",
            "k2",
            "--without",
            "k3",
            "--keep-standby",
            "k2",
        ],
        &lost.confirm(),
        "not a standby controller",
    );
    {
        let held = std::fs::File::open(d).unwrap();
        held.try_lock().unwrap();
        refused(
            &[rs, "--admin-key", fp, "--without", "k2", "--without", "k3"],
            &lost.confirm(),
            "torngatd is running",
        );
    }

    // A plain node.
    let plain = TempDir::new().unwrap();
    std::fs::write(
        plain.path().join("node.json"),
        r#"{"role":"agent","name":"p1","controller":"192.0.2.1:7443"}"#,
    )
    .unwrap();
    let o = torngatd(
        &[rs, "--admin-key", fp, "--without", "k2"],
        plain.path(),
        "",
    );
    let (ok, out) = said(&o);
    assert!(!ok && out.contains("not a controller"), "{out}");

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
    let before_alone = tree(alone.path());
    let o = torngatd(
        &[rs, "--admin-key", fp, "--without", "k2"],
        alone.path(),
        "",
    );
    let (ok, out) = said(&o);
    assert!(!ok && out.contains("nothing to recover"), "{out}");
    assert!(tree(alone.path()) == before_alone);

    // Not a voter in every membership: member 1 was taken out of the voters by the others.
    let out_of = Lost::with(async |stores| {
        let s = &stores[0];
        s.change_voters_if([2, 3].into(), s.membership().id)
            .await
            .unwrap();
    });
    let before = tree(&out_of.data);
    let o = out_of.recover(&Lost::without(), &out_of.confirm());
    let (ok, out) = said(&o);
    assert!(
        !ok && out.contains("not a voter in every membership") && out.contains("torngatd restore"),
        "{out}"
    );
    assert!(tree(&out_of.data) == before);
}

/// Row 14: a recovery cut short. Cut inside its swap (the original set aside, the copy not yet
/// renamed): `run`, the offline commands and `member reset` refuse and name the command, which
/// finishes the swap. Cut after the forced write (phase `forced`): the copy is thrown away and
/// the recovery made again from the original, which was never touched.
#[test]
fn an_interrupted_recovery_is_finished_or_started_again() {
    // Phase `forced`, with a copy that may have been started: thrown away, made again.
    let lost = Lost::new();
    let d = &lost.data;
    std::fs::create_dir_all(d.join("store.new/log")).unwrap();
    std::fs::write(
        d.join("recover.json"),
        format!(
            r#"{{"phase":"forced","version":1,"cluster":"{}","id":1,"forced":{{"term":9,"leader":1,"index":99}}}}"#,
            lost.uid
        ),
    )
    .unwrap();
    for args in [
        vec!["run"],
        vec!["new-recovery-code"],
        vec!["member", "reset"],
    ] {
        let o = torngatd(&args, d, "");
        let (ok, out) = said(&o);
        assert!(
            !ok && out.contains("torngatd recover-store` again"),
            "{args:?}: {out}"
        );
    }
    let o = lost.recover(&Lost::without(), &lost.confirm());
    let (ok, out) = said(&o);
    assert!(ok && out.contains("its copy was thrown away"), "{out}");
    assert!(out.contains("Recovered: controller n1"), "{out}");

    // Cut inside the swap: the store moved aside, the copy not renamed yet.
    let aside = std::fs::read_dir(d.join("replaced"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .file_name()
        .into_string()
        .unwrap();
    let recovered = tree(&d.join("store"));
    std::fs::rename(d.join("store"), d.join("store.new")).unwrap();
    std::fs::write(
        d.join("recover.json"),
        format!(
            r#"{{"phase":"swap","version":1,"cluster":"{}","id":1,"forced":{{"term":9,"leader":1,"index":99}},"aside":"{aside}"}}"#,
            lost.uid
        ),
    )
    .unwrap();
    let o = torngatd(&["run"], d, "");
    let (ok, out) = said(&o);
    assert!(!ok && out.contains("recover.json"), "{out}");
    // Finished without asking anything.
    let o = lost.recover(&Lost::without(), "");
    let (ok, out) = said(&o);
    assert!(ok && out.contains("cut short was finished"), "{out}");
    assert!(tree(&d.join("store")) == recovered);
    assert!(!d.join("store.new").exists() && !d.join("recover.json").exists());
}

/// Row 35: `--show` prints the store's vote, last entry and voters, read from a copy, and changes
/// nothing; it takes no other argument.
#[test]
fn show_prints_and_changes_nothing() {
    let lost = Lost::new();
    let before = tree(&lost.data);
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
    assert!(tree(&lost.data) == before, "--show changed the node");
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
    api: String,
    ca_pem: Vec<u8>,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Running {
    /// `torngatd run` on `data`, once `GET /v1/version` answers 200 with [`KEY`] (60 s at most).
    fn start(data: &Path) -> Self {
        let addr = || free().to_string();
        let (api, control, join, api_tls) = (addr(), addr(), addr(), addr());
        let mut child = Command::new(env!("CARGO_BIN_EXE_torngatd"))
            .args(["run", "--api", &api, "--control", &control, "--join", &join])
            .args(["--api-tls", &api_tls])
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
            if let Ok(tcp) = TcpStream::connect(&r.api) {
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(1)));
                if common::over(tcp, &r.ca_pem, Some(&KEY.0), request.as_bytes())
                    .is_ok_and(|b| b.starts_with(b"HTTP/1.1 200 "))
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
        let b = common::exchange(&self.api, &self.ca_pem, Some(&KEY.0), request.as_bytes());
        let text = String::from_utf8_lossy(&b).into_owned();
        (text[9..12].parse().unwrap(), text)
    }
}
